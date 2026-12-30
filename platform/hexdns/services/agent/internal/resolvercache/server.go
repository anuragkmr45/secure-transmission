package resolvercache

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ServerConfig struct {
	SocketPath           string
	ControlSocketPath    string
	UnboundControlBinary string
	ResolverAddress      string
	ResolverPort         int
	ResolverProtocol     string
	OperationTimeout     time.Duration
	SocketMode           os.FileMode
	Execute              func(context.Context, Request) Response
}

func Serve(ctx context.Context, config ServerConfig) error {
	if err := validateServerConfig(&config); err != nil {
		return err
	}
	if err := prepareServerSocket(config.SocketPath); err != nil {
		return err
	}
	listener, err := net.Listen("unix", config.SocketPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(config.SocketPath)
	}()
	if err := os.Chmod(config.SocketPath, config.SocketMode); err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer connection.Close()
			handleConnection(ctx, connection, config)
		}()
	}
}

func handleConnection(parent context.Context, connection net.Conn, config ServerConfig) {
	_ = connection.SetDeadline(time.Now().Add(config.OperationTimeout))
	started := time.Now().UTC()
	reader := bufio.NewReaderSize(io.LimitReader(connection, MaxRequestBytes+2), MaxRequestBytes+2)
	payload, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) || len(payload) > MaxRequestBytes+1 || reader.Buffered() > 0 {
		writeBrokerResponse(connection, failureResponse(started, "RESOLVER_CACHE_REQUEST_TOO_LARGE"))
		return
	}
	payload = bytes.TrimSuffix(payload, []byte("\n"))
	if len(payload) == 0 || len(payload) > MaxRequestBytes {
		writeBrokerResponse(connection, failureResponse(started, "RESOLVER_CACHE_REQUEST_INVALID"))
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request Request
	if err := decoder.Decode(&request); err != nil {
		writeBrokerResponse(connection, failureResponse(started, "RESOLVER_CACHE_REQUEST_INVALID"))
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeBrokerResponse(connection, failureResponse(started, "RESOLVER_CACHE_REQUEST_TRAILING_DATA"))
		return
	}
	if err := request.Validate(); err != nil {
		writeBrokerResponse(connection, failureResponse(started, "RESOLVER_CACHE_REQUEST_REJECTED"))
		return
	}
	operationContext, cancel := context.WithTimeout(parent, config.OperationTimeout)
	defer cancel()
	execute := config.Execute
	if execute == nil {
		execute = func(ctx context.Context, request Request) Response {
			return executeUnboundOperation(ctx, config, request)
		}
	}
	response := execute(operationContext, request)
	if response.SchemaVersion == "" {
		response.SchemaVersion = SchemaVersion
	}
	if response.StartedAt == "" {
		response.StartedAt = started.Format(time.RFC3339Nano)
	}
	if response.FinishedAt == "" {
		response.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if err := response.Validate(); err != nil {
		response = failureResponse(started, "RESOLVER_CACHE_BROKER_RESULT_INVALID")
	}
	_ = connection.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
	writeBrokerResponse(connection, response)
}

func executeUnboundOperation(ctx context.Context, config ServerConfig, request Request) Response {
	started := time.Now().UTC()
	args := []string{"-s", config.ControlSocketPath}
	switch request.Action {
	case "flush_type":
		args = append(args, "flush_type", resolverQueryName(request.OwnerName, request.ZoneName), request.RecordType)
	case "flush_zone":
		args = append(args, "flush_zone", request.ZoneName)
	case "status":
		args = append(args, "status")
	case "probe":
		return probeResolver(ctx, config, request, started)
	default:
		return failureResponse(started, "RESOLVER_CACHE_OPERATION_NOT_ALLOWED")
	}
	output, err := exec.CommandContext(ctx, config.UnboundControlBinary, args...).CombinedOutput()
	if err != nil {
		code := "RESOLVER_CACHE_CONTROL_FAILED"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = "RESOLVER_CACHE_CONTROL_TIMEOUT"
		}
		return failureResponse(started, code)
	}
	if request.Action == "status" {
		digest := sha256.Sum256(output)
		return Response{SchemaVersion: SchemaVersion, Status: "succeeded", ObservedStateHash: hex.EncodeToString(digest[:]), StartedAt: started.Format(time.RFC3339Nano), FinishedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	}
	return probeResolver(ctx, config, request, started)
}

func probeResolver(ctx context.Context, config ServerConfig, request Request, started time.Time) Response {
	recordType := request.RecordType
	queryName := resolverQueryName(request.OwnerName, request.ZoneName)
	zoneProbe := request.Action == "flush_zone"
	if zoneProbe {
		recordType = "SOA"
		queryName = request.ZoneName
	}
	observation, err := QueryRRSet(ctx, config.ResolverProtocol, config.ResolverAddress, config.ResolverPort, queryName, recordType, config.OperationTimeout)
	if err != nil {
		code := "RESOLVER_CACHE_PROBE_FAILED"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = "RESOLVER_CACHE_PROBE_TIMEOUT"
		}
		return failureResponse(started, code)
	}
	if !zoneProbe {
		soa, soaErr := QueryRRSet(ctx, config.ResolverProtocol, config.ResolverAddress, config.ResolverPort, request.ZoneName, "SOA", config.OperationTimeout)
		if soaErr != nil || !soa.Present || soa.Serial <= 0 {
			code := "RESOLVER_CACHE_SOA_PROBE_FAILED"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				code = "RESOLVER_CACHE_PROBE_TIMEOUT"
			}
			return failureResponse(started, code)
		}
		observation.Serial = soa.Serial
	}
	var observedHash string
	if zoneProbe && observation.RCode == "NXDOMAIN" {
		observedHash, err = ZoneAbsenceHash(request.ZoneName)
	} else if zoneProbe {
		observedHash, err = RecordSetStateHash(request.ZoneName, "@", "SOA", observation.Values, observation.Present)
	} else {
		observedHash, err = RecordSetStateHash(request.ZoneName, request.OwnerName, request.RecordType, observation.Values, observation.Present)
	}
	if err != nil {
		return failureResponse(started, "RESOLVER_CACHE_PROBE_HASH_FAILED")
	}
	status := "succeeded"
	errorCode := ""
	acceptableRCode := observation.RCode == "NOERROR" || !observation.Present && observation.RCode == "NXDOMAIN"
	if !acceptableRCode || observedHash != request.ExpectedStateHash || request.ExpectedSOASerial > 0 && observation.Serial < request.ExpectedSOASerial {
		status = "failed"
		errorCode = "RESOLVER_CACHE_PROBE_MISMATCH"
	}
	return Response{
		SchemaVersion:     SchemaVersion,
		Status:            status,
		ObservedStateHash: observedHash,
		ObservedSOASerial: observation.Serial,
		RCode:             observation.RCode,
		ErrorCode:         errorCode,
		StartedAt:         started.Format(time.RFC3339Nano),
		FinishedAt:        time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func validateServerConfig(config *ServerConfig) error {
	if !filepath.IsAbs(config.SocketPath) || !filepath.IsAbs(config.ControlSocketPath) || !filepath.IsAbs(config.UnboundControlBinary) || len(config.SocketPath) > 104 || len(config.ControlSocketPath) > 104 {
		return errors.New("broker paths must be bounded absolute paths")
	}
	if net.ParseIP(config.ResolverAddress) == nil || config.ResolverPort < 1 || config.ResolverPort > 65535 || (config.ResolverProtocol != "udp" && config.ResolverProtocol != "tcp") {
		return errors.New("broker resolver probe configuration is invalid")
	}
	if config.OperationTimeout <= 0 || config.OperationTimeout > 2*time.Second {
		config.OperationTimeout = 2 * time.Second
	}
	if config.SocketMode == 0 {
		config.SocketMode = 0660
	}
	if config.SocketMode.Perm()&0007 != 0 {
		return errors.New("broker socket must not be accessible to other users")
	}
	controlInfo, err := os.Lstat(config.ControlSocketPath)
	if err != nil {
		return err
	}
	if controlInfo.Mode()&os.ModeSymlink != 0 || controlInfo.Mode()&os.ModeSocket == 0 {
		return errors.New("Unbound control path must be a non-symlink Unix socket")
	}
	if controlInfo.Mode().Perm()&0007 != 0 {
		return errors.New("Unbound control socket must not be world accessible")
	}
	controlStat, ok := controlInfo.Sys().(*syscall.Stat_t)
	if !ok || int(controlStat.Uid) != os.Geteuid() && int(controlStat.Gid) != os.Getegid() {
		return errors.New("Unbound control socket is not owned by the broker user or group")
	}
	return nil
}

func prepareServerSocket(path string) error {
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0002 != 0 {
		return errors.New("broker socket directory is unsafe")
	}
	if existing, err := os.Lstat(path); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 || existing.Mode()&os.ModeSocket == 0 {
			return errors.New("broker socket path is occupied by an unsafe object")
		}
		stat, ok := existing.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != os.Geteuid() {
			return errors.New("stale broker socket is not owned by the broker user")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func writeBrokerResponse(writer io.Writer, response Response) {
	_ = json.NewEncoder(writer).Encode(response)
}

func failureResponse(started time.Time, code string) Response {
	return Response{SchemaVersion: SchemaVersion, Status: "failed", ErrorCode: strings.TrimSpace(code), StartedAt: started.Format(time.RFC3339Nano), FinishedAt: time.Now().UTC().Format(time.RFC3339Nano)}
}
