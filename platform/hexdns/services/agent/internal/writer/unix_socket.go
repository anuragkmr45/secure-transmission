package writer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultGatewayTimeout   = 5 * time.Second
	maxGatewayTimeout       = 60 * time.Second
	trailingResponseWait    = 10 * time.Millisecond
	writerWindowSkewMargin  = time.Second
	maxUnixSocketPath       = 104
	maxGatewayMessage       = 2 << 20
	gatewayOperationRead    = "read"
	gatewayOperationReplace = "replace"
)

var (
	ErrGatewayUnavailable = errors.New("zone-writer gateway is unavailable")
	ErrGatewayProtocol    = errors.New("zone-writer gateway protocol is invalid")
	ErrGatewayRejected    = errors.New("zone-writer gateway rejected the request")
)

// UnixSocketGateway is the unprivileged Agent-side transport to a separate
// node-local writer process. The socket process owns PowerDNS credentials;
// this client only sends the already validated, fence-bound contract.
type UnixSocketGateway struct {
	path    string
	timeout time.Duration
}

func NewUnixSocketGateway(path string, timeout time.Duration) (*UnixSocketGateway, error) {
	if err := validateUnixSocketPath(path); err != nil {
		return nil, err
	}
	normalizedTimeout, err := normalizeGatewayTimeout(timeout)
	if err != nil {
		return nil, err
	}
	return &UnixSocketGateway{path: path, timeout: normalizedTimeout}, nil
}

type gatewayEnvelope struct {
	Operation string    `json:"operation"`
	Request   *Request  `json:"request,omitempty"`
	ZoneName  string    `json:"zoneName,omitempty"`
	Result    *Result   `json:"result,omitempty"`
	Readback  *Readback `json:"readback,omitempty"`
	Error     string    `json:"error,omitempty"`
}

func (g *UnixSocketGateway) Replace(ctx context.Context, request Request) (Result, error) {
	if g == nil {
		return Result{}, ErrGatewayUnavailable
	}
	if err := request.Validate(); err != nil {
		return Result{}, err
	}
	response, err := g.call(ctx, gatewayEnvelope{Operation: gatewayOperationReplace, Request: &request})
	if err != nil {
		return Result{}, err
	}
	if !response.isReplaceResponse() {
		return Result{}, ErrGatewayProtocol
	}
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return Result{}, ErrGatewayProtocol
	}
	if err := validateCommittedResultForRequest(*response.Result, request, desiredHash); err != nil {
		return Result{}, ErrGatewayProtocol
	}
	return *response.Result, nil
}

func (g *UnixSocketGateway) Read(ctx context.Context, zoneName string) (Readback, error) {
	if g == nil {
		return Readback{}, ErrGatewayUnavailable
	}
	if err := validateReadZoneName(zoneName); err != nil {
		return Readback{}, err
	}
	canonicalZoneName := strings.ToLower(zoneName)
	response, err := g.call(ctx, gatewayEnvelope{Operation: gatewayOperationRead, ZoneName: canonicalZoneName})
	if err != nil {
		return Readback{}, err
	}
	if !response.isReadResponse() {
		return Readback{}, ErrGatewayProtocol
	}
	readback, err := readbackWithSerialEvidence(canonicalZoneName, *response.Readback)
	if err != nil {
		return Readback{}, ErrGatewayProtocol
	}
	return readback, nil
}

func (g *UnixSocketGateway) call(ctx context.Context, request gatewayEnvelope) (gatewayEnvelope, error) {
	if err := validateUnixSocketPath(g.path); err != nil {
		return gatewayEnvelope{}, ErrGatewayUnavailable
	}
	dialer := net.Dialer{Timeout: g.timeout}
	conn, err := dialer.DialContext(ctx, "unix", g.path)
	if err != nil {
		return gatewayEnvelope{}, fmt.Errorf("%w: connect failed", ErrGatewayUnavailable)
	}
	defer conn.Close()
	deadline := time.Now().Add(g.timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return gatewayEnvelope{}, ErrGatewayUnavailable
	}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return gatewayEnvelope{}, ErrGatewayUnavailable
	}
	response, err := decodeGatewayResponseEnvelope(conn)
	if err != nil {
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	if response.Error != "" {
		if !response.isErrorResponse() {
			return gatewayEnvelope{}, ErrGatewayProtocol
		}
		return gatewayEnvelope{}, ErrGatewayRejected
	}
	return response, nil
}

// ProbeUnixSocket verifies that a local writer gateway accepts a Unix-socket
// connection and returns a structured protocol response without reaching the
// backend mutation/read path.
func ProbeUnixSocket(ctx context.Context, path string, timeout time.Duration) error {
	gateway, err := NewUnixSocketGateway(path, timeout)
	if err != nil {
		return err
	}
	_, err = gateway.call(ctx, gatewayEnvelope{Operation: "probe"})
	if errors.Is(err, ErrGatewayRejected) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrGatewayProtocol
}

func (e gatewayEnvelope) isReplaceRequest() bool {
	return e.Operation == gatewayOperationReplace &&
		e.Request != nil &&
		e.ZoneName == "" &&
		e.Result == nil &&
		e.Readback == nil &&
		e.Error == ""
}

func (e gatewayEnvelope) isReadRequest() bool {
	return e.Operation == gatewayOperationRead &&
		e.Request == nil &&
		e.ZoneName != "" &&
		e.Result == nil &&
		e.Readback == nil &&
		e.Error == ""
}

func (e gatewayEnvelope) isReplaceResponse() bool {
	return e.Operation == "" &&
		e.Request == nil &&
		e.ZoneName == "" &&
		e.Result != nil &&
		e.Readback == nil &&
		e.Error == ""
}

func (e gatewayEnvelope) isReadResponse() bool {
	return e.Operation == "" &&
		e.Request == nil &&
		e.ZoneName == "" &&
		e.Result == nil &&
		e.Readback != nil &&
		e.Error == ""
}

func (e gatewayEnvelope) isErrorResponse() bool {
	return e.Operation == "" &&
		e.Request == nil &&
		e.ZoneName == "" &&
		e.Result == nil &&
		e.Readback == nil &&
		e.Error != ""
}

func decodeGatewayEnvelope(conn net.Conn) (gatewayEnvelope, error) {
	reader := bufio.NewReader(&ioLimitReader{Reader: conn, N: maxGatewayMessage})
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return gatewayEnvelope{}, err
	}
	if reader.Buffered() > 0 {
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	envelope, err := decodeGatewayEnvelopeLine(line)
	if err != nil {
		return gatewayEnvelope{}, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(trailingResponseWait)); err != nil {
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	extra, err := reader.Peek(1)
	if len(extra) > 0 {
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	if err != nil {
		var netErr net.Error
		if errors.Is(err, io.EOF) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return envelope, nil
		}
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	return gatewayEnvelope{}, ErrGatewayProtocol
}

func decodeGatewayResponseEnvelope(conn net.Conn) (gatewayEnvelope, error) {
	reader := bufio.NewReader(&ioLimitReader{Reader: conn, N: maxGatewayMessage})
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return gatewayEnvelope{}, err
	}
	envelope, err := decodeGatewayEnvelopeLine(line)
	if err != nil {
		return gatewayEnvelope{}, err
	}
	if reader.Buffered() > 0 {
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	if err := conn.SetReadDeadline(time.Now().Add(trailingResponseWait)); err != nil {
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	extra, err := reader.Peek(1)
	if len(extra) > 0 {
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	if err != nil {
		var netErr net.Error
		if errors.Is(err, io.EOF) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return envelope, nil
		}
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	return gatewayEnvelope{}, ErrGatewayProtocol
}

func decodeGatewayEnvelopeLine(line []byte) (gatewayEnvelope, error) {
	if err := rejectDuplicateGatewayEnvelopeFields(line); err != nil {
		return gatewayEnvelope{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	var envelope gatewayEnvelope
	if err := decoder.Decode(&envelope); err != nil {
		return gatewayEnvelope{}, err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return gatewayEnvelope{}, ErrGatewayProtocol
	}
	return envelope, nil
}

func rejectDuplicateGatewayEnvelopeFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return rejectDuplicateGatewayEnvelopeValue(decoder)
}

func rejectDuplicateGatewayEnvelopeValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("zone-writer gateway envelope object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return errors.New("zone-writer gateway envelope contains duplicate fields")
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicateGatewayEnvelopeValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("zone-writer gateway envelope object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicateGatewayEnvelopeValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("zone-writer gateway envelope array is invalid")
		}
	default:
		return errors.New("zone-writer gateway envelope is invalid")
	}
	return nil
}

type ioLimitReader struct {
	Reader io.Reader
	N      int64
}

func (r *ioLimitReader) Read(p []byte) (int, error) {
	if r.N <= 0 {
		return 0, errors.New("gateway response exceeds limit")
	}
	if int64(len(p)) > r.N {
		p = p[:r.N]
	}
	n, err := r.Reader.Read(p)
	r.N -= int64(n)
	return n, err
}

func validateUnixSocketPath(path string) error {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !utf8.ValidString(path) || hasReplacementRune(path) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) || len(path) > maxUnixSocketPath {
		return errors.New("zone-writer socket path must be an absolute bounded path")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return errors.New("zone-writer socket path must be canonical")
	}
	if err := validateUnixSocketParentPath(filepath.Dir(cleaned)); err != nil {
		return err
	}
	info, err := os.Lstat(cleaned)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return errors.New("zone-writer socket path must refer to a local Unix socket")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("zone-writer socket path must not be group/world accessible")
	}
	if !ownedByCurrentUser(info) {
		return errors.New("zone-writer socket path must be owned by the writer user")
	}
	return nil
}

func normalizeGatewayTimeout(timeout time.Duration) (time.Duration, error) {
	if timeout <= 0 {
		return defaultGatewayTimeout, nil
	}
	if timeout > maxGatewayTimeout {
		return 0, errors.New("zone-writer gateway timeout exceeds maximum")
	}
	return timeout, nil
}
