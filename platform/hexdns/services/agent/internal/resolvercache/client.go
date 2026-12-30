package resolvercache

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type Client struct {
	SocketPath string
	Timeout    time.Duration
}

func (client Client) Execute(ctx context.Context, request Request) (Response, error) {
	if err := request.Validate(); err != nil {
		return Response{}, err
	}
	if err := validateClientSocket(client.SocketPath); err != nil {
		return Response{}, err
	}
	timeout := client.Timeout
	if timeout <= 0 || timeout > 2*time.Second {
		timeout = 2 * time.Second
	}
	operationContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	connection, err := (&net.Dialer{Timeout: timeout}).DialContext(operationContext, "unix", client.SocketPath)
	if err != nil {
		return Response{}, err
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(connection).Encode(request); err != nil {
		return Response{}, err
	}
	payload, err := io.ReadAll(io.LimitReader(connection, MaxResponseBytes+1))
	if err != nil {
		return Response{}, err
	}
	if len(payload) > MaxResponseBytes {
		return Response{}, errors.New("resolver cache broker response exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var response Response
	if err := decoder.Decode(&response); err != nil {
		return Response{}, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Response{}, errors.New("resolver cache broker returned trailing data")
	}
	if err := response.Validate(); err != nil {
		return Response{}, err
	}
	return response, nil
}

func validateClientSocket(path string) error {
	if !filepath.IsAbs(path) || len(path) > 104 {
		return errors.New("resolver cache broker socket path must be a bounded absolute path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return errors.New("resolver cache broker path is not a non-symlink Unix socket")
	}
	if info.Mode().Perm()&0007 != 0 {
		return errors.New("resolver cache broker socket is accessible to other users")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() && int(stat.Gid) != os.Getegid() {
		return errors.New("resolver cache broker socket is not owned by the Agent user or group")
	}
	return nil
}
