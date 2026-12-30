package writer

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"
)

const maxGatewayConcurrentConnections = 32

// Backend is implemented by the privileged node-local process that owns the
// PowerDNS credential and performs exact mutation/read-back. The generic
// socket server deliberately knows nothing about PowerDNS or its database.
type Backend interface {
	Replace(context.Context, Request) (Result, error)
	Read(context.Context, string) (Readback, error)
}

// UnixSocketServer is the protocol/validation half of the future gateway.
// Deployment code must create a protected Unix listener and supply a backend;
// no backend is provided by the Agent renderer.
type UnixSocketServer struct {
	Backend Backend
	Fence   ReplacementFence
	Timeout time.Duration
}

func (s *UnixSocketServer) Serve(ctx context.Context, listener net.Listener) error {
	if s == nil || s.Backend == nil || s.Fence == nil || listener == nil {
		return errors.New("zone-writer server requires a backend, fence, and listener")
	}
	if listener.Addr() == nil || listener.Addr().Network() != "unix" {
		return errors.New("zone-writer server requires a local Unix listener")
	}
	timeout, err := normalizeGatewayTimeout(s.Timeout)
	if err != nil {
		return err
	}
	slots := make(chan struct{}, maxGatewayConcurrentConnections)
	var handlers sync.WaitGroup
	closed := make(chan struct{})
	defer func() {
		close(closed)
		handlers.Wait()
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-closed:
		}
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrGatewayUnavailable
		}
		if err := validateUnixPeer(conn); err != nil {
			_ = conn.Close()
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		select {
		case slots <- struct{}{}:
			handlers.Add(1)
			go func(conn net.Conn) {
				defer handlers.Done()
				defer func() { <-slots }()
				defer conn.Close()
				handleCtx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				s.handle(handleCtx, conn, timeout)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (s *UnixSocketServer) handle(ctx context.Context, conn net.Conn, timeout time.Duration) {
	request, err := decodeGatewayEnvelope(conn)
	if err != nil {
		_ = json.NewEncoder(conn).Encode(gatewayEnvelope{Error: ErrGatewayProtocol.Error()})
		return
	}
	var response gatewayEnvelope
	switch request.Operation {
	case gatewayOperationReplace:
		if !request.isReplaceRequest() {
			response.Error = ErrGatewayProtocol.Error()
			break
		}
		if err := request.Request.Validate(); err != nil {
			response.Error = ErrGatewayRejected.Error()
			break
		}
		now := time.Now().UTC()
		readOnlyReplay := s.canAttemptUnresolvedRecovery(*request.Request, now) || s.canAttemptForwardRecovery(*request.Request, now) || s.canReplayCommitted(*request.Request)
		if err := request.Request.ValidateAt(now); err != nil && !readOnlyReplay {
			response.Error = ErrGatewayRejected.Error()
			break
		}
		if !readOnlyReplay && !writerWindowCoversRequest(*request.Request, now, timeout) {
			response.Error = ErrGatewayRejected.Error()
			break
		}
		result, err := s.replace(ctx, *request.Request)
		if err != nil {
			response.Error = ErrGatewayRejected.Error()
			break
		}
		response.Result = &result
	case gatewayOperationRead:
		if !request.isReadRequest() {
			response.Error = ErrGatewayProtocol.Error()
			break
		}
		if err := validateReadZoneName(request.ZoneName); err != nil {
			response.Error = ErrGatewayRejected.Error()
			break
		}
		readback, err := s.Fence.Read(ctx, s.Backend, request.ZoneName)
		if err != nil {
			response.Error = ErrGatewayRejected.Error()
			break
		}
		readback, err = readbackWithSerialEvidence(request.ZoneName, readback)
		if err != nil {
			response.Error = ErrGatewayRejected.Error()
			break
		}
		response.Readback = &readback
	default:
		response.Error = ErrGatewayProtocol.Error()
	}
	_ = json.NewEncoder(conn).Encode(response)
}

func (s *UnixSocketServer) replace(ctx context.Context, request Request) (Result, error) {
	if s == nil || s.Backend == nil || s.Fence == nil {
		return Result{}, ErrGatewayUnavailable
	}
	result, err := s.Fence.Replace(ctx, s.Backend, request)
	if err != nil {
		return Result{}, err
	}
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return Result{}, ErrGatewayRejected
	}
	if err := validateCommittedResultForRequest(result, request, desiredHash); err != nil {
		return Result{}, err
	}
	return result, nil
}

func writerWindowCoversRequest(request Request, now time.Time, timeout time.Duration) bool {
	expiresAt, err := time.Parse(time.RFC3339Nano, request.ExpiresAt)
	if err != nil {
		return false
	}
	requiredUntil := now.Add(timeout + writerWindowSkewMargin)
	return requiredUntil.Before(expiresAt)
}

func (s *UnixSocketServer) canAttemptUnresolvedRecovery(request Request, now time.Time) bool {
	fence, ok := s.Fence.(unresolvedRecoveryFence)
	if !ok {
		return false
	}
	canRecover, err := fence.CanRecoverUnresolved(request, now)
	return err == nil && canRecover
}

func (s *UnixSocketServer) canAttemptForwardRecovery(request Request, now time.Time) bool {
	fence, ok := s.Fence.(forwardRecoveryFence)
	if !ok {
		return false
	}
	canRecover, err := fence.CanRecoverForward(request, now)
	return err == nil && canRecover
}

func (s *UnixSocketServer) canReplayCommitted(request Request) bool {
	fence, ok := s.Fence.(committedReplayFence)
	if !ok {
		return false
	}
	canReplay, err := fence.CanReplayCommitted(request)
	return err == nil && canReplay
}
