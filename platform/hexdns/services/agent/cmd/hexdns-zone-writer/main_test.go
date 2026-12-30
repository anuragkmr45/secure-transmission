package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	agentwriter "hexdns.local/agent/internal/writer"
)

func setInlinePowerDNSAPIKeyForTest(t *testing.T) {
	t.Helper()
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	t.Setenv("HEXDNS_POWERDNS_API_KEY", "secret")
}

type runtimeZoneWriterProcess struct {
	gateway   *agentwriter.UnixSocketGateway
	listener  net.Listener
	cancel    context.CancelFunc
	serverErr chan error
}

func startRuntimeZoneWriterProcess(t *testing.T, powerDNSURL string, fenceStatePath string, socketPath string, timeout string) *runtimeZoneWriterProcess {
	return startRuntimeZoneWriterProcessWithOptions(t, powerDNSURL, fenceStatePath, socketPath, timeout, false)
}

func startRuntimeZoneWriterProcessWithOptions(t *testing.T, powerDNSURL string, fenceStatePath string, socketPath string, timeout string, requireAuthorityMetadata bool) *runtimeZoneWriterProcess {
	t.Helper()
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", socketPath)
	t.Setenv("HEXDNS_ZONE_WRITER_FENCE_STATE_PATH", fenceStatePath)
	t.Setenv("HEXDNS_POWERDNS_API_URL", powerDNSURL)
	t.Setenv("HEXDNS_POWERDNS_API_KEY", "secret")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_HTTP", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER", "true")
	if requireAuthorityMetadata {
		t.Setenv("HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA", "true")
	}
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", timeout)

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected runtime smoke config: %v", err)
	}
	backend, err := agentwriter.NewPowerDNSBackend(cfg.backend)
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected runtime smoke config: %v", err)
	}
	fenceStore, err := agentwriter.NewDurableFenceStore(cfg.fenceStatePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected runtime smoke config: %v", err)
	}
	listener, err := agentwriter.ListenUnixSocket(cfg.socketPath)
	if err != nil {
		t.Fatalf("ListenUnixSocket rejected runtime smoke path: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- (&agentwriter.UnixSocketServer{Backend: backend, Fence: fenceStore, Timeout: cfg.timeout}).Serve(ctx, listener)
	}()
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer probeCancel()
	if err := agentwriter.ProbeUnixSocket(probeCtx, cfg.socketPath, cfg.timeout); err != nil {
		cancel()
		_ = listener.Close()
		t.Fatalf("runtime writer socket probe failed: %v", err)
	}

	gateway, err := agentwriter.NewUnixSocketGateway(cfg.socketPath, cfg.timeout)
	if err != nil {
		cancel()
		_ = listener.Close()
		t.Fatalf("NewUnixSocketGateway failed: %v", err)
	}
	return &runtimeZoneWriterProcess{
		gateway:   gateway,
		listener:  listener,
		cancel:    cancel,
		serverErr: serverErr,
	}
}

func (p *runtimeZoneWriterProcess) stop(t *testing.T) {
	t.Helper()
	p.cancel()
	_ = p.listener.Close()
	select {
	case err := <-p.serverErr:
		if err != nil && err != context.Canceled && !strings.Contains(err.Error(), "zone-writer gateway is unavailable") {
			t.Fatalf("runtime writer server stopped with unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runtime writer server did not stop after cancellation")
	}
}

func TestLoadConfigRequiresSecurePowerDNSByDefault(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "http://powerdns:8081")
	setInlinePowerDNSAPIKeyForTest(t)
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_HTTP", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted HTTP PowerDNS without explicit lab override")
	}
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_HTTP", "true")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected explicit HTTP lab override: %v", err)
	}
	if cfg.backend.APIKey != "secret" || !cfg.backend.AllowHTTP || cfg.socketPath != "/run/hexdns/writer.sock" {
		t.Fatalf("loaded writer config = %#v", cfg)
	}
	if cfg.fenceStatePath != defaultFenceStatePath {
		t.Fatalf("fence state path = %q, want %q", cfg.fenceStatePath, defaultFenceStatePath)
	}
}

func TestLoadConfigEnablesAuthorityMarkerByDefault(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	setInlinePowerDNSAPIKeyForTest(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected default authority-marker config: %v", err)
	}
	if !cfg.backend.AuthorityMarker {
		t.Fatal("loadConfig disabled the PowerDNS authority marker by default")
	}

	t.Setenv("HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER", "false")
	cfg, err = loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected explicit authority-marker disable: %v", err)
	}
	if cfg.backend.AuthorityMarker {
		t.Fatal("loadConfig ignored explicit authority-marker disable")
	}

	t.Setenv("HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA", "true")
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted required authority metadata with authority marker disabled")
	}

	t.Setenv("HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA", "true")
	cfg, err = loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected explicit required authority metadata: %v", err)
	}
	if !cfg.backend.RequireAuthorityMetadata {
		t.Fatal("loadConfig ignored explicit required authority metadata")
	}
}

func TestLoadConfigRejectsInlinePowerDNSAPIKeyByDefault(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	t.Setenv("HEXDNS_POWERDNS_API_KEY", "secret")
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted inline PowerDNS API key without explicit override")
	}

	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected explicit inline API-key override: %v", err)
	}
	if cfg.backend.APIKey != "secret" {
		t.Fatalf("API key = %q, want explicit inline test key", cfg.backend.APIKey)
	}
}

func TestLoadConfigRejectsInvalidTimeout(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	setInlinePowerDNSAPIKeyForTest(t)
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", "61s")
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted a timeout above the bounded maximum")
	}
}

func TestZoneWriterRuntimeAppliesCompleteRRsetAndRejectsStaleWriter(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir := t.TempDir()
	socketPath := filepath.Join(dir, "writer.sock")
	fenceStatePath := filepath.Join(dir, "fence-state.json")
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", socketPath)
	t.Setenv("HEXDNS_ZONE_WRITER_FENCE_STATE_PATH", fenceStatePath)
	t.Setenv("HEXDNS_POWERDNS_API_URL", powerDNS.URL)
	t.Setenv("HEXDNS_POWERDNS_API_KEY", "secret")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_HTTP", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", "2s")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected runtime smoke config: %v", err)
	}
	backend, err := agentwriter.NewPowerDNSBackend(cfg.backend)
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected runtime smoke config: %v", err)
	}
	fenceStore, err := agentwriter.NewDurableFenceStore(cfg.fenceStatePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected runtime smoke config: %v", err)
	}
	listener, err := agentwriter.ListenUnixSocket(cfg.socketPath)
	if err != nil {
		t.Fatalf("ListenUnixSocket rejected runtime smoke path: %v", err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- (&agentwriter.UnixSocketServer{Backend: backend, Fence: fenceStore, Timeout: cfg.timeout}).Serve(ctx, listener)
	}()
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer probeCancel()
	if err := agentwriter.ProbeUnixSocket(probeCtx, cfg.socketPath, cfg.timeout); err != nil {
		t.Fatalf("runtime writer socket probe failed: %v", err)
	}

	gateway, err := agentwriter.NewUnixSocketGateway(cfg.socketPath, cfg.timeout)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway failed: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request := runtimeWriterRequest(now)
	result, err := gateway.Replace(context.Background(), request)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 18 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("runtime writer Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 1, true)

	replay, err := gateway.Replace(context.Background(), request)
	if err != nil || !replay.Applied || !replay.Idempotent || replay.ObservedSOASerial != 18 {
		t.Fatalf("runtime writer replay result/error = %#v/%v", replay, err)
	}
	powerDNS.assertMutationState(t, 1, true)

	stale := request
	stale.DeliveryID = "runtime-delivery-stale"
	stale.IdempotencyKey = "runtime-delivery-stale-attempt-1"
	stale.ZoneGeneration--
	stale.FencingToken--
	if _, err := gateway.Replace(context.Background(), stale); err == nil {
		t.Fatal("runtime writer accepted stale writer request")
	}
	powerDNS.assertMutationState(t, 1, true)

	cancel()
	_ = listener.Close()
	select {
	case err := <-serverErr:
		if err != nil && err != context.Canceled && !strings.Contains(err.Error(), "zone-writer gateway is unavailable") {
			t.Fatalf("runtime writer server stopped with unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runtime writer server did not stop after cancellation")
	}
}

func TestZoneWriterRuntimeRejectsCompetingWriterProcessBeforeMutation(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir := t.TempDir()
	fenceStatePath := filepath.Join(dir, "fence-state.json")
	first := startRuntimeZoneWriterProcess(t, powerDNS.URL, fenceStatePath, filepath.Join(dir, "writer-a.sock"), "2s")
	defer first.stop(t)
	second := startRuntimeZoneWriterProcess(t, powerDNS.URL, fenceStatePath, filepath.Join(dir, "writer-b.sock"), "2s")
	defer second.stop(t)

	now := time.Now().UTC().Truncate(time.Second)
	request := runtimeWriterRequest(now)
	result, err := first.gateway.Replace(context.Background(), request)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 18 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("first runtime writer Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 1, true)

	conflictingPayload := request
	conflictingPayload.RecordSets = append([]agentwriter.RecordSet(nil), request.RecordSets...)
	conflictingPayload.RecordSets[len(conflictingPayload.RecordSets)-1].Values = []string{"10.20.30.99"}
	if _, err := second.gateway.Replace(context.Background(), conflictingPayload); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("second runtime writer conflicting replay error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 1, true)

	competingSameGeneration := request
	competingSameGeneration.DeliveryID = "runtime-delivery-competing"
	competingSameGeneration.IdempotencyKey = "runtime-delivery-competing-attempt-1"
	competingSameGeneration.FencingToken++
	competingSameGeneration.RecordSets = append([]agentwriter.RecordSet(nil), request.RecordSets...)
	competingSameGeneration.RecordSets[len(competingSameGeneration.RecordSets)-1].Values = []string{"10.20.30.100"}
	if _, err := second.gateway.Replace(context.Background(), competingSameGeneration); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("second runtime writer same-generation competition error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 1, true)

	readback, err := second.gateway.Read(context.Background(), request.ZoneName)
	if err != nil {
		t.Fatalf("second runtime writer readback after rejected competition failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(request, readback); err != nil {
		t.Fatalf("rejected competing writer changed backend state: %v; readback=%#v", err, readback)
	}
}

func TestZoneWriterRuntimeRejectsExpiredWriterWindowBeforeMutation(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir := t.TempDir()
	process := startRuntimeZoneWriterProcess(t, powerDNS.URL, filepath.Join(dir, "fence-state.json"), filepath.Join(dir, "writer.sock"), "2s")
	defer process.stop(t)

	now := time.Now().UTC().Truncate(time.Second)
	expired := runtimeWriterRequest(now)
	expired.NotBefore = now.Add(-10 * time.Minute).Format(time.RFC3339Nano)
	expired.ExpiresAt = now.Add(-5 * time.Minute).Format(time.RFC3339Nano)
	if _, err := process.gateway.Replace(context.Background(), expired); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("runtime writer expired-window error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertNoMutation(t)
}

func TestZoneWriterRuntimeRejectsPersistentReadbackMismatch(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir := t.TempDir()
	process := startRuntimeZoneWriterProcess(t, powerDNS.URL, filepath.Join(dir, "fence-state.json"), filepath.Join(dir, "writer.sock"), "500ms")
	defer process.stop(t)

	now := time.Now().UTC().Truncate(time.Millisecond)
	request := runtimeWriterRequest(now)
	request.NotBefore = now.Add(-time.Second).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(3 * time.Second).Format(time.RFC3339Nano)
	powerDNS.corruptReadbackAfterApply()
	if _, err := process.gateway.Replace(context.Background(), request); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("runtime writer persistent readback mismatch error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 1, true)

	if _, err := process.gateway.Replace(context.Background(), request); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("runtime writer retried unresolved readback mismatch before recovery window = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 1, true)
}

func TestZoneWriterRuntimeRejectsInvalidRRsetsBeforeMutation(t *testing.T) {
	tests := []struct {
		name string
		edit func(*agentwriter.Request)
	}{
		{
			name: "duplicate canonical value",
			edit: func(request *agentwriter.Request) {
				request.RecordSets = append([]agentwriter.RecordSet(nil), request.RecordSets...)
				request.RecordSets[len(request.RecordSets)-1] = agentwriter.RecordSet{
					Name:   "v6.example.com.",
					Type:   "AAAA",
					TTL:    300,
					Values: []string{"2001:0db8::1", "2001:db8::1"},
				}
			},
		},
		{
			name: "CNAME sibling data",
			edit: func(request *agentwriter.Request) {
				request.RecordSets = append([]agentwriter.RecordSet(nil), request.RecordSets...)
				request.RecordSets[len(request.RecordSets)-1] = agentwriter.RecordSet{
					Name:   "alias.example.com.",
					Type:   "CNAME",
					TTL:    300,
					Values: []string{"www.example.com."},
				}
				request.RecordSets = append(request.RecordSets, agentwriter.RecordSet{
					Name:   "alias.example.com.",
					Type:   "TXT",
					TTL:    300,
					Values: []string{"sibling"},
				})
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			powerDNS := newRuntimePowerDNSServer(t)
			defer powerDNS.Close()

			dir, err := os.MkdirTemp("", "zw-invalid-*")
			if err != nil {
				t.Fatalf("create short runtime writer temp dir: %v", err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			process := startRuntimeZoneWriterProcess(t, powerDNS.URL, filepath.Join(dir, "fence-state.json"), filepath.Join(dir, "writer.sock"), "2s")
			defer process.stop(t)

			request := runtimeWriterRequest(time.Now().UTC().Truncate(time.Second))
			test.edit(&request)
			if _, err := process.gateway.Replace(context.Background(), request); !errors.Is(err, agentwriter.ErrGatewayRejected) && !errors.Is(err, agentwriter.ErrInvalidRequest) {
				t.Fatalf("runtime writer invalid RRset error = %v, want ErrInvalidRequest or ErrGatewayRejected", err)
			}
			powerDNS.assertNoMutation(t)
		})
	}
}

func TestZoneWriterRuntimeRejectsOldGenerationReplayAfterNewerCommit(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir := t.TempDir()
	process := startRuntimeZoneWriterProcess(t, powerDNS.URL, filepath.Join(dir, "fence-state.json"), filepath.Join(dir, "writer.sock"), "2s")
	defer process.stop(t)

	now := time.Now().UTC().Truncate(time.Second)
	previous := runtimeWriterRequest(now)
	result, err := process.gateway.Replace(context.Background(), previous)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 18 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("runtime writer initial Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 1, true)

	newer := runtimeWriterRequestForZone(now, "example.com.", 19)
	newer.DeliveryID = "runtime-delivery-newer"
	newer.IdempotencyKey = "runtime-delivery-newer-attempt-1"
	newer.FencingToken = 10
	result, err = process.gateway.Replace(context.Background(), newer)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 19 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("runtime writer newer Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 2, true)

	if _, err := process.gateway.Replace(context.Background(), previous); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("runtime writer old-generation replay error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 2, true)

	readback, err := process.gateway.Read(context.Background(), newer.ZoneName)
	if err != nil {
		t.Fatalf("runtime writer readback after rejected old-generation replay failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(newer, readback); err != nil {
		t.Fatalf("old-generation replay changed backend state: %v; readback=%#v", err, readback)
	}
}

func TestZoneWriterRuntimeRejectsRestoredOldFenceAdvanceBeforeMutation(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir, err := os.MkdirTemp("", "zw-restore-*")
	if err != nil {
		t.Fatalf("create short restored-fence runtime writer temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	fenceStatePath := filepath.Join(dir, "fence-state.json")
	first := startRuntimeZoneWriterProcess(t, powerDNS.URL, fenceStatePath, filepath.Join(dir, "writer-a.sock"), "2s")
	firstStopped := false
	defer func() {
		if !firstStopped {
			first.stop(t)
		}
	}()

	now := time.Now().UTC().Truncate(time.Second)
	previous := runtimeWriterRequest(now)
	result, err := first.gateway.Replace(context.Background(), previous)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 18 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("first runtime writer initial Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 1, true)

	restoredSnapshot, err := os.ReadFile(fenceStatePath)
	if err != nil {
		t.Fatalf("read restored-old runtime fence snapshot: %v", err)
	}

	newer := runtimeWriterRequestForZone(now, "example.com.", 19)
	newer.DeliveryID = "runtime-delivery-newer-before-restore"
	newer.IdempotencyKey = "runtime-delivery-newer-before-restore-attempt-1"
	newer.FencingToken = 10
	result, err = first.gateway.Replace(context.Background(), newer)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 19 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("first runtime writer newer Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 2, true)

	first.stop(t)
	firstStopped = true
	if err := os.WriteFile(fenceStatePath, restoredSnapshot, 0o600); err != nil {
		t.Fatalf("restore old runtime fence snapshot: %v", err)
	}
	restored := startRuntimeZoneWriterProcess(t, powerDNS.URL, fenceStatePath, filepath.Join(dir, "writer-restored.sock"), "2s")
	defer restored.stop(t)

	if _, err := restored.gateway.Replace(context.Background(), previous); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("restored runtime writer old replay error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 2, true)

	if _, err := restored.gateway.Replace(context.Background(), newer); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("restored runtime writer stale advance error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 2, true)

	readback, err := restored.gateway.Read(context.Background(), newer.ZoneName)
	if err != nil {
		t.Fatalf("restored runtime writer readback after rejected advance failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(newer, readback); err != nil {
		t.Fatalf("restored old-fence advance changed backend state: %v; readback=%#v", err, readback)
	}
}

func TestZoneWriterRuntimeRejectsEmptyFenceLowerSerialBeforeMutation(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir, err := os.MkdirTemp("", "zw-empty-fence-*")
	if err != nil {
		t.Fatalf("create short empty-fence runtime writer temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	first := startRuntimeZoneWriterProcess(t, powerDNS.URL, filepath.Join(dir, "fence-a.json"), filepath.Join(dir, "writer-a.sock"), "2s")
	defer first.stop(t)
	stale := startRuntimeZoneWriterProcess(t, powerDNS.URL, filepath.Join(dir, "fence-empty.json"), filepath.Join(dir, "writer-empty.sock"), "2s")
	defer stale.stop(t)

	now := time.Now().UTC().Truncate(time.Second)
	current := runtimeWriterRequestForZone(now, "example.com.", 19)
	current.DeliveryID = "runtime-delivery-current-before-empty-fence-stale"
	current.IdempotencyKey = "runtime-delivery-current-before-empty-fence-stale-attempt-1"
	current.FencingToken = 10
	result, err := first.gateway.Replace(context.Background(), current)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 19 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("current runtime writer Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 1, true)

	older := runtimeWriterRequest(now)
	older.DeliveryID = "runtime-delivery-empty-fence-stale"
	older.IdempotencyKey = "runtime-delivery-empty-fence-stale-attempt-1"
	if _, err := stale.gateway.Replace(context.Background(), older); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("empty-fence lower-serial writer error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 1, true)

	readback, err := first.gateway.Read(context.Background(), current.ZoneName)
	if err != nil {
		t.Fatalf("current writer readback after rejected lower serial failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(current, readback); err != nil {
		t.Fatalf("empty-fence lower serial changed backend state: %v; readback=%#v", err, readback)
	}
}

func TestZoneWriterRuntimeRejectsEmptyFenceSameSerialWithAuthorityMarkerBeforeMutation(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir, err := os.MkdirTemp("", "zw-empty-fence-marker-*")
	if err != nil {
		t.Fatalf("create short authority-marker runtime writer temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	first := startRuntimeZoneWriterProcess(t, powerDNS.URL, filepath.Join(dir, "fence-a.json"), filepath.Join(dir, "writer-a.sock"), "2s")
	defer first.stop(t)
	stale := startRuntimeZoneWriterProcess(t, powerDNS.URL, filepath.Join(dir, "fence-empty.json"), filepath.Join(dir, "writer-empty.sock"), "2s")
	defer stale.stop(t)

	now := time.Now().UTC().Truncate(time.Second)
	current := runtimeWriterRequestForZone(now, "example.com.", 19)
	current.DeliveryID = "runtime-delivery-current-before-empty-fence-marker"
	current.IdempotencyKey = "runtime-delivery-current-before-empty-fence-marker-attempt-1"
	current.FencingToken = 10
	result, err := first.gateway.Replace(context.Background(), current)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 19 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("current runtime writer Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 1, true)
	powerDNS.assertAuthorityMetadata(t)

	sameSerialConflict := runtimeWriterRequestForZone(now, "example.com.", 19)
	sameSerialConflict.DeliveryID = "runtime-delivery-empty-fence-same-serial"
	sameSerialConflict.IdempotencyKey = "runtime-delivery-empty-fence-same-serial-attempt-1"
	sameSerialConflict.FencingToken = 11
	sameSerialConflict.RecordSets[3].Values = []string{"10.20.30.99"}
	if _, err := stale.gateway.Replace(context.Background(), sameSerialConflict); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("empty-fence same-serial writer error = %v, want ErrGatewayRejected", err)
	}
	powerDNS.assertMutationState(t, 1, true)

	readback, err := first.gateway.Read(context.Background(), current.ZoneName)
	if err != nil {
		t.Fatalf("current writer readback after rejected same-serial marker conflict failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(current, readback); err != nil {
		t.Fatalf("empty-fence same-serial marker conflict changed backend state: %v; readback=%#v", err, readback)
	}
}

func TestZoneWriterRuntimePublishesWithRequiredAuthorityMetadata(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()
	powerDNS.enableEmptyAuthorityMetadata()

	dir := t.TempDir()
	process := startRuntimeZoneWriterProcessWithOptions(t, powerDNS.URL, filepath.Join(dir, "fence-state.json"), filepath.Join(dir, "writer.sock"), "2s", true)
	defer process.stop(t)

	now := time.Now().UTC().Truncate(time.Second)
	request := runtimeWriterRequest(now)
	request.DeliveryID = "runtime-delivery-required-authority-metadata"
	request.IdempotencyKey = "runtime-delivery-required-authority-metadata-attempt-1"
	result, err := process.gateway.Replace(context.Background(), request)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != 18 || result.DesiredStateHash != result.ObservedStateHash {
		t.Fatalf("strict metadata runtime writer Replace result/error = %#v/%v", result, err)
	}
	powerDNS.assertMutationState(t, 1, true)
	powerDNS.assertAuthorityMetadata(t)

	replay, err := process.gateway.Replace(context.Background(), request)
	if err != nil || !replay.Applied || !replay.Idempotent || replay.ObservedSOASerial != 18 {
		t.Fatalf("strict metadata runtime replay result/error = %#v/%v", replay, err)
	}
	powerDNS.assertMutationState(t, 1, true)

	readback, err := process.gateway.Read(context.Background(), request.ZoneName)
	if err != nil {
		t.Fatalf("strict metadata runtime readback failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(request, readback); err != nil {
		t.Fatalf("strict metadata runtime readback mismatch: %v; readback=%#v", err, readback)
	}
}

func TestZoneWriterRuntimeRecoversUnresolvedApplyByReadback(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir := t.TempDir()
	socketPath := filepath.Join(dir, "writer.sock")
	fenceStatePath := filepath.Join(dir, "fence-state.json")
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", socketPath)
	t.Setenv("HEXDNS_ZONE_WRITER_FENCE_STATE_PATH", fenceStatePath)
	t.Setenv("HEXDNS_POWERDNS_API_URL", powerDNS.URL)
	t.Setenv("HEXDNS_POWERDNS_API_KEY", "secret")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_HTTP", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", "500ms")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected recovery smoke config: %v", err)
	}
	backend, err := agentwriter.NewPowerDNSBackend(cfg.backend)
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected recovery smoke config: %v", err)
	}
	fenceStore, err := agentwriter.NewDurableFenceStore(cfg.fenceStatePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected recovery smoke config: %v", err)
	}
	listener, err := agentwriter.ListenUnixSocket(cfg.socketPath)
	if err != nil {
		t.Fatalf("ListenUnixSocket rejected recovery smoke path: %v", err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- (&agentwriter.UnixSocketServer{Backend: backend, Fence: fenceStore, Timeout: cfg.timeout}).Serve(ctx, listener)
	}()
	probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
	defer probeCancel()
	if err := agentwriter.ProbeUnixSocket(probeCtx, cfg.socketPath, cfg.timeout); err != nil {
		t.Fatalf("runtime recovery writer socket probe failed: %v", err)
	}

	gateway, err := agentwriter.NewUnixSocketGateway(cfg.socketPath, cfg.timeout)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway failed: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	expiresAt := now.Add(3 * time.Second)
	request := runtimeWriterRequest(now)
	request.NotBefore = now.Add(-time.Second).Format(time.RFC3339Nano)
	request.ExpiresAt = expiresAt.Format(time.RFC3339Nano)
	powerDNS.failNextPatchAfterApply()
	if _, err := gateway.Replace(context.Background(), request); err == nil {
		t.Fatal("runtime writer reported success after PowerDNS failed post-apply")
	}
	powerDNS.assertMutationState(t, 1, true)

	if wait := time.Until(expiresAt.Add(1500 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	recovered, err := gateway.Replace(context.Background(), request)
	if err != nil || !recovered.Applied || !recovered.Idempotent || recovered.ObservedSOASerial != 18 || recovered.DesiredStateHash != recovered.ObservedStateHash {
		t.Fatalf("runtime writer unresolved recovery result/error = %#v/%v", recovered, err)
	}
	powerDNS.assertMutationState(t, 1, true)

	cancel()
	_ = listener.Close()
	select {
	case err := <-serverErr:
		if err != nil && err != context.Canceled && !strings.Contains(err.Error(), "zone-writer gateway is unavailable") {
			t.Fatalf("runtime recovery writer server stopped with unexpected error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime recovery writer server did not stop after cancellation")
	}
}

func TestZoneWriterRuntimeRecoversForwardByObservation(t *testing.T) {
	powerDNS := newRuntimePowerDNSServer(t)
	defer powerDNS.Close()

	dir := t.TempDir()
	socketPath := filepath.Join(dir, "writer.sock")
	fenceStatePath := filepath.Join(dir, "fence-state.json")
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", socketPath)
	t.Setenv("HEXDNS_ZONE_WRITER_FENCE_STATE_PATH", fenceStatePath)
	t.Setenv("HEXDNS_POWERDNS_API_URL", powerDNS.URL)
	t.Setenv("HEXDNS_POWERDNS_API_KEY", "secret")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_HTTP", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", "500ms")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected forward recovery smoke config: %v", err)
	}
	backend, err := agentwriter.NewPowerDNSBackend(cfg.backend)
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected forward recovery smoke config: %v", err)
	}
	fenceStore, err := agentwriter.NewDurableFenceStore(cfg.fenceStatePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected forward recovery smoke config: %v", err)
	}
	listener, err := agentwriter.ListenUnixSocket(cfg.socketPath)
	if err != nil {
		t.Fatalf("ListenUnixSocket rejected forward recovery smoke path: %v", err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- (&agentwriter.UnixSocketServer{Backend: backend, Fence: fenceStore, Timeout: cfg.timeout}).Serve(ctx, listener)
	}()
	probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
	defer probeCancel()
	if err := agentwriter.ProbeUnixSocket(probeCtx, cfg.socketPath, cfg.timeout); err != nil {
		t.Fatalf("runtime forward recovery writer socket probe failed: %v", err)
	}

	gateway, err := agentwriter.NewUnixSocketGateway(cfg.socketPath, cfg.timeout)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway failed: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	expiresAt := now.Add(3 * time.Second)
	uncertain := runtimeWriterRequest(now)
	uncertain.NotBefore = now.Add(-time.Second).Format(time.RFC3339Nano)
	uncertain.ExpiresAt = expiresAt.Format(time.RFC3339Nano)
	powerDNS.failNextPatchAfterApply()
	if _, err := gateway.Replace(context.Background(), uncertain); err == nil {
		t.Fatal("runtime writer reported success after forward-recovery setup failure")
	}
	powerDNS.assertMutationState(t, 1, true)

	forward := runtimeWriterRequestForZone(now, "example.com.", 19)
	forward.DeliveryID = "runtime-delivery-forward"
	forward.IdempotencyKey = "runtime-delivery-forward-attempt-1"
	forward.RecoveryEpoch = 2
	forward.FencingToken = 10
	forward.NotBefore = now.Add(-time.Second).Format(time.RFC3339Nano)
	forward.ExpiresAt = now.Add(10 * time.Second).Format(time.RFC3339Nano)
	setupResult, err := backend.Replace(context.Background(), forward)
	if err != nil || !setupResult.Applied || setupResult.ObservedSOASerial != requestSOASerialForTest(t, forward) {
		t.Fatalf("runtime writer forward observed-state setup result/error = %#v/%v", setupResult, err)
	}
	if wait := time.Until(expiresAt.Add(100 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	recovered, err := gateway.Replace(context.Background(), forward)
	if err != nil || !recovered.Applied || !recovered.Idempotent || recovered.ObservedSOASerial != setupResult.ObservedSOASerial || recovered.DesiredStateHash != recovered.ObservedStateHash {
		t.Fatalf("runtime writer forward recovery result/error = %#v/%v", recovered, err)
	}
	powerDNS.assertMutationState(t, 2, true)
	if _, err := gateway.Replace(context.Background(), uncertain); err == nil {
		t.Fatal("runtime writer accepted old generation after forward recovery")
	}
	powerDNS.assertMutationState(t, 2, true)

	cancel()
	_ = listener.Close()
	select {
	case err := <-serverErr:
		if err != nil && err != context.Canceled && !strings.Contains(err.Error(), "zone-writer gateway is unavailable") {
			t.Fatalf("runtime forward recovery writer server stopped with unexpected error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime forward recovery writer server did not stop after cancellation")
	}
}

func TestZoneWriterLivePowerDNSRuntime(t *testing.T) {
	apiURL := os.Getenv("HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_URL")
	apiKey := os.Getenv("HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_KEY")
	dnsAddr := os.Getenv("HEXDNS_ZONE_WRITER_LIVE_POWERDNS_DNS_ADDR")
	evidencePath := os.Getenv("HEXDNS_ZONE_WRITER_LIVE_STALE_OBSERVATION_PATH")
	forwardEvidencePath := os.Getenv("HEXDNS_ZONE_WRITER_LIVE_FORWARD_RECOVERY_PATH")
	requiredMetadataUnsupportedEvidencePath := os.Getenv("HEXDNS_ZONE_WRITER_LIVE_REQUIRED_METADATA_UNSUPPORTED_PATH")
	if apiURL == "" || apiKey == "" {
		t.Skip("set HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_URL and HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_KEY to run live PowerDNS writer smoke")
	}
	if dnsAddr == "" {
		dnsAddr = "127.0.0.1:53"
	}

	strictZoneName := fmt.Sprintf("zw-strict-%d.corp.internal.", time.Now().UTC().UnixNano())
	strictCtx, strictCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer strictCancel()
	livePowerDNSCreateZone(t, strictCtx, apiURL, apiKey, strictZoneName)
	defer livePowerDNSDeleteZone(t, apiURL, apiKey, strictZoneName)
	exerciseLivePowerDNSRequiredMetadataUnsupported(t, strictCtx, apiURL, apiKey, dnsAddr, strictZoneName, requiredMetadataUnsupportedEvidencePath)

	zoneName := fmt.Sprintf("zw-%d.corp.internal.", time.Now().UTC().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	livePowerDNSCreateZone(t, ctx, apiURL, apiKey, zoneName)
	defer livePowerDNSDeleteZone(t, apiURL, apiKey, zoneName)

	dir := t.TempDir()
	socketPath := filepath.Join(dir, "writer.sock")
	fenceStatePath := filepath.Join(dir, "fence-state.json")
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", socketPath)
	t.Setenv("HEXDNS_ZONE_WRITER_FENCE_STATE_PATH", fenceStatePath)
	t.Setenv("HEXDNS_POWERDNS_API_URL", apiURL)
	t.Setenv("HEXDNS_POWERDNS_API_KEY", apiKey)
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_HTTP", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA", "false")
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", "2s")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected live PowerDNS smoke config: %v", err)
	}
	powerDNSBackend, err := agentwriter.NewPowerDNSBackend(cfg.backend)
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected live PowerDNS smoke config: %v", err)
	}
	backend := &livePowerDNSCountingBackend{backend: powerDNSBackend}
	fenceStore, err := agentwriter.NewDurableFenceStore(cfg.fenceStatePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected live PowerDNS smoke config: %v", err)
	}
	listener, err := agentwriter.ListenUnixSocket(cfg.socketPath)
	if err != nil {
		t.Fatalf("ListenUnixSocket rejected live PowerDNS smoke path: %v", err)
	}
	defer listener.Close()
	serverCtx, serverCancel := context.WithCancel(context.Background())
	defer serverCancel()
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- (&agentwriter.UnixSocketServer{Backend: backend, Fence: fenceStore, Timeout: cfg.timeout}).Serve(serverCtx, listener)
	}()
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer probeCancel()
	if err := agentwriter.ProbeUnixSocket(probeCtx, cfg.socketPath, cfg.timeout); err != nil {
		t.Fatalf("live PowerDNS writer socket probe failed: %v", err)
	}

	gateway, err := agentwriter.NewUnixSocketGateway(cfg.socketPath, cfg.timeout)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway failed: %v", err)
	}
	readback, err := gateway.Read(ctx, zoneName)
	if err != nil {
		t.Fatalf("initial live PowerDNS readback failed: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request := runtimeWriterRequestForZone(now, zoneName, readback.SOASerial+1)
	result, err := gateway.Replace(ctx, request)
	if err != nil || !result.Applied || result.Idempotent || result.ObservedSOASerial != requestSOASerialForTest(t, request) || result.DesiredStateHash != result.ObservedStateHash {
		directReadback, directErr := backend.Read(ctx, zoneName)
		rawStatus, rawBody, rawErr := livePowerDNSRequest(ctx, apiURL, apiKey, http.MethodGet, livePowerDNSZonePath(zoneName), nil)
		fenceState, _ := os.ReadFile(fenceStatePath)
		t.Fatalf("live PowerDNS writer Replace result/error = %#v/%v; directReadback=%#v directErr=%v rawStatus=%d rawErr=%v rawBody=%s fenceState=%s", result, err, directReadback, directErr, rawStatus, rawErr, rawBody, fenceState)
	}
	readback, err = gateway.Read(ctx, zoneName)
	if err != nil {
		t.Fatalf("post-apply live PowerDNS readback failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(request, readback); err != nil {
		t.Fatalf("live PowerDNS readback mismatch: %v; readback=%#v", err, readback)
	}
	marker, markerPresent, err := backend.ReadAuthorityMarker(ctx, zoneName)
	if err != nil || !markerPresent || !strings.HasPrefix(marker, agentwriter.AuthorityMarkerPrefix) {
		t.Fatalf("live PowerDNS authority marker marker/present/error = %q/%t/%v", marker, markerPresent, err)
	}
	staleStore, err := agentwriter.NewDurableFenceStore(filepath.Join(dir, "empty-fence-state.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected live empty-fence path: %v", err)
	}
	sameSerialConflict := runtimeWriterRequestForZone(now, zoneName, result.ObservedSOASerial)
	sameSerialConflict.DeliveryID = "live-powerdns-empty-fence-same-serial"
	sameSerialConflict.IdempotencyKey = "live-powerdns-empty-fence-same-serial-attempt-1"
	sameSerialConflict.FencingToken = request.FencingToken + 1
	sameSerialConflict.RecordSets[3].Values = []string{"10.20.30.99"}
	if _, err := staleStore.Replace(ctx, backend, sameSerialConflict); !errors.Is(err, agentwriter.ErrGatewayRejected) {
		t.Fatalf("live PowerDNS empty-fence same-serial conflict error = %v, want ErrGatewayRejected", err)
	}
	readback, err = backend.Read(ctx, zoneName)
	if err != nil {
		t.Fatalf("live PowerDNS readback after marker conflict failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(request, readback); err != nil {
		t.Fatalf("live PowerDNS marker conflict changed backend state: %v; readback=%#v", err, readback)
	}
	expectLiveDNSA(t, ctx, dnsAddr, "www."+zoneName, []string{"10.20.30.40", "10.20.30.41"})
	expectLiveDNSTXT(t, ctx, dnsAddr, "_acme-challenge."+zoneName, []string{"token-value"})
	expectLiveDNSSOASerial(t, ctx, dnsAddr, zoneName, result.ObservedSOASerial)
	writeLiveStaleObservationEvidence(t, ctx, dnsAddr, evidencePath, zoneName, result.ObservedSOASerial)

	replay, err := gateway.Replace(ctx, request)
	if err != nil || !replay.Applied || !replay.Idempotent || replay.ObservedSOASerial != result.ObservedSOASerial {
		t.Fatalf("live PowerDNS writer replay result/error = %#v/%v", replay, err)
	}

	stale := request
	stale.DeliveryID = "live-delivery-stale"
	stale.IdempotencyKey = "live-delivery-stale-attempt-1"
	stale.ZoneGeneration--
	stale.FencingToken--
	stale.RecordSets = append([]agentwriter.RecordSet(nil), stale.RecordSets...)
	stale.RecordSets[0].Values = []string{fmt.Sprintf("ns1.%s hostmaster.%s %d 3600 600 86400 300", zoneName, zoneName, result.ObservedSOASerial+1)}
	stale.RecordSets[len(stale.RecordSets)-1].Values = []string{"10.20.30.99"}
	if _, err := gateway.Replace(ctx, stale); err == nil {
		t.Fatal("live PowerDNS writer accepted stale writer request")
	}
	afterStale, err := gateway.Read(ctx, zoneName)
	if err != nil {
		t.Fatalf("post-stale live PowerDNS readback failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(request, afterStale); err != nil {
		t.Fatalf("live PowerDNS stale writer changed serving state: %v; readback=%#v", err, afterStale)
	}
	expectLiveDNSA(t, ctx, dnsAddr, "www."+zoneName, []string{"10.20.30.40", "10.20.30.41"})
	rejectLiveDNSA(t, ctx, dnsAddr, "www."+zoneName, "10.20.30.99")
	expectLiveDNSTXT(t, ctx, dnsAddr, "_acme-challenge."+zoneName, []string{"token-value"})
	expectLiveDNSSOASerial(t, ctx, dnsAddr, zoneName, result.ObservedSOASerial)

	cleanup := request
	cleanup.DeliveryID = "live-acme-dns01-cleanup"
	cleanup.IdempotencyKey = "live-acme-dns01-cleanup-attempt-1"
	cleanup.ZoneGeneration = int64(result.ObservedSOASerial + 1)
	cleanup.FencingToken = request.FencingToken + 2
	cleanup.RecordSets = append([]agentwriter.RecordSet(nil), request.RecordSets...)
	cleanup.RecordSets[0].Values = []string{fmt.Sprintf("ns1.%s hostmaster.%s %d 3600 600 86400 300", zoneName, zoneName, result.ObservedSOASerial+1)}
	cleanup.RecordSets[2].Values = []string{"manual-proof-sibling"}
	cleanupResult, err := gateway.Replace(ctx, cleanup)
	if err != nil || !cleanupResult.Applied || cleanupResult.Idempotent || cleanupResult.ObservedSOASerial != result.ObservedSOASerial+1 || cleanupResult.DesiredStateHash != cleanupResult.ObservedStateHash {
		t.Fatalf("live ACME cleanup writer result/error = %#v/%v", cleanupResult, err)
	}
	cleanupReadback, err := gateway.Read(ctx, zoneName)
	if err != nil {
		t.Fatalf("post-cleanup live PowerDNS readback failed: %v", err)
	}
	if err := agentwriter.VerifyReadback(cleanup, cleanupReadback); err != nil {
		t.Fatalf("live ACME cleanup readback mismatch: %v; readback=%#v", err, cleanupReadback)
	}
	expectLiveDNSTXT(t, ctx, dnsAddr, "_acme-challenge."+zoneName, []string{"manual-proof-sibling"})
	expectLiveDNSSOASerial(t, ctx, dnsAddr, zoneName, cleanupResult.ObservedSOASerial)

	forwardResult := exerciseLivePowerDNSForwardRecovery(t, ctx, gateway, backend, zoneName, cleanupResult.ObservedSOASerial, cleanup.FencingToken)
	expectLiveDNSA(t, ctx, dnsAddr, "www."+zoneName, []string{"10.20.30.42", "10.20.30.43"})
	expectLiveDNSTXT(t, ctx, dnsAddr, "_acme-challenge."+zoneName, []string{"forward-token-value"})
	expectLiveDNSSOASerial(t, ctx, dnsAddr, zoneName, forwardResult.recoveredSOASerial)
	writeLiveForwardRecoveryEvidence(t, ctx, dnsAddr, forwardEvidencePath, zoneName, forwardResult)

	serverCancel()
	_ = listener.Close()
	select {
	case err := <-serverErr:
		if err != nil && err != context.Canceled && !strings.Contains(err.Error(), "zone-writer gateway is unavailable") {
			t.Fatalf("live PowerDNS writer server stopped with unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("live PowerDNS writer server did not stop after cancellation")
	}
}

type livePowerDNSForwardRecoveryResult struct {
	setupSOASerial             uint32
	recoveredSOASerial         uint32
	replaceCallsBeforeRecovery int
	replaceCallsAfterRecovery  int
	readCallsBeforeRecovery    int
	readCallsAfterRecovery     int
}

func exerciseLivePowerDNSForwardRecovery(t *testing.T, ctx context.Context, gateway *agentwriter.UnixSocketGateway, backend *livePowerDNSCountingBackend, zoneName string, currentSOASerial uint32, currentFencingToken int64) livePowerDNSForwardRecoveryResult {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	expiresAt := now.Add(4 * time.Second)
	uncertain := runtimeWriterRequestForZone(now, zoneName, currentSOASerial+1)
	uncertain.DeliveryID = "live-powerdns-forward-uncertain"
	uncertain.IdempotencyKey = "live-powerdns-forward-uncertain-attempt-1"
	uncertain.FencingToken = currentFencingToken + 1
	uncertain.NotBefore = now.Add(-time.Second).Format(time.RFC3339Nano)
	uncertain.ExpiresAt = expiresAt.Format(time.RFC3339Nano)
	uncertain.RecordSets[2].Values = []string{"uncertain-token-value"}
	uncertain.RecordSets[3].Values = []string{"10.20.30.44"}
	backend.failNextReplaceAfterApply()
	replaceBeforeUncertain, _ := backend.stats()
	if _, err := gateway.Replace(ctx, uncertain); err == nil {
		t.Fatal("live PowerDNS writer reported success after injected post-apply failure")
	}
	replaceAfterUncertain, _ := backend.stats()
	if replaceAfterUncertain != replaceBeforeUncertain+1 {
		t.Fatalf("live PowerDNS uncertain setup replace calls = %d -> %d, want one mutation", replaceBeforeUncertain, replaceAfterUncertain)
	}

	forward := runtimeWriterRequestForZone(now, zoneName, currentSOASerial+2)
	forward.DeliveryID = "live-powerdns-forward-recovery"
	forward.IdempotencyKey = "live-powerdns-forward-recovery-attempt-1"
	forward.RecoveryEpoch = uncertain.RecoveryEpoch + 1
	forward.FencingToken = uncertain.FencingToken + 1
	forward.NotBefore = now.Add(-time.Second).Format(time.RFC3339Nano)
	forward.ExpiresAt = now.Add(30 * time.Second).Format(time.RFC3339Nano)
	forward.RecordSets[2].Values = []string{"forward-token-value"}
	forward.RecordSets[3].Values = []string{"10.20.30.42", "10.20.30.43"}
	setupResult, err := backend.backend.Replace(ctx, forward)
	if err != nil || !setupResult.Applied || setupResult.ObservedSOASerial != requestSOASerialForTest(t, forward) {
		t.Fatalf("live PowerDNS forward observed-state setup result/error = %#v/%v", setupResult, err)
	}
	if wait := time.Until(expiresAt.Add(100 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	replaceBeforeRecovery, readBeforeRecovery := backend.stats()
	recovered, err := gateway.Replace(ctx, forward)
	replaceAfterRecovery, readAfterRecovery := backend.stats()
	if err != nil || !recovered.Applied || !recovered.Idempotent || recovered.ObservedSOASerial != setupResult.ObservedSOASerial || recovered.DesiredStateHash != recovered.ObservedStateHash {
		t.Fatalf("live PowerDNS forward recovery result/error = %#v/%v", recovered, err)
	}
	if replaceAfterRecovery != replaceBeforeRecovery {
		t.Fatalf("live PowerDNS forward recovery replace calls = %d -> %d, want read-only recovery", replaceBeforeRecovery, replaceAfterRecovery)
	}
	if readAfterRecovery != readBeforeRecovery+1 {
		t.Fatalf("live PowerDNS forward recovery read calls = %d -> %d, want one observation", readBeforeRecovery, readAfterRecovery)
	}
	if _, err := gateway.Replace(ctx, uncertain); err == nil {
		t.Fatal("live PowerDNS writer accepted old uncertain generation after forward recovery")
	}
	return livePowerDNSForwardRecoveryResult{
		setupSOASerial:             setupResult.ObservedSOASerial,
		recoveredSOASerial:         recovered.ObservedSOASerial,
		replaceCallsBeforeRecovery: replaceBeforeRecovery,
		replaceCallsAfterRecovery:  replaceAfterRecovery,
		readCallsBeforeRecovery:    readBeforeRecovery,
		readCallsAfterRecovery:     readAfterRecovery,
	}
}

type runtimePowerDNSServer struct {
	*httptest.Server
	mu                sync.Mutex
	serial            uint32
	rrsets            map[string]runtimePowerDNSRRSet
	metadata          map[string][]string
	metadataPresent   bool
	patchCalls        int
	sawStaleDeletion  bool
	failNextPatch     bool
	corruptAfterPatch bool
	corruptReadback   bool
}

type runtimePowerDNSZoneResponse struct {
	Name   string                 `json:"name"`
	Serial uint32                 `json:"serial"`
	RRSets []runtimePowerDNSRRSet `json:"rrsets"`
}

type runtimePowerDNSPatch struct {
	RRSets []runtimePowerDNSRRSet `json:"rrsets"`
}

type runtimePowerDNSMetadata struct {
	Kind     string   `json:"kind,omitempty"`
	Metadata []string `json:"metadata"`
}

type runtimePowerDNSRRSet struct {
	Name       string                   `json:"name"`
	Type       string                   `json:"type"`
	TTL        int                      `json:"ttl,omitempty"`
	ChangeType string                   `json:"changetype,omitempty"`
	Records    []runtimePowerDNSRecord  `json:"records,omitempty"`
	Comments   []runtimePowerDNSComment `json:"comments,omitempty"`
}

type runtimePowerDNSRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled,omitempty"`
}

type runtimePowerDNSComment struct {
	Content    string `json:"content"`
	Account    string `json:"account,omitempty"`
	ModifiedAt int64  `json:"modified_at,omitempty"`
}

func newRuntimePowerDNSServer(t *testing.T) *runtimePowerDNSServer {
	t.Helper()
	p := &runtimePowerDNSServer{
		serial:   17,
		metadata: map[string][]string{},
		rrsets: map[string]runtimePowerDNSRRSet{
			runtimePowerDNSKey("example.com.", "SOA"): {
				Name: "example.com.", Type: "SOA", TTL: 300,
				Records: []runtimePowerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"}},
			},
			runtimePowerDNSKey("_old.example.com.", "TXT"): {
				Name: "_old.example.com.", Type: "TXT", TTL: 60,
				Records: []runtimePowerDNSRecord{{Content: `"stale"`}},
			},
		},
	}
	p.Server = httptest.NewServer(http.HandlerFunc(p.handle))
	return p
}

func (p *runtimePowerDNSServer) failNextPatchAfterApply() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failNextPatch = true
}

func (p *runtimePowerDNSServer) corruptReadbackAfterApply() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.corruptAfterPatch = true
}

func (p *runtimePowerDNSServer) enableEmptyAuthorityMetadata() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.metadataPresent = true
	p.metadata["HEXDNS-WRITER-FENCE"] = []string{}
}

func (p *runtimePowerDNSServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != "secret" {
		http.Error(w, "rejected", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE" {
		p.handleMetadata(w, r)
		return
	}
	if r.URL.Path != "/api/v1/servers/localhost/zones/example.com." {
		http.Error(w, "rejected", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet:
		p.mu.Lock()
		response := runtimePowerDNSZoneResponse{Name: "example.com.", Serial: p.serial, RRSets: make([]runtimePowerDNSRRSet, 0, len(p.rrsets))}
		for _, rrset := range p.rrsets {
			if p.corruptReadback && rrset.Name == "www.example.com." && rrset.Type == "A" {
				rrset.Records = []runtimePowerDNSRecord{{Content: "10.20.30.99"}}
			}
			response.RRSets = append(response.RRSets, rrset)
		}
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	case http.MethodPatch:
		var patch runtimePowerDNSPatch
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			http.Error(w, "bad patch", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.patchCalls++
		for _, rrset := range patch.RRSets {
			key := runtimePowerDNSKey(rrset.Name, rrset.Type)
			switch rrset.ChangeType {
			case "DELETE":
				if key == runtimePowerDNSKey("_old.example.com.", "TXT") {
					p.sawStaleDeletion = true
				}
				delete(p.rrsets, key)
			case "REPLACE":
				rrset.ChangeType = ""
				p.rrsets[key] = rrset
				if rrset.Name == "example.com." && rrset.Type == "SOA" && len(rrset.Records) == 1 {
					serial, err := runtimeSOASerial(rrset.Records[0].Content)
					if err != nil {
						http.Error(w, "invalid SOA", http.StatusBadRequest)
						return
					}
					p.serial = serial
				}
			default:
				http.Error(w, "unsupported changetype", http.StatusBadRequest)
				return
			}
		}
		if p.failNextPatch {
			p.failNextPatch = false
			http.Error(w, "failed after apply", http.StatusInternalServerError)
			return
		}
		if p.corruptAfterPatch {
			p.corruptAfterPatch = false
			p.corruptReadback = true
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
	}
}

func (p *runtimePowerDNSServer) handleMetadata(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p.mu.Lock()
		values := append([]string(nil), p.metadata["HEXDNS-WRITER-FENCE"]...)
		present := p.metadataPresent
		p.mu.Unlock()
		if !present {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if values == nil {
			values = []string{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(runtimePowerDNSMetadata{Kind: "HEXDNS-WRITER-FENCE", Metadata: values})
	case http.MethodPut:
		var payload runtimePowerDNSMetadata
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Metadata == nil {
			http.Error(w, "bad metadata", http.StatusBadRequest)
			return
		}
		if payload.Kind != "" && payload.Kind != "HEXDNS-WRITER-FENCE" {
			http.Error(w, "bad metadata kind", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		p.metadataPresent = true
		p.metadata["HEXDNS-WRITER-FENCE"] = append([]string{}, payload.Metadata...)
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(runtimePowerDNSMetadata{Kind: "HEXDNS-WRITER-FENCE", Metadata: payload.Metadata})
	default:
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
	}
}

func (p *runtimePowerDNSServer) assertMutationState(t *testing.T, wantPatchCalls int, wantStaleDeletion bool) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.patchCalls != wantPatchCalls || p.sawStaleDeletion != wantStaleDeletion {
		t.Fatalf("PowerDNS mutation state calls/deleted = %d/%t, want %d/%t", p.patchCalls, p.sawStaleDeletion, wantPatchCalls, wantStaleDeletion)
	}
	if _, ok := p.rrsets[runtimePowerDNSKey("_old.example.com.", "TXT")]; ok {
		t.Fatal("runtime PowerDNS state retained stale TXT RRset")
	}
	if rrset, ok := p.rrsets[runtimePowerDNSKey("www.example.com.", "A")]; !ok || len(rrset.Records) != 2 {
		t.Fatalf("runtime PowerDNS A RRset = %#v, want two values", rrset)
	}
	if rrset, ok := p.rrsets[runtimePowerDNSKey("_acme-challenge.example.com.", "TXT")]; !ok || len(rrset.Records) != 1 || rrset.Records[0].Content != `"token-value"` {
		t.Fatalf("runtime PowerDNS TXT RRset = %#v, want quoted token-value", rrset)
	}
}

func (p *runtimePowerDNSServer) assertAuthorityMetadata(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	values := p.metadata["HEXDNS-WRITER-FENCE"]
	if len(values) != 1 || !strings.HasPrefix(values[0], agentwriter.AuthorityMarkerPrefix) {
		t.Fatalf("PowerDNS authority metadata = %#v, want exactly one HexDNS writer marker", values)
	}
}

func (p *runtimePowerDNSServer) assertNoMutation(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.patchCalls != 0 || p.sawStaleDeletion {
		t.Fatalf("PowerDNS mutation state calls/deleted = %d/%t, want 0/false", p.patchCalls, p.sawStaleDeletion)
	}
	if _, ok := p.rrsets[runtimePowerDNSKey("_old.example.com.", "TXT")]; !ok {
		t.Fatal("runtime PowerDNS state lost stale TXT RRset without an accepted mutation")
	}
	if _, ok := p.rrsets[runtimePowerDNSKey("www.example.com.", "A")]; ok {
		t.Fatal("runtime PowerDNS state gained A RRset without an accepted mutation")
	}
}

func runtimeSOASerial(value string) (uint32, error) {
	fields := strings.Fields(value)
	if len(fields) < 3 {
		return 0, errors.New("SOA value is incomplete")
	}
	var serial uint32
	if _, err := fmt.Sscanf(fields[2], "%d", &serial); err != nil || serial == 0 {
		return 0, errors.New("SOA serial is invalid")
	}
	return serial, nil
}

func livePowerDNSCreateZone(t *testing.T, ctx context.Context, apiURL string, apiKey string, zoneName string) {
	t.Helper()
	payload := map[string]any{
		"name":         zoneName,
		"kind":         "Native",
		"soa_edit_api": "",
		"rrsets": []map[string]any{
			{
				"name": zoneName,
				"type": "SOA",
				"ttl":  300,
				"records": []map[string]any{{
					"content": fmt.Sprintf("ns1.%s hostmaster.%s 2026072401 3600 600 86400 300", zoneName, zoneName),
				}},
			},
			{
				"name": zoneName,
				"type": "NS",
				"ttl":  300,
				"records": []map[string]any{{
					"content": "ns1." + zoneName,
				}},
			},
		},
	}
	status, body, err := livePowerDNSRequest(ctx, apiURL, apiKey, http.MethodPost, "/api/v1/servers/localhost/zones", payload)
	if err != nil {
		t.Fatalf("create live PowerDNS zone %s: %v", zoneName, err)
	}
	if status != http.StatusCreated && status != http.StatusNoContent && status != http.StatusOK {
		t.Fatalf("create live PowerDNS zone %s returned HTTP %d: %s", zoneName, status, body)
	}
}

func livePowerDNSDeleteZone(t *testing.T, apiURL string, apiKey string, zoneName string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, body, err := livePowerDNSRequest(ctx, apiURL, apiKey, http.MethodDelete, livePowerDNSZonePath(zoneName), nil)
	if err != nil {
		t.Logf("delete live PowerDNS zone %s: %v", zoneName, err)
		return
	}
	if status != http.StatusNoContent && status != http.StatusOK && status != http.StatusNotFound {
		t.Logf("delete live PowerDNS zone %s returned HTTP %d: %s", zoneName, status, body)
	}
}

func livePowerDNSZonePath(zoneName string) string {
	return "/api/v1/servers/localhost/zones/" + url.PathEscape(zoneName)
}

func livePowerDNSRequest(ctx context.Context, apiURL string, apiKey string, method string, path string, payload any) (int, string, error) {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return 0, "", err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(apiURL, "/")+path, body)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("X-API-Key", apiKey)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, "", err
	}
	return resp.StatusCode, string(data), nil
}

type liveDNSAnswer struct {
	Name   string
	Type   uint16
	TTL    uint32
	A      string
	TXT    string
	Serial uint32
}

type liveStaleObservationEvidence struct {
	SchemaVersion             string   `json:"schemaVersion"`
	Zone                      string   `json:"zone"`
	FQDN                      string   `json:"fqdn"`
	RejectedValue             string   `json:"rejectedValue"`
	StaleWriterResult         string   `json:"staleWriterResult"`
	ObservedA                 []string `json:"observedA"`
	ObservedTXT               []string `json:"observedTXT"`
	ObservedSOASerials        []uint32 `json:"observedSOASerials"`
	ExpectedSOASerial         uint32   `json:"expectedSOASerial"`
	ObservationSource         string   `json:"observationSource"`
	AuthorityMetadataRequired bool     `json:"authorityMetadataRequired"`
}

type liveForwardRecoveryEvidence struct {
	SchemaVersion              string   `json:"schemaVersion"`
	Zone                       string   `json:"zone"`
	FQDN                       string   `json:"fqdn"`
	ForwardRecoveryResult      string   `json:"forwardRecoveryResult"`
	InjectedFailure            string   `json:"injectedFailure"`
	SetupSOASerial             uint32   `json:"setupSOASerial"`
	RecoveredSOASerial         uint32   `json:"recoveredSOASerial"`
	ReplaceCallsBeforeRecovery int      `json:"replaceCallsBeforeRecovery"`
	ReplaceCallsAfterRecovery  int      `json:"replaceCallsAfterRecovery"`
	ReadCallsBeforeRecovery    int      `json:"readCallsBeforeRecovery"`
	ReadCallsAfterRecovery     int      `json:"readCallsAfterRecovery"`
	ObservedA                  []string `json:"observedA"`
	ObservedTXT                []string `json:"observedTXT"`
	ObservedSOASerials         []uint32 `json:"observedSOASerials"`
	ObservationSource          string   `json:"observationSource"`
	AuthorityMetadataRequired  bool     `json:"authorityMetadataRequired"`
}

type liveRequiredMetadataUnsupportedEvidence struct {
	SchemaVersion             string   `json:"schemaVersion"`
	Zone                      string   `json:"zone"`
	FQDN                      string   `json:"fqdn"`
	RejectedValue             string   `json:"rejectedValue"`
	RejectionResult           string   `json:"rejectionResult"`
	AuthorityMetadataRequired bool     `json:"authorityMetadataRequired"`
	PowerDNSMetadataStatus    int      `json:"powerDNSMetadataStatus"`
	PowerDNSMetadataError     string   `json:"powerDNSMetadataError"`
	ObservedA                 []string `json:"observedA"`
	ObservedTXT               []string `json:"observedTXT"`
	ObservedSOASerials        []uint32 `json:"observedSOASerials"`
	ExpectedSOASerial         uint32   `json:"expectedSOASerial"`
	ObservationSource         string   `json:"observationSource"`
}

type livePowerDNSCountingBackend struct {
	backend                *agentwriter.PowerDNSBackend
	mu                     sync.Mutex
	replaceCalls           int
	readCalls              int
	injectPostApplyFailure bool
}

func (b *livePowerDNSCountingBackend) Replace(ctx context.Context, request agentwriter.Request) (agentwriter.Result, error) {
	result, err := b.backend.Replace(ctx, request)
	b.mu.Lock()
	b.replaceCalls++
	failAfterApply := b.injectPostApplyFailure
	b.injectPostApplyFailure = false
	b.mu.Unlock()
	if failAfterApply && err == nil {
		return result, agentwriter.ErrGatewayUnavailable
	}
	return result, err
}

func (b *livePowerDNSCountingBackend) Read(ctx context.Context, zoneName string) (agentwriter.Readback, error) {
	b.mu.Lock()
	b.readCalls++
	b.mu.Unlock()
	return b.backend.Read(ctx, zoneName)
}

func (b *livePowerDNSCountingBackend) ReadAuthorityMarker(ctx context.Context, zoneName string) (string, bool, error) {
	return b.backend.ReadAuthorityMarker(ctx, zoneName)
}

func (b *livePowerDNSCountingBackend) failNextReplaceAfterApply() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.injectPostApplyFailure = true
}

func (b *livePowerDNSCountingBackend) stats() (int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.replaceCalls, b.readCalls
}

func expectLiveDNSA(t *testing.T, ctx context.Context, addr string, name string, want []string) {
	t.Helper()
	got := liveDNSAValues(t, ctx, addr, name)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("live DNS A %s = %v, want %v", name, got, want)
	}
}

func rejectLiveDNSA(t *testing.T, ctx context.Context, addr string, name string, rejected string) {
	t.Helper()
	got := liveDNSAValues(t, ctx, addr, name)
	for _, value := range got {
		if value == rejected {
			t.Fatalf("live DNS A %s still served rejected stale value %q; answers=%v", name, rejected, got)
		}
	}
}

func expectLiveDNSTXT(t *testing.T, ctx context.Context, addr string, name string, want []string) {
	t.Helper()
	got := liveDNSTXTValues(t, ctx, addr, name)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("live DNS TXT %s = %v, want %v", name, got, want)
	}
}

func expectLiveDNSSOASerial(t *testing.T, ctx context.Context, addr string, zoneName string, want uint32) {
	t.Helper()
	answers := liveDNSQuery(t, ctx, addr, zoneName, 6)
	for _, answer := range answers {
		if answer.Type == 6 && answer.Serial == want {
			return
		}
	}
	t.Fatalf("live DNS SOA %s serial not observed: want %d answers=%#v", zoneName, want, answers)
}

func liveDNSAValues(t *testing.T, ctx context.Context, addr string, name string) []string {
	t.Helper()
	answers := liveDNSQuery(t, ctx, addr, name, 1)
	var got []string
	for _, answer := range answers {
		if answer.Type == 1 {
			got = append(got, answer.A)
		}
	}
	return got
}

func liveDNSTXTValues(t *testing.T, ctx context.Context, addr string, name string) []string {
	t.Helper()
	answers := liveDNSQuery(t, ctx, addr, name, 16)
	var got []string
	for _, answer := range answers {
		if answer.Type == 16 {
			got = append(got, answer.TXT)
		}
	}
	return got
}

func liveDNSSOASerials(t *testing.T, ctx context.Context, addr string, zoneName string) []uint32 {
	t.Helper()
	answers := liveDNSQuery(t, ctx, addr, zoneName, 6)
	var got []uint32
	for _, answer := range answers {
		if answer.Type == 6 {
			got = append(got, answer.Serial)
		}
	}
	return got
}

func exerciseLivePowerDNSRequiredMetadataUnsupported(t *testing.T, ctx context.Context, apiURL string, apiKey string, dnsAddr string, zoneName string, evidencePath string) {
	t.Helper()
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "strict-writer.sock")
	fenceStatePath := filepath.Join(dir, "strict-fence-state.json")
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", socketPath)
	t.Setenv("HEXDNS_ZONE_WRITER_FENCE_STATE_PATH", fenceStatePath)
	t.Setenv("HEXDNS_POWERDNS_API_URL", apiURL)
	t.Setenv("HEXDNS_POWERDNS_API_KEY", apiKey)
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_HTTP", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA", "true")
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", "2s")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected strict live PowerDNS smoke config: %v", err)
	}
	powerDNSBackend, err := agentwriter.NewPowerDNSBackend(cfg.backend)
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected strict live PowerDNS smoke config: %v", err)
	}
	backend := &livePowerDNSCountingBackend{backend: powerDNSBackend}
	fenceStore, err := agentwriter.NewDurableFenceStore(cfg.fenceStatePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected strict live PowerDNS smoke path: %v", err)
	}
	listener, err := agentwriter.ListenUnixSocket(cfg.socketPath)
	if err != nil {
		t.Fatalf("ListenUnixSocket rejected strict live PowerDNS smoke path: %v", err)
	}
	serverCtx, serverCancel := context.WithCancel(context.Background())
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- (&agentwriter.UnixSocketServer{Backend: backend, Fence: fenceStore, Timeout: cfg.timeout}).Serve(serverCtx, listener)
	}()
	defer func() {
		serverCancel()
		_ = listener.Close()
		select {
		case err := <-serverErr:
			if err != nil && err != context.Canceled && !strings.Contains(err.Error(), "zone-writer gateway is unavailable") {
				t.Fatalf("strict live PowerDNS writer server stopped with unexpected error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("strict live PowerDNS writer server did not stop after cancellation")
		}
	}()
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer probeCancel()
	if err := agentwriter.ProbeUnixSocket(probeCtx, cfg.socketPath, cfg.timeout); err != nil {
		t.Fatalf("strict live PowerDNS writer socket probe failed: %v", err)
	}

	gateway, err := agentwriter.NewUnixSocketGateway(cfg.socketPath, cfg.timeout)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway failed for strict live PowerDNS smoke: %v", err)
	}
	readback, err := gateway.Read(ctx, zoneName)
	if err != nil {
		t.Fatalf("initial strict live PowerDNS readback failed: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request := runtimeWriterRequestForZone(now, zoneName, readback.SOASerial+1)
	request.DeliveryID = "live-powerdns-required-metadata-unsupported"
	request.IdempotencyKey = "live-powerdns-required-metadata-unsupported-attempt-1"
	result, err := gateway.Replace(ctx, request)
	if !errors.Is(err, agentwriter.ErrGatewayRejected) || result.Applied {
		t.Fatalf("strict live PowerDNS unsupported metadata replace result/error = %#v/%v, want rejected before apply", result, err)
	}
	after, err := backend.Read(ctx, zoneName)
	if err != nil {
		t.Fatalf("strict live PowerDNS post-rejection readback failed: %v", err)
	}
	if after.SOASerial != readback.SOASerial {
		t.Fatalf("strict live PowerDNS rejection changed SOA serial: got %d want %d", after.SOASerial, readback.SOASerial)
	}
	for _, rrset := range after.RecordSets {
		if rrset.Name == "www."+zoneName || rrset.Name == "_acme-challenge."+zoneName {
			t.Fatalf("strict live PowerDNS rejection left unexpected rrset %#v", rrset)
		}
	}
	status, body, err := livePowerDNSRequest(ctx, apiURL, apiKey, http.MethodGet, livePowerDNSZonePath(zoneName)+"/metadata/HEXDNS-WRITER-FENCE", nil)
	if err != nil {
		t.Fatalf("strict live PowerDNS metadata read failed: %v", err)
	}
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, "Unsupported metadata kind") {
		t.Fatalf("strict live PowerDNS metadata status/body = %d/%s, want unsupported metadata kind", status, body)
	}
	expectLiveDNSSOASerial(t, ctx, dnsAddr, zoneName, readback.SOASerial)
	writeLiveRequiredMetadataUnsupportedEvidence(t, ctx, dnsAddr, evidencePath, zoneName, readback.SOASerial, status, body)
}

func writeLiveStaleObservationEvidence(t *testing.T, ctx context.Context, addr string, path string, zoneName string, expectedSOASerial uint32) {
	t.Helper()
	if path == "" {
		return
	}
	evidence := liveStaleObservationEvidence{
		SchemaVersion:             "hexdns-live-writer-stale-observation-v1",
		Zone:                      zoneName,
		FQDN:                      "www." + zoneName,
		RejectedValue:             "10.20.30.99",
		StaleWriterResult:         "REJECTED_BEFORE_SERVING_STATE_CHANGE",
		ObservedA:                 liveDNSAValues(t, ctx, addr, "www."+zoneName),
		ObservedTXT:               liveDNSTXTValues(t, ctx, addr, "_acme-challenge."+zoneName),
		ObservedSOASerials:        liveDNSSOASerials(t, ctx, addr, zoneName),
		ExpectedSOASerial:         expectedSOASerial,
		ObservationSource:         addr,
		AuthorityMetadataRequired: false,
	}
	data, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		t.Fatalf("marshal live stale observation evidence: %v", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write live stale observation evidence: %v", err)
	}
}

func writeLiveRequiredMetadataUnsupportedEvidence(t *testing.T, ctx context.Context, addr string, path string, zoneName string, expectedSOASerial uint32, powerDNSMetadataStatus int, powerDNSMetadataError string) {
	t.Helper()
	if path == "" {
		return
	}
	evidence := liveRequiredMetadataUnsupportedEvidence{
		SchemaVersion:             "hexdns-live-writer-required-metadata-unsupported-v1",
		Zone:                      zoneName,
		FQDN:                      "www." + zoneName,
		RejectedValue:             "10.20.30.40",
		RejectionResult:           "REJECTED_BEFORE_SERVING_STATE_CHANGE",
		AuthorityMetadataRequired: true,
		PowerDNSMetadataStatus:    powerDNSMetadataStatus,
		PowerDNSMetadataError:     powerDNSMetadataError,
		ObservedA:                 []string{},
		ObservedTXT:               []string{},
		ObservedSOASerials:        liveDNSSOASerials(t, ctx, addr, zoneName),
		ExpectedSOASerial:         expectedSOASerial,
		ObservationSource:         addr,
	}
	data, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		t.Fatalf("marshal live required metadata unsupported evidence: %v", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write live required metadata unsupported evidence: %v", err)
	}
}

func writeLiveForwardRecoveryEvidence(t *testing.T, ctx context.Context, addr string, path string, zoneName string, result livePowerDNSForwardRecoveryResult) {
	t.Helper()
	if path == "" {
		return
	}
	evidence := liveForwardRecoveryEvidence{
		SchemaVersion:              "hexdns-live-writer-forward-recovery-v1",
		Zone:                       zoneName,
		FQDN:                       "www." + zoneName,
		ForwardRecoveryResult:      "RECOVERED_BY_OBSERVATION_WITHOUT_GATEWAY_MUTATION",
		InjectedFailure:            "ErrGatewayUnavailableAfterApply",
		SetupSOASerial:             result.setupSOASerial,
		RecoveredSOASerial:         result.recoveredSOASerial,
		ReplaceCallsBeforeRecovery: result.replaceCallsBeforeRecovery,
		ReplaceCallsAfterRecovery:  result.replaceCallsAfterRecovery,
		ReadCallsBeforeRecovery:    result.readCallsBeforeRecovery,
		ReadCallsAfterRecovery:     result.readCallsAfterRecovery,
		ObservedA:                  liveDNSAValues(t, ctx, addr, "www."+zoneName),
		ObservedTXT:                liveDNSTXTValues(t, ctx, addr, "_acme-challenge."+zoneName),
		ObservedSOASerials:         liveDNSSOASerials(t, ctx, addr, zoneName),
		ObservationSource:          addr,
		AuthorityMetadataRequired:  false,
	}
	data, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		t.Fatalf("marshal live forward recovery evidence: %v", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write live forward recovery evidence: %v", err)
	}
}

func liveDNSQuery(t *testing.T, ctx context.Context, addr string, name string, qtype uint16) []liveDNSAnswer {
	t.Helper()
	queryID := uint16(rand.New(rand.NewSource(time.Now().UTC().UnixNano())).Uint32())
	query, err := buildLiveDNSQuery(queryID, name, qtype)
	if err != nil {
		t.Fatalf("build live DNS query %s/%d: %v", name, qtype, err)
	}
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		answers, err := exchangeLiveDNSQuery(ctx, addr, queryID, query)
		if err == nil && len(answers) > 0 {
			return answers
		}
		if err != nil {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			t.Fatalf("live DNS query %s/%d canceled: %v", name, qtype, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
	t.Fatalf("live DNS query %s/%d returned no answers from %s: %v", name, qtype, addr, lastErr)
	return nil
}

func buildLiveDNSQuery(queryID uint16, name string, qtype uint16) ([]byte, error) {
	msg := make([]byte, 12, 256)
	binary.BigEndian.PutUint16(msg[0:2], queryID)
	binary.BigEndian.PutUint16(msg[2:4], 0)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	encodedName, err := encodeLiveDNSName(name)
	if err != nil {
		return nil, err
	}
	msg = append(msg, encodedName...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	return msg, nil
}

func encodeLiveDNSName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" {
		return nil, errors.New("empty DNS name")
	}
	var encoded []byte
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("invalid DNS label")
		}
		encoded = append(encoded, byte(len(label)))
		encoded = append(encoded, label...)
	}
	encoded = append(encoded, 0)
	return encoded, nil
}

func exchangeLiveDNSQuery(ctx context.Context, addr string, queryID uint16, query []byte) ([]liveDNSAnswer, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return parseLiveDNSResponse(buf[:n], queryID)
}

func parseLiveDNSResponse(msg []byte, queryID uint16) ([]liveDNSAnswer, error) {
	if len(msg) < 12 {
		return nil, errors.New("short DNS response")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != queryID {
		return nil, errors.New("mismatched DNS response ID")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, errors.New("DNS response bit is not set")
	}
	if rcode := flags & 0x000f; rcode != 0 {
		return nil, fmt.Errorf("DNS response rcode %d", rcode)
	}
	questions := int(binary.BigEndian.Uint16(msg[4:6]))
	answerCount := int(binary.BigEndian.Uint16(msg[6:8]))
	offset := 12
	var err error
	for i := 0; i < questions; i++ {
		if _, offset, err = parseLiveDNSName(msg, offset); err != nil {
			return nil, err
		}
		if offset+4 > len(msg) {
			return nil, errors.New("short DNS question")
		}
		offset += 4
	}
	answers := make([]liveDNSAnswer, 0, answerCount)
	for i := 0; i < answerCount; i++ {
		var name string
		if name, offset, err = parseLiveDNSName(msg, offset); err != nil {
			return nil, err
		}
		if offset+10 > len(msg) {
			return nil, errors.New("short DNS answer")
		}
		answerType := binary.BigEndian.Uint16(msg[offset : offset+2])
		answerClass := binary.BigEndian.Uint16(msg[offset+2 : offset+4])
		ttl := binary.BigEndian.Uint32(msg[offset+4 : offset+8])
		rdLength := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
		offset += 10
		if offset+rdLength > len(msg) {
			return nil, errors.New("short DNS answer data")
		}
		rdataOffset := offset
		rdata := msg[offset : offset+rdLength]
		offset += rdLength
		if answerClass != 1 {
			continue
		}
		answer := liveDNSAnswer{Name: name, Type: answerType, TTL: ttl}
		switch answerType {
		case 1:
			if len(rdata) == net.IPv4len {
				answer.A = net.IP(rdata).String()
			}
		case 16:
			answer.TXT = parseLiveDNSTXT(rdata)
		case 6:
			serial, err := parseLiveDNSSOASerial(msg, rdataOffset, rdataOffset+rdLength)
			if err != nil {
				return nil, err
			}
			answer.Serial = serial
		default:
			continue
		}
		answers = append(answers, answer)
	}
	return answers, nil
}

func parseLiveDNSName(msg []byte, offset int) (string, int, error) {
	var labels []string
	originalOffset := offset
	nextOffset := -1
	for jumps := 0; jumps < 16; jumps++ {
		if offset >= len(msg) {
			return "", 0, errors.New("short DNS name")
		}
		length := int(msg[offset])
		if length&0xc0 == 0xc0 {
			if offset+1 >= len(msg) {
				return "", 0, errors.New("short DNS compressed name")
			}
			pointer := ((length & 0x3f) << 8) | int(msg[offset+1])
			if pointer >= len(msg) {
				return "", 0, errors.New("DNS name pointer out of range")
			}
			if nextOffset == -1 {
				nextOffset = offset + 2
			}
			offset = pointer
			continue
		}
		if length&0xc0 != 0 {
			return "", 0, errors.New("unsupported DNS label encoding")
		}
		offset++
		if length == 0 {
			if nextOffset != -1 {
				offset = nextOffset
			}
			if len(labels) == 0 {
				return ".", offset, nil
			}
			return strings.Join(labels, ".") + ".", offset, nil
		}
		if offset+length > len(msg) {
			return "", 0, errors.New("short DNS label")
		}
		labels = append(labels, strings.ToLower(string(msg[offset:offset+length])))
		offset += length
	}
	return "", originalOffset, errors.New("too many DNS compression jumps")
}

func parseLiveDNSTXT(rdata []byte) string {
	var parts []string
	for offset := 0; offset < len(rdata); {
		length := int(rdata[offset])
		offset++
		if offset+length > len(rdata) {
			return ""
		}
		parts = append(parts, string(rdata[offset:offset+length]))
		offset += length
	}
	return strings.Join(parts, "")
}

func parseLiveDNSSOASerial(msg []byte, offset int, limit int) (uint32, error) {
	var err error
	if _, offset, err = parseLiveDNSName(msg, offset); err != nil {
		return 0, err
	}
	if _, offset, err = parseLiveDNSName(msg, offset); err != nil {
		return 0, err
	}
	if offset+4 > limit {
		return 0, errors.New("short DNS SOA serial")
	}
	return binary.BigEndian.Uint32(msg[offset : offset+4]), nil
}

func runtimePowerDNSKey(name string, typ string) string {
	return name + "\x00" + typ
}

func runtimeWriterRequest(now time.Time) agentwriter.Request {
	return runtimeWriterRequestForZone(now, "example.com.", 18)
}

func runtimeWriterRequestForZone(now time.Time, zoneName string, soaSerial uint32) agentwriter.Request {
	return agentwriter.Request{
		Protocol:             agentwriter.ProtocolVersion,
		CanonicalizerVersion: agentwriter.CanonicalizerVersion,
		DeliveryID:           "runtime-delivery-1",
		IdempotencyKey:       "runtime-delivery-1-attempt-1",
		ZoneID:               "zone-runtime-1",
		ZoneName:             zoneName,
		ZoneGeneration:       int64(soaSerial),
		ZoneEpoch:            1,
		RecoveryEpoch:        1,
		FencingToken:         9,
		NotBefore:            now.Add(-time.Minute).Format(time.RFC3339Nano),
		ExpiresAt:            now.Add(time.Minute).Format(time.RFC3339Nano),
		RecordSets: []agentwriter.RecordSet{
			{Name: zoneName, Type: "SOA", TTL: 300, Values: []string{fmt.Sprintf("ns1.%s hostmaster.%s %d 3600 600 86400 300", zoneName, zoneName, soaSerial)}},
			{Name: zoneName, Type: "NS", TTL: 300, Values: []string{"ns1." + zoneName}},
			{Name: "_acme-challenge." + zoneName, Type: "TXT", TTL: 60, Values: []string{"token-value"}},
			{Name: "www." + zoneName, Type: "A", TTL: 300, Values: []string{"10.20.30.40", "10.20.30.41"}},
		},
	}
}

func requestSOASerialForTest(t *testing.T, request agentwriter.Request) uint32 {
	t.Helper()
	for _, recordSet := range request.RecordSets {
		if recordSet.Name == request.ZoneName && recordSet.Type == "SOA" && len(recordSet.Values) == 1 {
			fields := strings.Fields(recordSet.Values[0])
			if len(fields) >= 3 {
				var serial uint32
				if _, err := fmt.Sscanf(fields[2], "%d", &serial); err == nil {
					return serial
				}
			}
		}
	}
	t.Fatalf("request has no parseable SOA serial: %#v", request)
	return 0
}

func TestLoadConfigRejectsWhitespaceMutatedTimeout(t *testing.T) {
	for _, timeout := range []string{" 5s", "5s ", "\t5s"} {
		t.Run(strings.ReplaceAll(timeout, " ", "_"), func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			setInlinePowerDNSAPIKeyForTest(t)
			t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", timeout)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted a whitespace-mutated writer timeout")
			}
		})
	}
}

func TestLoadConfigRejectsSignedTimeout(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	setInlinePowerDNSAPIKeyForTest(t)
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", "+5s")
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted a signed writer timeout")
	}
}

func TestLoadConfigRejectsPaddedPowerDNSAPIURL(t *testing.T) {
	for _, apiURL := range []string{
		" https://powerdns:8443",
		"https://powerdns:8443 ",
	} {
		t.Run(strings.ReplaceAll(apiURL, " ", "_"), func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", apiURL)
			setInlinePowerDNSAPIKeyForTest(t)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted a space-padded PowerDNS API URL")
			}
		})
	}
}

func TestLoadConfigRejectsAmbiguousPowerDNSAPIURLComponents(t *testing.T) {
	for _, apiURL := range []string{
		"https://user@powerdns:8443",
		"https://powerdns:8443?api_key=secret",
		"https://powerdns:8443#fragment",
		"https://",
	} {
		t.Run(apiURL, func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", apiURL)
			setInlinePowerDNSAPIKeyForTest(t)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an ambiguous PowerDNS API URL")
			}
		})
	}
}

func TestLoadConfigRejectsUnsafePowerDNSAPIURLHosts(t *testing.T) {
	for _, apiURL := range []string{
		"https://0.0.0.0:8443",
		"https://[::]:8443",
		"https://[::ffff:0.0.0.0]:8443",
		"https://224.0.0.1:8443",
		"https://[ff02::1]:8443",
		"https://[::ffff:224.0.0.1]:8443",
	} {
		t.Run(apiURL, func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", apiURL)
			setInlinePowerDNSAPIKeyForTest(t)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an unsafe PowerDNS API URL host")
			}
		})
	}
}

func TestLoadConfigRejectsMalformedLabOverrideBooleans(t *testing.T) {
	for _, test := range []struct {
		name string
		env  string
	}{
		{name: "allow http", env: "HEXDNS_ZONE_WRITER_ALLOW_HTTP"},
		{name: "allow inline api key", env: "HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY"},
		{name: "authority marker", env: "HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER"},
		{name: "required authority metadata", env: "HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA"},
	} {
		t.Run(test.name, func(t *testing.T) {
			keyFile := filepath.Join(t.TempDir(), "powerdns-api-key")
			if err := os.WriteFile(keyFile, []byte("file-secret"), 0o600); err != nil {
				t.Fatalf("write key file: %v", err)
			}
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", keyFile)
			t.Setenv(test.env, "TRUE")
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted a malformed lab override boolean")
			}
		})
	}
}

func TestLoadConfigRejectsUnsafePathFormats(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "relative socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "run/hexdns/writer.sock"},
		},
		{
			name: "spaced socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": " /run/hexdns/writer.sock"},
		},
		{
			name: "invalid utf8 socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "/run/hexdns/" + string([]byte{0xff}) + "writer.sock"},
		},
		{
			name: "replacement rune socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "/run/hexdns/\ufffdwriter.sock"},
		},
		{
			name: "control character socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "/run/hexdns/writer\f.sock"},
		},
		{
			name: "overlong socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "/" + strings.Repeat("a", maxZoneWriterSocketPath)},
		},
		{
			name: "unclean socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "/run/hexdns-zone-writer/../writer.sock"},
		},
		{
			name: "directory socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "/run/hexdns-zone-writer/."},
		},
		{
			name: "root socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "/"},
		},
		{
			name: "root parent socket",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_SOCKET_PATH": "/writer.sock"},
		},
		{
			name: "relative fence state",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_FENCE_STATE_PATH": "fence-state.json"},
		},
		{
			name: "spaced fence state",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_FENCE_STATE_PATH": "/var/lib/hexdns-zone-writer/fence-state.json "},
		},
		{
			name: "whitespace-only fence state",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_FENCE_STATE_PATH": " \t"},
		},
		{
			name: "invalid utf8 fence state",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_FENCE_STATE_PATH": "/var/lib/hexdns-zone-writer/" + string([]byte{0xff}) + "fence-state.json"},
		},
		{
			name: "replacement rune fence state",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_FENCE_STATE_PATH": "/var/lib/hexdns-zone-writer/\ufffdfence-state.json"},
		},
		{
			name: "control character fence state",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_FENCE_STATE_PATH": "/var/lib/hexdns-zone-writer/fence\f-state.json"},
		},
		{
			name: "root fence state",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_FENCE_STATE_PATH": "/fence-state.json"},
		},
		{
			name: "directory fence state",
			env:  map[string]string{"HEXDNS_ZONE_WRITER_FENCE_STATE_PATH": "/var/lib/hexdns-zone-writer/."},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			setInlinePowerDNSAPIKeyForTest(t)
			for key, value := range test.env {
				t.Setenv(key, value)
			}
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an unsafe writer path format")
			}
		})
	}
}

func TestLoadConfigRejectsUnsafePowerDNSTLSMaterialPaths(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "relative ca file",
			env:  map[string]string{"HEXDNS_POWERDNS_CA_FILE": "ca.pem"},
		},
		{
			name: "spaced client certificate",
			env:  map[string]string{"HEXDNS_POWERDNS_CLIENT_CERT_FILE": " /run/hexdns/client.crt"},
		},
		{
			name: "relative client key",
			env:  map[string]string{"HEXDNS_POWERDNS_CLIENT_KEY_FILE": "client.key"},
		},
		{
			name: "unclean ca file",
			env:  map[string]string{"HEXDNS_POWERDNS_CA_FILE": "/etc/hexdns/../hexdns/powerdns-ca.pem"},
		},
		{
			name: "root parent ca file",
			env:  map[string]string{"HEXDNS_POWERDNS_CA_FILE": "/powerdns-ca.pem"},
		},
		{
			name: "control character ca file",
			env:  map[string]string{"HEXDNS_POWERDNS_CA_FILE": "/etc/hexdns/powerdns\f-ca.pem"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			setInlinePowerDNSAPIKeyForTest(t)
			for key, value := range test.env {
				t.Setenv(key, value)
			}
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an unsafe PowerDNS TLS material path")
			}
		})
	}
}

func TestLoadConfigRejectsUnsafePowerDNSTLSServerName(t *testing.T) {
	tests := []string{
		" powerdns.example.test",
		"powerdns.example.test:8443",
		"powerdns_example.test",
		"powerdns.example.test.",
	}
	for _, serverName := range tests {
		t.Run(strings.ReplaceAll(serverName, " ", "_"), func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			setInlinePowerDNSAPIKeyForTest(t)
			t.Setenv("HEXDNS_POWERDNS_TLS_SERVER_NAME", serverName)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an unsafe PowerDNS TLS server name")
			}
		})
	}
}

func TestLoadConfigNormalizesPowerDNSTLSServerName(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	setInlinePowerDNSAPIKeyForTest(t)
	t.Setenv("HEXDNS_POWERDNS_TLS_SERVER_NAME", "PowerDNS.EXAMPLE.TEST")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected TLS server name: %v", err)
	}
	if cfg.backend.TLSServerName != "powerdns.example.test" {
		t.Fatalf("TLS server name = %q, want powerdns.example.test", cfg.backend.TLSServerName)
	}
}

func TestLoadConfigRejectsUnsafePowerDNSServerID(t *testing.T) {
	tests := []string{
		" ",
		" localhost",
		"localhost/api",
		"localhost:8081",
		"localhost?token=secret",
		"localhost\nnext",
	}
	for _, serverID := range tests {
		t.Run(strings.ReplaceAll(serverID, " ", "_"), func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			setInlinePowerDNSAPIKeyForTest(t)
			t.Setenv("HEXDNS_POWERDNS_SERVER_ID", serverID)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an unsafe PowerDNS server ID")
			}
		})
	}
}

func TestLoadConfigNormalizesPowerDNSServerID(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	setInlinePowerDNSAPIKeyForTest(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected default PowerDNS server ID: %v", err)
	}
	if cfg.backend.ServerID != "localhost" {
		t.Fatalf("default server ID = %q, want localhost", cfg.backend.ServerID)
	}

	t.Setenv("HEXDNS_POWERDNS_SERVER_ID", "site-a_01.powerdns")
	cfg, err = loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected explicit PowerDNS server ID: %v", err)
	}
	if cfg.backend.ServerID != "site-a_01.powerdns" {
		t.Fatalf("explicit server ID = %q", cfg.backend.ServerID)
	}
}

func TestLoadConfigReadsPrivatePowerDNSAPIKeyFile(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "powerdns-api-key")
	if err := os.WriteFile(keyFile, []byte("file-secret\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", keyFile)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected private API key file: %v", err)
	}
	if cfg.backend.APIKey != "file-secret" {
		t.Fatalf("API key = %q, want file-secret", cfg.backend.APIKey)
	}
}

func TestLoadConfigRejectsWhitespaceMutatedPowerDNSAPIKeyFile(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "leading space", body: " file-secret\n"},
		{name: "trailing space", body: "file-secret \n"},
		{name: "multiple newlines", body: "file-secret\n\n"},
		{name: "tab control", body: "file\tsecret\n"},
		{name: "invalid utf8", body: "file-" + string([]byte{0xff}) + "-secret\n"},
		{name: "replacement rune", body: "file-\ufffd-secret\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			keyFile := filepath.Join(t.TempDir(), "powerdns-api-key")
			if err := os.WriteFile(keyFile, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write key file: %v", err)
			}
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", keyFile)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted a whitespace-mutated API key file")
			}
		})
	}
}

func TestLoadConfigRejectsUnsafePowerDNSAPIKeyFile(t *testing.T) {
	dir := t.TempDir()
	privateKeyFile := filepath.Join(dir, "powerdns-api-key")
	if err := os.WriteFile(privateKeyFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatalf("write private key file: %v", err)
	}
	worldReadableKeyFile := filepath.Join(dir, "world-readable-key")
	if err := os.WriteFile(worldReadableKeyFile, []byte("file-secret"), 0o644); err != nil {
		t.Fatalf("write world-readable key file: %v", err)
	}
	nestedDir := filepath.Join(dir, "secrets")
	if err := os.Mkdir(nestedDir, 0o700); err != nil {
		t.Fatalf("create nested key directory: %v", err)
	}
	nestedKeyFile := filepath.Join(nestedDir, "powerdns-api-key")
	if err := os.WriteFile(nestedKeyFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatalf("write nested key file: %v", err)
	}
	symlinkKeyFile := filepath.Join(dir, "symlink-key")
	if err := os.Symlink(privateKeyFile, symlinkKeyFile); err != nil {
		t.Fatalf("write symlink key file: %v", err)
	}
	tests := []struct {
		name string
		path string
	}{
		{name: "world-readable", path: worldReadableKeyFile},
		{name: "unclean", path: nestedDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "secrets" + string(filepath.Separator) + "powerdns-api-key"},
		{name: "root-parent", path: "/powerdns-api-key"},
		{name: "invalid utf8 path", path: filepath.Join(dir, "powerdns-"+string([]byte{0xff})+"api-key")},
		{name: "replacement rune path", path: filepath.Join(dir, "powerdns-\ufffdapi-key")},
		{name: "symlink", path: symlinkKeyFile},
		{name: "missing", path: filepath.Join(dir, "missing-key")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", test.path)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an unsafe API key file")
			}
		})
	}
}

func TestLoadConfigRejectsPowerDNSAPIKeyBelowUnsafeAncestor(t *testing.T) {
	root := t.TempDir()
	targetRoot := filepath.Join(root, "target")
	if err := os.Mkdir(targetRoot, 0o700); err != nil {
		t.Fatalf("create target root: %v", err)
	}
	symlinkRoot := filepath.Join(root, "link")
	if err := os.Symlink(targetRoot, symlinkRoot); err != nil {
		t.Fatalf("create symlinked ancestor: %v", err)
	}
	keyDir := filepath.Join(symlinkRoot, "secrets")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatalf("create key directory through symlinked ancestor: %v", err)
	}
	keyFile := filepath.Join(keyDir, "powerdns-api-key")
	if err := os.WriteFile(keyFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatalf("write key through symlinked ancestor: %v", err)
	}
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", keyFile)
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted a PowerDNS API key below a symlinked ancestor")
	}

	writableDir := filepath.Join(root, "writable")
	if err := os.Mkdir(writableDir, 0o700); err != nil {
		t.Fatalf("create writable key directory: %v", err)
	}
	if err := os.Chmod(writableDir, 0o722); err != nil {
		t.Fatalf("chmod writable key directory: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableDir, 0o700)
	})
	writableKeyFile := filepath.Join(writableDir, "powerdns-api-key")
	if err := os.WriteFile(writableKeyFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatalf("write key below writable directory: %v", err)
	}
	t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", writableKeyFile)
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted a PowerDNS API key below a group/world-writable parent")
	}

	writableRoot := filepath.Join(root, "writable-root")
	if err := os.Mkdir(writableRoot, 0o700); err != nil {
		t.Fatalf("create writable ancestor: %v", err)
	}
	protectedKeyDir := filepath.Join(writableRoot, "secrets")
	if err := os.Mkdir(protectedKeyDir, 0o700); err != nil {
		t.Fatalf("create protected key directory: %v", err)
	}
	if err := os.Chmod(writableRoot, 0o777); err != nil {
		t.Fatalf("chmod writable ancestor: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableRoot, 0o700)
	})
	ancestorKeyFile := filepath.Join(protectedKeyDir, "powerdns-api-key")
	if err := os.WriteFile(ancestorKeyFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatalf("write key below writable ancestor: %v", err)
	}
	t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", ancestorKeyFile)
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted a PowerDNS API key below a non-sticky group/world-writable ancestor")
	}
}

func TestLoadConfigRejectsUnsafeInlinePowerDNSAPIKey(t *testing.T) {
	tests := []struct {
		name   string
		apiKey string
	}{
		{name: "leading space", apiKey: " secret"},
		{name: "trailing space", apiKey: "secret "},
		{name: "newline control", apiKey: "secret\nnext"},
		{name: "tab control", apiKey: "secret\tnext"},
		{name: "invalid utf8", apiKey: "secret-" + string([]byte{0xff})},
		{name: "replacement rune", apiKey: "secret-\ufffd"},
		{name: "overlong", apiKey: strings.Repeat("s", maxPowerDNSAPIKeyFileBytes+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
			t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
			t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
			t.Setenv("HEXDNS_POWERDNS_API_KEY", test.apiKey)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an unsafe inline PowerDNS API key")
			}
		})
	}
}

func TestLoadConfigRejectsRelativePowerDNSAPIKeyFile(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", "powerdns-api-key")
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted a relative PowerDNS API key file")
	}
}

func TestLoadConfigRejectsWrongOwnerPowerDNSAPIKeyFile(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "powerdns-api-key")
	if err := os.WriteFile(keyFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	chownToDifferentUID(t, keyFile)
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", keyFile)
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted a PowerDNS API key file owned by another uid")
	}
}

func TestLoadConfigRejectsAmbiguousPowerDNSAPIKeySources(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "powerdns-api-key")
	if err := os.WriteFile(keyFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	t.Setenv("HEXDNS_POWERDNS_API_KEY", "inline-secret")
	t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", keyFile)
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig accepted both inline and file-backed API key sources")
	}
}

func TestLoadConfigRejectsWhitespaceOnlyPowerDNSAPIKeyFileWithInlineKey(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	t.Setenv("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", "true")
	t.Setenv("HEXDNS_POWERDNS_API_KEY", "inline-secret")
	t.Setenv("HEXDNS_POWERDNS_API_KEY_FILE", " \t")
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig treated a whitespace-only API key file source as absent")
	}
}

func TestLoadConfigAcceptsExplicitFenceStatePath(t *testing.T) {
	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_POWERDNS_API_URL", "https://powerdns:8443")
	setInlinePowerDNSAPIKeyForTest(t)
	t.Setenv("HEXDNS_ZONE_WRITER_FENCE_STATE_PATH", "/var/lib/hexdns-zone-writer/custom-fence.json")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig rejected explicit fence state path: %v", err)
	}
	if cfg.fenceStatePath != "/var/lib/hexdns-zone-writer/custom-fence.json" {
		t.Fatalf("fence state path = %q", cfg.fenceStatePath)
	}
}

func TestRunHealthcheckUsesSocketOnly(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "writer.sock")
	listener, err := agentwriter.ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		line, readErr := bufio.NewReader(conn).ReadBytes('\n')
		if readErr != nil {
			serverErr <- readErr
			return
		}
		var request map[string]any
		if decodeErr := json.Unmarshal(line, &request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		if request["operation"] != "probe" {
			serverErr <- os.ErrInvalid
			return
		}
		if _, writeErr := conn.Write([]byte(`{"error":"zone-writer gateway protocol is invalid"}` + "\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		serverErr <- nil
	}()

	t.Setenv("HEXDNS_ZONE_WRITER_SOCKET_PATH", socketPath)
	t.Setenv("HEXDNS_ZONE_WRITER_TIMEOUT", time.Second.String())
	if err := runHealthcheck(); err != nil {
		t.Fatalf("runHealthcheck returned error without PowerDNS config: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func chownToDifferentUID(t *testing.T, path string) {
	t.Helper()
	currentUID := os.Geteuid()
	if currentUID != 0 {
		t.Skip("requires root to validate wrong-owner rejection")
	}
	differentUID := 65534
	if currentUID == differentUID {
		differentUID = 65533
	}
	if err := os.Chown(path, differentUID, differentUID); err != nil {
		t.Fatalf("chown %s to uid %d: %v", path, differentUID, err)
	}
}
