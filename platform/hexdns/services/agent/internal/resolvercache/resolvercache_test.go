package resolvercache

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRequestValidationEnforcesRoleScopeAndAllowlist(t *testing.T) {
	hash := strings.Repeat("a", 64)
	valid := Request{
		SchemaVersion: SchemaVersion, Action: "flush_type", ZoneName: "corp.internal.",
		OwnerName: "www", RecordType: "A", ExpectedStateHash: hash,
		ExpectedSOASerial: 42, NodeRoles: []string{"resolver"},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	for _, mutate := range []func(*Request){
		func(request *Request) { request.NodeRoles = []string{"edge"} },
		func(request *Request) { request.ZoneName = "Corp.Internal." },
		func(request *Request) { request.OwnerName = "outside.example." },
		func(request *Request) { request.RecordType = "ANY" },
		func(request *Request) { request.Action = "dump_cache" },
	} {
		invalid := valid
		mutate(&invalid)
		if err := invalid.Validate(); err == nil {
			t.Fatalf("invalid request accepted: %#v", invalid)
		}
	}
}

func TestRecordSetStateHashIsCanonicalAndValueFreeAtBoundary(t *testing.T) {
	first, err := RecordSetStateHash("corp.internal.", "www", "A", []string{"192.0.2.2", "192.0.2.1"}, true)
	if err != nil {
		t.Fatalf("first hash: %v", err)
	}
	second, err := RecordSetStateHash("corp.internal.", "www", "A", []string{"192.0.2.1", "192.0.2.2"}, true)
	if err != nil {
		t.Fatalf("second hash: %v", err)
	}
	if first != second || len(first) != 64 {
		t.Fatalf("canonical hashes differ: %q != %q", first, second)
	}
	const managerV1Hash = "d8583ee9f87b1ab5cbdcc2c52feec66186a5d98749b8f72b464ca8491c0bcf2c"
	if first != managerV1Hash {
		t.Fatalf("broker canonical hash = %s, want Manager resolver-cache-v1 hash %s", first, managerV1Hash)
	}
}

func TestRecordSetStateHashManagerVectors(t *testing.T) {
	cases := []struct {
		name       string
		owner      string
		recordType string
		values     []string
		present    bool
		want       string
	}{
		{name: "AAAA", owner: "www", recordType: "AAAA", values: []string{"2001:0db8::1"}, present: true, want: "baa8e0d1ee5441a317b13c2ce8d7b65710afe2c9128d356f8eac31b8c3b9c1a9"},
		{name: "CNAME", owner: "www", recordType: "CNAME", values: []string{"TARGET.CORP.INTERNAL"}, present: true, want: "42bf773f64bca2f2a2d2f0629c6c8167c98eca366297ce06fc4e2264b1c6c0bd"},
		{name: "TXT", owner: "www", recordType: "TXT", values: []string{"challenge-token"}, present: true, want: "94cfe81f4e6e49e1f0aa9f582f66b60443be5969c56cce6214e9a2f3d6a750b4"},
		{name: "MX", owner: "www", recordType: "MX", values: []string{"010 MAIL.CORP.INTERNAL"}, present: true, want: "e435b00f1768d262704590efef2f727c7603c9cca3206f5db632916d1a3e2ef1"},
		{name: "SRV", owner: "www", recordType: "SRV", values: []string{"010 020 0443 SVC.CORP.INTERNAL"}, present: true, want: "90f1638179812894cf1668ff51266694dea52b45703737d5be7686df9ea0463a"},
		{name: "PTR", owner: "www", recordType: "PTR", values: []string{"HOST.CORP.INTERNAL"}, present: true, want: "63fdc35303e8061eb168185d3c73dbd29e87770632cf4c80703947417f9c1bb1"},
		{name: "CAA", owner: "www", recordType: "CAA", values: []string{`00 ISSUE "letsencrypt.org"`}, present: true, want: "9d9abd57f24eb5b440fc1c5966f70c7ed200646db7233f053bd7a3bce2520f16"},
		{name: "NS", owner: "@", recordType: "NS", values: []string{"NS1.CORP.INTERNAL"}, present: true, want: "db5ea3668cf9c0df6dce9ecb95e19d400ce2fac3786e04d6b82783425e15bde7"},
		{name: "SOA", owner: "@", recordType: "SOA", values: []string{"NS1.CORP.INTERNAL HOSTMASTER.CORP.INTERNAL 042 03600 0600 086400 0300"}, present: true, want: "5933924ad3fae075fc11ae2a6701f1e0f64db3401ddf34669cc7dfa19827fa88"},
		{name: "absent A", owner: "www", recordType: "A", want: "db6705da0bbc3af1c33c3ed8f408298fb3a17e7e94094c861117fafa570ee164"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := RecordSetStateHash("corp.internal.", testCase.owner, testCase.recordType, testCase.values, testCase.present)
			if err != nil || got != testCase.want {
				t.Fatalf("resolver cache proof = %s, error %v, want %s", got, err, testCase.want)
			}
		})
	}
	zoneAbsence, err := ZoneAbsenceHash("corp.internal.")
	if err != nil || zoneAbsence != "c58d38246a14503429b55b04864a4ab7c74abad7ab1a9d663387def940fbf363" {
		t.Fatalf("zone absence proof = %s, error %v", zoneAbsence, err)
	}
}

func TestBrokerUnixBoundaryAndStrictDecoding(t *testing.T) {
	directory := t.TempDir()
	controlPath := filepath.Join(directory, "control.sock")
	control, err := net.Listen("unix", controlPath)
	if err != nil {
		t.Fatalf("listen control socket: %v", err)
	}
	defer control.Close()
	if err := os.Chmod(controlPath, 0o660); err != nil {
		t.Fatalf("chmod control socket: %v", err)
	}

	brokerPath := filepath.Join(directory, "broker.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServerConfig{
			SocketPath: brokerPath, ControlSocketPath: controlPath,
			UnboundControlBinary: "/bin/false", ResolverAddress: "127.0.0.1",
			ResolverPort: 53, ResolverProtocol: "udp", OperationTimeout: 200 * time.Millisecond,
			SocketMode: 0o660,
			Execute: func(_ context.Context, request Request) Response {
				return Response{Status: "succeeded", ObservedStateHash: request.ExpectedStateHash, ObservedSOASerial: request.ExpectedSOASerial, RCode: "NOERROR"}
			},
		})
	}()
	waitForSocket(t, brokerPath)

	hash := strings.Repeat("b", 64)
	response, err := (Client{SocketPath: brokerPath, Timeout: time.Second}).Execute(context.Background(), Request{
		SchemaVersion: SchemaVersion, Action: "flush_zone", ZoneName: "corp.internal.",
		ExpectedStateHash: hash, ExpectedSOASerial: 43, NodeRoles: []string{"resolver"},
	})
	if err != nil || response.Status != "succeeded" || response.ObservedStateHash != hash {
		t.Fatalf("broker response = %#v, error %v", response, err)
	}

	connection, err := net.Dial("unix", brokerPath)
	if err != nil {
		t.Fatalf("dial broker for strict decode: %v", err)
	}
	request := `{"schemaVersion":"hexdns-resolver-cache-control-v1","action":"flush_zone","zoneName":"corp.internal.","expectedStateHash":"` + hash + `","expectedSoaSerial":43,"nodeRoles":["resolver"],"unexpected":true}`
	if _, err := connection.Write([]byte(request)); err != nil {
		t.Fatalf("write strict request: %v", err)
	}
	if unix, ok := connection.(*net.UnixConn); ok {
		_ = unix.CloseWrite()
	}
	var rejected Response
	if err := json.NewDecoder(connection).Decode(&rejected); err != nil {
		t.Fatalf("decode rejection: %v", err)
	}
	_ = connection.Close()
	if rejected.Status != "failed" || rejected.ErrorCode != "RESOLVER_CACHE_REQUEST_INVALID" {
		t.Fatalf("strict decode rejection = %#v", rejected)
	}

	oversizedConnection, err := net.Dial("unix", brokerPath)
	if err != nil {
		t.Fatalf("dial broker for request limit: %v", err)
	}
	if _, err := oversizedConnection.Write([]byte(strings.Repeat("x", MaxRequestBytes+2) + "\n")); err != nil {
		t.Fatalf("write oversized request: %v", err)
	}
	var oversized Response
	if err := json.NewDecoder(oversizedConnection).Decode(&oversized); err != nil {
		t.Fatalf("decode oversized rejection: %v", err)
	}
	_ = oversizedConnection.Close()
	if oversized.Status != "failed" || oversized.ErrorCode != "RESOLVER_CACHE_REQUEST_TOO_LARGE" {
		t.Fatalf("oversized request rejection = %#v", oversized)
	}

	symlink := filepath.Join(directory, "broker-link.sock")
	if err := os.Symlink(brokerPath, symlink); err != nil {
		t.Fatalf("create socket symlink: %v", err)
	}
	if _, err := (Client{SocketPath: symlink}).Execute(context.Background(), Request{
		SchemaVersion: SchemaVersion, Action: "flush_zone", ZoneName: "corp.internal.",
		ExpectedStateHash: hash, NodeRoles: []string{"resolver"},
	}); err == nil {
		t.Fatal("client accepted symlinked broker socket")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("broker shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("broker did not stop after cancellation")
	}
}

func TestBrokerRejectsWorldAccessibleControlSocket(t *testing.T) {
	directory := t.TempDir()
	controlPath := filepath.Join(directory, "control.sock")
	control, err := net.Listen("unix", controlPath)
	if err != nil {
		t.Fatalf("listen control socket: %v", err)
	}
	defer control.Close()
	if err := os.Chmod(controlPath, 0o666); err != nil {
		t.Fatalf("chmod control socket: %v", err)
	}
	err = Serve(context.Background(), ServerConfig{
		SocketPath: filepath.Join(directory, "broker.sock"), ControlSocketPath: controlPath,
		UnboundControlBinary: "/bin/false", ResolverAddress: "127.0.0.1",
		ResolverPort: 53, ResolverProtocol: "udp", OperationTimeout: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "world accessible") {
		t.Fatalf("Serve with world-accessible control socket error = %v", err)
	}
}

func TestBrokerBoundsOperationTimeout(t *testing.T) {
	directory := t.TempDir()
	controlPath := filepath.Join(directory, "control.sock")
	control, err := net.Listen("unix", controlPath)
	if err != nil {
		t.Fatalf("listen control socket: %v", err)
	}
	defer control.Close()
	if err := os.Chmod(controlPath, 0o660); err != nil {
		t.Fatalf("chmod control socket: %v", err)
	}

	brokerPath := filepath.Join(directory, "broker.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServerConfig{
			SocketPath: brokerPath, ControlSocketPath: controlPath,
			UnboundControlBinary: "/bin/false", ResolverAddress: "127.0.0.1",
			ResolverPort: 53, ResolverProtocol: "udp", OperationTimeout: 40 * time.Millisecond,
			Execute: func(ctx context.Context, _ Request) Response {
				started := time.Now().UTC()
				<-ctx.Done()
				return failureResponse(started, "RESOLVER_CACHE_CONTROL_TIMEOUT")
			},
		})
	}()
	waitForSocket(t, brokerPath)
	response, err := (Client{SocketPath: brokerPath, Timeout: time.Second}).Execute(context.Background(), Request{
		SchemaVersion: SchemaVersion, Action: "flush_zone", ZoneName: "corp.internal.",
		ExpectedStateHash: strings.Repeat("c", 64), NodeRoles: []string{"resolver"},
	})
	if err != nil || response.Status != "failed" || response.ErrorCode != "RESOLVER_CACHE_CONTROL_TIMEOUT" {
		t.Fatalf("bounded timeout response = %#v, error %v", response, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("broker shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("broker did not stop after timeout test")
	}
}

func TestDNSObservationIgnoresWrongAnswerOwner(t *testing.T) {
	query, id, err := buildDNSQuery("www.corp.internal.", "A")
	if err != nil {
		t.Fatalf("build DNS query: %v", err)
	}
	response := append([]byte(nil), query...)
	response[2] = 0x81
	response[3] = 0x80
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = appendDNSNameForTest(response, "other.corp.internal.")
	response = append(response, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 10)
	observation, err := parseDNSObservation(response, id, "www.corp.internal.", "A")
	if err != nil {
		t.Fatalf("parse DNS observation: %v", err)
	}
	if observation.Present || len(observation.Values) != 0 {
		t.Fatalf("wrong-owner answer was accepted: %#v", observation)
	}
}

func appendDNSNameForTest(message []byte, name string) []byte {
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	return append(message, 0)
}

func waitForSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("socket %s was not created", path)
}
