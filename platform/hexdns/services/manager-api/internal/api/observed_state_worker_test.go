package api

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

func TestObservedStateWorkerRecordsArtifactFromDNSProbe(t *testing.T) {
	server := startObservedStateDNSServer(t, net.IPv4(10, 20, 4, 11), 2026072402)
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	result, err := srv.RunObservedStateWorkerOnce(context.Background(), ObservedStateWorkerConfig{
		WorkerID:      "observed-worker-test",
		PollInterval:  time.Second,
		Timeout:       time.Second,
		ZoneID:        "z1",
		FQDN:          "repo.corp.internal.",
		RecordType:    "A",
		ExpectedRRSet: []string{"10.20.4.11"},
		Targets: []ObservedStateProbeTarget{{
			ObservationSource: "hidden-primary",
			Role:              "hidden-primary",
			Server:            server.host,
			Port:              server.port,
			Protocol:          "udp",
		}},
	})
	if err != nil {
		t.Fatalf("RunObservedStateWorkerOnce returned error: %v", err)
	}
	if !result.Recorded || result.ObservationCount != 1 || result.FailedTargets != 0 {
		t.Fatalf("unexpected observed worker result: %#v", result)
	}
	if result.ConvergenceState != "RRSET_CONVERGED" || result.DriftState != "NO_DRIFT" {
		t.Fatalf("unexpected observed worker states: %#v", result)
	}
	observed, err := st.GetZoneObservedState(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneObservedState returned error: %v", err)
	}
	if observed.Artifact.SchemaVersion != "hexdns-observed-state-v1" || observed.Artifact.SOASerial == "" {
		t.Fatalf("invalid observed artifact identity: %#v", observed.Artifact)
	}
	if observed.Artifact.SOASerial != "2026072402" {
		t.Fatalf("soa serial = %q, want 2026072402", observed.Artifact.SOASerial)
	}
	if observed.Artifact.ObservedTTL["hidden-primary"] != 60 {
		t.Fatalf("observed TTL map = %#v, want hidden-primary=60", observed.Artifact.ObservedTTL)
	}
	if len(observed.Artifact.Observations) != 1 || observed.Artifact.Observations[0].ObservedTTL != 60 {
		t.Fatalf("unexpected observations: %#v", observed.Artifact.Observations)
	}
	if len(observed.RRSetDigest) != 64 || len(observed.ZoneDigest) != 64 {
		t.Fatalf("expected SHA-256 digests, got rrset=%q zone=%q", observed.RRSetDigest, observed.ZoneDigest)
	}
}

func TestHexShieldApplicationRecordObservedStateWorkerRecordsLatestChange(t *testing.T) {
	server := startObservedStateDNSServer(t, net.IPv4(10, 20, 4, 11), 2026072402)
	st := store.NewSeedStore()
	current, err := st.GetZoneDesiredState(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	change, err := st.ApplyZoneChangeSet(context.Background(), "z1", store.ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  current.ZoneGeneration,
		ExpectedDesiredZoneHash: current.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "repo",
			Type:   models.RecordTypeA,
			TTL:    60,
			Values: []string{"10.20.4.11"},
		}},
		IdempotencyKey:      "hexshield-app-record-observed-worker",
		RequestHash:         strings.Repeat("a", 64),
		IntegrationKind:     hexShieldApplicationRecordIntegrationKind,
		IntegrationMetadata: map[string]any{"fqdn": "repo.corp.internal.", "recordName": "repo", "recordType": "A"},
	}, audit.Event{EventType: "test", Action: "zone.change_set.apply", ObjectType: "zone", ObjectID: "z1", Result: "success"})
	if err != nil {
		t.Fatalf("ApplyZoneChangeSet: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	result, err := srv.RunHexShieldApplicationRecordObservedStateWorkerOnce(context.Background(), ObservedStateWorkerConfig{
		WorkerID:     "hexshield-app-record-observed-worker",
		PollInterval: time.Second,
		Timeout:      time.Second,
		Targets: []ObservedStateProbeTarget{
			{ObservationSource: "hidden-primary", Role: "hidden-primary", Server: server.host, Port: server.port, Protocol: "udp"},
			{ObservationSource: "secondary", Role: "secondary", Server: server.host, Port: server.port, Protocol: "udp"},
			{ObservationSource: "dnsdist-vip", Role: "authoritative-vip", Server: server.host, Port: server.port, Protocol: "udp"},
		},
	})
	if err != nil {
		t.Fatalf("RunHexShieldApplicationRecordObservedStateWorkerOnce returned error: %v", err)
	}
	if result.WatchedChanges != 1 || result.Recorded != 1 || result.Failed != 0 {
		t.Fatalf("unexpected HexShield app-record observed worker result: %#v", result)
	}
	observed, err := st.GetZoneObservedState(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneObservedState returned error: %v", err)
	}
	if observed.FQDN != "repo.corp.internal." || observed.RecordType != "A" || observed.DesiredGeneration != strconv.FormatInt(change.ZoneGeneration, 10) {
		t.Fatalf("unexpected observed app-record identity: %#v", observed)
	}
	wantDigest := ""
	for _, recordSet := range change.RecordSets {
		if recordSet.Name == "repo" && recordSet.Type == models.RecordTypeA {
			wantDigest = recordSet.RecordSetHash
			break
		}
	}
	if wantDigest == "" || observed.RRSetDigest != wantDigest {
		t.Fatalf("observed RRset digest = %q, want canonical desired hash %q", observed.RRSetDigest, wantDigest)
	}
	if observed.ConvergenceState != "RRSET_CONVERGED" || observed.DNSDistVIPResult != "DNSDIST_VIP_OK" || observed.SecondaryTransferState != "SECONDARIES_CONVERGED" {
		t.Fatalf("observed app-record did not satisfy HexShield authoritative path: %#v", observed)
	}
	if !hexShieldObservedStateIsConverged(observed) {
		t.Fatalf("HexShield verifier rejected converged worker artifact: %#v", observed)
	}
}

func TestObservedStateWorkerMarksFailedTargetIncomplete(t *testing.T) {
	server := startObservedStateDNSServer(t, net.IPv4(10, 20, 4, 11), 2026072402)
	failedPort := reserveClosedTCPPort(t)
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	result, err := srv.RunObservedStateWorkerOnce(context.Background(), ObservedStateWorkerConfig{
		WorkerID:      "observed-worker-incomplete-test",
		PollInterval:  time.Second,
		Timeout:       500 * time.Millisecond,
		ZoneID:        "z1",
		FQDN:          "repo.corp.internal.",
		RecordType:    "A",
		ExpectedRRSet: []string{"10.20.4.11"},
		Targets: []ObservedStateProbeTarget{
			{
				ObservationSource: "hidden-primary",
				Role:              "hidden-primary",
				Server:            server.host,
				Port:              server.port,
				Protocol:          "udp",
			},
			{
				ObservationSource: "site-a-authoritative-vip",
				Role:              "authoritative-vip",
				Server:            "127.0.0.1",
				Port:              failedPort,
				Protocol:          "tcp",
			},
		},
	})
	if err != nil {
		t.Fatalf("RunObservedStateWorkerOnce returned error: %v", err)
	}
	if !result.Recorded || result.ObservationCount != 1 || result.FailedTargets != 1 {
		t.Fatalf("unexpected observed worker result: %#v", result)
	}
	if result.ConvergenceState != "RRSET_OBSERVATION_INCOMPLETE" {
		t.Fatalf("convergence state = %q, want RRSET_OBSERVATION_INCOMPLETE", result.ConvergenceState)
	}
	observed, err := st.GetZoneObservedState(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneObservedState returned error: %v", err)
	}
	if observed.Artifact.ConvergenceState != "RRSET_OBSERVATION_INCOMPLETE" {
		t.Fatalf("artifact convergence state = %q", observed.Artifact.ConvergenceState)
	}
	if observed.Artifact.DNSDistVIPResult != "VIP_OBSERVATION_FAILED" {
		t.Fatalf("DNSDistVIPResult = %q, want VIP_OBSERVATION_FAILED", observed.Artifact.DNSDistVIPResult)
	}
	if len(observed.Artifact.FailedObservations) != 1 {
		t.Fatalf("failed observations = %#v, want one failed target", observed.Artifact.FailedObservations)
	}
	failure := observed.Artifact.FailedObservations[0]
	if failure.ObservationSource != "site-a-authoritative-vip" || failure.Role != "authoritative-vip" || failure.Message == "" {
		t.Fatalf("unexpected failed observation: %#v", failure)
	}
	if len(observed.Artifact.Observations) != 1 || observed.Artifact.Observations[0].ObservationSource != "hidden-primary" {
		t.Fatalf("unexpected successful observations: %#v", observed.Artifact.Observations)
	}
}

func TestObservedStateWorkerRecordsEmptyRRSetAbsence(t *testing.T) {
	server := startObservedStateNODATADNSServer(t, 2026072403)
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	result, err := srv.RunObservedStateWorkerOnce(context.Background(), ObservedStateWorkerConfig{
		WorkerID:      "observed-worker-absence-test",
		PollInterval:  time.Second,
		Timeout:       time.Second,
		ZoneID:        "z1",
		FQDN:          "_acme-challenge.repo.corp.internal.",
		RecordType:    "TXT",
		ExpectedRRSet: nil,
		Targets: []ObservedStateProbeTarget{{
			ObservationSource: "hidden-primary",
			Role:              "hidden-primary",
			Server:            server.host,
			Port:              server.port,
			Protocol:          "udp",
		}},
	})
	if err != nil {
		t.Fatalf("RunObservedStateWorkerOnce returned error: %v", err)
	}
	if !result.Recorded || result.ObservationCount != 1 || result.FailedTargets != 0 {
		t.Fatalf("unexpected observed worker result: %#v", result)
	}
	if result.ConvergenceState != "RRSET_OBSERVED_NO_EXPECTATION" || result.DriftState != "NO_DRIFT" {
		t.Fatalf("unexpected observed worker states: %#v", result)
	}
	observed, err := st.GetZoneObservedState(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneObservedState returned error: %v", err)
	}
	if len(observed.Artifact.ExpectedRRSet) != 0 || observed.Artifact.ObservedTTL["hidden-primary"] != 0 {
		t.Fatalf("unexpected absence artifact expected/ttl: %#v", observed.Artifact)
	}
	if len(observed.Artifact.Observations) != 1 || len(observed.Artifact.Observations[0].CompleteObservedRRSet) != 0 ||
		observed.Artifact.Observations[0].ObservedTTL != 0 {
		t.Fatalf("unexpected absence observation: %#v", observed.Artifact.Observations)
	}
}

func TestObservedStateWorkerRejectsUnsafeConfig(t *testing.T) {
	srv := newTestServerWithStore(store.NewSeedStore(), false)
	if _, err := srv.RunObservedStateWorkerOnce(context.Background(), ObservedStateWorkerConfig{
		WorkerID:     "observed-worker-test",
		PollInterval: time.Second,
		Timeout:      time.Second,
		ZoneID:       "z1",
		FQDN:         "repo.corp.internal.",
	}); err == nil {
		t.Fatalf("expected missing targets to fail")
	}
}

func TestObservedStateWorkerRejectsAmbiguousTargetsBeforeProbe(t *testing.T) {
	srv := newTestServerWithStore(store.NewSeedStore(), false)
	base := ObservedStateWorkerConfig{
		WorkerID:     "observed-worker-test",
		PollInterval: time.Second,
		Timeout:      time.Second,
		ZoneID:       "z1",
		FQDN:         "repo.corp.internal.",
		RecordType:   "A",
		Targets: []ObservedStateProbeTarget{{
			ObservationSource: "hidden-primary",
			Role:              "hidden-primary",
			Server:            "127.0.0.1",
			Port:              5301,
			Protocol:          "udp",
		}},
	}
	cases := []struct {
		name   string
		mutate func(*ObservedStateWorkerConfig)
	}{
		{
			name: "duplicate observation source",
			mutate: func(cfg *ObservedStateWorkerConfig) {
				cfg.Targets = append(cfg.Targets, ObservedStateProbeTarget{
					ObservationSource: "hidden-primary",
					Role:              "secondary",
					Server:            "127.0.0.1",
					Port:              5302,
					Protocol:          "udp",
				})
			},
		},
		{
			name: "missing role",
			mutate: func(cfg *ObservedStateWorkerConfig) {
				cfg.Targets[0].Role = " "
			},
		},
		{
			name: "negative port",
			mutate: func(cfg *ObservedStateWorkerConfig) {
				cfg.Targets[0].Port = -1
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := base
			cfg.Targets = append([]ObservedStateProbeTarget(nil), base.Targets...)
			testCase.mutate(&cfg)
			if _, err := srv.RunObservedStateWorkerOnce(context.Background(), cfg); err == nil {
				t.Fatalf("RunObservedStateWorkerOnce accepted %s", testCase.name)
			}
		})
	}
}

func TestParseObservedStateProbeTargets(t *testing.T) {
	targets, err := ParseObservedStateProbeTargets("hidden-primary,hidden-primary,127.0.0.1,5301,udp;site-a-vip,authoritative-vip,127.0.0.1,5303,tcp")
	if err != nil {
		t.Fatalf("ParseObservedStateProbeTargets returned error: %v", err)
	}
	if len(targets) != 2 || targets[0].ObservationSource != "hidden-primary" || targets[1].Protocol != "tcp" || targets[1].Port != 5303 {
		t.Fatalf("unexpected parsed targets: %#v", targets)
	}
	if _, err := ParseObservedStateProbeTargets("missing,fields"); err == nil {
		t.Fatal("ParseObservedStateProbeTargets accepted malformed target")
	}
	for _, malformed := range []string{
		"hidden-primary,,127.0.0.1,5301,udp",
		"hidden-primary,hidden-primary,127.0.0.1,0,udp",
		"hidden-primary,hidden-primary,127.0.0.1,65536,udp",
		"hidden-primary,hidden-primary,127.0.0.1,5301,",
	} {
		if _, err := ParseObservedStateProbeTargets(malformed); err == nil {
			t.Fatalf("ParseObservedStateProbeTargets accepted unsafe target %q", malformed)
		}
	}
}

func TestParseObservedStateWatchSpecs(t *testing.T) {
	watches, err := ParseObservedStateWatchSpecs("z1|corp.internal.|repo.corp.internal.|A|10.20.4.12,10.20.4.11|300;z2|corp.internal.|api.corp.internal.|AAAA|2001:db8::1|600")
	if err != nil {
		t.Fatalf("ParseObservedStateWatchSpecs returned error: %v", err)
	}
	if len(watches) != 2 {
		t.Fatalf("parsed watches = %#v, want two", watches)
	}
	if watches[0].ZoneID != "z1" || watches[0].ZoneName != "corp.internal." ||
		watches[0].FQDN != "repo.corp.internal." || watches[0].RecordType != "A" ||
		watches[0].ExpectedTTL != 300 {
		t.Fatalf("first watch did not retain scope: %#v", watches[0])
	}
	if got := watches[0].ExpectedRRSet; len(got) != 2 || got[0] != "10.20.4.11" || got[1] != "10.20.4.12" {
		t.Fatalf("first watch expected RRset = %#v, want canonical sorted A values", got)
	}
	if watches[1].ZoneID != "z2" || watches[1].RecordType != "AAAA" || watches[1].ExpectedRRSet[0] != "2001:db8::1" || watches[1].ExpectedTTL != 600 {
		t.Fatalf("second watch did not retain scope: %#v", watches[1])
	}

	if empty, err := ParseObservedStateWatchSpecs("   "); err != nil || empty != nil {
		t.Fatalf("empty watch specs = %#v, %v; want nil, nil", empty, err)
	}
	if _, err := ParseObservedStateWatchSpecs(" ; ; "); err == nil {
		t.Fatal("ParseObservedStateWatchSpecs accepted nonempty input without a watch")
	}
	if _, err := ParseObservedStateWatchSpecs("z1|corp.internal.|repo.corp.internal.|A|10.20.4.11"); err == nil {
		t.Fatal("ParseObservedStateWatchSpecs accepted malformed field count")
	}
	if _, err := ParseObservedStateWatchSpecs("z1|corp.internal.|repo.corp.internal.|A|10.20.4.11|forever"); err == nil {
		t.Fatal("ParseObservedStateWatchSpecs accepted nonnumeric TTL")
	}
	if _, err := ParseObservedStateWatchSpecs("z1|corp.internal.|repo.corp.internal.|A|10.20.4.11|86401"); err == nil {
		t.Fatal("ParseObservedStateWatchSpecs accepted oversized TTL")
	}
	for _, malformed := range []string{
		"|corp.internal.|repo.corp.internal.|A|10.20.4.11|300",
		"z1||repo.corp.internal.|A|10.20.4.11|300",
		"z1|corp.internal.||A|10.20.4.11|300",
		"z1|corp.internal.|repo.corp.internal.||10.20.4.11|300",
	} {
		if _, err := ParseObservedStateWatchSpecs(malformed); err == nil {
			t.Fatalf("ParseObservedStateWatchSpecs accepted unsafe watch %q", malformed)
		}
	}
}

type observedStateDNSServer struct {
	host string
	port int
}

func startObservedStateDNSServer(t *testing.T, ip net.IP, serial uint32) observedStateDNSServer {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		for {
			buf := make([]byte, 1500)
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			request := append([]byte(nil), buf[:n]...)
			qtype := observedQueryType(request)
			var response []byte
			if qtype == 6 {
				response = buildObservedSOAResponse(request, serial)
			} else {
				response = buildObservedAResponse(request, ip)
			}
			_, _ = conn.WriteTo(response, addr)
		}
	}()
	host, portText, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return observedStateDNSServer{host: host, port: port}
}

func startObservedStateNODATADNSServer(t *testing.T, serial uint32) observedStateDNSServer {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		for {
			buf := make([]byte, 1500)
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			request := append([]byte(nil), buf[:n]...)
			qtype := observedQueryType(request)
			var response []byte
			if qtype == 6 {
				response = buildObservedSOAResponse(request, serial)
			} else {
				response = buildObservedNODATAResponse(request)
			}
			_, _ = conn.WriteTo(response, addr)
		}
	}()
	host, portText, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return observedStateDNSServer{host: host, port: port}
}

func reserveClosedTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		_ = listener.Close()
		t.Fatalf("split tcp addr: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close tcp listener: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse tcp port: %v", err)
	}
	return port
}

func observedQueryType(request []byte) uint16 {
	offset := 12
	for offset < len(request) && request[offset] != 0 {
		offset += int(request[offset]) + 1
	}
	offset++
	if offset+2 > len(request) {
		return 0
	}
	return binary.BigEndian.Uint16(request[offset : offset+2])
}

func observedQuestionEnd(request []byte) int {
	offset := 12
	for offset < len(request) && request[offset] != 0 {
		offset += int(request[offset]) + 1
	}
	return offset + 5
}

func buildObservedAResponse(request []byte, ip net.IP) []byte {
	response := observedResponseHeader(request)
	response = append(response, request[12:observedQuestionEnd(request)]...)
	response = append(response, 0xc0, 0x0c)
	response = append(response, 0x00, 0x01)
	response = append(response, 0x00, 0x01)
	response = appendObservedTTL(response, 60)
	response = append(response, 0x00, 0x04)
	response = append(response, ip.To4()...)
	return response
}

func buildObservedSOAResponse(request []byte, serial uint32) []byte {
	response := observedResponseHeader(request)
	response = append(response, request[12:observedQuestionEnd(request)]...)
	response = append(response, 0xc0, 0x0c)
	response = append(response, 0x00, 0x06)
	response = append(response, 0x00, 0x01)
	response = appendObservedTTL(response, 300)
	rdata := []byte{}
	rdata = appendDNSName(rdata, "ns.corp.internal.")
	rdata = appendDNSName(rdata, "hostmaster.corp.internal.")
	tmp := make([]byte, 4)
	binary.BigEndian.PutUint32(tmp, serial)
	rdata = append(rdata, tmp...)
	for _, value := range []uint32{3600, 600, 86400, 300} {
		binary.BigEndian.PutUint32(tmp, value)
		rdata = append(rdata, tmp...)
	}
	rdlen := make([]byte, 2)
	binary.BigEndian.PutUint16(rdlen, uint16(len(rdata)))
	response = append(response, rdlen...)
	response = append(response, rdata...)
	return response
}

func buildObservedNODATAResponse(request []byte) []byte {
	response := make([]byte, 0, len(request))
	response = append(response, request[:2]...)
	response = append(response, 0x81, 0x80)
	response = append(response, 0x00, 0x01)
	response = append(response, 0x00, 0x00)
	response = append(response, 0x00, 0x00)
	response = append(response, 0x00, 0x00)
	response = append(response, request[12:observedQuestionEnd(request)]...)
	return response
}

func observedResponseHeader(request []byte) []byte {
	response := make([]byte, 0, len(request)+64)
	response = append(response, request[:2]...)
	response = append(response, 0x81, 0x80)
	response = append(response, 0x00, 0x01)
	response = append(response, 0x00, 0x01)
	response = append(response, 0x00, 0x00)
	response = append(response, 0x00, 0x00)
	return response
}

func appendObservedTTL(response []byte, ttl uint32) []byte {
	tmp := make([]byte, 4)
	binary.BigEndian.PutUint32(tmp, ttl)
	return append(response, tmp...)
}

func appendDNSName(out []byte, name string) []byte {
	labels := []byte(name)
	start := 0
	for i, b := range labels {
		if b == '.' {
			out = append(out, byte(i-start))
			out = append(out, labels[start:i]...)
			start = i + 1
		}
	}
	return append(out, 0)
}
