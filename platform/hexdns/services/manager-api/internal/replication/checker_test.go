package replication

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCheckerHealthySerialMatch(t *testing.T) {
	primary := startSOAServer(t, 2026060702)
	secondary := startSOAServer(t, 2026060702)
	status := NewChecker().Check(context.Background(), CheckInput{
		ZoneID:        "zone-1",
		ZoneName:      "corp.internal.",
		SourceAddress: primary,
		TargetAddress: secondary,
		SourceNodeID:  "primary",
		TargetNodeID:  "secondary",
		TSIGRequired:  true,
		TSIGValidated: true,
		Timeout:       time.Second,
		LagWarning:    300 * time.Second,
		LagCritical:   900 * time.Second,
		SLOEnabled:    true,
	})
	if status.Status != "healthy" || !status.SerialMatch {
		t.Fatalf("expected healthy serial match, got %#v", status)
	}
	if status.SLOStatus != "healthy" {
		t.Fatalf("expected healthy SLO status, got %#v", status)
	}
	if status.SourceSOASerial != 2026060702 || status.TargetSOASerial != 2026060702 {
		t.Fatalf("unexpected serials: %#v", status)
	}
}

func TestCheckerLaggingSerialMismatch(t *testing.T) {
	primary := startSOAServer(t, 2026060703)
	secondary := startSOAServer(t, 2026060702)
	status := NewChecker().Check(context.Background(), CheckInput{
		ZoneID:        "zone-1",
		ZoneName:      "corp.internal.",
		SourceAddress: primary,
		TargetAddress: secondary,
		SourceNodeID:  "primary",
		TargetNodeID:  "secondary",
		Timeout:       time.Second,
		LagWarning:    300 * time.Second,
		LagCritical:   900 * time.Second,
		SLOEnabled:    true,
	})
	if status.Status != "lagging" || status.SerialMatch {
		t.Fatalf("expected lagging mismatch, got %#v", status)
	}
	if status.SLOStatus != "warning" {
		t.Fatalf("expected warning SLO status, got %#v", status)
	}
}

func TestCheckerFailureMessageDoesNotLeakSecretMarkers(t *testing.T) {
	status := NewChecker().Check(context.Background(), CheckInput{
		ZoneID:        "zone-1",
		ZoneName:      "corp.internal.",
		SourceAddress: "127.0.0.1:1",
		TargetAddress: "127.0.0.1:1",
		Timeout:       20 * time.Millisecond,
	})
	if status.Status != "failed" {
		t.Fatalf("expected failed status, got %#v", status)
	}
	if strings.Contains(strings.ToLower(status.LastError), "tsig") || strings.Contains(strings.ToLower(status.LastError), "secret") {
		t.Fatalf("error leaked secret-looking marker: %q", status.LastError)
	}
}

func startSOAServer(t *testing.T, serial uint32) string {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			response := soaResponse(buf[:n], serial)
			_, _ = conn.WriteToUDP(response, remote)
		}
	}()
	return conn.LocalAddr().String()
}

func soaResponse(query []byte, serial uint32) []byte {
	resp := make([]byte, 0, 512)
	resp = append(resp, query[:2]...)
	resp = append(resp, 0x81, 0x80)
	resp = append(resp, 0x00, 0x01)
	resp = append(resp, 0x00, 0x01)
	resp = append(resp, 0x00, 0x00, 0x00, 0x00)
	question := query[12:]
	resp = append(resp, question...)
	resp = append(resp, 0xc0, 0x0c)
	resp = binary.BigEndian.AppendUint16(resp, 6)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, 60)
	rdata := []byte{}
	rdata = appendName(rdata, "ns1.corp.internal.")
	rdata = appendName(rdata, "hostmaster.corp.internal.")
	rdata = binary.BigEndian.AppendUint32(rdata, serial)
	rdata = binary.BigEndian.AppendUint32(rdata, 7200)
	rdata = binary.BigEndian.AppendUint32(rdata, 3600)
	rdata = binary.BigEndian.AppendUint32(rdata, 1209600)
	rdata = binary.BigEndian.AppendUint32(rdata, 3600)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
	resp = append(resp, rdata...)
	return resp
}

func appendName(out []byte, name string) []byte {
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	return append(out, 0)
}
