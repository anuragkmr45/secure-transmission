package dnsprobe

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestValidateActivationProbesRequiresBoundedExplicitRequiredObservation(t *testing.T) {
	valid := []Probe{{
		Name:            "authoritative-a",
		Server:          "127.0.0.1",
		Port:            5300,
		Protocol:        "udp",
		QueryName:       "api.corp.internal.",
		QueryType:       "A",
		ExpectedRCode:   "NOERROR",
		ExpectedAnswers: []string{"10.20.30.40"},
		TimeoutMS:       1000,
		Required:        true,
	}}
	if err := ValidateActivationProbes(valid); err != nil {
		t.Fatalf("valid activation probes rejected: %v", err)
	}

	tests := []struct {
		name   string
		probes []Probe
		want   string
	}{
		{name: "missing", want: "at least one"},
		{name: "optional only", probes: []Probe{{Name: "optional", Server: "127.0.0.1", Port: 53, Protocol: "udp", QueryName: "example.com.", QueryType: "A", ExpectedRCode: "REFUSED", TimeoutMS: 1000}}, want: "required"},
		{name: "hostname server", probes: []Probe{{Name: "host", Server: "resolver.internal", Port: 53, Protocol: "udp", QueryName: "example.com.", QueryType: "A", ExpectedRCode: "REFUSED", TimeoutMS: 1000, Required: true}}, want: "IP address"},
		{name: "unsupported protocol", probes: []Probe{{Name: "tls", Server: "127.0.0.1", Port: 853, Protocol: "tls", QueryName: "example.com.", QueryType: "A", ExpectedRCode: "REFUSED", TimeoutMS: 1000, Required: true}}, want: "protocol"},
		{name: "unknown type", probes: []Probe{{Name: "mx", Server: "127.0.0.1", Port: 53, Protocol: "udp", QueryName: "example.com.", QueryType: "MX", ExpectedRCode: "NOERROR", ExpectedAnswers: []string{"mail.example.com."}, TimeoutMS: 1000, Required: true}}, want: "queryType"},
		{name: "no expected answer", probes: []Probe{{Name: "weak", Server: "127.0.0.1", Port: 53, Protocol: "udp", QueryName: "example.com.", QueryType: "A", ExpectedRCode: "NOERROR", TimeoutMS: 1000, Required: true}}, want: "expectedAnswers"},
		{name: "answer on negative rcode", probes: []Probe{{Name: "negative", Server: "127.0.0.1", Port: 53, Protocol: "udp", QueryName: "example.com.", QueryType: "A", ExpectedRCode: "REFUSED", ExpectedAnswers: []string{"10.20.30.40"}, TimeoutMS: 1000, Required: true}}, want: "must be empty"},
		{name: "duplicate name", probes: append(valid, Probe{Name: "AUTHORITATIVE-A", Server: "127.0.0.2", Port: 53, Protocol: "tcp", QueryName: "api.corp.internal.", QueryType: "A", ExpectedRCode: "NOERROR", ExpectedAnswers: []string{"10.20.30.40"}, TimeoutMS: 1000, Required: true}), want: "unique"},
		{name: "uppercase query name", probes: []Probe{{Name: "uppercase-query", Server: "127.0.0.1", Port: 53, Protocol: "udp", QueryName: "API.corp.internal.", QueryType: "A", ExpectedRCode: "NOERROR", ExpectedAnswers: []string{"10.20.30.40"}, TimeoutMS: 1000, Required: true}}, want: "canonical"},
		{name: "uppercase cname answer", probes: []Probe{{Name: "uppercase-answer", Server: "127.0.0.1", Port: 53, Protocol: "udp", QueryName: "alias.corp.internal.", QueryType: "CNAME", ExpectedRCode: "NOERROR", ExpectedAnswers: []string{"API.corp.internal."}, TimeoutMS: 1000, Required: true}}, want: "canonical"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateActivationProbes(test.probes)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateActivationProbes error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestUDPProbeSuccess(t *testing.T) {
	addr, stop := startUDPServer(t, false)
	defer stop()
	host, port := splitAddr(t, addr)
	result := Run(context.Background(), Probe{
		Name:            "repo",
		Server:          host,
		Port:            port,
		Protocol:        "udp",
		QueryName:       "repo.corp.internal.",
		QueryType:       "A",
		ExpectedRCode:   "NOERROR",
		ExpectedAnswers: []string{"10.20.4.11"},
		Required:        true,
		TimeoutMS:       1000,
	})
	if result.Status != "passed" {
		t.Fatalf("expected passed UDP probe, got %#v", result)
	}
}

func TestTCPProbeSuccess(t *testing.T) {
	addr, stop := startTCPServer(t, false)
	defer stop()
	host, port := splitAddr(t, addr)
	result := Run(context.Background(), Probe{
		Name:            "repo-tcp",
		Server:          host,
		Port:            port,
		Protocol:        "tcp",
		QueryName:       "repo.corp.internal.",
		QueryType:       "A",
		ExpectedRCode:   "NOERROR",
		ExpectedAnswers: []string{"10.20.4.11"},
		Required:        true,
		TimeoutMS:       1000,
	})
	if result.Status != "passed" {
		t.Fatalf("expected passed TCP probe, got %#v", result)
	}
}

func TestProbeExpectedRefused(t *testing.T) {
	addr, stop := startUDPServer(t, true)
	defer stop()
	host, port := splitAddr(t, addr)
	result := Run(context.Background(), Probe{
		Name:          "external-refused",
		Server:        host,
		Port:          port,
		Protocol:      "udp",
		QueryName:     "example.com.",
		ExpectedRCode: "REFUSED",
		Required:      true,
		TimeoutMS:     1000,
	})
	if result.Status != "passed" || result.RCode != "REFUSED" {
		t.Fatalf("expected REFUSED pass, got %#v", result)
	}
}

func TestProbeWrongAnswerFails(t *testing.T) {
	addr, stop := startUDPServer(t, false)
	defer stop()
	host, port := splitAddr(t, addr)
	result := Run(context.Background(), Probe{
		Name:            "wrong",
		Server:          host,
		Port:            port,
		QueryName:       "repo.corp.internal.",
		ExpectedAnswers: []string{"10.20.4.99"},
		Required:        true,
		TimeoutMS:       1000,
	})
	if result.Status != "failed" {
		t.Fatalf("expected wrong-answer failure, got %#v", result)
	}
}

func TestProbeTimeoutFails(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer conn.Close()
	host, port := splitAddr(t, conn.LocalAddr().String())
	result := Run(context.Background(), Probe{
		Name:      "timeout",
		Server:    host,
		Port:      port,
		QueryName: "repo.corp.internal.",
		Required:  true,
		TimeoutMS: 20,
	})
	if result.Status != "failed" {
		t.Fatalf("expected timeout failure, got %#v", result)
	}
}

func startUDPServer(t *testing.T, refused bool) (string, func()) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = conn.WriteTo(responseFor(buf[:n], refused), addr)
	}()
	return conn.LocalAddr().String(), func() {
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
}

func startTCPServer(t *testing.T, refused bool) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		header := make([]byte, 2)
		if _, err := readFull(conn, header); err != nil {
			return
		}
		size := binary.BigEndian.Uint16(header)
		buf := make([]byte, size)
		if _, err := readFull(conn, buf); err != nil {
			return
		}
		body := responseFor(buf, refused)
		frame := make([]byte, len(body)+2)
		binary.BigEndian.PutUint16(frame[:2], uint16(len(body)))
		copy(frame[2:], body)
		_, _ = conn.Write(frame)
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
}

func responseFor(query []byte, refused bool) []byte {
	id := binary.BigEndian.Uint16(query[:2])
	question := query[12:]
	flags := uint16(0x8180)
	answerCount := uint16(1)
	if refused {
		flags = 0x8185
		answerCount = 0
	}
	out := make([]byte, 12, 12+len(question)+16)
	binary.BigEndian.PutUint16(out[:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], answerCount)
	out = append(out, question...)
	if !refused {
		out = append(out, 0xc0, 0x0c)
		out = append(out, 0x00, 0x01, 0x00, 0x01)
		out = append(out, 0x00, 0x00, 0x00, 0x3c)
		out = append(out, 0x00, 0x04, 10, 20, 4, 11)
	}
	return out
}

func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return host, port
}
