package dnsprobe

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestRunVerifiesExpectedARecord(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer conn.Close()

	go func() {
		buf := make([]byte, 1500)
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		response := buildAResponse(buf[:n], net.IPv4(192, 168, 0, 6))
		_, _ = conn.WriteTo(response, addr)
	}()

	host, portText, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	result := Run(context.Background(), Probe{
		Server:          host,
		Port:            port,
		Protocol:        "udp",
		QueryName:       "hexdns.corp.internal",
		QueryType:       "A",
		ExpectedAnswers: []string{"192.168.0.6"},
		TimeoutMS:       1000,
	})

	if result.Status != "passed" {
		t.Fatalf("expected passed, got %#v", result)
	}
	if len(result.Answers) != 1 || result.Answers[0] != "192.168.0.6" {
		t.Fatalf("unexpected answers: %#v", result.Answers)
	}
	if result.ObservedTTL != 60 {
		t.Fatalf("observed ttl = %d, want 60", result.ObservedTTL)
	}
}

func TestRunFailsWhenExpectedAnswerMissing(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer conn.Close()

	go func() {
		buf := make([]byte, 1500)
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		response := buildAResponse(buf[:n], net.IPv4(10, 20, 4, 11))
		_, _ = conn.WriteTo(response, addr)
	}()

	host, portText, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result := Run(ctx, Probe{
		Server:          host,
		Port:            port,
		QueryName:       "hexdns.corp.internal",
		QueryType:       "A",
		ExpectedAnswers: []string{"192.168.0.6"},
		TimeoutMS:       1000,
	})

	if result.Status != "failed" {
		t.Fatalf("expected failed, got %#v", result)
	}
	if result.Message == "" {
		t.Fatalf("expected failure message")
	}
}

func TestRunRetriesTruncatedUDPOverTCP(t *testing.T) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()

	host, portText, err := net.SplitHostPort(udpConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("split udp addr: %v", err)
	}
	tcpListener, err := net.Listen("tcp", net.JoinHostPort(host, portText))
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpListener.Close()
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	go func() {
		buf := make([]byte, 1500)
		n, addr, err := udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		response := buildTruncatedResponse(buf[:n])
		_, _ = udpConn.WriteTo(response, addr)
	}()
	go func() {
		conn, err := tcpListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		header := make([]byte, 2)
		if _, err := conn.Read(header); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(header))
		request := make([]byte, size)
		if _, err := conn.Read(request); err != nil {
			return
		}
		response := buildAResponse(request, net.IPv4(192, 168, 0, 6))
		frame := make([]byte, len(response)+2)
		binary.BigEndian.PutUint16(frame[:2], uint16(len(response)))
		copy(frame[2:], response)
		_, _ = conn.Write(frame)
	}()

	result := Run(context.Background(), Probe{
		Server:          host,
		Port:            port,
		Protocol:        "udp",
		QueryName:       "hexdns.corp.internal",
		QueryType:       "A",
		ExpectedAnswers: []string{"192.168.0.6"},
		TimeoutMS:       1000,
	})

	if result.Status != "passed" {
		t.Fatalf("expected truncated UDP retry to pass over TCP, got %#v", result)
	}
	if len(result.Answers) != 1 || result.Answers[0] != "192.168.0.6" {
		t.Fatalf("unexpected answers after TCP retry: %#v", result.Answers)
	}
}

func TestRunRejectsUnsupportedProtocol(t *testing.T) {
	result := Run(context.Background(), Probe{
		Server:    "127.0.0.1",
		Port:      53,
		Protocol:  "tls",
		QueryName: "hexdns.corp.internal.",
		QueryType: "A",
		TimeoutMS: 1000,
	})

	if result.Status != "failed" {
		t.Fatalf("unsupported protocol status = %s, want failed", result.Status)
	}
	if result.Protocol != "tls" {
		t.Fatalf("unsupported protocol result = %q, want original protocol", result.Protocol)
	}
	if result.Message != "protocol must be udp or tcp" {
		t.Fatalf("unsupported protocol message = %q", result.Message)
	}
	if result.Answers != nil || result.RCode != "" {
		t.Fatalf("unsupported protocol performed DNS query: %#v", result)
	}
}

func buildTruncatedResponse(request []byte) []byte {
	response := make([]byte, 0, len(request))
	response = append(response, request[:2]...)
	response = append(response, 0x83, 0x80)
	response = append(response, 0x00, 0x01)
	response = append(response, 0x00, 0x00)
	response = append(response, 0x00, 0x00)
	response = append(response, 0x00, 0x00)
	questionEnd := 12
	for questionEnd < len(request) && request[questionEnd] != 0 {
		questionEnd += int(request[questionEnd]) + 1
	}
	questionEnd += 5
	response = append(response, request[12:questionEnd]...)
	return response
}

func buildAResponse(request []byte, ip net.IP) []byte {
	response := make([]byte, 0, len(request)+16)
	response = append(response, request[:2]...)
	response = append(response, 0x81, 0x80)
	response = append(response, 0x00, 0x01)
	response = append(response, 0x00, 0x01)
	response = append(response, 0x00, 0x00)
	response = append(response, 0x00, 0x00)
	questionEnd := 12
	for questionEnd < len(request) && request[questionEnd] != 0 {
		questionEnd += int(request[questionEnd]) + 1
	}
	questionEnd += 5
	response = append(response, request[12:questionEnd]...)
	response = append(response, 0xc0, 0x0c)
	response = append(response, 0x00, 0x01)
	response = append(response, 0x00, 0x01)
	ttl := make([]byte, 4)
	binary.BigEndian.PutUint32(ttl, 60)
	response = append(response, ttl...)
	response = append(response, 0x00, 0x04)
	response = append(response, ip.To4()...)
	return response
}
