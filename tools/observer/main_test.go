package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func reply(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func TestBoundedReadiness(t *testing.T) {
	ports, err := parsePorts([]string{"9001", "9002", "9003"})
	if err != nil {
		t.Fatal(err)
	}
	var active, peak, calls atomic.Int32
	release := make(chan struct{})
	transport := roundTrip(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		n := active.Add(1)
		defer active.Add(-1)
		if n == 2 && peak.CompareAndSwap(0, 2) {
			close(release)
		}
		if n > 2 || req.Method != "GET" || req.URL.Scheme != "https" || req.URL.Hostname() != "127.0.0.1" || req.Header.Get("Authorization") != "" {
			t.Error("unsafe request")
		}
		select {
		case <-release:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
		switch req.URL.Host + req.URL.Path {
		case "127.0.0.1:9001/api/v1/health/ready":
			return reply(`{"status":"ready","checks":{"database":"ok","schema":"ok"}}`), nil
		case "127.0.0.1:9002/readyz":
			return reply(`{"ok":true}`), nil
		case "127.0.0.1:9003/readyz":
			return reply(`{"data":{"status":"ready"},"meta":"REDACT_ME"}`), nil
		default:
			t.Error("wrong target")
			return nil, context.Canceled
		}
	})
	results := observe(t.Context(), ports, transport, time.Second)
	if peak.Load() != 2 || calls.Load() != 3 {
		t.Fatal("unexpected concurrency")
	}
	for i, r := range results {
		if r.Result != "ready" || r.Product != targets[i].product {
			t.Fatal(r)
		}
	}
	raw, _ := json.Marshal(results)
	if strings.Contains(string(raw), "REDACT_ME") || strings.Contains(string(raw), "127.0.") {
		t.Fatal("leaked metadata")
	}
}

func TestStopAndTimeout(t *testing.T) {
	var calls atomic.Int32
	transport := roundTrip(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	ports := [3]uint16{1, 2, 3}
	for _, r := range observe(t.Context(), ports, transport, 20*time.Millisecond) {
		if r.Result != "timeout" {
			t.Fatal(r)
		}
	}
	before := calls.Load()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, r := range observe(ctx, ports, transport, time.Second) {
		if r.Result != "cancelled" {
			t.Fatal(r)
		}
	}
	if calls.Load() != before {
		t.Fatal("queued after cancellation")
	}
}

func TestInvalidAndRedirect(t *testing.T) {
	if ready("hexdns", reply(`{"data":{"status":"ready"},"errors":[{}]}`)) {
		t.Fatal("contradictory envelope accepted")
	}
	for _, args := range [][]string{{"1", "2"}, {"1", "2", "2"}, {"70000", "2", "3"}, {"127.0.0.1:1", "2", "3"}, {"0", "2", "3"}} {
		if _, err := parsePorts(args); err == nil {
			t.Fatal("accepted invalid target")
		}
	}
	var calls atomic.Int32
	transport := roundTrip(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		r := reply(`{"ok":true}`)
		r.StatusCode = 302
		r.Header.Set("Location", "https://example.invalid")
		return r, nil
	})
	for _, r := range observe(t.Context(), [3]uint16{1, 2, 3}, transport, time.Second) {
		if r.Result != "not_ready" {
			t.Fatal(r)
		}
	}
	if calls.Load() != 3 {
		t.Fatal("followed redirect")
	}
	for _, body := range []string{`{"ok":true}{}`, `{"ok":true}` + strings.Repeat(" ", 4096), `{"ok":false}`} {
		if ready("hexshield", reply(body)) {
			t.Fatal("malformed readiness accepted")
		}
	}
}
