// Command observer checks three preconfigured loopback TLS readiness proxies.
// This is a diagnostic, never admission evidence or an authorization source.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"time"
)

type target struct{ product, path string }

var targets = [...]target{
	{"vpn", "/api/v1/health/ready"}, {"hexshield", "/readyz"}, {"hexdns", "/readyz"},
}

type reading struct {
	Product string `json:"product"`
	Result  string `json:"result"`
	Millis  int64  `json:"durationMs"`
}

func parsePorts(args []string) ([3]uint16, error) {
	var ports [3]uint16
	if len(args) != len(ports) {
		return ports, fmt.Errorf("expected three distinct ports")
	}
	seen := map[uint16]bool{}
	for i, s := range args {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil || n == 0 || seen[uint16(n)] || strconv.FormatUint(n, 10) != s {
			return ports, fmt.Errorf("invalid port")
		}
		ports[i] = uint16(n)
		seen[ports[i]] = true
	}
	return ports, nil
}

func ready(product string, r *http.Response) bool {
	if r.StatusCode != http.StatusOK {
		return false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	const limit = 4096
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(body) > limit {
		return false
	}
	var response struct {
		Status string
		OK     bool
		Data   struct{ Status string }
		Checks struct{ Database, Schema string }
		Errors []json.RawMessage
	}
	if json.Unmarshal(body, &response) != nil || len(response.Errors) != 0 {
		return false
	}
	switch product {
	case "vpn":
		return response.Status == "ready" && response.Checks.Database == "ok" && response.Checks.Schema == "ok"
	case "hexshield":
		return response.OK
	case "hexdns":
		return response.Data.Status == "ready"
	}
	return false
}

func probe(ctx context.Context, client *http.Client, t target, port uint16) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d%s", port, t.path), nil)
	if err != nil {
		return "unavailable"
	}
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return "unavailable"
	}
	defer resp.Body.Close()
	if ready(t.product, resp) {
		return "ready"
	}
	return "not_ready"
}

func observe(ctx context.Context, ports [3]uint16, transport http.RoundTripper, timeout time.Duration) [3]reading {
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var results [3]reading
	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for i := range jobs {
				start := time.Now()
				deadline, cancel := context.WithTimeout(ctx, timeout)
				result := "cancelled"
				if deadline.Err() == nil {
					result = probe(deadline, client, targets[i], ports[i])
				}
				if deadline.Err() == context.DeadlineExceeded {
					result = "timeout"
				} else if deadline.Err() != nil {
					result = "cancelled"
				}
				cancel()
				results[i] = reading{targets[i].product, result, time.Since(start).Milliseconds()}
			}
		})
	}
	wg.Wait()
	return results
}

func run(args []string) int {
	ports, err := parsePorts(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "usage: observer VPN_PORT HEXSHIELD_PORT HEXDNS_PORT (distinct loopback TLS ports)")
		return 2
	}
	stop, unsubscribe := signal.NotifyContext(context.Background(), os.Interrupt)
	defer unsubscribe()
	ctx, cancel := context.WithTimeout(stop, 5*time.Second)
	defer cancel()
	transport := &http.Transport{
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS13},
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
	}
	defer transport.CloseIdleConnections()
	results := observe(ctx, ports, transport, 2*time.Second)
	if json.NewEncoder(os.Stdout).Encode(results) != nil {
		return 1
	}
	for _, r := range results {
		if r.Result != "ready" {
			return 1
		}
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:])) }
