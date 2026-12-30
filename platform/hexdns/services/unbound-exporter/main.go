package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type collector struct {
	command string
	config  string
	socket  string
	timeout time.Duration
	mu      sync.Mutex
}

func main() {
	address := getenv("HEXDNS_UNBOUND_EXPORTER_ADDR", ":9167")
	c := &collector{
		command: getenv("HEXDNS_UNBOUND_CONTROL_COMMAND", "unbound-control"),
		config:  getenv("HEXDNS_UNBOUND_CONFIG", "/opt/unbound/etc/unbound/unbound.conf"),
		socket:  getenv("HEXDNS_UNBOUND_CONTROL_SOCKET", "/run/unbound/control.sock"),
		timeout: 2 * time.Second,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /metrics", c.metrics)
	server := &http.Server{Addr: address, Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("HexDNS Unbound exporter listening on %s", address)
	log.Fatal(server.ListenAndServe())
}

func (c *collector) metrics(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), c.timeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, c.command, "-c", c.config, "-s", c.socket, "stats_noreset").Output()
	if err != nil {
		http.Error(w, "Unbound statistics unavailable", http.StatusServiceUnavailable)
		return
	}
	metrics := parseStats(string(output))
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	writeMetric(w, "hexdns_unbound_queries_total", "counter", metrics["total.num.queries"], nil)
	writeMetric(w, "hexdns_unbound_cache_hits_total", "counter", metrics["total.num.cachehits"], nil)
	writeMetric(w, "hexdns_unbound_cache_misses_total", "counter", metrics["total.num.cachemiss"], nil)
	writeMetric(w, "hexdns_unbound_requestlist_overwritten_total", "counter", metrics["total.requestlist.overwritten"], nil)
	for _, item := range normalizedStats(metrics, "num.answer.rcode.", allowedRCodes) {
		writeMetric(w, "hexdns_unbound_responses_total", "counter", item.value, map[string]string{"rcode": item.label})
	}
	for _, item := range normalizedStats(metrics, "num.query.type.", allowedQTypes) {
		writeMetric(w, "hexdns_unbound_query_type_total", "counter", item.value, map[string]string{"normalized_qtype": item.label})
	}
}

var allowedRCodes = map[string]string{"NOERROR": "NOERROR", "NXDOMAIN": "NXDOMAIN", "SERVFAIL": "SERVFAIL", "REFUSED": "REFUSED", "FORMERR": "FORMERR", "NOTIMPL": "NOTIMP"}
var allowedQTypes = map[string]string{"A": "A", "AAAA": "AAAA", "CNAME": "CNAME", "MX": "MX", "NS": "NS", "PTR": "PTR", "SOA": "SOA", "SRV": "SRV", "TXT": "TXT", "HTTPS": "HTTPS", "SVCB": "SVCB", "DNSKEY": "DNSKEY", "DS": "DS", "RRSIG": "RRSIG", "ANY": "ANY"}

type labeledValue struct{ label, value string }

func normalizedStats(metrics map[string]string, prefix string, allowed map[string]string) []labeledValue {
	items := []labeledValue{}
	for key, value := range metrics {
		if label, ok := allowed[strings.TrimPrefix(key, prefix)]; strings.HasPrefix(key, prefix) && ok {
			items = append(items, labeledValue{label: label, value: value})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].label < items[j].label })
	return items
}

func parseStats(raw string) map[string]string {
	out := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok || !validNumber(strings.TrimSpace(value)) {
			continue
		}
		out[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return out
}

func validNumber(value string) bool { _, err := strconv.ParseFloat(value, 64); return err == nil }

func writeMetric(w http.ResponseWriter, name, kind, value string, labels map[string]string) {
	if value == "" {
		value = "0"
	}
	fmt.Fprintf(w, "# TYPE %s %s\n%s", name, kind, name)
	if len(labels) > 0 {
		keys := make([]string, 0, len(labels))
		for key := range labels {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, fmt.Sprintf(`%s="%s"`, key, labels[key]))
		}
		fmt.Fprintf(w, "{%s}", strings.Join(parts, ","))
	}
	fmt.Fprintf(w, " %s\n", value)
}

func getenv(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
