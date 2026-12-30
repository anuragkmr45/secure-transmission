package telemetry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	KindQueryVolume   = "query-volume"
	KindResponseCodes = "response-codes"
	KindCache         = "cache"
	KindDataQuality   = "data-quality"

	QualityGood        = "GOOD"
	QualityPartial     = "PARTIAL"
	QualityStale       = "STALE"
	QualityUnavailable = "UNAVAILABLE"
)

var (
	ErrDisabled     = errors.New("dns telemetry is disabled")
	ErrInvalid      = errors.New("invalid dns telemetry request")
	ErrRateLimited  = errors.New("dns telemetry request rate exceeded")
	ErrUnavailable  = errors.New("dns telemetry provider unavailable")
	ErrResponseSize = errors.New("dns telemetry provider response exceeds limit")
)

type Config struct {
	Enabled        bool
	BaseURL        string
	Timeout        time.Duration
	CAFile         string
	ClientCertFile string
	ClientKeyFile  string
	TLSServerName  string
	Retention      time.Duration
	CacheTTL       time.Duration
	MaxConcurrent  int
	MaxResponse    int64
	HTTPClient     *http.Client
}

type Request struct {
	From          time.Time
	To            time.Time
	Step          time.Duration
	EnvironmentID string
	SiteID        string
	NodeID        string
	Plane         string
}

type Point struct {
	Timestamp string   `json:"timestamp"`
	Value     *float64 `json:"value"`
}

type Series struct {
	Labels map[string]string `json:"labels"`
	Points []Point           `json:"points"`
}

type DataQuality struct {
	Status                    string  `json:"status"`
	ExpectedTargets           int     `json:"expectedTargets"`
	ReportingTargets          int     `json:"reportingTargets"`
	CoveragePercent           float64 `json:"coveragePercent"`
	CounterResets             int     `json:"counterResets"`
	ScrapeGaps                int     `json:"scrapeGaps"`
	AnalyticsEventsDropped    int     `json:"analyticsEventsDropped"`
	Partial                   bool    `json:"partial"`
	LastSuccessfulSampleAt    string  `json:"lastSuccessfulSampleAt,omitempty"`
	SynchronizationLagSeconds int64   `json:"synchronizationLagSeconds"`
}

type Response struct {
	Definition        string      `json:"definition"`
	DefinitionVersion string      `json:"definitionVersion"`
	Source            string      `json:"source"`
	From              string      `json:"from"`
	To                string      `json:"to"`
	StepSeconds       int64       `json:"stepSeconds"`
	Unit              string      `json:"unit"`
	EstimatedTotal    float64     `json:"estimatedTotal"`
	AverageQPS        float64     `json:"averageQps"`
	PeakQPS           float64     `json:"peakQps"`
	Series            []Series    `json:"series"`
	DataQuality       DataQuality `json:"dataQuality"`
}

type provider interface {
	Range(context.Context, string, time.Time, time.Time, time.Duration) ([]nativeSeries, error)
	Instant(context.Context, string, time.Time) (float64, error)
}

type Service struct {
	config Config
	client provider
	sem    chan struct{}
	mu     sync.Mutex
	cache  map[string]cacheEntry
	limits map[string]*tokenBucket
}

type cacheEntry struct {
	expires time.Time
	value   Response
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func New(config Config) (*Service, error) {
	if config.Timeout <= 0 {
		config.Timeout = 5 * time.Second
	}
	if config.Retention <= 0 {
		config.Retention = 30 * 24 * time.Hour
	}
	if config.CacheTTL <= 0 {
		config.CacheTTL = 15 * time.Second
	}
	if config.MaxConcurrent <= 0 {
		config.MaxConcurrent = 10
	}
	if config.MaxResponse <= 0 {
		config.MaxResponse = 1 << 20
	}
	s := &Service{config: config, sem: make(chan struct{}, config.MaxConcurrent), cache: map[string]cacheEntry{}, limits: map[string]*tokenBucket{}}
	if !config.Enabled {
		return s, nil
	}
	baseURL, err := url.Parse(strings.TrimRight(config.BaseURL, "/"))
	if err != nil || (baseURL.Scheme != "http" && baseURL.Scheme != "https") || baseURL.Host == "" || baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return nil, fmt.Errorf("invalid DNS telemetry Prometheus URL")
	}
	if baseURL.Scheme == "http" && !isLoopbackOrServiceName(baseURL.Hostname()) {
		return nil, fmt.Errorf("DNS telemetry Prometheus URL must use HTTPS outside a local service network")
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		transport, err := telemetryTransport(config)
		if err != nil {
			return nil, err
		}
		httpClient = &http.Client{Transport: transport, Timeout: config.Timeout}
	}
	s.client = &prometheusClient{baseURL: baseURL, client: httpClient, maxResponse: config.MaxResponse}
	return s, nil
}

func (s *Service) Query(ctx context.Context, principal, kind string, request Request) (Response, error) {
	if !s.config.Enabled || s.client == nil {
		return Response{}, ErrDisabled
	}
	request, err := normalizeRequest(request, s.config.Retention)
	if err != nil {
		return Response{}, err
	}
	if !s.allow(principal, time.Now()) {
		return Response{}, ErrRateLimited
	}
	key := cacheKey(principal, kind, request)
	if response, ok := s.cached(key, time.Now()); ok {
		return response, nil
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return Response{}, ctx.Err()
	}
	query, definition, unit, err := buildQuery(kind, request)
	if err != nil {
		return Response{}, err
	}
	native, err := s.client.Range(ctx, query, request.From, request.To, request.Step)
	if err != nil {
		return Response{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	pointCount := 0
	for _, item := range native {
		pointCount += len(item.Points)
	}
	if pointCount > 30000 {
		return Response{}, ErrResponseSize
	}
	response := normalizeResponse(definition, unit, request, native)
	if kind == KindQueryVolume && len(native) > 0 {
		totalMetric := queryVolumeMetric(request.Plane)
		totalQuery := "sum(increase(" + totalMetric + selector(request) + "[" + prometheusDuration(request.To.Sub(request.From)) + "]))"
		if total, totalErr := s.client.Instant(ctx, totalQuery, request.To); totalErr == nil && total >= 0 {
			response.EstimatedTotal = total
		}
		resetQuery := "sum(resets(" + totalMetric + selector(request) + "[" + prometheusDuration(request.To.Sub(request.From)) + "]))"
		if resets, resetErr := s.client.Instant(ctx, resetQuery, request.To); resetErr == nil && resets > 0 {
			response.DataQuality.CounterResets = int(math.Round(resets))
			if response.DataQuality.Status == QualityGood {
				response.DataQuality.Status = QualityPartial
				response.DataQuality.Partial = true
			}
		}
	}
	s.applyTargetCoverage(ctx, kind, request, &response)
	s.storeCache(key, response, time.Now().Add(s.config.CacheTTL))
	return response, nil
}

func queryVolumeMetric(plane string) string {
	if plane == "authoritative" {
		return "hexdns_dns_authoritative_queries_total"
	}
	return "hexdns_dns_query_messages_received_total"
}

func normalizeRequest(request Request, retention time.Duration) (Request, error) {
	request.From = request.From.UTC()
	request.To = request.To.UTC()
	if request.From.IsZero() || request.To.IsZero() || !request.From.Before(request.To) || request.To.Sub(request.From) > retention || request.To.After(time.Now().UTC().Add(time.Minute)) {
		return Request{}, ErrInvalid
	}
	for _, value := range []string{request.EnvironmentID, request.SiteID, request.NodeID} {
		if !validLabelValue(value) {
			return Request{}, ErrInvalid
		}
	}
	if request.Plane == "" {
		request.Plane = "recursive"
	}
	if request.Plane != "recursive" && request.Plane != "authoritative" {
		return Request{}, ErrInvalid
	}
	steps := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 6 * time.Hour, 24 * time.Hour}
	if request.Step > 0 {
		valid := false
		for _, step := range steps {
			if request.Step == step {
				valid = true
				break
			}
		}
		if !valid || int(request.To.Sub(request.From)/request.Step)+1 > 1441 {
			return Request{}, ErrInvalid
		}
	} else {
		for _, step := range steps {
			if int(request.To.Sub(request.From)/step)+1 <= 1441 {
				request.Step = step
				break
			}
		}
	}
	if request.Step == 0 {
		return Request{}, ErrInvalid
	}
	return request, nil
}

func buildQuery(kind string, request Request) (string, string, string, error) {
	labels := selector(request)
	switch kind {
	case KindQueryVolume:
		definition := "DNS query messages accepted by client-facing recursive dnsdist listeners"
		metric := "hexdns_dns_query_messages_received_total"
		if request.Plane == "authoritative" {
			definition = "DNS questions received by authoritative PowerDNS listeners"
			metric = "hexdns_dns_authoritative_queries_total"
		}
		if request.NodeID == "" {
			return "site_plane:hexdns_dns_queries:rate1m" + labels, definition, "queries_per_second", nil
		}
		return "sum by (environment_id,site_id,node_id,plane) (rate(" + metric + labels + "[1m]))", definition, "queries_per_second", nil
	case KindResponseCodes:
		if request.NodeID != "" {
			return "sum by (environment_id,site_id,node_id,plane,rcode) (rate(hexdns_dns_responses_total" + labels + "[5m]))", "DNS responses sent by dnsdist, grouped by response code", "responses_per_second", nil
		}
		return "site_plane_rcode:hexdns_dns_responses:rate5m" + labels, "DNS responses sent by dnsdist, grouped by response code", "responses_per_second", nil
	case KindCache:
		if request.NodeID != "" {
			return "sum by (environment_id,site_id,node_id,plane) (rate(hexdns_dns_cache_hits_total" + labels + "[5m])) / clamp_min(sum by (environment_id,site_id,node_id,plane) (rate(hexdns_dns_resolver_queries_total" + labels + "[5m])), 1)", "Resolver cache hits divided by resolver queries", "ratio", nil
		}
		return "site_plane:hexdns_dns_cache_hit:ratio_rate5m" + labels, "Resolver cache hits divided by resolver queries", "ratio", nil
	case KindDataQuality:
		return "site_plane:hexdns_dns_queries:rate1m" + labels, "DNS telemetry reporting coverage and freshness", "queries_per_second", nil
	default:
		return "", "", "", ErrInvalid
	}
}

func (s *Service) applyTargetCoverage(ctx context.Context, kind string, request Request, response *Response) {
	if len(response.Series) == 0 {
		return
	}
	job := targetJob(kind, request.Plane)
	if job == "" {
		return
	}
	labels := targetSelector(request, job)
	expected, expectedErr := s.client.Instant(ctx, "count(up"+labels+")", request.To)
	reporting, reportingErr := s.client.Instant(ctx, "sum(up"+labels+")", request.To)
	if expectedErr != nil || reportingErr != nil || expected <= 0 {
		return
	}
	response.DataQuality.ExpectedTargets = int(math.Round(expected))
	response.DataQuality.ReportingTargets = int(math.Round(reporting))
	response.DataQuality.CoveragePercent = math.Min(100, reporting/expected*100)
	if response.DataQuality.ReportingTargets == 0 {
		response.DataQuality.Status = QualityUnavailable
		response.DataQuality.Partial = true
		return
	}
	if response.DataQuality.CoveragePercent < 99.5 && response.DataQuality.Status == QualityGood {
		response.DataQuality.Status = QualityPartial
		response.DataQuality.Partial = true
	}
}

func targetJob(kind, plane string) string {
	switch {
	case kind == KindQueryVolume && plane == "recursive", kind == KindResponseCodes && plane == "recursive", kind == KindDataQuality && plane == "recursive":
		return "hexdns-dnsdist"
	case kind == KindQueryVolume && plane == "authoritative", kind == KindDataQuality && plane == "authoritative":
		return "hexdns-powerdns"
	case kind == KindCache && plane == "recursive":
		return "hexdns-unbound"
	default:
		return ""
	}
}

func targetSelector(request Request, job string) string {
	labels := map[string]string{"job": job}
	if request.EnvironmentID != "" {
		labels["environment_id"] = request.EnvironmentID
	}
	if request.SiteID != "" {
		labels["site_id"] = request.SiteID
	}
	if request.NodeID != "" {
		labels["node_id"] = request.NodeID
	}
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+`="`+labels[key]+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func selector(request Request) string {
	labels := map[string]string{"plane": request.Plane}
	if request.EnvironmentID != "" {
		labels["environment_id"] = request.EnvironmentID
	}
	if request.SiteID != "" {
		labels["site_id"] = request.SiteID
	}
	if request.NodeID != "" {
		labels["node_id"] = request.NodeID
	}
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+`="`+strings.ReplaceAll(labels[key], `"`, `\"`)+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func normalizeResponse(definition, unit string, request Request, native []nativeSeries) Response {
	response := Response{Definition: definition, DefinitionVersion: "1", Source: "prometheus", From: request.From.Format(time.RFC3339), To: request.To.Format(time.RFC3339), StepSeconds: int64(request.Step.Seconds()), Unit: unit, Series: []Series{}}
	var sum, peak float64
	var count int
	var last time.Time
	for _, item := range native {
		series := Series{Labels: safeLabels(item.Labels), Points: make([]Point, 0, len(item.Points))}
		for _, point := range item.Points {
			series.Points = append(series.Points, Point{Timestamp: point.Timestamp.UTC().Format(time.RFC3339), Value: point.Value})
			if point.Value != nil {
				sum += *point.Value
				count++
				if *point.Value > peak {
					peak = *point.Value
				}
				if point.Timestamp.After(last) {
					last = point.Timestamp
				}
			}
		}
		response.Series = append(response.Series, series)
	}
	if count > 0 {
		response.AverageQPS = sum / float64(count)
		response.PeakQPS = peak
		if unit == "queries_per_second" {
			response.EstimatedTotal = sum * request.Step.Seconds()
		}
	}
	response.DataQuality = quality(len(native), last, request.Step, request.To)
	return response
}

func quality(reporting int, last time.Time, step time.Duration, to time.Time) DataQuality {
	q := DataQuality{ExpectedTargets: reporting, ReportingTargets: reporting, CoveragePercent: 100, Status: QualityGood}
	if reporting == 0 || last.IsZero() {
		q.Status = QualityUnavailable
		q.CoveragePercent = 0
		q.Partial = true
		return q
	}
	q.LastSuccessfulSampleAt = last.UTC().Format(time.RFC3339)
	lag := to.Sub(last)
	if lag < 0 {
		lag = 0
	}
	q.SynchronizationLagSeconds = int64(lag.Seconds())
	if lag > 5*time.Minute {
		q.Status = QualityUnavailable
		q.Partial = true
	} else if lag > maxDuration(45*time.Second, 2*step) {
		q.Status = QualityStale
		q.Partial = true
	}
	return q
}

func safeLabels(labels map[string]string) map[string]string {
	allowed := map[string]bool{"environment_id": true, "site_id": true, "cluster_id": true, "node_id": true, "plane": true, "listener": true, "transport": true, "address_family": true, "rcode": true, "normalized_qtype": true}
	out := map[string]string{}
	for key, value := range labels {
		if allowed[key] {
			out[key] = value
		}
	}
	return out
}

func validLabelValue(value string) bool {
	if len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
			return false
		}
	}
	return true
}

func (s *Service) allow(principal string, now time.Time) bool {
	if principal == "" {
		principal = "anonymous"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.limits[principal]
	if b == nil {
		b = &tokenBucket{tokens: 10, last: now}
		s.limits[principal] = b
	}
	b.tokens = math.Min(10, b.tokens+now.Sub(b.last).Minutes()*30)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Service) cached(key string, now time.Time) (Response, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.cache[key]
	if !ok || !now.Before(entry.expires) {
		delete(s.cache, key)
		return Response{}, false
	}
	return entry.value, true
}

func (s *Service) storeCache(key string, response Response, expires time.Time) {
	s.mu.Lock()
	s.cache[key] = cacheEntry{expires: expires, value: response}
	s.mu.Unlock()
}
func cacheKey(principal, kind string, r Request) string {
	return strings.Join([]string{principal, kind, r.From.Format(time.RFC3339Nano), r.To.Format(time.RFC3339Nano), r.Step.String(), r.EnvironmentID, r.SiteID, r.NodeID, r.Plane}, "|")
}
func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
func prometheusDuration(value time.Duration) string {
	return strconv.FormatInt(int64(value.Seconds()), 10) + "s"
}
func isLoopbackOrServiceName(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || (!strings.Contains(host, ".") && !strings.Contains(host, ":"))
}

func telemetryTransport(config Config) (*http.Transport, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: config.TLSServerName}
	if config.CAFile != "" {
		pem, err := os.ReadFile(config.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read DNS telemetry CA: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("parse DNS telemetry CA")
		}
		tlsConfig.RootCAs = pool
	}
	if (config.ClientCertFile == "") != (config.ClientKeyFile == "") {
		return nil, fmt.Errorf("DNS telemetry client certificate and key must be configured together")
	}
	if config.ClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(config.ClientCertFile, config.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load DNS telemetry client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	return &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsConfig, MaxIdleConns: 20, MaxIdleConnsPerHost: 10, IdleConnTimeout: 30 * time.Second}, nil
}

type nativePoint struct {
	Timestamp time.Time
	Value     *float64
}
type nativeSeries struct {
	Labels map[string]string
	Points []nativePoint
}
type prometheusClient struct {
	baseURL     *url.URL
	client      *http.Client
	maxResponse int64
}

func (p *prometheusClient) Range(ctx context.Context, query string, from, to time.Time, step time.Duration) ([]nativeSeries, error) {
	values := url.Values{"query": {query}, "start": {strconv.FormatInt(from.Unix(), 10)}, "end": {strconv.FormatInt(to.Unix(), 10)}, "step": {strconv.FormatInt(int64(step.Seconds()), 10)}}
	return p.request(ctx, "/api/v1/query_range", values)
}

func (p *prometheusClient) Instant(ctx context.Context, query string, at time.Time) (float64, error) {
	values := url.Values{"query": {query}, "time": {strconv.FormatInt(at.Unix(), 10)}}
	series, err := p.request(ctx, "/api/v1/query", values)
	if err != nil || len(series) == 0 || len(series[0].Points) == 0 {
		if err == nil {
			err = errors.New("empty Prometheus result")
		}
		return 0, err
	}
	value := series[0].Points[len(series[0].Points)-1].Value
	if value == nil {
		return 0, errors.New("empty Prometheus result")
	}
	return *value, nil
}

func (p *prometheusClient) request(ctx context.Context, path string, values url.Values) ([]nativeSeries, error) {
	endpoint := *p.baseURL
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + path
	endpoint.RawQuery = values.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("Prometheus returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.maxResponse+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > p.maxResponse {
		return nil, ErrResponseSize
	}
	var envelope struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string   `json:"metric"`
				Values [][]json.RawMessage `json:"values"`
				Value  []json.RawMessage   `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.Status != "success" {
		return nil, errors.New("invalid Prometheus response")
	}
	out := make([]nativeSeries, 0, len(envelope.Data.Result))
	for _, result := range envelope.Data.Result {
		values := result.Values
		if len(values) == 0 && len(result.Value) == 2 {
			values = [][]json.RawMessage{result.Value}
		}
		item := nativeSeries{Labels: result.Metric, Points: make([]nativePoint, 0, len(values))}
		for _, pair := range values {
			if len(pair) != 2 {
				continue
			}
			var timestamp float64
			var encoded string
			if json.Unmarshal(pair[0], &timestamp) != nil || json.Unmarshal(pair[1], &encoded) != nil {
				continue
			}
			value, parseErr := strconv.ParseFloat(encoded, 64)
			if parseErr != nil {
				continue
			}
			point := nativePoint{Timestamp: time.Unix(0, int64(timestamp*float64(time.Second))).UTC()}
			if !math.IsNaN(value) && !math.IsInf(value, 0) {
				point.Value = &value
			}
			item.Points = append(item.Points, point)
		}
		out = append(out, item)
	}
	return out, nil
}
