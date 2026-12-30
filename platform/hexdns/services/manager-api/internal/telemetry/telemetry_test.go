package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueryVolumeUsesFixedQueriesAndRedactsProviderLabels(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		query := r.URL.Query().Get("query")
		if strings.Contains(query, "qname") || strings.Contains(query, "client_ip") {
			t.Fatalf("sensitive label reached provider query: %s", query)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/query" {
			value := "1"
			if strings.Contains(query, "increase(") {
				value = "1200"
			} else if strings.Contains(query, "resets(") {
				value = "0"
			}
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,%q]}]}}`, now.Unix(), value)
			return
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"environment_id":"lab","site_id":"dc1","plane":"recursive","qname":"secret.example.","client_ip":"192.0.2.8"},"values":[[%d,"10"],[%d,"20"]]}]}}`, now.Add(-time.Minute).Unix(), now.Unix())
	}))
	defer server.Close()

	service, err := New(Config{Enabled: true, BaseURL: server.URL, Retention: 30 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	response, err := service.Query(context.Background(), "operator-1", KindQueryVolume, Request{From: now.Add(-time.Hour), To: now, SiteID: "dc1", Plane: "recursive"})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if response.EstimatedTotal != 1200 || response.AverageQPS != 15 || response.PeakQPS != 20 {
		t.Fatalf("unexpected summary: %#v", response)
	}
	if response.DataQuality.Status != QualityGood {
		t.Fatalf("quality = %#v", response.DataQuality)
	}
	if len(response.Series) != 1 || response.Series[0].Labels["site_id"] != "dc1" {
		t.Fatalf("unexpected series: %#v", response.Series)
	}
	if _, ok := response.Series[0].Labels["qname"]; ok {
		t.Fatal("qname label was returned")
	}
	if _, ok := response.Series[0].Labels["client_ip"]; ok {
		t.Fatal("client IP label was returned")
	}
	if requests.Load() != 5 {
		t.Fatalf("provider requests = %d, want range, total, resets and coverage", requests.Load())
	}
}

func TestQueryMarksPartialTargetCoverageAndPreservesMissingPoints(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query().Get("query")
		if r.URL.Path == "/api/v1/query" {
			value := "2"
			if strings.Contains(query, "count(up") {
				value = "3"
			}
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,%q]}]}}`, now.Unix(), value)
			return
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"plane":"recursive"},"values":[[%d,"NaN"],[%d,"2"]]}]}}`, now.Add(-time.Minute).Unix(), now.Unix())
	}))
	defer server.Close()
	service, err := New(Config{Enabled: true, BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	response, err := service.Query(context.Background(), "operator-1", KindCache, Request{From: now.Add(-time.Hour), To: now, Plane: "recursive"})
	if err != nil {
		t.Fatal(err)
	}
	if response.DataQuality.Status != QualityPartial || response.DataQuality.ExpectedTargets != 3 || response.DataQuality.ReportingTargets != 2 {
		t.Fatalf("quality = %#v", response.DataQuality)
	}
	if len(response.Series[0].Points) != 2 || response.Series[0].Points[0].Value != nil {
		t.Fatalf("missing point was not preserved: %#v", response.Series)
	}
}

func TestQueryMarksAllTargetsDownUnavailable(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/query" {
			value := "0"
			if strings.Contains(r.URL.Query().Get("query"), "count(up") {
				value = "3"
			}
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,%q]}]}}`, now.Unix(), value)
			return
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"plane":"recursive"},"values":[[%d,"1"]]}]}}`, now.Unix())
	}))
	defer server.Close()
	service, err := New(Config{Enabled: true, BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	response, err := service.Query(context.Background(), "operator-1", KindCache, Request{From: now.Add(-time.Hour), To: now, Plane: "recursive"})
	if err != nil {
		t.Fatal(err)
	}
	if response.DataQuality.Status != QualityUnavailable || response.DataQuality.ReportingTargets != 0 {
		t.Fatalf("quality = %#v", response.DataQuality)
	}
}

func TestQueryRejectsUnboundedFiltersAndRangesBeforeProvider(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("provider must not be called") }))
	defer server.Close()
	service, err := New(Config{Enabled: true, BaseURL: server.URL, Retention: 24 * time.Hour})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	now := time.Now().UTC()
	for _, request := range []Request{
		{From: now.Add(-time.Hour), To: now, SiteID: `dc1"} or vector(1)`, Plane: "recursive"},
		{From: now.Add(-48 * time.Hour), To: now, Plane: "recursive"},
		{From: now.Add(-time.Hour), To: now, Step: 17 * time.Second, Plane: "recursive"},
		{From: now.Add(-time.Hour), To: now, Plane: "combined"},
	} {
		if _, err := service.Query(context.Background(), "operator-1", KindQueryVolume, request); err == nil || !strings.Contains(err.Error(), ErrInvalid.Error()) {
			t.Fatalf("request %#v error = %v, want invalid", request, err)
		}
	}
}

func TestQueryCacheIsPrincipalScopedAndRateLimitIsBounded(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"plane":"recursive"},"values":[[%d,"1"]]}]}}`, now.Unix())
	}))
	defer server.Close()
	service, err := New(Config{Enabled: true, BaseURL: server.URL, CacheTTL: time.Minute})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	request := Request{From: now.Add(-time.Hour), To: now, Plane: "recursive"}
	if _, err := service.Query(context.Background(), "operator-1", KindCache, request); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Query(context.Background(), "operator-1", KindCache, request); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Query(context.Background(), "operator-2", KindCache, request); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 6 {
		t.Fatalf("provider requests = %d, want range and coverage once per principal", requests.Load())
	}
	rateLimited := false
	for index := 0; index < 20; index++ {
		if _, err := service.Query(context.Background(), "operator-1", KindCache, request); strings.Contains(fmt.Sprint(err), ErrRateLimited.Error()) {
			rateLimited = true
			break
		}
	}
	if !rateLimited {
		t.Fatal("principal request burst was not rate limited")
	}
}

func TestNewRejectsUnsafeProviderURL(t *testing.T) {
	for _, raw := range []string{"http://prometheus.example.com:9090", "https://user:pass@prometheus.example.com", "://bad"} {
		if _, err := New(Config{Enabled: true, BaseURL: raw}); err == nil {
			t.Fatalf("URL %q was accepted", raw)
		}
	}
	if _, err := New(Config{Enabled: true, BaseURL: (&url.URL{Scheme: "http", Host: "prometheus:9090"}).String()}); err != nil {
		t.Fatalf("service-network URL rejected: %v", err)
	}
}
