package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/store"
)

func TestTopologyEndpointsRequireAuth(t *testing.T) {
	srv := newTestServerWithStore(store.NewSeedStore(), false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/topology", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTopologyReadAndValidation(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/validate", bytes.NewBufferString(`{"mode":"production"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected validate status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.TopologyValidationResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode validation: %v", err)
	}
	if envelope.Data.Status == "" || len(envelope.Data.Findings) == 0 {
		t.Fatalf("expected validation status and findings, got %#v", envelope.Data)
	}
}

func TestTopologyInventoryReadEndpointsRejectRequestBodies(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	cases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "sites list",
			path:      "/api/v1/topology/sites",
			forbidden: []string{"site-dc1", "Datacenter 1", "10.20.0.0/16"},
		},
		{
			name:      "site detail",
			path:      "/api/v1/topology/sites/site-dc1",
			forbidden: []string{"site-dc1", "Datacenter 1", "10.20.0.0/16"},
		},
		{
			name:      "topology snapshot",
			path:      "/api/v1/topology",
			forbidden: []string{"auth-cluster-corp", "resolver-pool-dc1", "edge-pool-dc1"},
		},
		{
			name:      "topology versions",
			path:      "/api/v1/topology/versions",
			forbidden: []string{`"data":[]`},
		},
		{
			name:      "topology health",
			path:      "/api/v1/topology/health",
			forbidden: []string{"site-dc1", "healthyNodes", "warningNodes"},
		},
		{
			name:      "authoritative clusters list",
			path:      "/api/v1/topology/authoritative-clusters",
			forbidden: []string{"auth-cluster-corp", "corp-internal-authoritative", "tsig-corp-transfer"},
		},
		{
			name:      "authoritative cluster detail",
			path:      "/api/v1/topology/authoritative-clusters/auth-cluster-corp",
			forbidden: []string{"auth-cluster-corp", "corp-internal-authoritative", "tsig-corp-transfer"},
		},
		{
			name:      "resolver pools list",
			path:      "/api/v1/topology/resolver-pools",
			forbidden: []string{"resolver-pool-dc1", "dc1-resolvers", "10.20.0.20:53"},
		},
		{
			name:      "edge pools list",
			path:      "/api/v1/topology/edge-pools",
			forbidden: []string{"edge-pool-dc1", "dc1-edge", "resolver-pool-dc1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, strings.NewReader(`{"unexpected":true}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("expected request body rejection, got %d body=%s", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("response leaked topology state marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestTopologyReadAndPlanningEndpointsRejectUnsupportedQuery(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RolePlatformAdmin})
	cases := []struct {
		name      string
		method    string
		path      string
		body      string
		forbidden []string
	}{
		{
			name:      "sites list",
			method:    http.MethodGet,
			path:      "/api/v1/topology/sites?siteId=query-topology-secret",
			forbidden: []string{"site-dc1", "Datacenter 1", "10.20.0.0/16"},
		},
		{
			name:      "site detail",
			method:    http.MethodGet,
			path:      "/api/v1/topology/sites/site-dc1?siteId=query-topology-secret",
			forbidden: []string{"site-dc1", "Datacenter 1", "10.20.0.0/16"},
		},
		{
			name:      "topology snapshot",
			method:    http.MethodGet,
			path:      "/api/v1/topology?siteId=query-topology-secret",
			forbidden: []string{"auth-cluster-corp", "resolver-pool-dc1", "edge-pool-dc1"},
		},
		{
			name:      "topology validation",
			method:    http.MethodPost,
			path:      "/api/v1/topology/validate?mode=query-topology-secret",
			body:      `{"mode":"production"}`,
			forbidden: []string{"findings", "production"},
		},
		{
			name:      "topology plan",
			method:    http.MethodPost,
			path:      "/api/v1/topology/plan?mode=query-topology-secret",
			body:      `{"mode":"production"}`,
			forbidden: []string{"impacts", "production"},
		},
		{
			name:      "topology versions",
			method:    http.MethodGet,
			path:      "/api/v1/topology/versions?version=query-topology-secret",
			forbidden: []string{`"data":[]`},
		},
		{
			name:      "topology health",
			method:    http.MethodGet,
			path:      "/api/v1/topology/health?nodeId=query-topology-secret",
			forbidden: []string{"healthyNodes", "warningNodes"},
		},
		{
			name:      "authoritative clusters list",
			method:    http.MethodGet,
			path:      "/api/v1/topology/authoritative-clusters?cluster=query-topology-secret",
			forbidden: []string{"auth-cluster-corp", "corp-internal-authoritative", "tsig-corp-transfer"},
		},
		{
			name:      "authoritative cluster detail",
			method:    http.MethodGet,
			path:      "/api/v1/topology/authoritative-clusters/auth-cluster-corp?cluster=query-topology-secret",
			forbidden: []string{"auth-cluster-corp", "corp-internal-authoritative", "tsig-corp-transfer"},
		},
		{
			name:      "resolver pools list",
			method:    http.MethodGet,
			path:      "/api/v1/topology/resolver-pools?pool=query-topology-secret",
			forbidden: []string{"resolver-pool-dc1", "dc1-resolvers", "10.20.0.20:53"},
		},
		{
			name:      "edge pools list",
			method:    http.MethodGet,
			path:      "/api/v1/topology/edge-pools?pool=query-topology-secret",
			forbidden: []string{"edge-pool-dc1", "dc1-edge", "resolver-pool-dc1"},
		},
		{
			name:      "zone replication policy",
			method:    http.MethodGet,
			path:      "/api/v1/zones/z1/replication-policy?policyId=query-topology-secret",
			forbidden: []string{"corp.internal.", "node-dc1-auth1", "tsig-corp-transfer"},
		},
		{
			name:      "zone replication status",
			method:    http.MethodGet,
			path:      "/api/v1/zones/z1/replication-status?target=query-topology-secret",
			forbidden: []string{"corp.internal.", "node-dc1-auth1", "node-dc2-auth2"},
		},
		{
			name:      "zone replication history",
			method:    http.MethodGet,
			path:      "/api/v1/zones/z1/replication-history?target=query-topology-secret",
			forbidden: []string{"corp.internal.", "node-dc1-auth1", "node-dc2-auth2"},
		},
		{
			name:      "observed state read",
			method:    http.MethodGet,
			path:      "/api/v1/zones/z1/observed-state?source=query-topology-secret",
			forbidden: []string{"hexdns-observed-state-v1"},
		},
		{
			name:      "observed state history",
			method:    http.MethodGet,
			path:      "/api/v1/zones/z1/observed-state/history?source=query-topology-secret",
			forbidden: []string{"hexdns-observed-state-v1"},
		},
		{
			name:      "topology observed states",
			method:    http.MethodGet,
			path:      "/api/v1/topology/observed-state?source=query-topology-secret",
			forbidden: []string{"hexdns-observed-state-v1"},
		},
		{
			name:      "topology replication status",
			method:    http.MethodGet,
			path:      "/api/v1/topology/replication-status?target=query-topology-secret",
			forbidden: []string{"corp.internal.", "node-dc1-auth1", "node-dc2-auth2"},
		},
		{
			name:      "topology replication history",
			method:    http.MethodGet,
			path:      "/api/v1/topology/replication/history?target=query-topology-secret",
			forbidden: []string{"corp.internal.", "node-dc1-auth1", "node-dc2-auth2"},
		},
		{
			name:      "topology replication slo",
			method:    http.MethodGet,
			path:      "/api/v1/topology/replication/slo?target=query-topology-secret",
			forbidden: []string{"warningThresholdSeconds", "criticalThresholdSeconds"},
		},
		{
			name:      "tsig key inventory",
			method:    http.MethodGet,
			path:      "/api/v1/topology/tsig-keys?name=query-topology-secret",
			forbidden: []string{"tsig-corp-transfer"},
		},
		{
			name:      "tsig custody status",
			method:    http.MethodGet,
			path:      "/api/v1/topology/tsig-keys/custody-status?name=query-topology-secret",
			forbidden: []string{"unencryptedKeys", "encryptedKeys"},
		},
		{
			name:      "tsig rotation plan",
			method:    http.MethodPost,
			path:      "/api/v1/topology/tsig-keys/tsig-corp-transfer/rotation-plan?name=query-topology-secret",
			forbidden: []string{"tsig-corp-transfer", "overlap"},
		},
		{
			name:      "tsig rotation due",
			method:    http.MethodGet,
			path:      "/api/v1/topology/tsig-keys/rotation-due?name=query-topology-secret",
			forbidden: []string{"tsig-corp-transfer", "overlap"},
		},
		{
			name:      "failover plan",
			method:    http.MethodPost,
			path:      "/api/v1/topology/failover/plan?siteId=query-topology-secret",
			body:      `{"siteId":"site-dc1","scenario":"query-topology-secret"}`,
			forbidden: []string{"site-edge-backend-failure", "query-topology-secret"},
		},
		{
			name:      "failover simulation",
			method:    http.MethodPost,
			path:      "/api/v1/topology/failover/simulate?siteId=query-topology-secret",
			body:      `{"siteId":"site-dc1","scenario":"query-topology-secret"}`,
			forbidden: []string{"simulated", "query-topology-secret"},
		},
		{
			name:      "failover events",
			method:    http.MethodGet,
			path:      "/api/v1/topology/failover/events?siteId=query-topology-secret",
			forbidden: []string{"site-dc1", "recorded", "operator"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body *strings.Reader
			if tc.body == "" {
				body = strings.NewReader("")
			} else {
				body = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, tc.path, body)
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("%s query status/code=%d/%s body=%s, want invalid query parameter", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "REQUEST_BODY_NOT_ALLOWED") {
				t.Fatalf("%s rejected body before unsupported query: %s", tc.name, rec.Body.String())
			}
			for _, marker := range append(tc.forbidden, "query-topology-secret") {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("%s query response leaked marker %q: %s", tc.name, marker, rec.Body.String())
				}
			}
		})
	}
}

func TestTSIGRotationPlanRejectsRequestBodyBeforeKeyDisclosure(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys/tsig-corp-transfer/rotation-plan", strings.NewReader(`{"name":"query-topology-secret"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("TSIG rotation plan body status/code=%d/%s body=%s, want request body rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	for _, marker := range []string{"tsig-corp-transfer", "query-topology-secret", "overlap"} {
		if strings.Contains(rec.Body.String(), marker) {
			t.Fatalf("TSIG rotation body rejection leaked marker %q: %s", marker, rec.Body.String())
		}
	}
}

func TestTopologyObservedStatePersistsIndependentArtifact(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "topology-observed-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(st, false)
	artifact := testZoneObservedStateArtifact("z1")
	body, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal observed state artifact: %v", err)
	}

	create := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(body))
	create.Header.Set("Idempotency-Key", "topology-observed-state-create")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("record observed state status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	created := decodeObservedStateEnvelope(t, createRec)
	if created.ZoneID != "z1" || created.ZoneName != artifact.Zone || created.FQDN != artifact.FQDN || created.RecordType != "A" {
		t.Fatalf("observed state identity not retained: %#v", created)
	}
	if created.RRSetDigest != artifact.RRSetDigest || created.ZoneDigest != artifact.ZoneDigest ||
		created.ConvergenceState != "RRSET_CONVERGED" || created.DriftState != "NO_DRIFT" {
		t.Fatalf("observed state summary not retained: %#v", created)
	}
	if len(created.Artifact.Observations) != 2 || created.Artifact.Observations[0].ObservationSource != "hidden-primary" {
		t.Fatalf("independent observation artifact not retained: %#v", created.Artifact)
	}

	newerArtifact := testZoneObservedStateArtifact("z1")
	newerArtifact.RRSetDigest = strings.Repeat("c", 64)
	newerArtifact.ZoneDigest = strings.Repeat("d", 64)
	newerArtifact.SOASerial = "2026072402"
	newerArtifact.DesiredGeneration = "8"
	newerArtifact.BestKnownObservedGeneration = "8"
	newerArtifact.ObservationTimestamp = "2026-07-24T12:05:00Z"
	for i := range newerArtifact.Observations {
		newerArtifact.Observations[i].RRSetDigest = newerArtifact.RRSetDigest
		newerArtifact.Observations[i].ZoneDigest = newerArtifact.ZoneDigest
		newerArtifact.Observations[i].SOASerial = newerArtifact.SOASerial
		newerArtifact.Observations[i].DesiredGeneration = newerArtifact.DesiredGeneration
		newerArtifact.Observations[i].BestKnownObservedGeneration = newerArtifact.BestKnownObservedGeneration
		newerArtifact.Observations[i].ObservationTimestamp = newerArtifact.ObservationTimestamp
	}
	newerBody, err := json.Marshal(newerArtifact)
	if err != nil {
		t.Fatalf("marshal newer observed state artifact: %v", err)
	}
	createNewer := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(newerBody))
	createNewer.Header.Set("Idempotency-Key", "topology-observed-state-create-newer")
	authorize(createNewer, token)
	createNewerRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createNewerRec, createNewer)
	if createNewerRec.Code != http.StatusCreated {
		t.Fatalf("record newer observed state status=%d body=%s", createNewerRec.Code, createNewerRec.Body.String())
	}
	createdNewer := decodeObservedStateEnvelope(t, createNewerRec)
	if createdNewer.RRSetDigest != newerArtifact.RRSetDigest || createdNewer.ObservationTimestamp != newerArtifact.ObservationTimestamp {
		t.Fatalf("newer observed state summary not retained: %#v", createdNewer)
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/zones/z1/observed-state", nil)
	authorize(get, token)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get observed state status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	got := decodeObservedStateEnvelope(t, getRec)
	if got.ID != createdNewer.ID || got.Artifact.ZoneID != "z1" || got.Artifact.Observations[1].ObservationSource != "site-a-authoritative-vip-udp" {
		t.Fatalf("get observed state returned wrong artifact: %#v", got)
	}

	history := httptest.NewRequest(http.MethodGet, "/api/v1/zones/z1/observed-state/history", nil)
	authorize(history, token)
	historyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(historyRec, history)
	if historyRec.Code != http.StatusOK {
		t.Fatalf("list observed state history status=%d body=%s", historyRec.Code, historyRec.Body.String())
	}
	historyList := decodeObservedStateListEnvelope(t, historyRec)
	if len(historyList) != 2 || historyList[0].ID != createdNewer.ID || historyList[1].ID != created.ID {
		t.Fatalf("observed state history = %#v, want newest then original", historyList)
	}

	list := httptest.NewRequest(http.MethodGet, "/api/v1/topology/observed-state", nil)
	authorize(list, token)
	listRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRec, list)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list observed states status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	listed := decodeObservedStateListEnvelope(t, listRec)
	if len(listed) != 2 || listed[0].ID != createdNewer.ID || listed[1].ID != created.ID {
		t.Fatalf("list observed states = %#v, want newest and original observed states", listed)
	}
}

func TestTopologyObserverPermissionAllowsScopedAPIToken(t *testing.T) {
	st := store.NewSeedStore()
	rawToken := addScopedTopologyAPIToken(t, st, "topology-observer-owner", []string{string(rbac.PermissionTopologyObserve)})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		EnableReplicationChecks: true,
		ReplicationCheckTimeout: time.Millisecond,
	})

	artifact := testZoneObservedStateArtifact("z1")
	body, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal observed state artifact: %v", err)
	}
	observed := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(body))
	observed.Header.Set("Idempotency-Key", "topology-observe-token-observed-state")
	authorize(observed, rawToken)
	observedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(observedRec, observed)
	if observedRec.Code != http.StatusCreated {
		t.Fatalf("observe-scoped token observed-state status=%d body=%s", observedRec.Code, observedRec.Body.String())
	}
	created := decodeObservedStateEnvelope(t, observedRec)
	if created.ZoneID != "z1" || created.RRSetDigest != artifact.RRSetDigest {
		t.Fatalf("observe-scoped token did not retain observed state: %#v", created)
	}

	check := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/replication-status/check", bytes.NewBufferString(`{"zoneName":"corp.internal.","sourceAddress":"127.0.0.1:1","targetAddress":"127.0.0.1:1","policyId":"observe-token-check"}`))
	check.Header.Set("Idempotency-Key", "topology-observe-token-replication-check")
	authorize(check, rawToken)
	checkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("observe-scoped token replication check status=%d body=%s", checkRec.Code, checkRec.Body.String())
	}
	statuses, err := st.GetZoneReplicationStatus(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneReplicationStatus after observe-scoped check: %v", err)
	}
	if len(statuses) == 0 {
		t.Fatal("observe-scoped token did not record replication check status")
	}
}

func TestTopologyWriteOnlyAPITokenCannotRecordObservedEvidence(t *testing.T) {
	st := store.NewSeedStore()
	rawToken := addScopedTopologyAPIToken(t, st, "topology-write-only-owner", []string{string(rbac.PermissionTopologyWrite)})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		EnableReplicationChecks: true,
		ReplicationCheckTimeout: time.Millisecond,
	})

	beforeObserved, err := st.ListZoneObservedStateHistory(context.Background(), "z1", 50)
	if err != nil {
		t.Fatalf("ListZoneObservedStateHistory before denial: %v", err)
	}
	beforeStatuses, err := st.GetZoneReplicationStatus(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneReplicationStatus before denial: %v", err)
	}

	artifact := testZoneObservedStateArtifact("z1")
	body, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal observed state artifact: %v", err)
	}
	observed := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(body))
	observed.Header.Set("Idempotency-Key", "topology-write-token-observed-state")
	authorize(observed, rawToken)
	observedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(observedRec, observed)
	if observedRec.Code != http.StatusForbidden || responseErrorCode(t, observedRec) != "FORBIDDEN" {
		t.Fatalf("write-only token observed-state status/code=%d/%s body=%s", observedRec.Code, responseErrorCode(t, observedRec), observedRec.Body.String())
	}

	check := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/replication-status/check", bytes.NewBufferString(`{"zoneName":"corp.internal.","sourceAddress":"127.0.0.1:1","targetAddress":"127.0.0.1:1","policyId":"write-token-check"}`))
	check.Header.Set("Idempotency-Key", "topology-write-token-replication-check")
	authorize(check, rawToken)
	checkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusForbidden || responseErrorCode(t, checkRec) != "FORBIDDEN" {
		t.Fatalf("write-only token replication check status/code=%d/%s body=%s", checkRec.Code, responseErrorCode(t, checkRec), checkRec.Body.String())
	}

	afterObserved, err := st.ListZoneObservedStateHistory(context.Background(), "z1", 50)
	if err != nil {
		t.Fatalf("ListZoneObservedStateHistory after denial: %v", err)
	}
	afterStatuses, err := st.GetZoneReplicationStatus(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneReplicationStatus after denial: %v", err)
	}
	if len(afterObserved) != len(beforeObserved) || len(afterStatuses) != len(beforeStatuses) {
		t.Fatalf("write-only token changed observer state: observed %d/%d statuses %d/%d",
			len(beforeObserved), len(afterObserved), len(beforeStatuses), len(afterStatuses))
	}
}

func TestTopologyObservedStateRejectsNonObservedPayloads(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "topology-observed-validation-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(st, false)

	mismatched := testZoneObservedStateArtifact("z2")
	mismatchedBody, err := json.Marshal(mismatched)
	if err != nil {
		t.Fatalf("marshal mismatched observed state: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(mismatchedBody))
	req.Header.Set("Idempotency-Key", "topology-observed-state-mismatched-zone")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "OBSERVED_STATE_INVALID" {
		t.Fatalf("mismatched observed state status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}

	desiredOnly := testZoneObservedStateArtifact("z1")
	desiredOnly.Observations = nil
	desiredOnlyBody, err := json.Marshal(desiredOnly)
	if err != nil {
		t.Fatalf("marshal desired-only observed state: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(desiredOnlyBody))
	req.Header.Set("Idempotency-Key", "topology-observed-state-desired-only")
	authorize(req, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "OBSERVED_STATE_INVALID" {
		t.Fatalf("desired-only observed state status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}

	absence := testZoneObservedStateArtifact("z1")
	absence.ExpectedRRSet = nil
	absence.ExpectedTTL = 0
	absence.ObservedTTL = map[string]int{"hidden-primary": 0, "site-a-authoritative-vip-udp": 0}
	absence.RRSetDigest = strings.Repeat("e", 64)
	absence.ZoneDigest = strings.Repeat("f", 64)
	absence.ConvergenceState = "RRSET_ABSENT"
	absence.DriftState = "NO_DRIFT"
	for i := range absence.Observations {
		absence.Observations[i].CompleteObservedRRSet = nil
		absence.Observations[i].ObservedTTL = 0
		absence.Observations[i].RRSetDigest = absence.RRSetDigest
		absence.Observations[i].ZoneDigest = absence.ZoneDigest
		absence.Observations[i].RRSetState = "ABSENT"
		absence.Observations[i].ConvergenceState = "RRSET_ABSENT"
		absence.Observations[i].DriftState = "NO_DRIFT"
	}
	absenceBody, err := json.Marshal(absence)
	if err != nil {
		t.Fatalf("marshal absence observed state: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(absenceBody))
	req.Header.Set("Idempotency-Key", "topology-observed-state-absence")
	authorize(req, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("absence observed state status=%d body=%s", rec.Code, rec.Body.String())
	}
	createdAbsence := decodeObservedStateEnvelope(t, rec)
	if len(createdAbsence.Artifact.ExpectedRRSet) != 0 || len(createdAbsence.Artifact.Observations[0].CompleteObservedRRSet) != 0 ||
		createdAbsence.Artifact.Observations[0].ObservedTTL != 0 {
		t.Fatalf("absence observed state did not retain empty RRset: %#v", createdAbsence.Artifact)
	}

	missingRequiredRRSet := testZoneObservedStateArtifact("z1")
	missingRequiredRRSet.Observations[0].CompleteObservedRRSet = nil
	missingRequiredRRSet.Observations[0].ObservedTTL = 0
	missingRequiredBody, err := json.Marshal(missingRequiredRRSet)
	if err != nil {
		t.Fatalf("marshal missing required observed state: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(missingRequiredBody))
	req.Header.Set("Idempotency-Key", "topology-observed-state-missing-required-rrset")
	authorize(req, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "OBSERVED_STATE_INVALID" {
		t.Fatalf("missing required RRset status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}

	getWithBody := httptest.NewRequest(http.MethodGet, "/api/v1/zones/z1/observed-state", strings.NewReader(`{"unexpected":true}`))
	authorize(getWithBody, token)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getWithBody)
	if getRec.Code != http.StatusBadRequest || responseErrorCode(t, getRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("get observed state body status/code=%d/%s body=%s", getRec.Code, responseErrorCode(t, getRec), getRec.Body.String())
	}

	historyWithBody := httptest.NewRequest(http.MethodGet, "/api/v1/zones/z1/observed-state/history", strings.NewReader(`{"unexpected":true}`))
	authorize(historyWithBody, token)
	historyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(historyRec, historyWithBody)
	if historyRec.Code != http.StatusBadRequest || responseErrorCode(t, historyRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("history observed state body status/code=%d/%s body=%s", historyRec.Code, responseErrorCode(t, historyRec), historyRec.Body.String())
	}
}

func TestTopologyObservedStateRejectsContradictoryObservationIdentity(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "topology-observed-identity-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(st, false)

	artifact := testZoneObservedStateArtifact("z1")
	artifact.Observations[0].FQDN = "other.corp.internal."
	body, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal contradictory observed state: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "topology-observed-state-contradictory-identity")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "OBSERVED_STATE_INVALID" {
		t.Fatalf("contradictory observed state status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}

	history, err := st.ListZoneObservedStateHistory(context.Background(), "z1", 50)
	if err != nil {
		t.Fatalf("ListZoneObservedStateHistory after contradictory denial: %v", err)
	}
	if len(history) != 0 {
		t.Fatalf("contradictory observed state persisted: %#v", history)
	}
}

func TestTopologyObservedStateRejectsContradictoryObservedTTLSummary(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "topology-observed-ttl-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(st, false)

	artifact := testZoneObservedStateArtifact("z1")
	artifact.ObservedTTL["hidden-primary"] = 120
	body, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal contradictory observed state TTL summary: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "topology-observed-state-contradictory-ttl")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "OBSERVED_STATE_INVALID" {
		t.Fatalf("contradictory observed state TTL status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}

	history, err := st.ListZoneObservedStateHistory(context.Background(), "z1", 50)
	if err != nil {
		t.Fatalf("ListZoneObservedStateHistory after contradictory TTL denial: %v", err)
	}
	if len(history) != 0 {
		t.Fatalf("contradictory observed state TTL persisted: %#v", history)
	}
}

func TestTopologyObservedStateRejectsUnbackedRRSetDigestSummary(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "topology-observed-digest-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(st, false)

	artifact := testZoneObservedStateArtifact("z1")
	artifact.RRSetDigest = strings.Repeat("c", 64)
	body, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal unbacked observed state RRset digest: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/observed-state", bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "topology-observed-state-unbacked-rrset-digest")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "OBSERVED_STATE_INVALID" {
		t.Fatalf("unbacked observed state RRset digest status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}

	history, err := st.ListZoneObservedStateHistory(context.Background(), "z1", 50)
	if err != nil {
		t.Fatalf("ListZoneObservedStateHistory after unbacked RRset digest denial: %v", err)
	}
	if len(history) != 0 {
		t.Fatalf("unbacked observed state RRset digest persisted: %#v", history)
	}
}

func TestTopologyInventoryMutationsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{
			name:   "site create",
			method: http.MethodPost,
			path:   "/api/v1/topology/sites?name=query-site-secret",
			body:   `{"name":"query-site-secret","code":"qsecret","location":"query-location-secret","networkCidrs":["10.60.0.0/16"]}`,
		},
		{
			name:   "site update",
			method: http.MethodPatch,
			path:   "/api/v1/topology/sites/site-dc1?location=query-location-secret",
			body:   `{"location":"query-location-secret"}`,
		},
		{
			name:   "site disable",
			method: http.MethodDelete,
			path:   "/api/v1/topology/sites/site-dc1?status=disabled",
		},
		{
			name:   "authoritative cluster create",
			method: http.MethodPost,
			path:   "/api/v1/topology/authoritative-clusters?name=query-auth-secret",
			body:   `{"name":"query-auth-secret","zoneNames":["corp.internal."],"primaryNodeId":"node-dc1-auth1","status":"active"}`,
		},
		{
			name:   "resolver pool create",
			method: http.MethodPost,
			path:   "/api/v1/topology/resolver-pools?name=query-resolver-secret",
			body:   `{"name":"query-resolver-secret","site":"site-dc1","authServers":["10.20.0.10:53"],"trustedCidrs":["10.20.0.0/16"],"status":"active"}`,
		},
		{
			name:   "edge pool create",
			method: http.MethodPost,
			path:   "/api/v1/topology/edge-pools?name=query-edge-secret",
			body:   `{"name":"query-edge-secret","site":"site-dc1","resolverPoolId":"resolver-pool-dc1","backends":["10.20.0.30:53"],"status":"active"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, variant := range []struct {
				name               string
				includeIdempotency bool
			}{
				{name: "with idempotency key", includeIdempotency: true},
				{name: "without idempotency key", includeIdempotency: false},
			} {
				t.Run(variant.name, func(t *testing.T) {
					st := store.NewSeedStore()
					userID := "topology-query-admin-" + strings.ReplaceAll(tc.name+"-"+variant.name, " ", "-")
					token := addAuthenticatedUser(t, st, userID, []string{rbac.RoleDNSAdmin})
					srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
					beforeSites, err := st.ListTopologySites(context.Background())
					if err != nil {
						t.Fatalf("ListTopologySites before query mutation: %v", err)
					}
					beforeClusters, err := st.ListAuthoritativeClusters(context.Background())
					if err != nil {
						t.Fatalf("ListAuthoritativeClusters before query mutation: %v", err)
					}
					beforeResolvers, err := st.ListResolverPools(context.Background())
					if err != nil {
						t.Fatalf("ListResolverPools before query mutation: %v", err)
					}
					beforeEdges, err := st.ListEdgePools(context.Background())
					if err != nil {
						t.Fatalf("ListEdgePools before query mutation: %v", err)
					}
					beforeSite, err := st.GetTopologySite(context.Background(), "site-dc1")
					if err != nil {
						t.Fatalf("GetTopologySite before query mutation: %v", err)
					}
					beforeAudit := len(st.AuditEvents())

					var body *strings.Reader
					if tc.body != "" {
						body = strings.NewReader(tc.body)
					} else {
						body = strings.NewReader("")
					}
					req := httptest.NewRequest(tc.method, tc.path, body)
					if variant.includeIdempotency {
						req.Header.Set("Idempotency-Key", "topology-query-"+strings.ReplaceAll(tc.name+"-"+variant.name, " ", "-"))
					}
					authorize(req, token)
					rec := httptest.NewRecorder()

					srv.Handler().ServeHTTP(rec, req)

					if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
						t.Fatalf("%s query mutation %s status/code=%d/%s body=%s, want invalid query parameter", tc.name, variant.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
					}
					if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
						t.Fatalf("%s query mutation %s reported idempotency before invalid query: %s", tc.name, variant.name, rec.Body.String())
					}
					for _, marker := range []string{"query-site-secret", "query-location-secret", "query-auth-secret", "query-resolver-secret", "query-edge-secret", "10.60.0.0/16"} {
						if strings.Contains(rec.Body.String(), marker) {
							t.Fatalf("%s query mutation response leaked marker %q: %s", tc.name, marker, rec.Body.String())
						}
					}
					afterSites, err := st.ListTopologySites(context.Background())
					if err != nil {
						t.Fatalf("ListTopologySites after query mutation: %v", err)
					}
					afterClusters, err := st.ListAuthoritativeClusters(context.Background())
					if err != nil {
						t.Fatalf("ListAuthoritativeClusters after query mutation: %v", err)
					}
					afterResolvers, err := st.ListResolverPools(context.Background())
					if err != nil {
						t.Fatalf("ListResolverPools after query mutation: %v", err)
					}
					afterEdges, err := st.ListEdgePools(context.Background())
					if err != nil {
						t.Fatalf("ListEdgePools after query mutation: %v", err)
					}
					afterSite, err := st.GetTopologySite(context.Background(), "site-dc1")
					if err != nil {
						t.Fatalf("GetTopologySite after query mutation: %v", err)
					}
					if len(afterSites) != len(beforeSites) || len(afterClusters) != len(beforeClusters) || len(afterResolvers) != len(beforeResolvers) || len(afterEdges) != len(beforeEdges) || !reflect.DeepEqual(afterSite, beforeSite) {
						t.Fatalf("%s query mutation changed topology state: sites %d/%d clusters %d/%d resolvers %d/%d edges %d/%d site before=%#v after=%#v",
							tc.name, len(beforeSites), len(afterSites), len(beforeClusters), len(afterClusters), len(beforeResolvers), len(afterResolvers), len(beforeEdges), len(afterEdges), beforeSite, afterSite)
					}
					if len(st.AuditEvents()) != beforeAudit {
						t.Fatalf("%s query mutation appended audits: before=%d after=%d", tc.name, beforeAudit, len(st.AuditEvents()))
					}
				})
			}
		})
	}
}

func TestTopologyConfigMutationsRejectMachinePrincipalBeforeStateChange(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     string
		body     string
		config   ServerConfig
		snapshot func(*testing.T, *store.SeedStore) any
	}{
		{
			name:   "site create",
			method: http.MethodPost,
			path:   "/api/v1/topology/sites",
			body:   `{"name":"machine topology site","code":"mtop","location":"machine topology location","networkCidrs":["10.61.0.0/16"]}`,
		},
		{
			name:   "site update",
			method: http.MethodPatch,
			path:   "/api/v1/topology/sites/site-dc1",
			body:   `{"location":"machine topology update"}`,
		},
		{
			name:   "site disable",
			method: http.MethodDelete,
			path:   "/api/v1/topology/sites/site-dc1",
		},
		{
			name:   "topology apply",
			method: http.MethodPost,
			path:   "/api/v1/topology/apply",
			body:   `{"mode":"lab"}`,
			config: ServerConfig{EnableTopologyApply: true},
			snapshot: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				desired, desiredErr := st.GetNodeDesiredState(context.Background(), "node-dc1-auth1")
				return struct {
					Desired    models.NodeDesiredState
					DesiredSet bool
				}{Desired: desired, DesiredSet: desiredErr == nil}
			},
		},
		{
			name:   "authoritative cluster create",
			method: http.MethodPost,
			path:   "/api/v1/topology/authoritative-clusters",
			body:   `{"name":"machine topology auth","zoneNames":["machine-topology.example."],"primaryNodeId":"node-dc1-auth1","status":"active"}`,
		},
		{
			name:   "resolver pool create",
			method: http.MethodPost,
			path:   "/api/v1/topology/resolver-pools",
			body:   `{"name":"machine topology resolver","site":"site-dc1","authServers":["10.20.0.10:53"],"trustedCidrs":["10.20.0.0/16"],"status":"active"}`,
		},
		{
			name:   "edge pool create",
			method: http.MethodPost,
			path:   "/api/v1/topology/edge-pools",
			body:   `{"name":"machine topology edge","site":"site-dc1","resolverPoolId":"resolver-pool-dc1","backends":["10.20.0.30:53"],"status":"active"}`,
		},
		{
			name:   "replication policy",
			method: http.MethodPost,
			path:   "/api/v1/zones/z1/replication-policy",
			body:   `{"zoneName":"corp.internal.","sourceNodeId":"node-dc1-auth1","targetNodeIds":["node-dc2-auth2"],"tsigKeyId":"tsig-corp-transfer","mode":"machine topology mode","status":"active"}`,
			snapshot: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				policy, err := st.GetZoneReplicationPolicy(context.Background(), "z1")
				if err != nil {
					t.Fatalf("GetZoneReplicationPolicy: %v", err)
				}
				return policy
			},
		},
		{
			name:   "failover event",
			method: http.MethodPost,
			path:   "/api/v1/topology/failover/record-event",
			body:   `{"siteId":"site-dc1","eventType":"manual","result":"machine topology failover","detail":"machine topology detail"}`,
			snapshot: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				events, err := st.ListFailoverEvents(context.Background())
				if err != nil {
					t.Fatalf("ListFailoverEvents: %v", err)
				}
				return events
			},
		},
	}

	defaultSnapshot := func(t *testing.T, st *store.SeedStore) any {
		t.Helper()
		sites, err := st.ListTopologySites(context.Background())
		if err != nil {
			t.Fatalf("ListTopologySites: %v", err)
		}
		clusters, err := st.ListAuthoritativeClusters(context.Background())
		if err != nil {
			t.Fatalf("ListAuthoritativeClusters: %v", err)
		}
		resolvers, err := st.ListResolverPools(context.Background())
		if err != nil {
			t.Fatalf("ListResolverPools: %v", err)
		}
		edges, err := st.ListEdgePools(context.Background())
		if err != nil {
			t.Fatalf("ListEdgePools: %v", err)
		}
		return struct {
			Sites     []models.Site
			Clusters  []models.AuthoritativeCluster
			Resolvers []models.ResolverPool
			Edges     []models.EdgePool
		}{Sites: sites, Clusters: clusters, Resolvers: resolvers, Edges: edges}
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			st := store.NewSeedStore()
			humanToken := addAuthenticatedUser(t, st, "topology-machine-human-"+strings.ReplaceAll(test.name, " ", "-"), []string{rbac.RoleDNSAdmin})
			owner, err := st.GetUserByUsername(context.Background(), "topology-machine-human-"+strings.ReplaceAll(test.name, " ", "-"))
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   machineHash,
				TokenPrefix: machinePrefix,
				DisplayName: "topology automation administrator",
				OwnerUserID: owner.ID,
				Scopes: []string{
					string(rbac.PermissionTopologyRead),
					string(rbac.PermissionTopologyWrite),
					string(rbac.PermissionTopologyApply),
					string(rbac.PermissionTopologyFailover),
				},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			_ = humanToken
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), test.config)
			snapshot := test.snapshot
			if snapshot == nil {
				snapshot = defaultSnapshot
			}
			before := snapshot(t, st)
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			req.Header.Set("Idempotency-Key", "topology-machine-denial-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, machineRaw)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine topology %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{machineRaw, machineHash, "machine topology"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine topology denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			after := snapshot(t, st)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("machine topology %s mutated state before=%#v after=%#v", test.name, before, after)
			}
			newEvents := st.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
		})
	}
}

func testZoneObservedStateArtifact(zoneID string) models.ZoneObservedStateArtifact {
	rrsetDigest := strings.Repeat("a", 64)
	zoneDigest := strings.Repeat("b", 64)
	return models.ZoneObservedStateArtifact{
		SchemaVersion:               "hexdns-observed-state-v1",
		ZoneID:                      zoneID,
		Zone:                        "corp.internal.",
		FQDN:                        "repo.corp.internal.",
		RecordType:                  "A",
		ExpectedRRSet:               []string{"10.20.4.11", "10.20.4.12"},
		ExpectedTTL:                 300,
		ObservedTTL:                 map[string]int{"hidden-primary": 300, "site-a-authoritative-vip-udp": 300},
		RRSetDigest:                 rrsetDigest,
		ZoneDigest:                  zoneDigest,
		SOASerial:                   "2026072401",
		DesiredGeneration:           "7",
		BestKnownObservedGeneration: "7",
		ObservationTimestamp:        "2026-07-24T12:00:00Z",
		ConvergenceState:            "RRSET_CONVERGED",
		DriftState:                  "NO_DRIFT",
		DNSSECState:                 "DNSSEC_UNSIGNED_EXPECTED",
		SecondaryTransferState:      "SECONDARIES_CONVERGED",
		DNSDistVIPResult:            "DNSDIST_VIP_OK",
		ResolverResult:              "RESOLVER_OK",
		Observations: []models.ZoneObservedStateObservation{
			{
				ObservationSource:           "hidden-primary",
				Role:                        "hidden-primary",
				Server:                      "127.0.0.1",
				Port:                        5301,
				Protocol:                    "udp",
				ZoneID:                      zoneID,
				Zone:                        "corp.internal.",
				FQDN:                        "repo.corp.internal.",
				RecordType:                  "A",
				RCode:                       "NOERROR",
				CompleteObservedRRSet:       []string{"10.20.4.11", "10.20.4.12"},
				ObservedTTL:                 300,
				RRSetDigest:                 rrsetDigest,
				ZoneDigest:                  zoneDigest,
				SOASerial:                   "2026072401",
				RRSetState:                  "MATCH",
				DesiredGeneration:           "7",
				BestKnownObservedGeneration: "7",
				ObservationTimestamp:        "2026-07-24T12:00:00Z",
				ConvergenceState:            "RRSET_CONVERGED",
				DriftState:                  "NO_DRIFT",
				SOASerialState:              "MATCH",
				DNSSECState:                 "DNSSEC_UNSIGNED_EXPECTED",
				SecondaryTransferState:      "SECONDARIES_CONVERGED",
				DNSDistVIPResult:            "NOT_APPLICABLE",
				ResolverResult:              "NOT_APPLICABLE",
			},
			{
				ObservationSource:           "site-a-authoritative-vip-udp",
				Role:                        "authoritative-vip",
				Server:                      "127.0.0.1",
				Port:                        5303,
				Protocol:                    "udp",
				ZoneID:                      zoneID,
				Zone:                        "corp.internal.",
				FQDN:                        "repo.corp.internal.",
				RecordType:                  "A",
				RCode:                       "NOERROR",
				CompleteObservedRRSet:       []string{"10.20.4.11", "10.20.4.12"},
				ObservedTTL:                 300,
				RRSetDigest:                 rrsetDigest,
				ZoneDigest:                  zoneDigest,
				SOASerial:                   "2026072401",
				RRSetState:                  "MATCH",
				DesiredGeneration:           "7",
				BestKnownObservedGeneration: "7",
				ObservationTimestamp:        "2026-07-24T12:00:00Z",
				ConvergenceState:            "RRSET_CONVERGED",
				DriftState:                  "NO_DRIFT",
				SOASerialState:              "MATCH",
				DNSSECState:                 "DNSSEC_UNSIGNED_EXPECTED",
				SecondaryTransferState:      "SECONDARIES_CONVERGED",
				DNSDistVIPResult:            "DNSDIST_VIP_OK",
				ResolverResult:              "NOT_APPLICABLE",
			},
		},
	}
}

func decodeObservedStateEnvelope(t *testing.T, rec *httptest.ResponseRecorder) models.ZoneObservedState {
	t.Helper()
	var envelope struct {
		Data   models.ZoneObservedState `json:"data"`
		Errors []apiError               `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode observed state envelope: %v body=%s", err, rec.Body.String())
	}
	if len(envelope.Errors) != 0 {
		t.Fatalf("observed state response had errors: %#v body=%s", envelope.Errors, rec.Body.String())
	}
	return envelope.Data
}

func decodeObservedStateListEnvelope(t *testing.T, rec *httptest.ResponseRecorder) []models.ZoneObservedState {
	t.Helper()
	var envelope struct {
		Data   []models.ZoneObservedState `json:"data"`
		Errors []apiError                 `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode observed state list envelope: %v body=%s", err, rec.Body.String())
	}
	if len(envelope.Errors) != 0 {
		t.Fatalf("observed state list response had errors: %#v body=%s", envelope.Errors, rec.Body.String())
	}
	return envelope.Data
}

func addScopedTopologyAPIToken(t *testing.T, st *store.SeedStore, ownerUsername string, scopes []string) string {
	t.Helper()
	_ = addAuthenticatedUser(t, st, ownerUsername, []string{rbac.RoleDNSAdmin})
	owner, err := st.GetUserByUsername(context.Background(), ownerUsername)
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		DisplayName: ownerUsername + " token",
		OwnerUserID: owner.ID,
		Scopes:      scopes,
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	return rawToken
}

func TestTopologyOperationalMutationsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	observedBody, err := json.Marshal(testZoneObservedStateArtifact("z1"))
	if err != nil {
		t.Fatalf("marshal observed-state query body: %v", err)
	}
	cases := []struct {
		name   string
		path   string
		body   string
		config ServerConfig
	}{
		{
			name: "zone replication policy",
			path: "/api/v1/zones/z1/replication-policy?mode=query-replication-secret",
			body: `{"zoneName":"corp.internal.","sourceNodeId":"node-dc1-auth1","targetNodeIds":["node-dc2-auth2"],"mode":"query-replication-secret","status":"active"}`,
		},
		{
			name:   "zone replication check",
			path:   "/api/v1/zones/z1/replication-status/check?policyId=query-replication-secret",
			body:   `{"zoneName":"corp.internal.","sourceAddress":"127.0.0.1:1","targetAddress":"127.0.0.1:1","policyId":"query-replication-secret"}`,
			config: ServerConfig{EnableReplicationChecks: true, ReplicationCheckTimeout: time.Millisecond},
		},
		{
			name:   "topology replication check",
			path:   "/api/v1/topology/replication/check?policyId=query-replication-secret",
			body:   `{"zoneName":"corp.internal.","sourceAddress":"127.0.0.1:1","targetAddress":"127.0.0.1:1","policyId":"query-replication-secret"}`,
			config: ServerConfig{EnableReplicationChecks: true, ReplicationCheckTimeout: time.Millisecond},
		},
		{
			name: "failover event",
			path: "/api/v1/topology/failover/record-event?result=query-failover-secret",
			body: `{"siteId":"site-dc1","eventType":"manual","result":"query-failover-secret","detail":"operator evidence"}`,
		},
		{
			name:   "topology apply",
			path:   "/api/v1/topology/apply?mode=query-apply-secret",
			body:   `{"mode":"lab","deploymentPlanId":"query-apply-secret"}`,
			config: ServerConfig{EnableTopologyApply: true},
		},
		{
			name: "observed state recording",
			path: "/api/v1/zones/z1/observed-state?source=query-observed-secret",
			body: string(observedBody),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, variant := range []struct {
				name               string
				includeIdempotency bool
			}{
				{name: "with idempotency key", includeIdempotency: true},
				{name: "without idempotency key", includeIdempotency: false},
			} {
				t.Run(variant.name, func(t *testing.T) {
					st := store.NewSeedStore()
					userID := "topology-operational-query-" + strings.ReplaceAll(tc.name+"-"+variant.name, " ", "-")
					token := addAuthenticatedUser(t, st, userID, []string{rbac.RoleDNSAdmin})
					srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), tc.config)
					beforeStatuses, err := st.ListZoneReplicationStatus(context.Background())
					if err != nil {
						t.Fatalf("ListZoneReplicationStatus before query mutation: %v", err)
					}
					_, beforePolicyErr := st.GetZoneReplicationPolicy(context.Background(), "z1")
					beforeEvents, err := st.ListFailoverEvents(context.Background())
					if err != nil {
						t.Fatalf("ListFailoverEvents before query mutation: %v", err)
					}
					beforeDesired, err := st.GetNodeDesiredState(context.Background(), "node-dc1-resolver")
					if err != nil {
						t.Fatalf("GetNodeDesiredState before query mutation: %v", err)
					}
					beforeObserved, err := st.ListZoneObservedStateHistory(context.Background(), "z1", 50)
					if err != nil {
						t.Fatalf("ListZoneObservedStateHistory before query mutation: %v", err)
					}
					beforeAudit := len(st.AuditEvents())

					req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
					if variant.includeIdempotency {
						req.Header.Set("Idempotency-Key", "topology-operational-query-"+strings.ReplaceAll(tc.name+"-"+variant.name, " ", "-"))
					}
					authorize(req, token)
					rec := httptest.NewRecorder()

					srv.Handler().ServeHTTP(rec, req)

					if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
						t.Fatalf("%s query mutation %s status/code=%d/%s body=%s, want invalid query parameter", tc.name, variant.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
					}
					if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
						t.Fatalf("%s query mutation %s reported idempotency before invalid query: %s", tc.name, variant.name, rec.Body.String())
					}
					for _, marker := range []string{"query-replication-secret", "query-failover-secret", "query-apply-secret", "query-observed-secret"} {
						if strings.Contains(rec.Body.String(), marker) {
							t.Fatalf("%s query mutation response leaked marker %q: %s", tc.name, marker, rec.Body.String())
						}
					}
					afterStatuses, err := st.ListZoneReplicationStatus(context.Background())
					if err != nil {
						t.Fatalf("ListZoneReplicationStatus after query mutation: %v", err)
					}
					_, afterPolicyErr := st.GetZoneReplicationPolicy(context.Background(), "z1")
					afterEvents, err := st.ListFailoverEvents(context.Background())
					if err != nil {
						t.Fatalf("ListFailoverEvents after query mutation: %v", err)
					}
					afterDesired, err := st.GetNodeDesiredState(context.Background(), "node-dc1-resolver")
					if err != nil {
						t.Fatalf("GetNodeDesiredState after query mutation: %v", err)
					}
					afterObserved, err := st.ListZoneObservedStateHistory(context.Background(), "z1", 50)
					if err != nil {
						t.Fatalf("ListZoneObservedStateHistory after query mutation: %v", err)
					}
					if len(afterStatuses) != len(beforeStatuses) || (beforePolicyErr == nil) != (afterPolicyErr == nil) || len(afterEvents) != len(beforeEvents) || len(afterObserved) != len(beforeObserved) || !reflect.DeepEqual(afterDesired, beforeDesired) {
						t.Fatalf("%s query mutation changed operational topology state: statuses %d/%d policyErr %v/%v events %d/%d observed %d/%d desired before=%#v after=%#v",
							tc.name, len(beforeStatuses), len(afterStatuses), beforePolicyErr, afterPolicyErr, len(beforeEvents), len(afterEvents), len(beforeObserved), len(afterObserved), beforeDesired, afterDesired)
					}
					if len(st.AuditEvents()) != beforeAudit {
						t.Fatalf("%s query mutation appended audits: before=%d after=%d", tc.name, beforeAudit, len(st.AuditEvents()))
					}
				})
			}
		})
	}
}

func TestTopologyOperationalReadEndpointsRejectRequestBodies(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "topology-operational-reader", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})

	createFailover := httptest.NewRequest(http.MethodPost, "/api/v1/topology/failover/record-event", bytes.NewBufferString(`{"siteId":"site-dc1","eventType":"manual","result":"recorded","detail":"operator evidence"}`))
	createFailover.Header.Set("Idempotency-Key", "test-topology-operational-read-failover")
	authorize(createFailover, token)
	createFailoverRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createFailoverRec, createFailover)
	if createFailoverRec.Code != http.StatusCreated {
		t.Fatalf("failover event create failed: %d body=%s", createFailoverRec.Code, createFailoverRec.Body.String())
	}
	var failoverEnvelope struct {
		Data models.FailoverEvent `json:"data"`
	}
	if err := json.Unmarshal(createFailoverRec.Body.Bytes(), &failoverEnvelope); err != nil {
		t.Fatalf("decode failover event: %v", err)
	}
	if failoverEnvelope.Data.ID == "" {
		t.Fatalf("failover event missing id: %#v", failoverEnvelope.Data)
	}

	cases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "zone replication policy",
			path:      "/api/v1/zones/z1/replication-policy",
			forbidden: []string{"replication-corp-internal", "tsig-corp-transfer", "node-dc2-auth2"},
		},
		{
			name:      "zone replication status",
			path:      "/api/v1/zones/z1/replication-status",
			forbidden: []string{"replication-status-corp-dc2", "corp.internal.", "node-dc2-auth2"},
		},
		{
			name:      "zone replication history",
			path:      "/api/v1/zones/z1/replication-history",
			forbidden: []string{"replication-status-corp-dc2", "corp.internal.", "node-dc2-auth2"},
		},
		{
			name:      "topology replication status",
			path:      "/api/v1/topology/replication-status",
			forbidden: []string{"replication-status-corp-dc2", "corp.internal.", "node-dc2-auth2"},
		},
		{
			name:      "topology replication history",
			path:      "/api/v1/topology/replication/history",
			forbidden: []string{"replication-status-corp-dc2", "corp.internal.", "node-dc2-auth2"},
		},
		{
			name:      "topology replication slo",
			path:      "/api/v1/topology/replication/slo",
			forbidden: []string{"replication-status-corp-dc2", "warningThresholdSeconds", "history"},
		},
		{
			name:      "tsig keys",
			path:      "/api/v1/topology/tsig-keys",
			forbidden: []string{"tsig-corp-transfer", "corp-transfer"},
		},
		{
			name:      "tsig custody",
			path:      "/api/v1/topology/tsig-keys/custody-status",
			forbidden: []string{"unencryptedKeys", "productionReadyForTSIGSecret"},
		},
		{
			name:      "tsig rotation due",
			path:      "/api/v1/topology/tsig-keys/rotation-due",
			forbidden: []string{"tsig-corp-transfer", "rotation"},
		},
		{
			name:      "failover events",
			path:      "/api/v1/topology/failover/events",
			forbidden: []string{failoverEnvelope.Data.ID, "operator evidence", "site-dc1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, strings.NewReader(`{"unexpected":true}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("expected request body rejection, got %d body=%s", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("response leaked topology operational marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestTopologyApplyDisabledByDefault(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/apply", nil)
	req.Header.Set("Idempotency-Key", "test-topology-apply-disabled")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected conflict, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTopologyApplyWritesDesiredStateWhenEnabled(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "topology-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{EnableTopologyApply: true})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/apply", nil)
	req.Header.Set("Idempotency-Key", "test-topology-apply-enabled")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected apply status: %d body=%s", rec.Code, rec.Body.String())
	}
	desired, err := st.GetNodeDesiredState(req.Context(), "node-dc1-resolver")
	if err != nil {
		t.Fatalf("expected topology desired state for resolver: %v", err)
	}
	if desired.ConfigVersion == "" || len(desired.AuthServers) == 0 {
		t.Fatalf("expected topology-derived desired state, got %#v", desired)
	}
}

func TestTopologyApplyRejectsDuplicateJSONBeforeDesiredStateMutation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "topology-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		EnableTopologyApply:                   true,
		RequireDeploymentPlanForTopologyApply: true,
	})
	before, err := st.GetNodeDesiredState(context.Background(), "node-dc1-resolver")
	if err != nil {
		t.Fatalf("GetNodeDesiredState before duplicate apply: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/apply", bytes.NewBufferString(`{"mode":"production","mode":"lab","deploymentPlanId":"ambiguous-plan"}`))
	req.Header.Set("Idempotency-Key", "test-topology-apply-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate topology apply JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-plan") {
		t.Fatalf("duplicate topology apply response reflected submitted deployment plan id: %s", rec.Body.String())
	}
	after, err := st.GetNodeDesiredState(context.Background(), "node-dc1-resolver")
	if err != nil {
		t.Fatalf("GetNodeDesiredState after duplicate apply: %v", err)
	}
	if after.ConfigVersion != before.ConfigVersion || after.Generation != before.Generation || after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("duplicate topology apply mutated desired state before=%#v after=%#v", before, after)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/topology/apply", bytes.NewBufferString(`{"mode":"lab"}`))
	valid.Header.Set("Idempotency-Key", "test-topology-apply-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid topology apply after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestTSIGKeyResponsesAreRedacted(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys", bytes.NewBufferString(`{"name":"corp-transfer"}`))
	req.Header.Set("Idempotency-Key", "test-tsig-create")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected TSIG create status: %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "secret\":\"") || strings.Contains(body, "hmac-sha256:") {
		t.Fatalf("TSIG response appears to expose secret: %s", body)
	}
	if !strings.Contains(body, `"secretRedacted":true`) {
		t.Fatalf("expected secretRedacted=true, got %s", body)
	}
}

func TestTSIGKeyMutationsRejectMachinePrincipalBeforeSecretMutation(t *testing.T) {
	st := store.NewSeedStore()
	humanToken := addAuthenticatedUser(t, st, "tsig-human-admin", []string{rbac.RoleDNSAdmin})
	owner, err := st.GetUserByUsername(context.Background(), "tsig-human-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: tokenHash, TokenPrefix: tokenPrefix, DisplayName: "tsig machine principal", OwnerUserID: owner.ID,
		Scopes: []string{string(rbac.PermissionTopologyTSIGWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})

	createSetup := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys", bytes.NewBufferString(`{"name":"human-created-tsig"}`))
	createSetup.Header.Set("Idempotency-Key", "test-tsig-human-create-setup")
	authorize(createSetup, humanToken)
	createSetupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSetupRec, createSetup)
	if createSetupRec.Code != http.StatusCreated {
		t.Fatalf("human TSIG setup status=%d body=%s", createSetupRec.Code, createSetupRec.Body.String())
	}
	var createEnvelope struct {
		Data models.TSIGKey `json:"data"`
	}
	if err := json.Unmarshal(createSetupRec.Body.Bytes(), &createEnvelope); err != nil {
		t.Fatalf("decode TSIG setup: %v", err)
	}
	keysBefore, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys before machine requests: %v", err)
	}
	keyBefore := createEnvelope.Data

	cases := []struct {
		name   string
		method string
		path   string
		body   string
		key    string
	}{
		{name: "create", method: http.MethodPost, path: "/api/v1/topology/tsig-keys", body: `{"name":"machine-created-tsig"}`, key: "test-tsig-machine-create"},
		{name: "rotate", method: http.MethodPost, path: "/api/v1/topology/tsig-keys/" + keyBefore.ID + "/rotate", key: "test-tsig-machine-rotate"},
		{name: "deprecate", method: http.MethodPost, path: "/api/v1/topology/tsig-keys/" + keyBefore.ID + "/deprecate", key: "test-tsig-machine-deprecate"},
		{name: "revoke-post", method: http.MethodPost, path: "/api/v1/topology/tsig-keys/" + keyBefore.ID + "/revoke", key: "test-tsig-machine-revoke-post"},
		{name: "revoke-delete", method: http.MethodDelete, path: "/api/v1/topology/tsig-keys/" + keyBefore.ID, key: "test-tsig-machine-revoke-delete"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body *bytes.Buffer
			if tc.body != "" {
				body = bytes.NewBufferString(tc.body)
			} else {
				body = bytes.NewBuffer(nil)
			}
			req := httptest.NewRequest(tc.method, tc.path, body)
			req.Header.Set("Idempotency-Key", tc.key)
			authorize(req, rawToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine TSIG %s status/code=%d/%s body=%s, want generic forbidden", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{rawToken, tokenHash, keyBefore.Secret, "machine-created-tsig"} {
				if forbidden != "" && strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine TSIG denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
		})
	}

	keysAfter, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys after machine requests: %v", err)
	}
	if !reflect.DeepEqual(keysBefore, keysAfter) {
		t.Fatalf("machine TSIG requests mutated keys before=%#v after=%#v", keysBefore, keysAfter)
	}
	if !hasAuditEvent(st.AuditEvents(), "authz.human_principal_required", "denied") {
		t.Fatalf("missing human-principal denial audit: %#v", st.AuditEvents())
	}
}

func TestTSIGCreateRejectsDuplicateJSONBeforeSecretStorage(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "tsig-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	before, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys before duplicate create: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys", bytes.NewBufferString(`{"name":"ambiguous-first","name":"ambiguous-last","algorithm":"hmac-sha256"}`))
	req.Header.Set("Idempotency-Key", "test-tsig-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate TSIG create JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate TSIG create response reflected submitted names: %s", rec.Body.String())
	}
	after, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys after duplicate create: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("duplicate TSIG create changed key count from %d to %d: %#v", len(before), len(after), after)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys", bytes.NewBufferString(`{"name":"valid-after-duplicate"}`))
	valid.Header.Set("Idempotency-Key", "test-tsig-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid TSIG create after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
	if strings.Contains(validRec.Body.String(), "secret\":\"") || strings.Contains(validRec.Body.String(), "hmac-sha256:") {
		t.Fatalf("valid TSIG create response leaked secret: %s", validRec.Body.String())
	}
}

func TestTSIGKeyMutationsRejectUnsupportedQueryBeforeSecretMutation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "tsig-query-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	beforeCreate, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys before query create: %v", err)
	}
	create := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys?name=query-shadow", bytes.NewBufferString(`{"name":"query-shadow"}`))
	create.Header.Set("Idempotency-Key", "test-tsig-query-create")
	authorize(create, token)
	createRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(createRec, create)

	if createRec.Code != http.StatusBadRequest || responseErrorCode(t, createRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query TSIG create status/code=%d/%s body=%s, want invalid query parameter", createRec.Code, responseErrorCode(t, createRec), createRec.Body.String())
	}
	if strings.Contains(createRec.Body.String(), "query-shadow") || strings.Contains(createRec.Body.String(), "secret\":\"") || strings.Contains(createRec.Body.String(), "hmac-sha256:") {
		t.Fatalf("query TSIG create response reflected request or leaked secret material: %s", createRec.Body.String())
	}
	createWithoutIDKey := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys?name=query-shadow-no-id", bytes.NewBufferString(`{"name":"query-shadow-no-id"}`))
	authorize(createWithoutIDKey, token)
	createWithoutIDKeyRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(createWithoutIDKeyRec, createWithoutIDKey)

	if createWithoutIDKeyRec.Code != http.StatusBadRequest || responseErrorCode(t, createWithoutIDKeyRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query TSIG create without idempotency status/code=%d/%s body=%s, want invalid query parameter", createWithoutIDKeyRec.Code, responseErrorCode(t, createWithoutIDKeyRec), createWithoutIDKeyRec.Body.String())
	}
	if strings.Contains(createWithoutIDKeyRec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("query TSIG create without idempotency reported idempotency before invalid query: %s", createWithoutIDKeyRec.Body.String())
	}
	if strings.Contains(createWithoutIDKeyRec.Body.String(), "query-shadow-no-id") || strings.Contains(createWithoutIDKeyRec.Body.String(), "secret\":\"") || strings.Contains(createWithoutIDKeyRec.Body.String(), "hmac-sha256:") {
		t.Fatalf("query TSIG create without idempotency response reflected request or leaked secret material: %s", createWithoutIDKeyRec.Body.String())
	}
	afterCreate, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys after query create: %v", err)
	}
	if len(afterCreate) != len(beforeCreate) {
		t.Fatalf("query TSIG create changed key count from %d to %d: %#v", len(beforeCreate), len(afterCreate), afterCreate)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys", bytes.NewBufferString(`{"name":"valid-before-query-rotate"}`))
	valid.Header.Set("Idempotency-Key", "test-tsig-query-valid-create")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid TSIG create status=%d body=%s", validRec.Code, validRec.Body.String())
	}
	keysBeforeRotate, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys before query rotate: %v", err)
	}
	if len(keysBeforeRotate) != len(beforeCreate)+1 {
		t.Fatalf("expected one valid key before query rotate, got %#v", keysBeforeRotate)
	}
	keyBeforeRotate := keysBeforeRotate[len(keysBeforeRotate)-1]
	findKey := func(keys []models.TSIGKey) (models.TSIGKey, bool) {
		for _, key := range keys {
			if key.ID == keyBeforeRotate.ID {
				return key, true
			}
		}
		return models.TSIGKey{}, false
	}

	rotate := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys/"+keyBeforeRotate.ID+"/rotate?secret=query-shadow", nil)
	rotate.Header.Set("Idempotency-Key", "test-tsig-query-rotate")
	authorize(rotate, token)
	rotateRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rotateRec, rotate)

	if rotateRec.Code != http.StatusBadRequest || responseErrorCode(t, rotateRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query TSIG rotate status/code=%d/%s body=%s, want invalid query parameter", rotateRec.Code, responseErrorCode(t, rotateRec), rotateRec.Body.String())
	}
	if strings.Contains(rotateRec.Body.String(), "query-shadow") || strings.Contains(rotateRec.Body.String(), "secret\":\"") || strings.Contains(rotateRec.Body.String(), "hmac-sha256:") {
		t.Fatalf("query TSIG rotate response reflected request or leaked secret material: %s", rotateRec.Body.String())
	}
	rotateWithoutIDKey := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys/"+keyBeforeRotate.ID+"/rotate?secret=query-shadow-no-id", nil)
	authorize(rotateWithoutIDKey, token)
	rotateWithoutIDKeyRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rotateWithoutIDKeyRec, rotateWithoutIDKey)

	if rotateWithoutIDKeyRec.Code != http.StatusBadRequest || responseErrorCode(t, rotateWithoutIDKeyRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query TSIG rotate without idempotency status/code=%d/%s body=%s, want invalid query parameter", rotateWithoutIDKeyRec.Code, responseErrorCode(t, rotateWithoutIDKeyRec), rotateWithoutIDKeyRec.Body.String())
	}
	if strings.Contains(rotateWithoutIDKeyRec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("query TSIG rotate without idempotency reported idempotency before invalid query: %s", rotateWithoutIDKeyRec.Body.String())
	}
	if strings.Contains(rotateWithoutIDKeyRec.Body.String(), "query-shadow-no-id") || strings.Contains(rotateWithoutIDKeyRec.Body.String(), "secret\":\"") || strings.Contains(rotateWithoutIDKeyRec.Body.String(), "hmac-sha256:") {
		t.Fatalf("query TSIG rotate without idempotency response reflected request or leaked secret material: %s", rotateWithoutIDKeyRec.Body.String())
	}
	keysAfterRotate, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys after query rotate: %v", err)
	}
	if len(keysAfterRotate) != len(keysBeforeRotate) {
		t.Fatalf("query TSIG rotate changed key count from %d to %d: %#v", len(keysBeforeRotate), len(keysAfterRotate), keysAfterRotate)
	}
	keyAfterRotate, ok := findKey(keysAfterRotate)
	if !ok {
		t.Fatalf("query TSIG rotate removed key %q: %#v", keyBeforeRotate.ID, keysAfterRotate)
	}
	if keyAfterRotate != keyBeforeRotate {
		t.Fatalf("query TSIG rotate changed key before=%#v after=%#v", keyBeforeRotate, keyAfterRotate)
	}

	deprecate := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys/"+keyBeforeRotate.ID+"/deprecate?status=deprecated", nil)
	deprecate.Header.Set("Idempotency-Key", "test-tsig-query-deprecate")
	authorize(deprecate, token)
	deprecateRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(deprecateRec, deprecate)

	if deprecateRec.Code != http.StatusBadRequest || responseErrorCode(t, deprecateRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query TSIG deprecate status/code=%d/%s body=%s, want invalid query parameter", deprecateRec.Code, responseErrorCode(t, deprecateRec), deprecateRec.Body.String())
	}
	deprecateWithoutIDKey := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys/"+keyBeforeRotate.ID+"/deprecate?status=deprecated", nil)
	authorize(deprecateWithoutIDKey, token)
	deprecateWithoutIDKeyRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(deprecateWithoutIDKeyRec, deprecateWithoutIDKey)

	if deprecateWithoutIDKeyRec.Code != http.StatusBadRequest || responseErrorCode(t, deprecateWithoutIDKeyRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query TSIG deprecate without idempotency status/code=%d/%s body=%s, want invalid query parameter", deprecateWithoutIDKeyRec.Code, responseErrorCode(t, deprecateWithoutIDKeyRec), deprecateWithoutIDKeyRec.Body.String())
	}
	if strings.Contains(deprecateWithoutIDKeyRec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("query TSIG deprecate without idempotency reported idempotency before invalid query: %s", deprecateWithoutIDKeyRec.Body.String())
	}
	keysAfterDeprecate, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys after query deprecate: %v", err)
	}
	keyAfterDeprecate, ok := findKey(keysAfterDeprecate)
	if !ok {
		t.Fatalf("query TSIG deprecate removed key %q: %#v", keyBeforeRotate.ID, keysAfterDeprecate)
	}
	if keyAfterDeprecate != keyBeforeRotate {
		t.Fatalf("query TSIG deprecate changed key before=%#v after=%#v", keyBeforeRotate, keyAfterDeprecate)
	}

	revoke := httptest.NewRequest(http.MethodDelete, "/api/v1/topology/tsig-keys/"+keyBeforeRotate.ID+"?status=revoked", nil)
	revoke.Header.Set("Idempotency-Key", "test-tsig-query-revoke")
	authorize(revoke, token)
	revokeRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(revokeRec, revoke)

	if revokeRec.Code != http.StatusBadRequest || responseErrorCode(t, revokeRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query TSIG revoke status/code=%d/%s body=%s, want invalid query parameter", revokeRec.Code, responseErrorCode(t, revokeRec), revokeRec.Body.String())
	}
	revokeWithoutIDKey := httptest.NewRequest(http.MethodDelete, "/api/v1/topology/tsig-keys/"+keyBeforeRotate.ID+"?status=revoked", nil)
	authorize(revokeWithoutIDKey, token)
	revokeWithoutIDKeyRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(revokeWithoutIDKeyRec, revokeWithoutIDKey)

	if revokeWithoutIDKeyRec.Code != http.StatusBadRequest || responseErrorCode(t, revokeWithoutIDKeyRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query TSIG revoke without idempotency status/code=%d/%s body=%s, want invalid query parameter", revokeWithoutIDKeyRec.Code, responseErrorCode(t, revokeWithoutIDKeyRec), revokeWithoutIDKeyRec.Body.String())
	}
	if strings.Contains(revokeWithoutIDKeyRec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("query TSIG revoke without idempotency reported idempotency before invalid query: %s", revokeWithoutIDKeyRec.Body.String())
	}
	keysAfterRevoke, err := st.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys after query revoke: %v", err)
	}
	keyAfterRevoke, ok := findKey(keysAfterRevoke)
	if !ok {
		t.Fatalf("query TSIG revoke removed key %q: %#v", keyBeforeRotate.ID, keysAfterRevoke)
	}
	if keyAfterRevoke != keyBeforeRotate {
		t.Fatalf("query TSIG revoke changed key before=%#v after=%#v", keyBeforeRotate, keyAfterRevoke)
	}
}

func TestFailoverEventRejectsDuplicateJSONBeforeEvidenceStorage(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "failover-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	before, err := st.ListFailoverEvents(context.Background())
	if err != nil {
		t.Fatalf("ListFailoverEvents before duplicate record: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/failover/record-event", bytes.NewBufferString(`{"siteId":"site-dc1","eventType":"failed-over","eventType":"recovered","result":"ambiguous-first","result":"ambiguous-last","detail":"operator evidence"}`))
	req.Header.Set("Idempotency-Key", "test-failover-event-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate failover event JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate failover event response reflected submitted results: %s", rec.Body.String())
	}
	after, err := st.ListFailoverEvents(context.Background())
	if err != nil {
		t.Fatalf("ListFailoverEvents after duplicate record: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("duplicate failover event changed count from %d to %d: %#v", len(before), len(after), after)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/topology/failover/record-event", bytes.NewBufferString(`{"siteId":"site-dc1","eventType":"manual","result":"recorded","detail":"operator evidence"}`))
	valid.Header.Set("Idempotency-Key", "test-failover-event-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid failover event after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestZoneReplicationCheckRejectsDuplicateJSONBeforeStatusStorage(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "replication-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		EnableReplicationChecks: true,
		ReplicationCheckTimeout: time.Millisecond,
	})
	before, err := st.GetZoneReplicationStatus(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneReplicationStatus before duplicate check: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/replication-status/check", bytes.NewBufferString(`{"sourceAddress":"","sourceAddress":"127.0.0.1:1","targetAddress":"127.0.0.1:1","zoneName":"corp.internal.","policyId":"ambiguous-policy"}`))
	req.Header.Set("Idempotency-Key", "test-replication-check-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate replication check JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-policy") {
		t.Fatalf("duplicate replication check response reflected submitted policy id: %s", rec.Body.String())
	}
	after, err := st.GetZoneReplicationStatus(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneReplicationStatus after duplicate check: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("duplicate replication check changed status count from %d to %d: %#v", len(before), len(after), after)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/replication-status/check", bytes.NewBufferString(`{"sourceAddress":"127.0.0.1:1","targetAddress":"127.0.0.1:1","zoneName":"corp.internal.","policyId":"valid-after-duplicate"}`))
	valid.Header.Set("Idempotency-Key", "test-replication-check-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid replication check after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestTSIGEncryptionRequiredBlocksCreateWithoutManager(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "tsig-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{SecretsRequireTSIGEncryption: true})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys", bytes.NewBufferString(`{"name":"corp-transfer"}`))
	req.Header.Set("Idempotency-Key", "test-tsig-encryption-required")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected conflict when encryption required, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTSIGCustodyStatusReportsUnencryptedKeys(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	for index, name := range []string{"corp-transfer-primary", "corp-transfer-secondary"} {
		create := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys", bytes.NewBufferString(`{"name":"`+name+`"}`))
		create.Header.Set("Idempotency-Key", "test-tsig-custody-create-"+name)
		authorize(create, token)
		createRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(createRec, create)
		if createRec.Code != http.StatusCreated {
			t.Fatalf("unexpected create %d status: %d body=%s", index, createRec.Code, createRec.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/topology/tsig-keys/custody-status", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected custody status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.TSIGCustodyStatus `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode custody status: %v", err)
	}
	if envelope.Data.UnencryptedKeys != 2 {
		t.Fatalf("expected two unencrypted keys, got %#v", envelope.Data)
	}
	seen := make(map[string]struct{}, len(envelope.Data.Warnings))
	for _, warning := range envelope.Data.Warnings {
		if _, duplicate := seen[warning]; duplicate {
			t.Fatalf("custody status contains duplicate warning %q: %#v", warning, envelope.Data.Warnings)
		}
		seen[warning] = struct{}{}
	}
	body := rec.Body.String()
	if strings.Contains(body, "secret\":\"") || strings.Contains(body, "hmac-sha256:") {
		t.Fatalf("custody status leaked secret: %s", body)
	}
}

func TestTSIGCreateStoresEncryptedWhenManagerEnabled(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "tsig-secure-admin", []string{rbac.RoleDNSAdmin})
	manager := mustTestSecretsManager(t)
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{SecretsManager: manager})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/tsig-keys", bytes.NewBufferString(`{"name":"corp-transfer"}`))
	req.Header.Set("Idempotency-Key", "test-tsig-encrypted-create")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected create status: %d body=%s", rec.Code, rec.Body.String())
	}
	keys, err := st.ListTSIGKeys(req.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].EncryptionStatus != secrets.StatusEncrypted || keys[0].EncryptionKeyID != "test-key" {
		t.Fatalf("expected encrypted key metadata, got %#v", keys)
	}
	if strings.Contains(rec.Body.String(), "secret\":\"") {
		t.Fatalf("response leaked secret: %s", rec.Body.String())
	}
}

func mustTestSecretsManager(t *testing.T) *secrets.Manager {
	t.Helper()
	manager, err := secrets.New(secrets.Config{
		Mode:          secrets.ModeDevAuto,
		KeyFile:       filepath.Join(t.TempDir(), "secrets.key"),
		KeyID:         "test-key",
		DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("secrets manager: %v", err)
	}
	return manager
}
