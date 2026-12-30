package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestProviderMutationQuarantineEvidenceDropsPartialRecordEvidence(t *testing.T) {
	attempt := store.ZoneProviderMutationAttempt{Operation: string(dns.OperationUpsertRecordSet)}
	for _, result := range []dns.ApplyResult{
		{Readback: &models.ProviderReadbackEvidence{ObservedHash: strings.Repeat("a", 64)}},
		{Readback: &models.ProviderReadbackEvidence{ObservedSerial: 44}},
	} {
		observedHash, observedSerial := providerMutationQuarantineEvidence(attempt, result)
		if observedHash != "" || observedSerial != 0 {
			t.Fatalf("partial record evidence retained hash=%q serial=%d", observedHash, observedSerial)
		}
	}

	observedHash, observedSerial := providerMutationQuarantineEvidence(attempt, dns.ApplyResult{
		Readback: &models.ProviderReadbackEvidence{ObservedHash: strings.Repeat("b", 64), ObservedSerial: 44},
	})
	if observedHash != strings.Repeat("b", 64) || observedSerial != 44 {
		t.Fatalf("complete record evidence hash=%q serial=%d", observedHash, observedSerial)
	}

	observedHash, observedSerial = providerMutationQuarantineEvidence(store.ZoneProviderMutationAttempt{Operation: string(dns.OperationDeleteZone)}, dns.ApplyResult{
		Readback: &models.ProviderReadbackEvidence{ObservedHash: strings.Repeat("c", 64)},
	})
	if observedHash != strings.Repeat("c", 64) || observedSerial != 0 {
		t.Fatalf("delete-zone absence evidence hash=%q serial=%d", observedHash, observedSerial)
	}
}

func TestProviderMutationReconciliationRequiresAuthorizationExactInputAndFreshReadback(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "provider-reconcile-admin", []string{rbac.RolePlatformAdmin})
	appOwnerToken := addAuthenticatedUser(t, st, "provider-reconcile-app-owner", []string{rbac.RoleAppOwner})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{Provider: base}
	srv := newTestServerWithConfig(st, provider, true, false)
	attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-reconcile-api")
	listPath := "/api/v1/zones/z2/provider-mutations"
	reconcilePath := fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID)

	deniedList := httptest.NewRequest(http.MethodGet, listPath, nil)
	authorize(deniedList, appOwnerToken)
	deniedListRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(deniedListRecorder, deniedList)
	if deniedListRecorder.Code != http.StatusForbidden {
		t.Fatalf("unauthorized reconciliation inventory=%d body=%s", deniedListRecorder.Code, deniedListRecorder.Body.String())
	}
	deniedReconcile := httptest.NewRequest(http.MethodPost, reconcilePath, bytes.NewBufferString(`{"reason":"operator verified exact provider state"}`))
	deniedReconcile.Header.Set("Idempotency-Key", "provider-reconcile-denied")
	authorize(deniedReconcile, appOwnerToken)
	deniedReconcileRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(deniedReconcileRecorder, deniedReconcile)
	if deniedReconcileRecorder.Code != http.StatusForbidden {
		t.Fatalf("unauthorized reconciliation=%d body=%s", deniedReconcileRecorder.Code, deniedReconcileRecorder.Body.String())
	}

	list := httptest.NewRequest(http.MethodGet, listPath, nil)
	authorize(list, adminToken)
	listRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRecorder, list)
	if listRecorder.Code != http.StatusOK || !strings.Contains(listRecorder.Body.String(), attempt.ID) || !strings.Contains(listRecorder.Body.String(), `"status":"ambiguous"`) {
		t.Fatalf("reconciliation inventory=%d body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	for _, forbidden := range []string{"managerStateHash", "managerZoneMetadataHash", "expectedStateHash", "observedStateHash", "10.30.10.21", "10.30.10.22"} {
		if strings.Contains(listRecorder.Body.String(), forbidden) {
			t.Fatalf("reconciliation inventory exposed %q: %s", forbidden, listRecorder.Body.String())
		}
	}

	missingKey := httptest.NewRequest(http.MethodPost, reconcilePath, bytes.NewBufferString(`{"reason":"operator verified exact provider state"}`))
	authorize(missingKey, adminToken)
	missingKeyRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(missingKeyRecorder, missingKey)
	if missingKeyRecorder.Code != http.StatusBadRequest {
		t.Fatalf("missing reconciliation idempotency key=%d body=%s", missingKeyRecorder.Code, missingKeyRecorder.Body.String())
	}
	unknownField := httptest.NewRequest(http.MethodPost, reconcilePath, bytes.NewBufferString(`{"reason":"operator verified exact provider state","force":true}`))
	unknownField.Header.Set("Idempotency-Key", "provider-reconcile-unknown-field")
	authorize(unknownField, adminToken)
	unknownRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unknownRecorder, unknownField)
	if unknownRecorder.Code != http.StatusBadRequest {
		t.Fatalf("unknown reconciliation field=%d body=%s", unknownRecorder.Code, unknownRecorder.Body.String())
	}
	duplicateReason := httptest.NewRequest(http.MethodPost, reconcilePath, bytes.NewBufferString(`{"reason":"operator supplied ambiguous release text","reason":"operator verified exact provider state"}`))
	duplicateReason.Header.Set("Idempotency-Key", "provider-reconcile-duplicate-reason")
	authorize(duplicateReason, adminToken)
	duplicateReasonRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateReasonRecorder, duplicateReason)
	if duplicateReasonRecorder.Code != http.StatusBadRequest || !strings.Contains(duplicateReasonRecorder.Body.String(), `"code":"INVALID_JSON"`) {
		t.Fatalf("duplicate reconciliation reason=%d body=%s", duplicateReasonRecorder.Code, duplicateReasonRecorder.Body.String())
	}
	if provider.calls != 0 {
		t.Fatalf("duplicate reconciliation reason reached provider read-back: calls=%d", provider.calls)
	}
	invalidReason := httptest.NewRequest(http.MethodPost, reconcilePath, bytes.NewBufferString(`{"reason":"short"}`))
	invalidReason.Header.Set("Idempotency-Key", "provider-reconcile-short-reason")
	authorize(invalidReason, adminToken)
	invalidReasonRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(invalidReasonRecorder, invalidReason)
	if invalidReasonRecorder.Code != http.StatusBadRequest || !strings.Contains(invalidReasonRecorder.Body.String(), `"field":"reason"`) {
		t.Fatalf("invalid reconciliation reason=%d body=%s", invalidReasonRecorder.Code, invalidReasonRecorder.Body.String())
	}

	body := `{"reason":"operator verified exact provider state"}`
	reconcile := httptest.NewRequest(http.MethodPost, reconcilePath, bytes.NewBufferString(body))
	reconcile.Header.Set("Idempotency-Key", "provider-reconcile-api-0001")
	authorize(reconcile, adminToken)
	reconcileRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(reconcileRecorder, reconcile)
	if reconcileRecorder.Code != http.StatusOK || !strings.Contains(reconcileRecorder.Body.String(), `"status":"succeeded"`) || !strings.Contains(reconcileRecorder.Body.String(), `"readbackStatus":"verified"`) {
		t.Fatalf("verified reconciliation=%d body=%s", reconcileRecorder.Code, reconcileRecorder.Body.String())
	}
	if provider.calls != 1 {
		t.Fatalf("provider reconciliation read-back calls=%d, want 1", provider.calls)
	}

	replay := httptest.NewRequest(http.MethodPost, reconcilePath, bytes.NewBufferString(body))
	replay.Header.Set("Idempotency-Key", "provider-reconcile-api-0001")
	authorize(replay, adminToken)
	replayRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRecorder, replay)
	if replayRecorder.Code != http.StatusOK || provider.calls != 1 {
		t.Fatalf("exact reconciliation replay=%d calls=%d body=%s", replayRecorder.Code, provider.calls, replayRecorder.Body.String())
	}
	changedReplay := httptest.NewRequest(http.MethodPost, reconcilePath, bytes.NewBufferString(`{"reason":"operator supplied a changed reconciliation reason"}`))
	changedReplay.Header.Set("Idempotency-Key", "provider-reconcile-api-0001")
	authorize(changedReplay, adminToken)
	changedReplayRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(changedReplayRecorder, changedReplay)
	if changedReplayRecorder.Code != http.StatusConflict || provider.calls != 1 {
		t.Fatalf("changed reconciliation replay=%d calls=%d body=%s", changedReplayRecorder.Code, provider.calls, changedReplayRecorder.Body.String())
	}

	resolvedList := httptest.NewRequest(http.MethodGet, listPath, nil)
	authorize(resolvedList, adminToken)
	resolvedListRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(resolvedListRecorder, resolvedList)
	if resolvedListRecorder.Code != http.StatusOK || !strings.Contains(resolvedListRecorder.Body.String(), `"data":[]`) {
		t.Fatalf("resolved reconciliation inventory=%d body=%s", resolvedListRecorder.Code, resolvedListRecorder.Body.String())
	}
	var auditCount int
	for _, event := range st.AuditEvents() {
		if event.Action == "zone.provider_mutation.reconciled" {
			auditCount++
		}
	}
	if auditCount != 1 {
		t.Fatalf("provider reconciliation audit count=%d, want 1", auditCount)
	}
}

func TestProviderMutationClearMarksAmbiguousFailedWithoutProviderReadback(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "provider-clear-admin", []string{rbac.RolePlatformAdmin})
	appOwnerToken := addAuthenticatedUser(t, st, "provider-clear-app-owner", []string{rbac.RoleAppOwner})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{Provider: base}
	srv := newTestServerWithConfig(st, provider, true, false)
	attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-clear-api")
	clearPath := fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/clear", attempt.ID)
	body := `{"reason":"operator confirmed no safe provider success proof exists"}`

	denied := httptest.NewRequest(http.MethodPost, clearPath, bytes.NewBufferString(body))
	denied.Header.Set("Idempotency-Key", "provider-clear-denied")
	authorize(denied, appOwnerToken)
	deniedRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(deniedRecorder, denied)
	if deniedRecorder.Code != http.StatusForbidden {
		t.Fatalf("unauthorized clear=%d body=%s", deniedRecorder.Code, deniedRecorder.Body.String())
	}
	if provider.calls != 0 {
		t.Fatalf("unauthorized clear reached provider read-back: calls=%d", provider.calls)
	}

	unknownField := httptest.NewRequest(http.MethodPost, clearPath, bytes.NewBufferString(`{"reason":"operator confirmed no safe provider success proof exists","force":true}`))
	unknownField.Header.Set("Idempotency-Key", "provider-clear-unknown-field")
	authorize(unknownField, adminToken)
	unknownRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unknownRecorder, unknownField)
	if unknownRecorder.Code != http.StatusBadRequest || provider.calls != 0 {
		t.Fatalf("unknown clear field=%d calls=%d body=%s", unknownRecorder.Code, provider.calls, unknownRecorder.Body.String())
	}

	clear := httptest.NewRequest(http.MethodPost, clearPath, bytes.NewBufferString(body))
	clear.Header.Set("Idempotency-Key", "provider-clear-api-0001")
	authorize(clear, adminToken)
	clearRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(clearRecorder, clear)
	if clearRecorder.Code != http.StatusOK || !strings.Contains(clearRecorder.Body.String(), `"status":"failed"`) ||
		!strings.Contains(clearRecorder.Body.String(), `"errorCode":"OPERATOR_CLEARED_PROVIDER_MUTATION"`) ||
		!strings.Contains(clearRecorder.Body.String(), `"readbackStatus":"operator_cleared"`) {
		t.Fatalf("operator clear=%d body=%s", clearRecorder.Code, clearRecorder.Body.String())
	}
	for _, forbidden := range []string{"expectedStateHash", "observedStateHash", "10.30.10.21", "10.30.10.22"} {
		if strings.Contains(clearRecorder.Body.String(), forbidden) {
			t.Fatalf("operator clear response exposed %q: %s", forbidden, clearRecorder.Body.String())
		}
	}
	if provider.calls != 0 {
		t.Fatalf("operator clear reached provider read-back: calls=%d", provider.calls)
	}
	persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
	if err != nil || persisted.Status != store.ZoneProviderMutationFailed ||
		persisted.ErrorCode != "OPERATOR_CLEARED_PROVIDER_MUTATION" ||
		persisted.ObservedStateHash != "" || persisted.ObservedSerial != 0 {
		t.Fatalf("cleared attempt/error=%#v/%v", persisted, err)
	}

	replay := httptest.NewRequest(http.MethodPost, clearPath, bytes.NewBufferString(body))
	replay.Header.Set("Idempotency-Key", "provider-clear-api-0001")
	authorize(replay, adminToken)
	replayRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRecorder, replay)
	if replayRecorder.Code != http.StatusOK || provider.calls != 0 {
		t.Fatalf("exact clear replay=%d calls=%d body=%s", replayRecorder.Code, provider.calls, replayRecorder.Body.String())
	}
	changedReplay := httptest.NewRequest(http.MethodPost, clearPath, bytes.NewBufferString(`{"reason":"operator supplied a changed clear decision reason"}`))
	changedReplay.Header.Set("Idempotency-Key", "provider-clear-api-0001")
	authorize(changedReplay, adminToken)
	changedRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(changedRecorder, changedReplay)
	if changedRecorder.Code != http.StatusConflict || provider.calls != 0 {
		t.Fatalf("changed clear replay=%d calls=%d body=%s", changedRecorder.Code, provider.calls, changedRecorder.Body.String())
	}

	list := httptest.NewRequest(http.MethodGet, "/api/v1/zones/z2/provider-mutations", nil)
	authorize(list, adminToken)
	listRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRecorder, list)
	if listRecorder.Code != http.StatusOK || !strings.Contains(listRecorder.Body.String(), `"data":[]`) {
		t.Fatalf("cleared inventory=%d body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	var clearAudits int
	for _, event := range st.AuditEvents() {
		if event.Action == "zone.provider_mutation.cleared" {
			clearAudits++
		}
	}
	if clearAudits != 1 {
		t.Fatalf("provider clear audit count=%d, want 1", clearAudits)
	}
}

func TestProviderMutationInventoryRejectsUnexpectedBodyBeforeListing(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-list-body", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	srv := newTestServerWithConfig(st, base, true, false)
	attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-reconcile-list-body")
	auditsBefore := len(st.AuditEvents())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones/z2/provider-mutations", bytes.NewBufferString(`{"status":"ambiguous"}`))
	authorize(req, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, req)

	if recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("provider mutation inventory with body=%d code=%s body=%s, want body-not-allowed",
			recorder.Code, responseErrorCode(t, recorder), recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), attempt.ID) {
		t.Fatalf("body-bearing provider mutation inventory exposed attempt %q: %s", attempt.ID, recorder.Body.String())
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("body-bearing provider mutation inventory appended audits: before=%d after=%d events=%#v",
			auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestProviderMutationInventoryRejectsUnsupportedQueryBeforeListing(t *testing.T) {
	for _, testCase := range []struct {
		name string
		path string
	}{
		{name: "unsupported filter", path: "/api/v1/zones/z2/provider-mutations?attemptId=provider-reconcile-query-secret"},
		{name: "malformed query", path: "/api/v1/zones/z2/provider-mutations?attemptId=%zz"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "provider-reconcile-list-query", []string{rbac.RolePlatformAdmin})
			base := seededProdProvider()
			srv := newTestServerWithConfig(st, base, true, false)
			attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-reconcile-list-query")
			auditsBefore := len(st.AuditEvents())

			req := httptest.NewRequest(http.MethodGet, testCase.path, nil)
			authorize(req, token)
			recorder := httptest.NewRecorder()
			srv.Handler().ServeHTTP(recorder, req)

			if recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("provider mutation inventory query=%d code=%s body=%s, want invalid query",
					recorder.Code, responseErrorCode(t, recorder), recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), attempt.ID) || strings.Contains(recorder.Body.String(), "provider-reconcile-query-secret") {
				t.Fatalf("query-bearing provider mutation inventory leaked attempt or query material: %s", recorder.Body.String())
			}
			persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
			if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous || persisted.ObservedStateHash != "" || persisted.ObservedSerial != 0 {
				t.Fatalf("query-bearing provider mutation inventory changed attempt state/error=%#v/%v", persisted, err)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("query-bearing provider mutation inventory appended audits: before=%d after=%d events=%#v",
					auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func TestProviderMutationInventoryRejectsMalformedZonePathBeforeListing(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-list-path", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	srv := newTestServerWithConfig(st, base, true, false)
	attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-reconcile-list-path")
	auditsBefore := len(st.AuditEvents())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones/z2%0A/provider-mutations", nil)
	authorize(req, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, req)

	if recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "ZONE_PROVIDER_MUTATION_IDENTITY_INVALID" {
		t.Fatalf("provider mutation inventory malformed path=%d code=%s body=%s, want invalid identity",
			recorder.Code, responseErrorCode(t, recorder), recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), attempt.ID) || strings.Contains(recorder.Body.String(), "z2") {
		t.Fatalf("malformed provider mutation inventory path leaked attempt or path material: %s", recorder.Body.String())
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("malformed provider mutation inventory path appended audits: before=%d after=%d events=%#v",
			auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestProviderMutationPathIdentityRejectsDelimitersAndWhitespace(t *testing.T) {
	for _, value := range []string{"z2", "zpm-1", "0b39a3d1-56da-4b6c-9e3f-8d521a0f45cf", "zone.identity_1"} {
		if !validProviderMutationPathIdentity(value) {
			t.Fatalf("validProviderMutationPathIdentity(%q) = false, want true", value)
		}
	}
	for _, value := range []string{
		".",
		"..",
		"z 2",
		"z2/attempt",
		"z2\\attempt",
		"z2?attempt",
		"z2#attempt",
		"z2%2Fattempt",
		"z2:attempt",
	} {
		if validProviderMutationPathIdentity(value) {
			t.Fatalf("validProviderMutationPathIdentity(%q) = true, want false", value)
		}
	}
}

func TestProviderMutationReconciliationRejectsUnsupportedQueryBeforeBodyDecode(t *testing.T) {
	for _, testCase := range []struct {
		name           string
		action         string
		idempotencyKey string
	}{
		{name: "reconcile without idempotency key", action: "reconcile"},
		{name: "reconcile with idempotency key", action: "reconcile", idempotencyKey: "provider-reconcile-query-0001"},
		{name: "clear without idempotency key", action: "clear"},
		{name: "clear with idempotency key", action: "clear", idempotencyKey: "provider-clear-query-0001"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "provider-reconcile-query", []string{rbac.RolePlatformAdmin})
			base := seededProdProvider()
			provider := &workflowReadbackProvider{Provider: base}
			srv := newTestServerWithConfig(st, provider, true, false)
			attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-reconcile-query-"+testCase.action)
			auditsBefore := len(st.AuditEvents())

			req := httptest.NewRequest(http.MethodPost,
				fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/%s?reason=query-reason-secret", attempt.ID, testCase.action),
				bytes.NewBufferString(`{"reason":`))
			if testCase.idempotencyKey != "" {
				req.Header.Set("Idempotency-Key", testCase.idempotencyKey)
			}
			authorize(req, token)
			recorder := httptest.NewRecorder()

			srv.Handler().ServeHTTP(recorder, req)

			if recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing provider mutation %s=%d code=%s body=%s, want invalid query",
					testCase.action, recorder.Code, responseErrorCode(t, recorder), recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("query-bearing provider mutation %s returned idempotency-key error before query rejection: %s", testCase.action, recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), "query-reason-secret") || strings.Contains(recorder.Body.String(), attempt.ID) {
				t.Fatalf("query-bearing provider mutation %s leaked query or attempt material: %s", testCase.action, recorder.Body.String())
			}
			if provider.calls != 0 {
				t.Fatalf("query-bearing provider mutation %s reached provider read-back: calls=%d", testCase.action, provider.calls)
			}
			persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
			if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous || persisted.ObservedStateHash != "" || persisted.ObservedSerial != 0 {
				t.Fatalf("query-bearing provider mutation %s changed attempt state/error=%#v/%v", testCase.action, persisted, err)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("query-bearing provider mutation %s appended audits: before=%d after=%d events=%#v",
					testCase.action, auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func TestProviderMutationReconciliationRejectsMachinePrincipalBeforeAttemptMutation(t *testing.T) {
	for _, action := range []string{"reconcile", "clear"} {
		t.Run(action, func(t *testing.T) {
			st := store.NewSeedStore()
			_ = addAuthenticatedUser(t, st, "provider-reconcile-machine-owner-"+action, []string{rbac.RolePlatformAdmin})
			owner, err := st.GetUserByUsername(context.Background(), "provider-reconcile-machine-owner-"+action)
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   tokenHash,
				TokenPrefix: tokenPrefix,
				DisplayName: "machine provider reconciliation administrator",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionDNSApply)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			base := seededProdProvider()
			provider := &workflowReadbackProvider{Provider: base}
			srv := newTestServerWithConfig(st, provider, true, false)
			attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-reconcile-machine-"+action)
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(http.MethodPost,
				fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/%s", attempt.ID, action),
				bytes.NewBufferString(`{"reason":"machine attempted provider reconciliation"}`))
			req.Header.Set("Idempotency-Key", "provider-reconcile-machine-denial-"+action)
			authorize(req, rawToken)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine provider %s status/code=%d/%s body=%s, want generic forbidden", action, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{rawToken, tokenHash, "machine provider", attempt.ID} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine provider %s denial exposed forbidden marker %q: %s", action, forbidden, rec.Body.String())
				}
			}
			if provider.calls != 0 {
				t.Fatalf("machine provider %s reached provider read-back: calls=%d", action, provider.calls)
			}
			persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
			if err != nil {
				t.Fatalf("GetZoneProviderMutation after machine %s: %v", action, err)
			}
			if persisted.Status != attempt.Status || persisted.ObservedStateHash != attempt.ObservedStateHash ||
				persisted.ObservedSerial != attempt.ObservedSerial || persisted.ErrorCode != attempt.ErrorCode {
				t.Fatalf("machine provider %s mutated attempt before=%#v after=%#v", action, attempt, persisted)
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

func TestProviderMutationReconciliationRejectsMalformedPathBeforeBodyDecode(t *testing.T) {
	for _, testCase := range []struct {
		name string
		path string
	}{
		{name: "zone id control", path: "/api/v1/zones/z2%%0A/provider-mutations/%s/reconcile"},
		{name: "attempt id control", path: "/api/v1/zones/z2/provider-mutations/%s%%0A/reconcile"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "provider-reconcile-path", []string{rbac.RolePlatformAdmin})
			base := seededProdProvider()
			provider := &workflowReadbackProvider{Provider: base}
			srv := newTestServerWithConfig(st, provider, true, false)
			attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-reconcile-path")
			auditsBefore := len(st.AuditEvents())

			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf(testCase.path, attempt.ID), bytes.NewBufferString(`{"reason":`))
			req.Header.Set("Idempotency-Key", "provider-reconcile-path-0001")
			authorize(req, token)
			recorder := httptest.NewRecorder()
			srv.Handler().ServeHTTP(recorder, req)

			if recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "ZONE_PROVIDER_MUTATION_IDENTITY_INVALID" {
				t.Fatalf("provider mutation reconciliation malformed path=%d code=%s body=%s, want invalid identity",
					recorder.Code, responseErrorCode(t, recorder), recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), attempt.ID) || strings.Contains(recorder.Body.String(), "z2") {
				t.Fatalf("malformed reconciliation path leaked attempt or path material: %s", recorder.Body.String())
			}
			if provider.calls != 0 {
				t.Fatalf("malformed reconciliation path reached provider read-back: calls=%d", provider.calls)
			}
			persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
			if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous || persisted.ObservedStateHash != "" || persisted.ObservedSerial != 0 {
				t.Fatalf("malformed reconciliation path changed attempt state/error=%#v/%v", persisted, err)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("malformed reconciliation path appended audits: before=%d after=%d events=%#v",
					auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func TestProviderMutationReconciliationMismatchStaysQuarantinedAndRedacted(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-mismatch", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{Provider: base}
	srv := newTestServerWithConfig(st, provider, true, false)
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(context.Background(), store.ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: base.Name(),
		Operation: string(dns.OperationUpsertRecordSet), Scope: store.ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: providerReconciliationZoneMetadataHash(t, baseline.ZoneName),
		ExpectedStateHash:       strings.Repeat("9", 64),
	}, providerReconciliationAudit("zone.provider_mutation.started", "provider-reconcile-mismatch-start"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(context.Background(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, providerReconciliationAudit("zone.provider_mutation.ambiguous", "provider-reconcile-mismatch-ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(`{"reason":"operator verified exact provider state"}`))
	req.Header.Set("Idempotency-Key", "provider-reconcile-mismatch-0001")
	authorize(req, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), `"code":"ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH"`) {
		t.Fatalf("mismatched reconciliation=%d body=%s", recorder.Code, recorder.Body.String())
	}
	for _, secret := range []string{"10.30.10.21", "10.30.10.22", strings.Repeat("9", 64)} {
		if strings.Contains(recorder.Body.String(), secret) {
			t.Fatalf("mismatched reconciliation leaked %q: %s", secret, recorder.Body.String())
		}
	}
	persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
	if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous {
		t.Fatalf("mismatched reconciliation state/error=%#v/%v", persisted, err)
	}
	if provider.calls != 1 {
		t.Fatalf("mismatched reconciliation read-back calls=%d, want 1", provider.calls)
	}
	var failureAudits int
	for _, event := range st.AuditEvents() {
		if event.Action != "zone.provider_mutation.reconciliation_failed" {
			continue
		}
		failureAudits++
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("marshal reconciliation failure audit: %v", err)
		}
		for _, forbidden := range []string{"10.30.10.21", "10.30.10.22", attempt.ExpectedStateHash} {
			if strings.Contains(string(encoded), forbidden) {
				t.Fatalf("reconciliation failure audit leaked %q: %s", forbidden, encoded)
			}
		}
	}
	if failureAudits != 1 {
		t.Fatalf("reconciliation failure audit count=%d, want 1", failureAudits)
	}
}

func TestProviderMutationReconciliationRejectsAliasRRSetReadback(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-alias", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{
		Provider: base,
		readZone: func(ctx context.Context, zoneName string) (dns.Zone, error) {
			zone, err := base.ReadZone(ctx, zoneName)
			if err != nil {
				return dns.Zone{}, err
			}
			for _, recordSet := range zone.Records {
				if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey("api", models.RecordTypeA) {
					alias := dns.CloneRecordSet(recordSet)
					alias.Type = models.RecordType("a")
					zone.Records = append(zone.Records, alias)
					break
				}
			}
			return zone, nil
		},
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	attempt := seedAmbiguousProviderReconciliationAttempt(t, st, base, "provider-reconcile-alias")

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(`{"reason":"operator verified exact provider state"}`))
	req.Header.Set("Idempotency-Key", "provider-reconcile-alias-0001")
	authorize(req, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), `"code":"ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH"`) {
		t.Fatalf("alias RRset reconciliation=%d body=%s", recorder.Code, recorder.Body.String())
	}
	persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
	if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous || persisted.ObservedStateHash != "" || persisted.ObservedSerial != 0 {
		t.Fatalf("alias RRset reconciliation state/error=%#v/%v", persisted, err)
	}
	if provider.calls != 1 {
		t.Fatalf("alias RRset reconciliation read-back calls=%d, want 1", provider.calls)
	}
	for _, event := range st.AuditEvents() {
		if event.Action == "zone.provider_mutation.reconciled" {
			t.Fatalf("alias RRset reconciliation wrote success audit: %#v", event)
		}
	}
}

func TestProviderMutationReconciliationRequiresSerialEvidenceForNonDelete(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-zero-serial", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{
		Provider: base,
		readZone: func(ctx context.Context, zoneName string) (dns.Zone, error) {
			zone, err := base.ReadZone(ctx, zoneName)
			if err != nil {
				return dns.Zone{}, err
			}
			zone.Serial = 0
			return zone, nil
		},
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	attempt := seedAmbiguousProviderReconciliationAttempt(t, st, provider, "provider-reconcile-zero-serial")

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(`{"reason":"operator verified exact provider state"}`))
	req.Header.Set("Idempotency-Key", "provider-reconcile-zero-serial")
	authorize(req, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), `"code":"ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH"`) {
		t.Fatalf("zero-serial reconciliation=%d body=%s", recorder.Code, recorder.Body.String())
	}
	persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
	if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous || persisted.ObservedStateHash != "" || persisted.ObservedSerial != 0 {
		t.Fatalf("zero-serial reconciliation state/error=%#v/%v", persisted, err)
	}
	if provider.calls != 2 {
		t.Fatalf("zero-serial reconciliation read-back calls=%d, want seed plus reconcile reads", provider.calls)
	}
	for _, event := range st.AuditEvents() {
		if event.Action == "zone.provider_mutation.reconciled" {
			t.Fatalf("zero-serial reconciliation wrote success audit: %#v", event)
		}
	}
}

func TestProviderMutationReconciliationRequiresSerialEvidenceForRRSetDelete(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-delete-zero-serial", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{
		Provider: base,
		readZone: func(ctx context.Context, zoneName string) (dns.Zone, error) {
			zone, err := base.ReadZone(ctx, zoneName)
			if err != nil {
				return dns.Zone{}, err
			}
			zone.Serial = 0
			return zone, nil
		},
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	expectedHash, err := dns.CanonicalRecordSetStateHash(baseline.ZoneName, "retired", models.RecordTypeA, nil)
	if err != nil {
		t.Fatalf("CanonicalRecordSetStateHash: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(context.Background(), store.ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: base.Name(),
		Operation: string(dns.OperationDeleteRecordSet), Scope: store.ZoneProviderMutationScopeRRSet,
		RecordName: "retired", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: providerReconciliationZoneMetadataHash(t, baseline.ZoneName),
		ExpectedStateHash:       expectedHash,
	}, providerReconciliationAudit("zone.provider_mutation.started", "provider-reconcile-delete-zero-serial-start"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(context.Background(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, providerReconciliationAudit("zone.provider_mutation.ambiguous", "provider-reconcile-delete-zero-serial-ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation ambiguous: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(`{"reason":"operator verified exact record-set absence"}`))
	req.Header.Set("Idempotency-Key", "provider-reconcile-delete-zero-serial")
	authorize(req, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), `"code":"ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH"`) {
		t.Fatalf("zero-serial delete reconciliation=%d body=%s", recorder.Code, recorder.Body.String())
	}
	persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
	if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous || persisted.ObservedStateHash != "" || persisted.ObservedSerial != 0 {
		t.Fatalf("zero-serial delete reconciliation state/error=%#v/%v", persisted, err)
	}
	if provider.calls != 1 {
		t.Fatalf("zero-serial delete reconciliation read-back calls=%d, want 1", provider.calls)
	}
	for _, event := range st.AuditEvents() {
		if event.Action == "zone.provider_mutation.reconciled" {
			t.Fatalf("zero-serial delete reconciliation wrote success audit: %#v", event)
		}
	}
}

func TestProviderMutationReconciliationUnavailableOrWrongProviderStaysQuarantined(t *testing.T) {
	for _, testCase := range []struct {
		name         string
		providerName string
		wantStatus   int
		wantCode     string
		wantCalls    int
	}{
		{
			name: "provider read-back unavailable", providerName: "",
			wantStatus: http.StatusBadGateway, wantCode: "ZONE_PROVIDER_MUTATION_RECONCILIATION_UNAVAILABLE", wantCalls: 1,
		},
		{
			name: "configured provider differs", providerName: "other-provider",
			wantStatus: http.StatusConflict, wantCode: "ZONE_PROVIDER_MUTATION_PROVIDER_MISMATCH", wantCalls: 0,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "provider-reconcile-failure", []string{rbac.RolePlatformAdmin})
			base := seededProdProvider()
			provider := &workflowReadbackProvider{
				Provider: base,
				readZone: func(context.Context, string) (dns.Zone, error) {
					return dns.Zone{}, errors.New("provider unavailable near 10.30.10.21 with private marker do-not-expose-provider-token")
				},
			}
			srv := newTestServerWithConfig(st, provider, true, false)
			retainedProvider := base.Name()
			if testCase.providerName != "" {
				retainedProvider = testCase.providerName
			}
			attempt := seedAmbiguousProviderReconciliationAttemptWithProvider(t, st, base, retainedProvider, "provider-reconcile-failure")

			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(`{"reason":"operator verified exact provider state"}`))
			req.Header.Set("Idempotency-Key", "provider-reconcile-failure-0001")
			authorize(req, token)
			recorder := httptest.NewRecorder()
			srv.Handler().ServeHTTP(recorder, req)
			if recorder.Code != testCase.wantStatus || !strings.Contains(recorder.Body.String(), `"code":"`+testCase.wantCode+`"`) {
				t.Fatalf("failed reconciliation=%d body=%s", recorder.Code, recorder.Body.String())
			}
			for _, forbidden := range []string{"10.30.10.21", "do-not-expose-provider-token", attempt.ExpectedStateHash} {
				if strings.Contains(recorder.Body.String(), forbidden) {
					t.Fatalf("failed reconciliation leaked %q: %s", forbidden, recorder.Body.String())
				}
			}
			persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
			if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous {
				t.Fatalf("failed reconciliation state/error=%#v/%v", persisted, err)
			}
			if provider.calls != testCase.wantCalls {
				t.Fatalf("failed reconciliation read calls=%d, want %d", provider.calls, testCase.wantCalls)
			}
		})
	}
}

func TestProviderMutationReconciliationVerifiesZoneAbsenceWithoutMutation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-zone-delete", []string{rbac.RolePlatformAdmin})
	base := dns.NewMockProvider(nil)
	provider := &providerReconciliationListProvider{Provider: base}
	srv := newTestServerWithConfig(st, provider, true, false)
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	expectedHash, err := dns.CanonicalZoneAbsenceHash(baseline.ZoneName)
	if err != nil {
		t.Fatalf("CanonicalZoneAbsenceHash: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(context.Background(), store.ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: base.Name(),
		Operation: string(dns.OperationDeleteZone), Scope: store.ZoneProviderMutationScopeZone,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: providerReconciliationZoneMetadataHash(t, baseline.ZoneName),
		ExpectedStateHash:       expectedHash,
	}, providerReconciliationAudit("zone.provider_mutation.started", "provider-reconcile-zone-delete-start"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(context.Background(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, providerReconciliationAudit("zone.provider_mutation.ambiguous", "provider-reconcile-zone-delete-ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation: %v", err)
	}

	body := `{"reason":"operator verified exact zone absence"}`
	reconcile := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(body))
	reconcile.Header.Set("Idempotency-Key", "provider-reconcile-zone-delete-0001")
	authorize(reconcile, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, reconcile)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"status":"succeeded"`) || !strings.Contains(recorder.Body.String(), `"observedSerial":0`) {
		t.Fatalf("zone-absence reconciliation=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if provider.listCalls != 1 || provider.readCalls != 0 {
		t.Fatalf("zone-absence observations list/read=%d/%d, want 1/0", provider.listCalls, provider.readCalls)
	}

	replay := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(body))
	replay.Header.Set("Idempotency-Key", "provider-reconcile-zone-delete-0001")
	authorize(replay, token)
	replayRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRecorder, replay)
	if replayRecorder.Code != http.StatusOK || provider.listCalls != 1 || provider.readCalls != 0 {
		t.Fatalf("zone-absence replay=%d list/read=%d/%d body=%s", replayRecorder.Code, provider.listCalls, provider.readCalls, replayRecorder.Body.String())
	}
}

func TestProviderMutationReconciliationVerifiesRecordSetAbsenceWithoutMutation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-rrset-delete", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{Provider: base}
	srv := newTestServerWithConfig(st, provider, true, false)
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	expectedHash, err := dns.CanonicalRecordSetStateHash(baseline.ZoneName, "retired", models.RecordTypeA, nil)
	if err != nil {
		t.Fatalf("CanonicalRecordSetStateHash: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(context.Background(), store.ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: base.Name(),
		Operation: string(dns.OperationDeleteRecordSet), Scope: store.ZoneProviderMutationScopeRRSet,
		RecordName: "retired", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: providerReconciliationZoneMetadataHash(t, baseline.ZoneName),
		ExpectedStateHash:       expectedHash,
	}, providerReconciliationAudit("zone.provider_mutation.started", "provider-reconcile-rrset-delete-start"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(context.Background(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, providerReconciliationAudit("zone.provider_mutation.ambiguous", "provider-reconcile-rrset-delete-ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation: %v", err)
	}

	body := `{"reason":"operator verified exact record-set absence"}`
	reconcile := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(body))
	reconcile.Header.Set("Idempotency-Key", "provider-reconcile-rrset-delete-0001")
	authorize(reconcile, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, reconcile)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"status":"succeeded"`) || provider.calls != 1 {
		t.Fatalf("record-set absence reconciliation=%d calls=%d body=%s", recorder.Code, provider.calls, recorder.Body.String())
	}

	replay := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(body))
	replay.Header.Set("Idempotency-Key", "provider-reconcile-rrset-delete-0001")
	authorize(replay, token)
	replayRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRecorder, replay)
	if replayRecorder.Code != http.StatusOK || provider.calls != 1 {
		t.Fatalf("record-set absence replay=%d calls=%d body=%s", replayRecorder.Code, provider.calls, replayRecorder.Body.String())
	}
}

func TestProviderMutationReconciliationVerifiesExactZoneMetadata(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-zone-update", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{Provider: base}
	srv := newTestServerWithConfig(st, provider, true, false)
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	observed, err := base.ReadZone(context.Background(), baseline.ZoneName)
	if err != nil {
		t.Fatalf("ReadZone: %v", err)
	}
	expectedHash, err := dns.CanonicalZoneMetadataHash(observed)
	if err != nil {
		t.Fatalf("CanonicalZoneMetadataHash: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(context.Background(), store.ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: base.Name(),
		Operation: string(dns.OperationUpdateZone), Scope: store.ZoneProviderMutationScopeZone,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: providerReconciliationZoneMetadataHash(t, baseline.ZoneName),
		ExpectedStateHash:       expectedHash,
	}, providerReconciliationAudit("zone.provider_mutation.started", "provider-reconcile-zone-update-start"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(context.Background(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, providerReconciliationAudit("zone.provider_mutation.ambiguous", "provider-reconcile-zone-update-ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation: %v", err)
	}

	reconcile := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(`{"reason":"operator verified exact zone metadata"}`))
	reconcile.Header.Set("Idempotency-Key", "provider-reconcile-zone-update-0001")
	authorize(reconcile, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, reconcile)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"status":"succeeded"`) || provider.calls != 1 {
		t.Fatalf("zone-metadata reconciliation=%d calls=%d body=%s", recorder.Code, provider.calls, recorder.Body.String())
	}
}

func TestProviderMutationReconciliationRejectsAliasedZoneMetadataReadback(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-reconcile-zone-alias", []string{rbac.RolePlatformAdmin})
	base := seededProdProvider()
	provider := &workflowReadbackProvider{
		Provider: base,
		readZone: func(ctx context.Context, zoneName string) (dns.Zone, error) {
			zone, err := base.ReadZone(ctx, zoneName)
			if err != nil {
				return dns.Zone{}, err
			}
			zone.Name = "Prod.Corp.Internal."
			return zone, nil
		},
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	observed, err := base.ReadZone(context.Background(), baseline.ZoneName)
	if err != nil {
		t.Fatalf("ReadZone: %v", err)
	}
	expectedHash, err := dns.CanonicalZoneMetadataHash(observed)
	if err != nil {
		t.Fatalf("CanonicalZoneMetadataHash: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(context.Background(), store.ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: base.Name(),
		Operation: string(dns.OperationUpdateZone), Scope: store.ZoneProviderMutationScopeZone,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: providerReconciliationZoneMetadataHash(t, baseline.ZoneName),
		ExpectedStateHash:       expectedHash,
	}, providerReconciliationAudit("zone.provider_mutation.started", "provider-reconcile-zone-alias-start"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(context.Background(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, providerReconciliationAudit("zone.provider_mutation.ambiguous", "provider-reconcile-zone-alias-ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation: %v", err)
	}

	reconcile := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/z2/provider-mutations/%s/reconcile", attempt.ID), bytes.NewBufferString(`{"reason":"operator verified exact zone metadata"}`))
	reconcile.Header.Set("Idempotency-Key", "provider-reconcile-zone-alias-0001")
	authorize(reconcile, token)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, reconcile)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), `"code":"ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH"`) {
		t.Fatalf("aliased zone-metadata reconciliation=%d body=%s", recorder.Code, recorder.Body.String())
	}
	persisted, err := st.GetZoneProviderMutation(context.Background(), attempt.ID)
	if err != nil || persisted.Status != store.ZoneProviderMutationAmbiguous || persisted.ObservedStateHash != "" || persisted.ObservedSerial != 0 {
		t.Fatalf("aliased zone-metadata reconciliation state/error=%#v/%v", persisted, err)
	}
	if provider.calls != 1 {
		t.Fatalf("aliased zone-metadata reconciliation read-back calls=%d, want 1", provider.calls)
	}
}

func seedAmbiguousProviderReconciliationAttempt(t *testing.T, st *store.SeedStore, provider dns.Provider, key string) store.ZoneProviderMutationAttempt {
	return seedAmbiguousProviderReconciliationAttemptWithProvider(t, st, provider, provider.Name(), key)
}

func seedAmbiguousProviderReconciliationAttemptWithProvider(t *testing.T, st *store.SeedStore, provider dns.Provider, retainedProvider string, key string) store.ZoneProviderMutationAttempt {
	t.Helper()
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	zone, err := provider.ReadZone(context.Background(), baseline.ZoneName)
	if err != nil {
		t.Fatalf("ReadZone: %v", err)
	}
	var expected *dns.RecordSet
	for index := range zone.Records {
		if dns.RecordSetKey(zone.Records[index].Name, zone.Records[index].Type) == dns.RecordSetKey("api", models.RecordTypeA) {
			candidate, canonicalErr := dns.CanonicalizeRecordSet(zone.Records[index])
			if canonicalErr != nil {
				t.Fatalf("CanonicalizeRecordSet: %v", canonicalErr)
			}
			expected = &candidate
			break
		}
	}
	if expected == nil {
		t.Fatal("seed provider lacks api A RRset")
	}
	expectedHash, err := dns.CanonicalRecordSetStateHash(zone.Name, "api", models.RecordTypeA, expected)
	if err != nil {
		t.Fatalf("CanonicalRecordSetStateHash: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(context.Background(), store.ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: retainedProvider,
		Operation: string(dns.OperationUpsertRecordSet), Scope: store.ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: providerReconciliationZoneMetadataHash(t, baseline.ZoneName),
		ExpectedStateHash:       expectedHash,
	}, providerReconciliationAudit("zone.provider_mutation.started", key+"-start"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	finished, err := st.FinishZoneProviderMutation(context.Background(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, providerReconciliationAudit("zone.provider_mutation.ambiguous", key+"-ambiguous"))
	if err != nil {
		t.Fatalf("FinishZoneProviderMutation: %v", err)
	}
	return finished
}

type providerReconciliationListProvider struct {
	dns.Provider
	listCalls int
	readCalls int
}

func (p *providerReconciliationListProvider) ListZones(ctx context.Context) ([]dns.Zone, error) {
	p.listCalls++
	return p.Provider.ListZones(ctx)
}

func (p *providerReconciliationListProvider) ReadZone(ctx context.Context, zoneName string) (dns.Zone, error) {
	p.readCalls++
	return p.Provider.ReadZone(ctx, zoneName)
}

func providerReconciliationZoneMetadataHash(t *testing.T, zoneName string) string {
	t.Helper()
	hash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: zoneName, Kind: models.ZoneTypePrimary})
	if err != nil {
		t.Fatalf("CanonicalZoneMetadataHash: %v", err)
	}
	return hash
}

func providerReconciliationAudit(action string, key string) audit.Event {
	result := "success"
	switch action {
	case "zone.provider_mutation.failed", "zone.provider_mutation.ambiguous", "zone.provider_mutation.recovered":
		result = "failure"
	}
	return audit.Event{
		EventType: "test", Action: action, ObjectType: "zone", Result: result,
		ActorID: "provider-reconcile-test", ActorType: "test", IdempotencyKey: key,
	}
}

func decodeProviderReconciliationAttempts(t *testing.T, recorder *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var envelope struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode provider reconciliation inventory: %v", err)
	}
	return envelope.Data
}
