package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
)

func TestAgentConfigApplyResultIsIdempotentByDesiredStateDelivery(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-idempotency")

	setDesired := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(`{"configVersion":"delivery-v2","roles":["resolver"],"strictAirgap":true}`))
	setDesired.Header.Set("Idempotency-Key", "apply-result-idempotency-desired")
	authorize(setDesired, adminToken)
	setDesiredRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(setDesiredRec, setDesired)
	if setDesiredRec.Code != http.StatusOK {
		t.Fatalf("set desired state = %d body=%s", setDesiredRec.Code, setDesiredRec.Body.String())
	}
	var desiredEnvelope struct {
		Data models.NodeDesiredState `json:"data"`
	}
	if err := json.Unmarshal(setDesiredRec.Body.Bytes(), &desiredEnvelope); err != nil {
		t.Fatalf("decode desired state: %v", err)
	}
	if desiredEnvelope.Data.Nonce == "" {
		t.Fatal("desired state did not provide a signed delivery identity")
	}
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if claim.DesiredState.Nonce != desiredEnvelope.Data.Nonce {
		t.Fatalf("claimed delivery = %q, want %q", claim.DesiredState.Nonce, desiredEnvelope.Data.Nonce)
	}

	body := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":"delivery-v2","status":"succeeded","result":{"manifestChecksum":"sha256:delivery"}}`, desiredEnvelope.Data.Nonce, claim.ClaimToken)
	first := postAgentApplyResult(t, srv, credential, body)
	second := postAgentApplyResult(t, srv, credential, body)
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("exact result replay failed: first=%d %s second=%d %s", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	firstID := responseDataString(t, first, "id")
	secondID := responseDataString(t, second, "id")
	if firstID == "" || secondID != firstID {
		t.Fatalf("exact result replay returned different records: first=%q second=%q", firstID, secondID)
	}

	conflictBody := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":"delivery-v2","status":"failed","result":{"manifestChecksum":"sha256:different"}}`, desiredEnvelope.Data.Nonce, claim.ClaimToken)
	conflict := postAgentApplyResult(t, srv, credential, conflictBody)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("mismatched result replay = %d body=%s, want 409", conflict.Code, conflict.Body.String())
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 1 {
		t.Fatalf("durable apply-result inbox rows = %d, want 1", len(health.ConfigApplies))
	}
	audits := 0
	for _, event := range st.AuditEvents() {
		if event.Action == "node.config_apply_result" && event.ObjectID == node.ID {
			audits++
		}
	}
	if audits != 1 {
		t.Fatalf("config apply result audits = %d, want 1", audits)
	}
}

func TestAgentConfigApplyResultRejectsMalformedZoneWriterEvidence(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-writer-evidence")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "writer-evidence-v1", "writer-evidence-desired")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	validHash := strings.Repeat("a", 64)

	for _, tc := range []struct {
		name       string
		zoneWriter string
	}{
		{
			name:       "non object",
			zoneWriter: `"unsupported"`,
		},
		{
			name:       "unsupported status",
			zoneWriter: `{"status":"verified"}`,
		},
		{
			name:       "succeeded without result",
			zoneWriter: `{"status":"succeeded","results":[]}`,
		},
		{
			name:       "hash mismatch",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, strings.Repeat("b", 64)),
		},
		{
			name:       "zone id control",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-\n1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
		},
		{
			name:       "zone id replacement rune",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-\ufffd1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
		},
		{
			name:       "zone id overlong",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":%q,"zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, strings.Repeat("z", 129), validHash, validHash),
		},
		{
			name:       "non canonical zone name",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"Example.COM","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
		},
		{
			name:       "zone name overlong",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":%q,"applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, strings.Repeat("a.", 127), validHash, validHash),
		},
		{
			name:       "duplicate zone result",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17},{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash, validHash, validHash),
		},
		{
			name:       "missing observed serial",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q}]}`, validHash, validHash),
		},
		{
			name:       "not applied",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":false,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
		},
		{
			name:       "non boolean idempotent",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"idempotent":"true","desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
		},
		{
			name:       "skipped with result",
			zoneWriter: fmt.Sprintf(`{"status":"skipped","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
		},
		{
			name:       "failed missing error",
			zoneWriter: `{"status":"failed"}`,
		},
		{
			name:       "failed results without partial",
			zoneWriter: fmt.Sprintf(`{"status":"failed","error":"writer gateway rejected request","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
		},
		{
			name:       "partial without results",
			zoneWriter: `{"status":"failed","partial":true,"error":"writer gateway rejected request"}`,
		},
		{
			name:       "partial on skipped",
			zoneWriter: `{"status":"skipped","partial":true}`,
		},
		{
			name:       "error on succeeded",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","error":"not allowed","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
		},
		{
			name:       "error with control character",
			zoneWriter: `{"status":"failed","error":"writer gateway rejected\nrequest"}`,
		},
		{
			name:       "error with form feed",
			zoneWriter: "{\"status\":\"failed\",\"error\":\"writer gateway rejected\\frequest\"}",
		},
		{
			name:       "top-level success with failed writer",
			zoneWriter: `{"status":"failed","error":"writer gateway rejected request"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"zoneWriter":%s}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion, tc.zoneWriter)
			rec := postAgentApplyResult(t, srv, credential, body)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
				t.Fatalf("malformed writer evidence = %d body=%s, want invalid result", rec.Code, rec.Body.String())
			}
		})
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
		t.Fatalf("malformed writer evidence mutated node state: %#v", health)
	}

	valid := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion))
	if valid.Code != http.StatusOK {
		t.Fatalf("valid writer evidence after denial = %d body=%s, want 200", valid.Code, valid.Body.String())
	}
	health, err = st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after valid retry: %v", err)
	}
	if len(health.ConfigApplies) != 1 || health.Node.ConfigVersion != desired.ConfigVersion {
		t.Fatalf("valid writer evidence retry did not advance node state: %#v", health)
	}
}

func TestAgentConfigApplyResultAcceptsFailedZoneWriterEvidence(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-failed-writer-evidence")
	desired := setZoneRecordSetDesiredStateForApplyDelivery(t, st, node.ID, "writer-failed-v1", "writer-failed-desired")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	validHash := desired.ZoneRecordSets[0].DesiredZoneHash

	body := fmt.Sprintf(
		`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"failed","result":{"zoneWriter":{"status":"failed","partial":true,"error":"writer gateway rejected request","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}}}`,
		desired.Nonce,
		claim.ClaimToken,
		desired.ConfigVersion,
		validHash,
		validHash,
	)
	rec := postAgentApplyResult(t, srv, credential, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("failed partial writer evidence = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 1 || health.ConfigApplies[0].Status != "failed" {
		t.Fatalf("failed writer evidence was not retained as failed apply result: %#v", health.ConfigApplies)
	}
	tasks, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{Status: store.NodeDesiredStateTaskDeadLetter})
	if err != nil {
		t.Fatalf("ListNodeDesiredStateDeliveryTasks: %v", err)
	}
	if len(tasks) != 1 || tasks[0].DeliveryID != desired.Nonce || tasks[0].LastErrorCode != "DESIRED_STATE_APPLY_FAILED" {
		t.Fatalf("failed writer evidence did not dead-letter delivery: %#v", tasks)
	}
}

func TestAgentConfigApplyResultRejectsFailedZoneWriterFormFeedError(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-form-feed-writer-error")
	desired := setZoneRecordSetDesiredStateForApplyDelivery(t, st, node.ID, "writer-error-form-feed-v1", "writer-error-form-feed-desired")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	validHash := desired.ZoneRecordSets[0].DesiredZoneHash

	body := fmt.Sprintf(
		"{\"deliveryId\":%q,\"deliveryClaimToken\":%q,\"configVersion\":%q,\"status\":\"failed\",\"result\":{\"zoneWriter\":{\"status\":\"failed\",\"partial\":true,\"error\":\"writer gateway rejected\\frequest\",\"results\":[{\"zoneId\":\"zone-1\",\"zoneName\":\"example.com.\",\"applied\":true,\"desiredStateHash\":%q,\"observedStateHash\":%q,\"observedSoaSerial\":17}]}}}",
		desired.Nonce,
		claim.ClaimToken,
		desired.ConfigVersion,
		validHash,
		validHash,
	)
	rec := postAgentApplyResult(t, srv, credential, body)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
		t.Fatalf("form-feed writer error = %d body=%s, want 400 invalid result", rec.Code, rec.Body.String())
	}
}

func TestAgentConfigApplyResultAcceptsSucceededZoneWriterEvidence(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-succeeded-writer-evidence")
	desired := setZoneRecordSetDesiredStateForApplyDelivery(t, st, node.ID, "writer-succeeded-v1", "writer-succeeded-desired")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	validHash := desired.ZoneRecordSets[0].DesiredZoneHash

	rec := postAgentApplyResult(t, srv, credential, fmt.Sprintf(
		`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}}}`,
		desired.Nonce, claim.ClaimToken, desired.ConfigVersion, validHash, validHash,
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("succeeded writer evidence = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 1 || health.Node.ConfigVersion != desired.ConfigVersion {
		t.Fatalf("succeeded writer evidence did not advance node state: %#v", health)
	}
}

func TestAgentConfigApplyResultRejectsConfigOnlyZoneWriterMutationEvidence(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-config-only-writer-evidence")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "writer-empty-v1", "writer-empty-desired")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	validHash := strings.Repeat("a", 64)

	body := fmt.Sprintf(
		`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"failed","result":{"zoneWriter":{"status":"failed","partial":true,"error":"writer gateway rejected request","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}}}`,
		desired.Nonce,
		claim.ClaimToken,
		desired.ConfigVersion,
		validHash,
		validHash,
	)
	rec := postAgentApplyResult(t, srv, credential, body)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
		t.Fatalf("config-only writer mutation evidence = %d body=%s, want invalid conflict", rec.Code, rec.Body.String())
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
		t.Fatalf("config-only writer mutation evidence mutated node state: %#v", health)
	}
}

func TestAgentConfigApplyResultValidatesTopLevelStatusBeforeClaim(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-status-boundary")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "status-boundary-v1", "status-boundary-desired")

	invalid := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"configVersion":%q,"status":"verified","result":{"manifestChecksum":"sha256:status"}}`, desired.Nonce, desired.ConfigVersion))
	if invalid.Code != http.StatusBadRequest || responseErrorCode(t, invalid) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
		t.Fatalf("unsupported apply status = %d body=%s, want 400 invalid result", invalid.Code, invalid.Body.String())
	}
	if !strings.Contains(invalid.Body.String(), `"field":"status"`) {
		t.Fatalf("unsupported apply status did not identify status field: %s", invalid.Body.String())
	}

	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	padded := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":" succeeded ","result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion))
	if padded.Code != http.StatusBadRequest || responseErrorCode(t, padded) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
		t.Fatalf("padded apply status = %d body=%s, want 400 invalid result", padded.Code, padded.Body.String())
	}
	if !strings.Contains(padded.Body.String(), `"field":"status"`) {
		t.Fatalf("padded apply status did not identify status field: %s", padded.Body.String())
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
		t.Fatalf("status-boundary apply result state = %#v", health)
	}
}

func TestAgentConfigApplyResultRejectsDryRunEvidenceContradictions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
		result string
	}{
		{
			name:   "failed status with dry run true",
			status: "failed",
			result: `{"dryRun":true}`,
		},
		{
			name:   "non boolean dry run",
			status: "succeeded",
			result: `{"dryRun":"true"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			node, credential := enrollTestNode(t, srv, adminToken, "apply-result-dry-run-"+strings.ReplaceAll(tc.name, " ", "-"))
			desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "dry-run-boundary-v1", "dry-run-boundary-desired")
			claim := claimDesiredStateForApplyDelivery(t, srv, credential)

			body := fmt.Sprintf(
				`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":%q,"result":%s}`,
				desired.Nonce,
				claim.ClaimToken,
				desired.ConfigVersion,
				tc.status,
				tc.result,
			)
			rec := postAgentApplyResult(t, srv, credential, body)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
				t.Fatalf("dry-run evidence contradiction = %d body=%s, want 400 invalid result", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `"field":"result.dryRun"`) {
				t.Fatalf("dry-run evidence rejection did not identify result.dryRun field: %s", rec.Body.String())
			}

			health, err := st.GetNodeHealth(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("GetNodeHealth: %v", err)
			}
			if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
				t.Fatalf("dry-run evidence contradiction mutated node state: %#v", health)
			}
		})
	}
}

func TestAgentConfigApplyResultRejectsUnsupportedTopLevelResultEvidence(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-unsupported-result-evidence")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "result-evidence-boundary-v1", "result-evidence-boundary-desired")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)

	body := fmt.Sprintf(
		`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"manifestChecksum":"sha256:metadata","operatorNote":"unreviewed"}}`,
		desired.Nonce,
		claim.ClaimToken,
		desired.ConfigVersion,
	)
	rec := postAgentApplyResult(t, srv, credential, body)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
		t.Fatalf("unsupported result evidence = %d body=%s, want 400 invalid result", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"field":"result.operatorNote"`) {
		t.Fatalf("unsupported result evidence rejection did not identify result.operatorNote field: %s", rec.Body.String())
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
		t.Fatalf("unsupported result evidence mutated node state: %#v", health)
	}
}

func TestAgentConfigApplyResultRejectsUnsupportedResultEvidenceTypes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field string
		body  string
	}{
		{name: "leased string", field: "result.leased", body: `"leased":"true"`},
		{name: "service reload object", field: "result.serviceReload", body: `"serviceReload":{"status":"skipped"}`},
		{name: "service action scalar", field: "result.serviceActions", body: `"serviceActions":["reload"]`},
		{name: "service plan scalar", field: "result.servicePlan", body: `"servicePlan":"reload unbound"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			node, credential := enrollTestNode(t, srv, adminToken, "apply-result-evidence-type-"+strings.ReplaceAll(tc.name, " ", "-"))
			desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "result-evidence-type-v1", "result-evidence-type-desired")
			claim := claimDesiredStateForApplyDelivery(t, srv, credential)

			body := fmt.Sprintf(
				`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{%s}}`,
				desired.Nonce,
				claim.ClaimToken,
				desired.ConfigVersion,
				tc.body,
			)
			rec := postAgentApplyResult(t, srv, credential, body)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
				t.Fatalf("unsupported result evidence type = %d body=%s, want 400 invalid result", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("unsupported result evidence type rejection did not identify %s field: %s", tc.field, rec.Body.String())
			}

			health, err := st.GetNodeHealth(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("GetNodeHealth: %v", err)
			}
			if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
				t.Fatalf("unsupported result evidence type mutated node state: %#v", health)
			}
		})
	}
}

func TestAgentConfigApplyResultValidatesMetadataStatusesBeforeClaim(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-metadata-status-boundary")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "metadata-status-v1", "metadata-status-desired")

	for _, tc := range []struct {
		name  string
		field string
	}{
		{name: "signature", field: "signatureStatus"},
		{name: "health gate", field: "healthGateStatus"},
		{name: "service reload", field: "serviceReloadStatus"},
		{name: "rollback", field: "rollbackStatus"},
		{name: "validation", field: "validationStatus"},
		{name: "dns probe", field: "dnsProbeStatus"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"deliveryId":%q,"configVersion":%q,"status":"succeeded",%q:"forged","result":{"manifestChecksum":"sha256:metadata-status"}}`, desired.Nonce, desired.ConfigVersion, tc.field)
			rec := postAgentApplyResult(t, srv, credential, body)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
				t.Fatalf("unsupported %s = %d body=%s, want 400 invalid result", tc.field, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("unsupported %s did not identify field: %s", tc.field, rec.Body.String())
			}
		})
	}

	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	valid := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","signatureStatus":"verified","healthGateStatus":"passed","serviceReloadStatus":"succeeded","validationStatus":"passed","dnsProbeStatus":"skipped","result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion))
	if valid.Code != http.StatusOK {
		t.Fatalf("valid metadata statuses = %d body=%s, want 200", valid.Code, valid.Body.String())
	}
	if responseDataString(t, valid, "signatureStatus") != "verified" || responseDataString(t, valid, "healthGateStatus") != "passed" ||
		responseDataString(t, valid, "serviceReloadStatus") != "succeeded" || responseDataString(t, valid, "validationStatus") != "passed" ||
		responseDataString(t, valid, "dnsProbeStatus") != "skipped" {
		t.Fatalf("valid metadata statuses were not retained normalized: %s", valid.Body.String())
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 1 || health.ConfigApplies[0].SignatureStatus != "verified" || health.Node.ConfigVersion != desired.ConfigVersion {
		t.Fatalf("metadata-status apply result state = %#v", health)
	}

	for _, tc := range []struct {
		name  string
		field string
		value string
	}{
		{name: "signature", field: "signatureStatus", value: " verified "},
		{name: "health gate", field: "healthGateStatus", value: " passed "},
		{name: "service reload", field: "serviceReloadStatus", value: " succeeded "},
		{name: "rollback", field: "rollbackStatus", value: " succeeded "},
		{name: "validation", field: "validationStatus", value: " passed "},
		{name: "dns probe", field: "dnsProbeStatus", value: " skipped "},
	} {
		t.Run("padded "+tc.name, func(t *testing.T) {
			srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			node, credential := enrollTestNode(t, srv, adminToken, "apply-result-padded-"+strings.ReplaceAll(tc.name, " ", "-"))
			desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "padded-"+strings.ReplaceAll(tc.name, " ", "-")+"-v1", "padded-"+strings.ReplaceAll(tc.name, " ", "-")+"-desired")
			claim := claimDesiredStateForApplyDelivery(t, srv, credential)

			body := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded",%q:%q,"result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion, tc.field, tc.value)
			rec := postAgentApplyResult(t, srv, credential, body)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
				t.Fatalf("padded %s = %d body=%s, want 400 invalid result", tc.field, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("padded %s did not identify field: %s", tc.field, rec.Body.String())
			}
			health, err := st.GetNodeHealth(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("GetNodeHealth: %v", err)
			}
			if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
				t.Fatalf("padded %s mutated node state: %#v", tc.field, health)
			}
		})
	}
}

func TestAgentConfigApplyResultRejectsTrailingAndOversizedBodies(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-body-boundary")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "apply-result-body-v1", "apply-result-body-delivery")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	validBody := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion)

	trailing := postAgentApplyResult(t, srv, credential, validBody+"\n{}")
	if trailing.Code != http.StatusBadRequest || responseErrorCode(t, trailing) != "INVALID_JSON" {
		t.Fatalf("trailing apply result body = %d body=%s, want invalid JSON", trailing.Code, trailing.Body.String())
	}
	duplicateDelivery := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":"ambiguous-delivery","deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion))
	if duplicateDelivery.Code != http.StatusBadRequest || responseErrorCode(t, duplicateDelivery) != "INVALID_JSON" {
		t.Fatalf("duplicate apply result body = %d body=%s, want invalid JSON", duplicateDelivery.Code, duplicateDelivery.Body.String())
	}
	caseVariantClaim := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"DeliveryClaimToken":"ambiguous-token","deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion))
	if caseVariantClaim.Code != http.StatusBadRequest || responseErrorCode(t, caseVariantClaim) != "INVALID_JSON" {
		t.Fatalf("case-variant apply result body = %d body=%s, want invalid JSON", caseVariantClaim.Code, caseVariantClaim.Body.String())
	}
	nestedDuplicateEvidence := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"zoneWriter":{"status":"failed","Status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion))
	if nestedDuplicateEvidence.Code != http.StatusBadRequest || responseErrorCode(t, nestedDuplicateEvidence) != "INVALID_JSON" {
		t.Fatalf("nested duplicate apply result body = %d body=%s, want invalid JSON", nestedDuplicateEvidence.Code, nestedDuplicateEvidence.Body.String())
	}
	oversized := postAgentApplyResult(t, srv, credential, validBody+strings.Repeat(" ", int(maxAgentConfigApplyResultBodyBytes)-len(validBody)+1))
	if oversized.Code != http.StatusRequestEntityTooLarge || responseErrorCode(t, oversized) != "REQUEST_BODY_TOO_LARGE" {
		t.Fatalf("oversized apply result body = %d body=%s, want 413", oversized.Code, oversized.Body.String())
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
		t.Fatalf("invalid apply-result body mutated node state: %#v", health)
	}
}

func TestAgentConfigApplyResultRejectsZoneWriterEvidenceThatContradictsDelivery(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-writer-delivery")
	desired := setZoneRecordSetDesiredStateForApplyDelivery(t, st, node.ID, "writer-delivery-v1", "writer-delivery-v1")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	validHash := desired.ZoneRecordSets[0].DesiredZoneHash
	for _, tc := range []struct {
		name       string
		zoneWriter string
		wantStatus int
	}{
		{
			name:       "skipped success",
			zoneWriter: `{"status":"skipped"}`,
			wantStatus: http.StatusConflict,
		},
		{
			name:       "missing zone identity",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "wrong zone identity",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-2","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, validHash, validHash),
			wantStatus: http.StatusConflict,
		},
		{
			name:       "wrong delivery hash",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17}]}`, strings.Repeat("b", 64), strings.Repeat("b", 64)),
			wantStatus: http.StatusConflict,
		},
		{
			name:       "wrong observed soa serial",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":18}]}`, validHash, validHash),
			wantStatus: http.StatusConflict,
		},
		{
			name:       "decimal observed soa serial",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":17.0}]}`, strings.Repeat("a", 64), strings.Repeat("a", 64)),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "exponent observed soa serial",
			zoneWriter: fmt.Sprintf(`{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":1.7e1}]}`, strings.Repeat("a", 64), strings.Repeat("a", 64)),
			wantStatus: http.StatusBadRequest,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{"zoneWriter":%s}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion, tc.zoneWriter)
			rec := postAgentApplyResult(t, srv, credential, body)
			if rec.Code != tc.wantStatus || responseErrorCode(t, rec) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
				t.Fatalf("contradictory writer evidence = %d body=%s, want result-invalid status %d", rec.Code, rec.Body.String(), tc.wantStatus)
			}
		})
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
		t.Fatalf("contradictory writer evidence mutated node state: %#v", health)
	}
}

func TestAgentLegacyDeliveryCompatibilityIsDisabledByDefault(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "legacy-delivery-disabled")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "legacy-disabled-v1", "legacy-disabled-desired")

	auditsBeforeBody := len(st.AuditEvents())
	bodyFetch := httptest.NewRequest(http.MethodGet, "/api/v1/agent/desired-state", bytes.NewBufferString(`{"claim":"legacy"}`))
	authorize(bodyFetch, credential)
	bodyFetchRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodyFetchRecorder, bodyFetch)
	if bodyFetchRecorder.Code != http.StatusBadRequest || responseErrorCode(t, bodyFetchRecorder) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("legacy desired-state fetch with body = %d body=%s, want body-not-allowed", bodyFetchRecorder.Code, bodyFetchRecorder.Body.String())
	}
	for _, event := range st.AuditEvents()[auditsBeforeBody:] {
		if event.Action == "node.desired_state.legacy_denied" {
			t.Fatalf("body-bearing legacy desired-state fetch reached legacy-denial audit path: %#v", event)
		}
	}

	auditsBeforeQuery := len(st.AuditEvents())
	queryFetch := httptest.NewRequest(http.MethodGet, "/api/v1/agent/desired-state?claimToken=query-legacy-claim-secret", nil)
	authorize(queryFetch, credential)
	queryFetchRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryFetchRecorder, queryFetch)
	if queryFetchRecorder.Code != http.StatusBadRequest || responseErrorCode(t, queryFetchRecorder) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("legacy desired-state fetch with query = %d body=%s, want invalid query", queryFetchRecorder.Code, queryFetchRecorder.Body.String())
	}
	for _, forbidden := range []string{"query-legacy-claim-secret", desired.ConfigVersion, desired.Nonce} {
		if strings.Contains(queryFetchRecorder.Body.String(), forbidden) {
			t.Fatalf("query-bearing legacy desired-state denial exposed %q: %s", forbidden, queryFetchRecorder.Body.String())
		}
	}
	for _, event := range st.AuditEvents()[auditsBeforeQuery:] {
		if event.Action == "node.desired_state.legacy_denied" {
			t.Fatalf("query-bearing legacy desired-state fetch reached legacy-denial audit path: %#v", event)
		}
	}

	legacyFetch := httptest.NewRequest(http.MethodGet, "/api/v1/agent/desired-state", nil)
	authorize(legacyFetch, credential)
	legacyFetchRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(legacyFetchRecorder, legacyFetch)
	if legacyFetchRecorder.Code != http.StatusGone || responseErrorCode(t, legacyFetchRecorder) != "AGENT_LEGACY_DESIRED_STATE_DISABLED" {
		t.Fatalf("legacy desired-state fetch = %d body=%s, want 410 migration error", legacyFetchRecorder.Code, legacyFetchRecorder.Body.String())
	}
	if legacyFetchRecorder.Header().Get("Cache-Control") != "no-store" || strings.Contains(legacyFetchRecorder.Body.String(), desired.ConfigVersion) {
		t.Fatalf("legacy desired-state denial exposed or cached state: headers=%v body=%s", legacyFetchRecorder.Header(), legacyFetchRecorder.Body.String())
	}

	tokenless := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"configVersion":%q,"status":"succeeded","result":{}}`, desired.Nonce, desired.ConfigVersion))
	if tokenless.Code != http.StatusConflict || responseErrorCode(t, tokenless) != "AGENT_CONFIG_APPLY_CLAIM_REQUIRED" {
		t.Fatalf("tokenless delivery result = %d body=%s, want claim-required conflict", tokenless.Code, tokenless.Body.String())
	}
	identityless := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"configVersion":%q,"status":"succeeded","result":{}}`, desired.ConfigVersion))
	if identityless.Code != http.StatusConflict || responseErrorCode(t, identityless) != "AGENT_CONFIG_APPLY_CLAIM_REQUIRED" {
		t.Fatalf("identity-free result = %d body=%s, want claim-required conflict", identityless.Code, identityless.Body.String())
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
		t.Fatalf("legacy result denial mutated node state: %#v", health)
	}
	claimRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(claimRequest, credential)
	claimRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(claimRecorder, claimRequest)
	if claimRecorder.Code != http.StatusOK || !strings.Contains(claimRecorder.Body.String(), desired.Nonce) {
		t.Fatalf("legacy denials consumed the leased delivery: %d body=%s", claimRecorder.Code, claimRecorder.Body.String())
	}

	legacyFetchDenials := 0
	claimRequiredDenials := 0
	for _, event := range st.AuditEvents() {
		switch {
		case event.Action == "node.desired_state.legacy_denied" && event.ObjectID == node.ID:
			legacyFetchDenials++
		case event.Action == "node.config_apply_result.denied" && event.ObjectID == node.ID && event.ErrorCode == "AGENT_CONFIG_APPLY_CLAIM_REQUIRED":
			claimRequiredDenials++
		}
	}
	if legacyFetchDenials != 1 || claimRequiredDenials != 2 {
		t.Fatalf("legacy delivery denial audits = fetch:%d result:%d, want 1 and 2", legacyFetchDenials, claimRequiredDenials)
	}
}

func TestAgentLegacyDeliveryCompatibilityCannotBeConfigured(t *testing.T) {
	if _, ok := reflect.TypeOf(ServerConfig{}).FieldByName("AllowLegacyAgentDelivery"); ok {
		t.Fatal("legacy Agent delivery compatibility remains configurable on the server")
	}
}

func TestAgentDesiredStateClaimRejectsRequestBodyBeforeLeaseMutation(t *testing.T) {
	srv, adminToken, _ := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "claim-body-boundary")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "claim-body-v1", "claim-body-delivery")

	bodyClaim := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", bytes.NewBufferString(`{"leaseSeconds":999}`))
	authorize(bodyClaim, credential)
	bodyRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodyRecorder, bodyClaim)
	if bodyRecorder.Code != http.StatusBadRequest || responseErrorCode(t, bodyRecorder) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("claim with body = %d body=%s, want body-not-allowed", bodyRecorder.Code, bodyRecorder.Body.String())
	}

	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if claim.DesiredState.Nonce != desired.Nonce {
		t.Fatalf("body-bearing claim consumed delivery: claim=%#v want nonce=%q", claim.DesiredState, desired.Nonce)
	}
}

func TestAgentDesiredStateClaimRejectsMalformedBearerBeforeLeaseMutation(t *testing.T) {
	for _, test := range []struct {
		name        string
		credentials string
	}{
		{name: "padded", credentials: "%s "},
		{name: "control", credentials: "%s\t"},
		{name: "replacement", credentials: "%s\ufffd"},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, adminToken, _ := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			node, credential := enrollTestNode(t, srv, adminToken, "claim-bearer-boundary-"+test.name)
			desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "claim-bearer-v1-"+test.name, "claim-bearer-delivery-"+test.name)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
			req.Header.Set("Authorization", "Bearer "+fmt.Sprintf(test.credentials, credential))
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || responseErrorCode(t, rec) != "NODE_UNAUTHENTICATED" {
				t.Fatalf("malformed bearer claim = %d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}

			claim := claimDesiredStateForApplyDelivery(t, srv, credential)
			if claim.DesiredState.Nonce != desired.Nonce {
				t.Fatalf("malformed bearer consumed delivery: claim=%#v want nonce=%q", claim.DesiredState, desired.Nonce)
			}
		})
	}
}

func TestAgentDesiredStateClaimRejectsDuplicateAuthorizationBeforeLeaseMutation(t *testing.T) {
	srv, adminToken, _ := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "claim-duplicate-auth-boundary")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "claim-duplicate-auth-v1", "claim-duplicate-auth-delivery")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	req.Header["Authorization"] = []string{"Bearer " + credential, "Bearer invalid-node-credential"}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || responseErrorCode(t, rec) != "NODE_UNAUTHENTICATED" {
		t.Fatalf("duplicate Authorization claim = %d/%s body=%s, want node unauthenticated", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}

	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if claim.DesiredState.Nonce != desired.Nonce {
		t.Fatalf("duplicate Authorization consumed delivery: claim=%#v want nonce=%q", claim.DesiredState, desired.Nonce)
	}
}

func TestAgentDeliveryPostRoutesRejectUnsupportedQueryBeforeBodyDecode(t *testing.T) {
	srv, adminToken, _ := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "delivery-query-boundary")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "delivery-query-v1", "delivery-query-nonce")

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "claim",
			path: "/api/v1/agent/desired-state/claim?leaseSeconds=999",
			body: `{"leaseSeconds":`,
		},
		{
			name: "renew",
			path: "/api/v1/agent/desired-state/claim/renew?claimToken=query-claim-token-secret",
			body: `{"taskId":`,
		},
		{
			name: "apply result",
			path: "/api/v1/agent/config-apply-result?deliveryId=query-delivery-secret",
			body: `{"deliveryId":`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			authorize(req, credential)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("%s query status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"query-claim-token-secret", "query-delivery-secret"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("%s query rejection leaked delivery material %q: %s", tc.name, forbidden, rec.Body.String())
				}
			}
		})
	}

	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if claim.DesiredState.Nonce != desired.Nonce {
		t.Fatalf("query-bearing delivery request consumed claim: claim=%#v want nonce=%q", claim.DesiredState, desired.Nonce)
	}
}

func TestAgentClaimsDesiredStateAndAcknowledgesTerminalResult(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "leased-desired-delivery")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "leased-v1", "leased-desired-v1")

	claimRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(claimRequest, credential)
	claimRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(claimRecorder, claimRequest)
	if claimRecorder.Code != http.StatusOK {
		t.Fatalf("claim desired state = %d body=%s", claimRecorder.Code, claimRecorder.Body.String())
	}
	var claimEnvelope struct {
		Data struct {
			TaskID         string                  `json:"taskId"`
			ClaimToken     string                  `json:"claimToken"`
			ServerTime     string                  `json:"serverTime"`
			ClaimExpiresAt string                  `json:"claimExpiresAt"`
			Attempt        int                     `json:"attempt"`
			DesiredState   models.NodeDesiredState `json:"desiredState"`
		} `json:"data"`
	}
	if err := json.Unmarshal(claimRecorder.Body.Bytes(), &claimEnvelope); err != nil {
		t.Fatalf("decode desired-state claim: %v", err)
	}
	claim := claimEnvelope.Data
	claimServerTime, err := time.Parse(time.RFC3339Nano, claim.ServerTime)
	if err != nil {
		t.Fatalf("claim serverTime = %q: %v", claim.ServerTime, err)
	}
	claimExpiry, err := time.Parse(time.RFC3339Nano, claim.ClaimExpiresAt)
	if err != nil || claimExpiry.Sub(claimServerTime) != agentDesiredStateClaimLease {
		t.Fatalf("claim Manager lease window = %s error=%v, want %s", claimExpiry.Sub(claimServerTime), err, agentDesiredStateClaimLease)
	}
	if claim.TaskID == "" || claim.ClaimToken == "" || claim.ClaimExpiresAt == "" || claim.Attempt != 1 {
		t.Fatalf("incomplete desired-state claim: %#v", claim)
	}
	if claim.DesiredState.Nonce != desired.Nonce || claim.DesiredState.Generation != desired.Generation {
		t.Fatalf("claim desired state = %#v, want delivery=%q generation=%d", claim.DesiredState, desired.Nonce, desired.Generation)
	}

	secondClaim := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(secondClaim, credential)
	secondRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(secondRecorder, secondClaim)
	if secondRecorder.Code != http.StatusNoContent {
		t.Fatalf("second claim while lease active = %d body=%s, want 204", secondRecorder.Code, secondRecorder.Body.String())
	}

	resultBody, err := json.Marshal(map[string]any{
		"deliveryId": desired.Nonce, "deliveryClaimToken": claim.ClaimToken,
		"configVersion": desired.ConfigVersion, "status": "succeeded", "result": map[string]any{"leased": true},
	})
	if err != nil {
		t.Fatalf("encode leased apply result: %v", err)
	}
	invalidBody, err := json.Marshal(map[string]any{
		"deliveryId": desired.Nonce, "deliveryClaimToken": claim.ClaimToken + "-tampered",
		"configVersion": desired.ConfigVersion, "status": "succeeded", "result": map[string]any{"leased": true},
	})
	if err != nil {
		t.Fatalf("encode invalid leased apply result: %v", err)
	}
	invalid := postAgentApplyResult(t, srv, credential, string(invalidBody))
	if invalid.Code != http.StatusConflict || responseErrorCode(t, invalid) != "AGENT_CONFIG_APPLY_CLAIM_INVALID" {
		t.Fatalf("invalid claim result = %d body=%s, want claim conflict", invalid.Code, invalid.Body.String())
	}
	first := postAgentApplyResult(t, srv, credential, string(resultBody))
	second := postAgentApplyResult(t, srv, credential, string(resultBody))
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("leased result/replay failed: first=%d %s second=%d %s", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	if responseDataString(t, first, "id") != responseDataString(t, second, "id") {
		t.Fatal("leased result replay did not return the original durable result")
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 1 {
		t.Fatalf("leased delivery created %d apply rows, want 1", len(health.ConfigApplies))
	}
	for _, event := range st.AuditEvents() {
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("marshal leased-delivery audit: %v", err)
		}
		if strings.Contains(string(encoded), claim.ClaimToken) {
			t.Fatalf("leased-delivery audit exposed raw claim token: %s", encoded)
		}
	}
}

func TestAgentRenewsOnlyItsCurrentDesiredStateClaim(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "renew-desired-delivery")
	_, otherCredential := enrollTestNode(t, srv, adminToken, "renew-other-node")
	setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "renew-v1", "renew-desired-v1")

	claimRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(claimRequest, credential)
	claimRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(claimRecorder, claimRequest)
	if claimRecorder.Code != http.StatusOK {
		t.Fatalf("claim desired state = %d body=%s", claimRecorder.Code, claimRecorder.Body.String())
	}
	var claimEnvelope struct {
		Data store.NodeDesiredStateClaim `json:"data"`
	}
	if err := json.Unmarshal(claimRecorder.Body.Bytes(), &claimEnvelope); err != nil {
		t.Fatalf("decode claim: %v", err)
	}
	claim := claimEnvelope.Data

	renewBody, err := json.Marshal(map[string]string{"taskId": claim.TaskID, "claimToken": claim.ClaimToken})
	if err != nil {
		t.Fatalf("encode renewal: %v", err)
	}
	renewRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim/renew", bytes.NewReader(renewBody))
	authorize(renewRequest, credential)
	renewRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(renewRecorder, renewRequest)
	if renewRecorder.Code != http.StatusOK || strings.Contains(renewRecorder.Body.String(), claim.ClaimToken) {
		t.Fatalf("renew desired-state claim = %d body=%s", renewRecorder.Code, renewRecorder.Body.String())
	}
	var renewEnvelope struct {
		Data store.NodeDesiredStateClaimRenewal `json:"data"`
	}
	if err := json.Unmarshal(renewRecorder.Body.Bytes(), &renewEnvelope); err != nil || renewEnvelope.Data.TaskID != claim.TaskID || renewEnvelope.Data.ClaimExpiresAt == "" || renewEnvelope.Data.ServerTime == "" {
		t.Fatalf("decode renewal = %#v error=%v", renewEnvelope.Data, err)
	}
	renewServerTime, err := time.Parse(time.RFC3339Nano, renewEnvelope.Data.ServerTime)
	if err != nil {
		t.Fatalf("renewal serverTime = %q: %v", renewEnvelope.Data.ServerTime, err)
	}
	renewExpiry, err := time.Parse(time.RFC3339Nano, renewEnvelope.Data.ClaimExpiresAt)
	if err != nil || renewExpiry.Sub(renewServerTime) != agentDesiredStateClaimLease {
		t.Fatalf("renewal Manager lease window = %s error=%v, want %s", renewExpiry.Sub(renewServerTime), err, agentDesiredStateClaimLease)
	}

	invalidRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim/renew", bytes.NewBufferString(`{"taskId":"`+claim.TaskID+`","claimToken":"wrong-token"}`))
	authorize(invalidRequest, credential)
	invalidRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(invalidRecorder, invalidRequest)
	if invalidRecorder.Code != http.StatusConflict || strings.Contains(invalidRecorder.Body.String(), "wrong-token") {
		t.Fatalf("wrong-token renewal = %d body=%s", invalidRecorder.Code, invalidRecorder.Body.String())
	}

	crossNodeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim/renew", bytes.NewReader(renewBody))
	authorize(crossNodeRequest, otherCredential)
	crossNodeRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossNodeRecorder, crossNodeRequest)
	if crossNodeRecorder.Code != http.StatusConflict || strings.Contains(crossNodeRecorder.Body.String(), claim.ClaimToken) {
		t.Fatalf("cross-node renewal = %d body=%s", crossNodeRecorder.Code, crossNodeRecorder.Body.String())
	}

	unknownField := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim/renew", bytes.NewBufferString(`{"taskId":"`+claim.TaskID+`","claimToken":"`+claim.ClaimToken+`","leaseSeconds":999}`))
	authorize(unknownField, credential)
	unknownRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unknownRecorder, unknownField)
	if unknownRecorder.Code != http.StatusBadRequest {
		t.Fatalf("unknown renewal field = %d body=%s", unknownRecorder.Code, unknownRecorder.Body.String())
	}
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "duplicate task", body: `{"taskId":"ambiguous-task","taskId":"` + claim.TaskID + `","claimToken":"` + claim.ClaimToken + `"}`},
		{name: "case-variant token", body: `{"taskId":"` + claim.TaskID + `","ClaimToken":"ambiguous-token","claimToken":"` + claim.ClaimToken + `"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim/renew", bytes.NewBufferString(test.body))
			authorize(request, credential)
			recorder := httptest.NewRecorder()
			srv.Handler().ServeHTTP(recorder, request)
			if recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "INVALID_JSON" {
				t.Fatalf("ambiguous renewal body = %d body=%s, want invalid JSON", recorder.Code, recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), claim.ClaimToken) || strings.Contains(recorder.Body.String(), "ambiguous-token") {
				t.Fatalf("ambiguous renewal response exposed claim material: %s", recorder.Body.String())
			}
		})
	}
	for _, test := range []struct {
		name  string
		body  map[string]string
		field string
	}{
		{name: "task control", body: map[string]string{"taskId": claim.TaskID + "\n", "claimToken": claim.ClaimToken}, field: "taskId"},
		{name: "token control", body: map[string]string{"taskId": claim.TaskID, "claimToken": claim.ClaimToken + "\n"}, field: "claimToken"},
		{name: "task replacement rune", body: map[string]string{"taskId": claim.TaskID + "\ufffd", "claimToken": claim.ClaimToken}, field: "taskId"},
		{name: "token replacement rune", body: map[string]string{"taskId": claim.TaskID, "claimToken": claim.ClaimToken + "\ufffd"}, field: "claimToken"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body, err := json.Marshal(test.body)
			if err != nil {
				t.Fatalf("encode malformed renewal: %v", err)
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim/renew", bytes.NewReader(body))
			authorize(request, credential)
			recorder := httptest.NewRecorder()
			srv.Handler().ServeHTTP(recorder, request)
			if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), `"field":"`+test.field+`"`) {
				t.Fatalf("malformed renewal identity = %d body=%s", recorder.Code, recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), claim.ClaimToken) {
				t.Fatalf("malformed renewal response exposed claim material: %s", recorder.Body.String())
			}
		})
	}
	auditJSON, err := json.Marshal(st.AuditEvents())
	if err != nil {
		t.Fatalf("marshal renewal audits: %v", err)
	}
	if strings.Contains(string(auditJSON), claim.ClaimToken) || strings.Contains(string(auditJSON), "wrong-token") {
		t.Fatalf("renewal audit exposed claim material: %s", auditJSON)
	}
}

func TestAgentLeaseClockJumpDeniesRenewalWithoutMutationAndLatches(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "lease-clock-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithStore(st, false)
	// The delivery task uses the real creation clock. Start the injected wall
	// clock just after that point so this fixture cannot become stale as the
	// calendar advances; the later 10-minute/1-second divergence remains exact.
	wall := time.Now().UTC().Add(time.Second)
	monotonic := wall
	srv.agentLeaseClock = newAgentLeaseClock(func() agentLeaseClockSample {
		return agentLeaseClockSample{wall: wall, monotonic: monotonic}
	}, time.Second)

	node, credential := enrollTestNode(t, srv, adminToken, "lease-clock-jump")
	setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "lease-clock-v1", "lease-clock-delivery-v1")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if safe := srv.opsSnapshot(httptest.NewRequest(http.MethodGet, "/metrics", nil)).AgentLeaseClockSafe; safe != 1 {
		t.Fatalf("initialized lease-clock safety metric = %v, want 1", safe)
	}
	before, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{})
	if err != nil || len(before) != 1 {
		t.Fatalf("delivery tasks before jump = %#v error=%v", before, err)
	}

	wall = wall.Add(10 * time.Minute)
	monotonic = monotonic.Add(time.Second)
	body, err := json.Marshal(map[string]string{"taskId": claim.TaskID, "claimToken": claim.ClaimToken})
	if err != nil {
		t.Fatalf("encode renewal: %v", err)
	}
	renew := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim/renew", bytes.NewReader(body))
	authorize(renew, credential)
	renewRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(renewRecorder, renew)
	if renewRecorder.Code != http.StatusServiceUnavailable || responseErrorCode(t, renewRecorder) != "AGENT_LEASE_TIME_UNSAFE" {
		t.Fatalf("renewal after clock jump = %d body=%s", renewRecorder.Code, renewRecorder.Body.String())
	}
	if renewRecorder.Header().Get("Cache-Control") != "no-store" || strings.Contains(renewRecorder.Body.String(), claim.ClaimToken) {
		t.Fatalf("clock denial was cacheable or exposed claim material: headers=%v body=%s", renewRecorder.Header(), renewRecorder.Body.String())
	}
	after, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{})
	if err != nil || len(after) != 1 || after[0].ClaimExpiresAt != before[0].ClaimExpiresAt || after[0].AttemptCount != before[0].AttemptCount {
		t.Fatalf("clock denial mutated delivery task: before=%#v after=%#v error=%v", before, after, err)
	}

	denials := 0
	for _, event := range st.AuditEvents() {
		if event.Action == "node.desired_state.lease_time_denied" && event.ObjectID == node.ID && event.ErrorCode == "AGENT_LEASE_TIME_UNSAFE" {
			denials++
		}
	}
	if denials != 1 {
		t.Fatalf("lease-time denial audits = %d, want 1", denials)
	}
	unsafeSnapshot := srv.opsSnapshot(httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if unsafeSnapshot.AgentLeaseClockSafe != 0 {
		t.Fatalf("unsafe lease-clock metric = %v, want 0", unsafeSnapshot.AgentLeaseClockSafe)
	}
	unsafeAlert := false
	for _, alert := range srv.alertsFromSnapshot(unsafeSnapshot) {
		if alert.Name == "AgentLeaseClockUnsafe" && alert.Severity == "critical" {
			unsafeAlert = true
		}
	}
	if !unsafeAlert {
		t.Fatal("unsafe lease clock did not raise a critical operations alert")
	}
	ready := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	readyRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(readyRecorder, ready)
	if readyRecorder.Code != http.StatusServiceUnavailable || responseErrorCode(t, readyRecorder) != "AGENT_LEASE_TIME_UNSAFE" {
		t.Fatalf("readiness after clock jump = %d body=%s", readyRecorder.Code, readyRecorder.Body.String())
	}

	wall = wall.Add(time.Second)
	monotonic = monotonic.Add(time.Second)
	next := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(next, credential)
	nextRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(nextRecorder, next)
	if nextRecorder.Code != http.StatusServiceUnavailable || responseErrorCode(t, nextRecorder) != "AGENT_LEASE_TIME_UNSAFE" {
		t.Fatalf("latched claim denial = %d body=%s", nextRecorder.Code, nextRecorder.Body.String())
	}
}

func TestAgentConfigApplyResultRejectsMalformedDeliveryIdentities(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-malformed-identities")
	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "malformed-identity-v1", "malformed-identity-desired")
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)

	for _, test := range []struct {
		name  string
		body  string
		code  string
		field string
	}{
		{
			name:  "delivery control",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{}}`, desired.Nonce+"\n", claim.ClaimToken, desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_DELIVERY_ID_INVALID",
			field: "deliveryId",
		},
		{
			name:  "delivery replacement rune",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{}}`, desired.Nonce+"\ufffd", claim.ClaimToken, desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_DELIVERY_ID_INVALID",
			field: "deliveryId",
		},
		{
			name:  "delivery invalid utf8",
			body:  `{"deliveryId":"` + desired.Nonce + string([]byte{0xff}) + `","deliveryClaimToken":` + fmt.Sprintf("%q", claim.ClaimToken) + `,"configVersion":` + fmt.Sprintf("%q", desired.ConfigVersion) + `,"status":"succeeded","result":{}}`,
			code:  "AGENT_CONFIG_APPLY_DELIVERY_ID_INVALID",
			field: "deliveryId",
		},
		{
			name:  "claim control",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{}}`, desired.Nonce, claim.ClaimToken+"\n", desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_CLAIM_INVALID",
			field: "deliveryClaimToken",
		},
		{
			name:  "claim replacement rune",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{}}`, desired.Nonce, claim.ClaimToken+"\ufffd", desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_CLAIM_INVALID",
			field: "deliveryClaimToken",
		},
		{
			name:  "claim invalid utf8",
			body:  `{"deliveryId":` + fmt.Sprintf("%q", desired.Nonce) + `,"deliveryClaimToken":"` + claim.ClaimToken + string([]byte{0xff}) + `","configVersion":` + fmt.Sprintf("%q", desired.ConfigVersion) + `,"status":"succeeded","result":{}}`,
			code:  "AGENT_CONFIG_APPLY_CLAIM_INVALID",
			field: "deliveryClaimToken",
		},
		{
			name:  "config version control",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion+"\n"),
			code:  "AGENT_CONFIG_APPLY_CONFIG_VERSION_INVALID",
			field: "configVersion",
		},
		{
			name:  "config version replacement rune",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion+"\ufffd"),
			code:  "AGENT_CONFIG_APPLY_CONFIG_VERSION_INVALID",
			field: "configVersion",
		},
		{
			name:  "config version invalid utf8",
			body:  `{"deliveryId":` + fmt.Sprintf("%q", desired.Nonce) + `,"deliveryClaimToken":` + fmt.Sprintf("%q", claim.ClaimToken) + `,"configVersion":"` + desired.ConfigVersion + string([]byte{0xff}) + `","status":"succeeded","result":{}}`,
			code:  "AGENT_CONFIG_APPLY_CONFIG_VERSION_INVALID",
			field: "configVersion",
		},
		{
			name:  "config version slash",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":"../%s","status":"succeeded","result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_CONFIG_VERSION_INVALID",
			field: "configVersion",
		},
		{
			name:  "config version backslash",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":"%s\\escape","status":"succeeded","result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_CONFIG_VERSION_INVALID",
			field: "configVersion",
		},
		{
			name:  "config version dot",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":".","status":"succeeded","result":{}}`, desired.Nonce, claim.ClaimToken),
			code:  "AGENT_CONFIG_APPLY_CONFIG_VERSION_INVALID",
			field: "configVersion",
		},
		{
			name:  "config version dotdot",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":"..","status":"succeeded","result":{}}`, desired.Nonce, claim.ClaimToken),
			code:  "AGENT_CONFIG_APPLY_CONFIG_VERSION_INVALID",
			field: "configVersion",
		},
		{
			name:  "certificate fingerprint whitespace",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","certFingerprint":%q,"result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion, " "+strings.Repeat("A", 64)),
			code:  "AGENT_CONFIG_APPLY_CERT_FINGERPRINT_INVALID",
			field: "certFingerprint",
		},
		{
			name:  "certificate fingerprint lowercase",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","certFingerprint":%q,"result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion, strings.Repeat("a", 64)),
			code:  "AGENT_CONFIG_APPLY_CERT_FINGERPRINT_INVALID",
			field: "certFingerprint",
		},
		{
			name:  "started timestamp whitespace",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","startedAt":" 2026-07-21T12:00:00Z","result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_TIMESTAMP_INVALID",
			field: "startedAt",
		},
		{
			name:  "finished timestamp offset",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","finishedAt":"2026-07-21T17:30:00+05:30","result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_TIMESTAMP_INVALID",
			field: "finishedAt",
		},
		{
			name:  "finished timestamp before started",
			body:  fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","startedAt":"2026-07-21T12:00:01Z","finishedAt":"2026-07-21T12:00:00Z","result":{}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion),
			code:  "AGENT_CONFIG_APPLY_TIMESTAMP_INVALID",
			field: "finishedAt",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			rec := postAgentApplyResult(t, srv, credential, test.body)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != test.code || !strings.Contains(rec.Body.String(), `"field":"`+test.field+`"`) {
				t.Fatalf("malformed apply-result identity = %d body=%s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), claim.ClaimToken) {
				t.Fatalf("malformed apply-result response exposed claim material: %s", rec.Body.String())
			}
		})
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != "" {
		t.Fatalf("malformed apply-result denial mutated node state: %#v", health)
	}
}

func TestAgentConfigApplyResultRequiresIssuedMatchingDelivery(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-issued-delivery")

	unknown := postAgentApplyResult(t, srv, credential, `{"deliveryId":"not-issued-by-manager","deliveryClaimToken":"unknown-delivery-token","configVersion":"delivery-v1","status":"succeeded","result":{}}`)
	if unknown.Code != http.StatusConflict {
		t.Fatalf("unknown delivery = %d body=%s, want 409", unknown.Code, unknown.Body.String())
	}
	if code := responseErrorCode(t, unknown); code != "AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN" {
		t.Fatalf("unknown delivery code = %q, want AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN", code)
	}

	desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "delivery-v1", "apply-result-issued-desired")
	otherNode, otherCredential := enrollTestNode(t, srv, adminToken, "apply-result-cross-node")
	crossNodeBody := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":"cross-node-token","configVersion":"delivery-v1","status":"succeeded","result":{}}`, desired.Nonce)
	crossNode := postAgentApplyResult(t, srv, otherCredential, crossNodeBody)
	if crossNode.Code != http.StatusConflict || responseErrorCode(t, crossNode) != "AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN" {
		t.Fatalf("cross-node delivery = %d body=%s, want AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN", crossNode.Code, crossNode.Body.String())
	}
	otherHealth, err := st.GetNodeHealth(context.Background(), otherNode.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth(other): %v", err)
	}
	if len(otherHealth.ConfigApplies) != 0 {
		t.Fatalf("cross-node delivery created %d apply rows, want 0", len(otherHealth.ConfigApplies))
	}

	mismatchBody := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":"mismatched-config-token","configVersion":"delivery-v2","status":"succeeded","result":{}}`, desired.Nonce)
	mismatch := postAgentApplyResult(t, srv, credential, mismatchBody)
	if mismatch.Code != http.StatusConflict {
		t.Fatalf("delivery/config mismatch = %d body=%s, want 409", mismatch.Code, mismatch.Body.String())
	}
	if code := responseErrorCode(t, mismatch); code != "AGENT_CONFIG_APPLY_DELIVERY_MISMATCH" {
		t.Fatalf("delivery/config mismatch code = %q, want AGENT_CONFIG_APPLY_DELIVERY_MISMATCH", code)
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if len(health.ConfigApplies) != 0 {
		t.Fatalf("rejected deliveries created %d apply rows, want 0", len(health.ConfigApplies))
	}
	denied := 0
	for _, event := range st.AuditEvents() {
		if event.Action != "node.config_apply_result.denied" || event.ObjectID != node.ID {
			continue
		}
		denied++
		if event.Result != "denied" || (event.ErrorCode != "AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN" && event.ErrorCode != "AGENT_CONFIG_APPLY_DELIVERY_MISMATCH") {
			t.Fatalf("unexpected rejected-delivery audit: %#v", event)
		}
		encodedAudit, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("marshal rejected-delivery audit: %v", err)
		}
		for _, forbidden := range []string{"not-issued-by-manager", desired.Nonce} {
			if strings.Contains(string(encodedAudit), forbidden) {
				t.Fatalf("rejected-delivery audit exposed delivery identity %q", forbidden)
			}
		}
	}
	if denied != 2 {
		t.Fatalf("rejected-delivery audits = %d, want 2", denied)
	}
	crossNodeDenied := 0
	for _, event := range st.AuditEvents() {
		if event.Action == "node.config_apply_result.denied" && event.ObjectID == otherNode.ID && event.ErrorCode == "AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN" {
			crossNodeDenied++
		}
	}
	if crossNodeDenied != 1 {
		t.Fatalf("cross-node rejected-delivery audits = %d, want 1", crossNodeDenied)
	}
}

func TestAgentConfigApplyResultAcceptsRetainedHistoricalDelivery(t *testing.T) {
	srv, adminToken, _ := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "apply-result-historical-delivery")

	first := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "delivery-v1", "apply-result-history-v1")
	second := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "delivery-v2", "apply-result-history-v2")
	if first.Nonce == second.Nonce {
		t.Fatalf("desired-state deliveries reused nonce %q", first.Nonce)
	}
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if claim.DesiredState.Nonce != first.Nonce {
		t.Fatalf("oldest retained claim = %q, want %q", claim.DesiredState.Nonce, first.Nonce)
	}

	body := fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":"delivery-v1","status":"failed","result":{"reason":"retained-history-proof"}}`, first.Nonce, claim.ClaimToken)
	result := postAgentApplyResult(t, srv, credential, body)
	if result.Code != http.StatusOK {
		t.Fatalf("historical issued delivery = %d body=%s, want 200", result.Code, result.Body.String())
	}
}

func TestDesiredStateGenerationIsMonotonicPerNodeAndSignatureBound(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled:        true,
		PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile:  filepath.Join(dir, "desired-state.pub"),
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "generation-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{DesiredStateSigner: signer})
	node, _ := enrollTestNode(t, srv, adminToken, "generation-node")
	otherNode, _ := enrollTestNode(t, srv, adminToken, "generation-node-other")

	first := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "generation-v1", "generation-v1")
	second := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "generation-v2", "generation-v2")
	otherFirst := setDesiredStateForApplyDelivery(t, srv, adminToken, otherNode.ID, "generation-other-v1", "generation-other-v1")
	if first.Generation != 1 || second.Generation != 2 || otherFirst.Generation != 1 {
		t.Fatalf("unexpected per-node generations: first=%d second=%d other=%d", first.Generation, second.Generation, otherFirst.Generation)
	}
	if second.Signature == nil {
		t.Fatal("signed desired state has no signature metadata")
	}
	if second.SigningKeyID == "" || second.SigningKeyID != second.Signature.KeyID {
		t.Fatalf("signed desired state signingKeyId = %q, signature keyId = %q", second.SigningKeyID, second.Signature.KeyID)
	}
	if second.SchemaVersion != models.NodeDesiredStateSchemaVersion {
		t.Fatalf("signed desired state schemaVersion = %q, want %q", second.SchemaVersion, models.NodeDesiredStateSchemaVersion)
	}
	if second.ContractVersion != models.NodeDesiredStateContractVersion {
		t.Fatalf("signed desired state contractVersion = %q, want %q", second.ContractVersion, models.NodeDesiredStateContractVersion)
	}
	if second.Environment != models.NodeDesiredStateEnvironmentLab {
		t.Fatalf("signed desired state environment = %q, want %q", second.Environment, models.NodeDesiredStateEnvironmentLab)
	}
	if second.Site != node.Site {
		t.Fatalf("signed desired state site = %q, want node inventory site %q", second.Site, node.Site)
	}
	if second.NotBefore == "" || second.NotBefore != second.IssuedAt {
		t.Fatalf("signed desired state notBefore = %q, issuedAt = %q", second.NotBefore, second.IssuedAt)
	}
	rawPublicKey, err := base64.StdEncoding.DecodeString(second.Signature.PublicKey)
	if err != nil {
		t.Fatalf("decode embedded signing key: %v", err)
	}
	draft := second
	metadata := signing.Metadata{
		Algorithm:   second.Signature.Algorithm,
		KeyID:       second.Signature.KeyID,
		Signature:   second.Signature.Signature,
		PayloadHash: second.Signature.PayloadHash,
		SignedAt:    second.Signature.SignedAt,
		PublicKey:   second.Signature.PublicKey,
	}
	draft.Signature = nil
	draft.PayloadHash = ""
	// These persistence-only fields are not part of the envelope signed before
	// the store assigns row identity and timestamps, and Agents do not decode
	// them into their desired-state verification type.
	draft.ID = ""
	draft.CreatedBy = ""
	draft.CreatedAt = ""
	draft.UpdatedAt = ""
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err != nil {
		t.Fatalf("verify issued generation signature: %v", err)
	}
	draft.Generation = first.Generation
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind the desired-state generation")
	}
	draft = second
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID = ""
	draft.CreatedBy = ""
	draft.CreatedAt = ""
	draft.UpdatedAt = ""
	draft.SchemaVersion = "hexdns-node-desired-state-v0"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind the desired-state schema version")
	}
	draft = second
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID = ""
	draft.CreatedBy = ""
	draft.CreatedAt = ""
	draft.UpdatedAt = ""
	draft.ContractVersion = "hexdns-agent-desired-state-v0"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind the desired-state contract version")
	}
	draft = second
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID = ""
	draft.CreatedBy = ""
	draft.CreatedAt = ""
	draft.UpdatedAt = ""
	draft.Environment = models.NodeDesiredStateEnvironmentProduction
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind the desired-state environment")
	}
	draft = second
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID = ""
	draft.CreatedBy = ""
	draft.CreatedAt = ""
	draft.UpdatedAt = ""
	draft.Site = "DC2"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind the desired-state site")
	}
	draft = second
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID = ""
	draft.CreatedBy = ""
	draft.CreatedAt = ""
	draft.UpdatedAt = ""
	draft.NotBefore = time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind the desired-state not-before time")
	}
	draft = second
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID = ""
	draft.CreatedBy = ""
	draft.CreatedAt = ""
	draft.UpdatedAt = ""
	draft.SigningKeyID = "ed25519-0000000000000000"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind the desired-state signing key id")
	}
}

func TestDesiredStateSiteIsManagerIssued(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "site-issued-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{DesiredStateSigner: signer})
	node, _ := enrollTestNode(t, srv, adminToken, "site-issued-node")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(`{"configVersion":"site-issued-v1","roles":["resolver"],"site":"DC2","strictAirgap":true}`))
	req.Header.Set("Idempotency-Key", "site-issued-desired")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("set desired state with caller site = %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.NodeDesiredState `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode desired state: %v", err)
	}
	if envelope.Data.Site != node.Site {
		t.Fatalf("desired state site = %q, want Manager-issued node site %q", envelope.Data.Site, node.Site)
	}
	if envelope.Data.Signature == nil {
		t.Fatal("Manager-issued desired state has no signature metadata")
	}
	rawPublicKey, err := base64.StdEncoding.DecodeString(envelope.Data.Signature.PublicKey)
	if err != nil {
		t.Fatalf("decode embedded signing key: %v", err)
	}
	metadata := signing.Metadata{
		Algorithm:   envelope.Data.Signature.Algorithm,
		KeyID:       envelope.Data.Signature.KeyID,
		Signature:   envelope.Data.Signature.Signature,
		PayloadHash: envelope.Data.Signature.PayloadHash,
		SignedAt:    envelope.Data.Signature.SignedAt,
		PublicKey:   envelope.Data.Signature.PublicKey,
	}
	draft := envelope.Data
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID = ""
	draft.CreatedBy = ""
	draft.CreatedAt = ""
	draft.UpdatedAt = ""
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err != nil {
		t.Fatalf("verify Manager-issued site signature: %v", err)
	}
	draft.Site = "DC2"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature accepted caller-supplied site tampering")
	}
}

func TestSignedDesiredStateApplyResultRequiresVerifiedSignatureStatus(t *testing.T) {
	for index, tc := range []struct {
		name           string
		expiryEnforced bool
		deniedEvidence string
	}{
		{name: "expiry enforced omitted signature evidence", expiryEnforced: true},
		{name: "expiry enforced not required signature evidence", expiryEnforced: true, deniedEvidence: `,"signatureStatus":"not_required"`},
		{name: "expiry enforced failed signature evidence", expiryEnforced: true, deniedEvidence: `,"signatureStatus":"failed"`},
		{name: "expiry disabled omitted signature evidence", expiryEnforced: false},
		{name: "expiry disabled not required signature evidence", expiryEnforced: false, deniedEvidence: `,"signatureStatus":"not_required"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			signer, err := signing.New(signing.Config{
				Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
				PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
			})
			if err != nil {
				t.Fatalf("create desired-state signer: %v", err)
			}
			st := store.NewSeedStore()
			adminToken := addAuthenticatedUser(t, st, "signed-apply-result-admin-"+strings.ReplaceAll(tc.name, " ", "-"), []string{rbac.RolePlatformAdmin})
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
				DesiredStateSigner: signer, DesiredStateExpiryEnforced: tc.expiryEnforced, DesiredStateMaxAge: 5 * time.Minute,
			})
			node, credential := enrollTestNode(t, srv, adminToken, fmt.Sprintf("signed-apply-result-%d", index))
			desired := setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "signed-result-"+strings.ReplaceAll(tc.name, " ", "-")+"-v1", "signed-result-"+strings.ReplaceAll(tc.name, " ", "-")+"-desired")
			if desired.Signature == nil {
				t.Fatal("signed desired state did not include signature metadata")
			}
			claim := claimDesiredStateForApplyDelivery(t, srv, credential)
			if claim.DesiredState.Signature == nil {
				t.Fatal("claimed desired state did not include signature metadata")
			}
			if claim.DesiredState.SigningKeyID != desired.SigningKeyID || claim.DesiredState.SigningKeyID != claim.DesiredState.Signature.KeyID {
				t.Fatalf("claimed desired state signingKeyId = %q, issued signingKeyId = %q, signature keyId = %q", claim.DesiredState.SigningKeyID, desired.SigningKeyID, claim.DesiredState.Signature.KeyID)
			}
			if claim.DesiredState.SchemaVersion != desired.SchemaVersion || claim.DesiredState.SchemaVersion != models.NodeDesiredStateSchemaVersion {
				t.Fatalf("claimed desired state schemaVersion = %q, issued schemaVersion = %q", claim.DesiredState.SchemaVersion, desired.SchemaVersion)
			}
			if claim.DesiredState.ContractVersion != desired.ContractVersion || claim.DesiredState.ContractVersion != models.NodeDesiredStateContractVersion {
				t.Fatalf("claimed desired state contractVersion = %q, issued contractVersion = %q", claim.DesiredState.ContractVersion, desired.ContractVersion)
			}
			if claim.DesiredState.Environment != desired.Environment || claim.DesiredState.Environment != models.NodeDesiredStateEnvironmentLab {
				t.Fatalf("claimed desired state environment = %q, issued environment = %q", claim.DesiredState.Environment, desired.Environment)
			}
			if claim.DesiredState.Site != desired.Site || claim.DesiredState.Site != node.Site {
				t.Fatalf("claimed desired state site = %q, issued site = %q, node site = %q", claim.DesiredState.Site, desired.Site, node.Site)
			}
			if claim.DesiredState.NotBefore != desired.NotBefore || claim.DesiredState.NotBefore != desired.IssuedAt {
				t.Fatalf("claimed desired state notBefore = %q, issued notBefore = %q, issuedAt = %q", claim.DesiredState.NotBefore, desired.NotBefore, desired.IssuedAt)
			}

			rejected := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded"%s,"result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion, tc.deniedEvidence))
			if rejected.Code != http.StatusBadRequest || responseErrorCode(t, rejected) != "AGENT_CONFIG_APPLY_RESULT_INVALID" {
				t.Fatalf("signed apply result with %s = %d body=%s, want 400 invalid result", tc.name, rejected.Code, rejected.Body.String())
			}
			if !strings.Contains(rejected.Body.String(), `"field":"signatureStatus"`) {
				t.Fatalf("signed apply result rejection did not identify signatureStatus: %s", rejected.Body.String())
			}

			valid := postAgentApplyResult(t, srv, credential, fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":%q,"configVersion":%q,"status":"succeeded","signatureStatus":"verified","result":{"zoneWriter":{"status":"skipped"}}}`, desired.Nonce, claim.ClaimToken, desired.ConfigVersion))
			if valid.Code != http.StatusOK {
				t.Fatalf("verified signed apply result after rejected evidence = %d body=%s, want 200", valid.Code, valid.Body.String())
			}
			health, err := st.GetNodeHealth(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("GetNodeHealth: %v", err)
			}
			if len(health.ConfigApplies) != 1 || health.ConfigApplies[0].SignatureStatus != "verified" || health.Node.ConfigVersion != desired.ConfigVersion {
				t.Fatalf("signed apply result state was not fail-closed then finalized: %#v", health)
			}
		})
	}
}

func setDesiredStateForApplyDelivery(t *testing.T, srv *Server, adminToken string, nodeID string, configVersion string, idempotencyKey string) models.NodeDesiredState {
	t.Helper()
	body := fmt.Sprintf(`{"configVersion":%q,"roles":["resolver"],"strictAirgap":true}`, configVersion)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+nodeID+"/desired-state", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("set desired state = %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.NodeDesiredState `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode desired state: %v", err)
	}
	if envelope.Data.Nonce == "" {
		t.Fatal("desired state did not provide a delivery identity")
	}
	return envelope.Data
}

func zoneRecordSetDesiredStateForApplyDelivery(t *testing.T) []models.NodeDesiredStateZone {
	t.Helper()
	recordSets := []dns.RecordSet{
		{
			Name: "example.com.", Type: models.RecordTypeSOA, TTL: 300,
			Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"},
		},
		{
			Name: "www.example.com.", Type: models.RecordTypeA, TTL: 300,
			Values: []string{"10.20.30.40"},
		},
	}
	desiredRecordSets := make([]models.ZoneDesiredRecordSet, 0, len(recordSets))
	for _, recordSet := range recordSets {
		canonical, err := dns.CanonicalizeRecordSet(recordSet)
		if err != nil {
			t.Fatalf("canonicalize test record set: %v", err)
		}
		hash, err := dns.CanonicalRecordSetHash(recordSet)
		if err != nil {
			t.Fatalf("hash test record set: %v", err)
		}
		desiredRecordSets = append(desiredRecordSets, models.ZoneDesiredRecordSet{
			Name: recordSet.Name, Type: canonical.Type, TTL: canonical.TTL,
			Values: append([]string(nil), canonical.Values...), RecordSetHash: hash,
		})
	}
	zoneHash, err := dns.CanonicalZoneHash(dns.Zone{Name: "example.com.", Records: recordSets})
	if err != nil {
		t.Fatalf("hash test desired zone: %v", err)
	}
	return []models.NodeDesiredStateZone{{
		ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 7,
		DesiredZoneHash: zoneHash, RecordSets: desiredRecordSets,
	}}
}

func setZoneRecordSetDesiredStateForApplyDelivery(t *testing.T, st store.Store, nodeID string, configVersion string, deliveryID string) models.NodeDesiredState {
	t.Helper()
	generation, err := st.AllocateNodeDesiredStateGeneration(context.Background(), nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	desired, err := st.SetNodeDesiredState(context.Background(), nodeID, store.NodeDesiredStateSet{
		ConfigVersion:  configVersion,
		Generation:     generation,
		Nonce:          deliveryID,
		ZoneRecordSets: zoneRecordSetDesiredStateForApplyDelivery(t),
	}, audit.Event{Action: "node.desired_state.set", ObjectType: "node", ObjectID: nodeID, Result: "success"})
	if err != nil {
		t.Fatalf("set desired state with zone record sets: %v", err)
	}
	return desired
}

func claimDesiredStateForApplyDelivery(t *testing.T, srv *Server, credential string) store.NodeDesiredStateClaim {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(req, credential)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("claim desired state = %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data store.NodeDesiredStateClaim `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode desired-state claim: %v", err)
	}
	if envelope.Data.TaskID == "" || envelope.Data.ClaimToken == "" || envelope.Data.DesiredState.Nonce == "" {
		t.Fatalf("desired-state claim is incomplete: %#v", envelope.Data)
	}
	return envelope.Data
}

func postAgentApplyResult(t *testing.T, srv *Server, credential string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/config-apply-result", bytes.NewBufferString(body))
	authorize(req, credential)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func responseDataString(t *testing.T, rec *httptest.ResponseRecorder, field string) string {
	t.Helper()
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	value, _ := envelope.Data[field].(string)
	return value
}

func responseErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var envelope struct {
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if len(envelope.Errors) == 0 {
		return ""
	}
	return envelope.Errors[0].Code
}
