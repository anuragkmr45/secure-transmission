package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/dnsprobe"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/store"
	"hexdns.local/manager-api/internal/validation"
)

const (
	acmeDNS01Owner        = "securecomm_acme_dns01_writer"
	acmeDNS01ValueLength  = 43
	acmeDNS01MinTTL       = 30
	acmeDNS01MaxTTL       = 300
	acmeDNS01DefaultTTL   = 60
	acmeDNS01DefaultWait  = 120
	acmeDNS01MaxStaleAge  = 30 * 24 * 60 * 60
	acmeDNS01MaxBodySize  = 8 * 1024
	acmeDNS01MaxSOASerial = int64(1<<32 - 1)
	acmeDNS01IntentExpiry = 15 * time.Minute
)

type acmeDNS01PresentRequest struct {
	Zone          string          `json:"zone"`
	FQDN          string          `json:"fqdn"`
	ChallengeFQDN string          `json:"challenge_fqdn"`
	Value         string          `json:"value"`
	TTL           acmeOptionalInt `json:"ttl"`
	RequestID     string          `json:"request_id"`
}

func (request *acmeDNS01PresentRequest) UnmarshalJSON(data []byte) error {
	return decodeACMEDNS01RequestObject(data, func(key string, raw json.RawMessage) error {
		switch key {
		case "zone":
			return json.Unmarshal(raw, &request.Zone)
		case "fqdn":
			return json.Unmarshal(raw, &request.FQDN)
		case "challenge_fqdn":
			return json.Unmarshal(raw, &request.ChallengeFQDN)
		case "value":
			return json.Unmarshal(raw, &request.Value)
		case "ttl":
			return json.Unmarshal(raw, &request.TTL)
		case "request_id":
			return json.Unmarshal(raw, &request.RequestID)
		default:
			return fmt.Errorf("unknown ACME DNS-01 present member %q", key)
		}
	})
}

type acmeDNS01CleanupRequest struct {
	Zone          string `json:"zone"`
	FQDN          string `json:"fqdn"`
	ChallengeFQDN string `json:"challenge_fqdn"`
	Value         string `json:"value"`
	RequestID     string `json:"request_id"`
}

func (request *acmeDNS01CleanupRequest) UnmarshalJSON(data []byte) error {
	return decodeACMEDNS01RequestObject(data, func(key string, raw json.RawMessage) error {
		switch key {
		case "zone":
			return json.Unmarshal(raw, &request.Zone)
		case "fqdn":
			return json.Unmarshal(raw, &request.FQDN)
		case "challenge_fqdn":
			return json.Unmarshal(raw, &request.ChallengeFQDN)
		case "value":
			return json.Unmarshal(raw, &request.Value)
		case "request_id":
			return json.Unmarshal(raw, &request.RequestID)
		default:
			return fmt.Errorf("unknown ACME DNS-01 cleanup member %q", key)
		}
	})
}

type acmeDNS01CheckRequest struct {
	Zone           string          `json:"zone"`
	FQDN           string          `json:"fqdn"`
	ChallengeFQDN  string          `json:"challenge_fqdn"`
	ExpectedValue  string          `json:"expected_value"`
	TimeoutSeconds acmeOptionalInt `json:"timeout_seconds"`
	RequestID      string          `json:"request_id"`
}

func (request *acmeDNS01CheckRequest) UnmarshalJSON(data []byte) error {
	return decodeACMEDNS01RequestObject(data, func(key string, raw json.RawMessage) error {
		switch key {
		case "zone":
			return json.Unmarshal(raw, &request.Zone)
		case "fqdn":
			return json.Unmarshal(raw, &request.FQDN)
		case "challenge_fqdn":
			return json.Unmarshal(raw, &request.ChallengeFQDN)
		case "expected_value":
			return json.Unmarshal(raw, &request.ExpectedValue)
		case "timeout_seconds":
			return json.Unmarshal(raw, &request.TimeoutSeconds)
		case "request_id":
			return json.Unmarshal(raw, &request.RequestID)
		default:
			return fmt.Errorf("unknown ACME DNS-01 check member %q", key)
		}
	})
}

type acmeDNS01CleanupStaleRequest struct {
	Zone             string          `json:"zone"`
	OlderThanSeconds acmeOptionalInt `json:"older_than_seconds"`
	RequestID        string          `json:"request_id"`
}

func (request *acmeDNS01CleanupStaleRequest) UnmarshalJSON(data []byte) error {
	return decodeACMEDNS01RequestObject(data, func(key string, raw json.RawMessage) error {
		switch key {
		case "zone":
			return json.Unmarshal(raw, &request.Zone)
		case "older_than_seconds":
			return json.Unmarshal(raw, &request.OlderThanSeconds)
		case "request_id":
			return json.Unmarshal(raw, &request.RequestID)
		default:
			return fmt.Errorf("unknown ACME DNS-01 cleanup-stale member %q", key)
		}
	})
}

type acmeOptionalInt struct {
	set   bool
	value int
}

func (v *acmeOptionalInt) UnmarshalJSON(data []byte) error {
	if strings.TrimSpace(string(data)) == "null" {
		return errors.New("ACME numeric field must be an integer")
	}
	var value int
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	v.set = true
	v.value = value
	return nil
}

func decodeACMEDNS01RequestObject(data []byte, assign func(string, json.RawMessage) error) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("ACME DNS-01 request must be a JSON object")
	}

	seen := map[string]struct{}{}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok {
			return errors.New("ACME DNS-01 request member name must be a string")
		}
		canonicalKey := strings.ToLower(key)
		if _, duplicate := seen[canonicalKey]; duplicate {
			return fmt.Errorf("duplicate ACME DNS-01 request member %q", key)
		}
		seen[canonicalKey] = struct{}{}

		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		if err := assign(key, raw); err != nil {
			return err
		}
	}

	token, err = decoder.Token()
	if err != nil {
		return err
	}
	if delim, ok = token.(json.Delim); !ok || delim != '}' {
		return errors.New("ACME DNS-01 request must end with a JSON object")
	}
	return nil
}

type acmeDNS01RecordResponse struct {
	Zone                   string                    `json:"zone"`
	ChallengeFQDN          string                    `json:"challengeFqdn"`
	RecordName             string                    `json:"recordName"`
	RecordID               string                    `json:"recordId,omitempty"`
	IntentID               string                    `json:"intentId,omitempty"`
	IntentStatus           string                    `json:"intentStatus,omitempty"`
	TTL                    int                       `json:"ttl,omitempty"`
	ValuePresent           bool                      `json:"valuePresent"`
	AutomationOwned        bool                      `json:"automationOwned"`
	Provider               string                    `json:"provider"`
	ProviderStatus         string                    `json:"providerStatus"`
	PropagationState       string                    `json:"propagationState,omitempty"`
	Retryable              bool                      `json:"retryable"`
	AuditEvidenceReference string                    `json:"auditEvidenceReference"`
	Evidence               acmeDNS01MutationEvidence `json:"evidence"`
}

type acmeDNS01MutationEvidence struct {
	Source                           string `json:"source"`
	Mode                             string `json:"mode"`
	Freshness                        string `json:"freshness"`
	ProviderReadbackObserved         bool   `json:"providerReadbackObserved"`
	ProviderAbsenceObserved          bool   `json:"providerAbsenceObserved"`
	ObservedSOASerial                int64  `json:"observedSoaSerial"`
	IndependentAuthoritativeObserved bool   `json:"independentAuthoritativeObserved"`
	CleanupAbsenceObserved           bool   `json:"cleanupAbsenceObserved"`
	HexDNSCertificateRole            string `json:"hexDNSCertificateRole"`
	CertificateLifecycleOwner        string `json:"certificateLifecycleOwner"`
}

type acmeDNS01StatusResponse struct {
	Zone                             string                    `json:"zone"`
	ChallengeFQDN                    string                    `json:"challengeFqdn"`
	RecordName                       string                    `json:"recordName"`
	IntentID                         string                    `json:"intentId"`
	IntentStatus                     string                    `json:"intentStatus"`
	TTL                              int                       `json:"ttl"`
	Provider                         string                    `json:"provider"`
	ProviderStatus                   string                    `json:"providerStatus"`
	AgentStatus                      string                    `json:"agentStatus"`
	PropagationState                 string                    `json:"propagationState"`
	DesiredGeneration                int64                     `json:"desiredGeneration,omitempty"`
	CleanupGeneration                int64                     `json:"cleanupGeneration,omitempty"`
	DeliveryID                       string                    `json:"deliveryId,omitempty"`
	AgentAcknowledged                bool                      `json:"agentAcknowledged"`
	AgentAcknowledgedAt              string                    `json:"agentAcknowledgedAt,omitempty"`
	AuthoritativeObservationRequired bool                      `json:"authoritativeObservationRequired"`
	AuthoritativeObservationPending  bool                      `json:"authoritativeObservationPending"`
	AuthoritativeObserved            bool                      `json:"authoritativeObserved"`
	ObservedAt                       string                    `json:"observedAt,omitempty"`
	CleanupRequested                 bool                      `json:"cleanupRequested"`
	CleanupRequestedAt               string                    `json:"cleanupRequestedAt,omitempty"`
	CleanupDelivered                 bool                      `json:"cleanupDelivered"`
	CleanupDeliveredAt               string                    `json:"cleanupDeliveredAt,omitempty"`
	CleanupObservationPending        bool                      `json:"cleanupObservationPending"`
	CleanupObserved                  bool                      `json:"cleanupObserved"`
	CleanedAt                        string                    `json:"cleanedAt,omitempty"`
	FailureCode                      string                    `json:"failureCode,omitempty"`
	FailureReason                    string                    `json:"failureReason,omitempty"`
	Retryable                        bool                      `json:"retryable"`
	ExpiresAt                        string                    `json:"expiresAt,omitempty"`
	CreatedAt                        string                    `json:"createdAt,omitempty"`
	UpdatedAt                        string                    `json:"updatedAt,omitempty"`
	AuditEvidenceReference           string                    `json:"auditEvidenceReference"`
	Evidence                         acmeDNS01MutationEvidence `json:"evidence"`
}

type acmeDNS01CheckResponse struct {
	Zone                   string                 `json:"zone"`
	ChallengeFQDN          string                 `json:"challengeFqdn"`
	RecordName             string                 `json:"recordName"`
	Provider               string                 `json:"provider"`
	Propagated             bool                   `json:"propagated"`
	AuthoritativeObserved  bool                   `json:"authoritativeObserved"`
	Attempts               int                    `json:"attempts"`
	Retryable              bool                   `json:"retryable"`
	FailureCode            string                 `json:"failureCode,omitempty"`
	AuditEvidenceReference string                 `json:"auditEvidenceReference"`
	Evidence               acmeDNS01CheckEvidence `json:"evidence"`
	Diagnostics            []string               `json:"diagnostics,omitempty"`
}

type acmeDNS01CheckEvidence struct {
	Source                          string `json:"source"`
	Mode                            string `json:"mode"`
	Freshness                       string `json:"freshness"`
	ProviderExportObserved          bool   `json:"providerExportObserved"`
	AuthoritativeDNSQueryConfigured bool   `json:"authoritativeDNSQueryConfigured"`
	AuthoritativeDNSQueryRequired   bool   `json:"authoritativeDNSQueryRequired"`
	AuthoritativeDNSQueryObserved   bool   `json:"authoritativeDNSQueryObserved"`
	RetainedAgentIntentObserved     bool   `json:"retainedAgentIntentObserved"`
}

type acmeDNS01CleanupStaleResponse struct {
	Zone                   string                    `json:"zone"`
	CleanedRecords         int                       `json:"cleanedRecords"`
	RecordIDs              []string                  `json:"recordIds,omitempty"`
	IntentCount            int                       `json:"intentCount,omitempty"`
	IntentIDs              []string                  `json:"intentIds,omitempty"`
	Provider               string                    `json:"provider"`
	ProviderStatus         string                    `json:"providerStatus,omitempty"`
	PropagationState       string                    `json:"propagationState,omitempty"`
	Retryable              bool                      `json:"retryable"`
	AuditEvidenceReference string                    `json:"auditEvidenceReference"`
	Evidence               acmeDNS01MutationEvidence `json:"evidence"`
}

type acmeDNS01ProtectedValueStorage struct {
	valueFingerprint    string
	protectedValue      string
	protectedValueKeyID string
}

type acmeDNS01RetainedPublicationProofStore interface {
	ACMEDNS01ChallengeIntentHasRetainedPublicationIdentityProof(ctx context.Context, intent store.ACMEDNS01ChallengeIntent, zoneName string) (bool, error)
}

func (s *Server) prepareACMEDNS01ProtectedValueForStorage(rawValue string) (acmeDNS01ProtectedValueStorage, error) {
	value, err := normalizeACMEDNS01Value(rawValue)
	if err != nil {
		return acmeDNS01ProtectedValueStorage{}, err
	}
	if s.secretsManager == nil || !s.secretsManager.Enabled() {
		return acmeDNS01ProtectedValueStorage{}, secrets.ErrDisabled
	}
	encrypted, err := s.secretsManager.Encrypt(value)
	if err != nil {
		return acmeDNS01ProtectedValueStorage{}, err
	}
	fingerprint := sha256.Sum256([]byte(value))
	return acmeDNS01ProtectedValueStorage{
		valueFingerprint:    hex.EncodeToString(fingerprint[:]),
		protectedValue:      encrypted,
		protectedValueKeyID: s.secretsManager.KeyID(),
	}, nil
}

func (s *Server) acmeDNS01Capabilities(w http.ResponseWriter, r *http.Request) {
	zoneInput, ok := acmeDNS01CapabilityZoneQuery(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	authoritativeConfigured := s.acmeDNS01AuthoritativeProbeConfigured()
	authoritativeConfigValid := true
	if authoritativeConfigured {
		authoritativeConfigValid = s.validateACMEDNS01AuthoritativeProbeConfig() == nil
	}
	authoritativeUsable := authoritativeConfigured && authoritativeConfigValid
	status := "ready_with_adapter"
	mutationPath := "manager-provider-compatibility"
	mutationModes := []string{mutationPath}
	blockingRequirements := []string{}
	agentPublicationReady := false
	var zoneMutation map[string]any
	if !authoritativeUsable {
		status = "configuration_required"
		blockingRequirements = append(blockingRequirements, "authoritative_dns_query_configuration")
	}
	if s.requireAgentZoneDeliveryFences {
		agentBlockers := s.acmeDNS01AgentPublicationBlockingRequirements()
		agentPublicationReady = len(agentBlockers) == 0
		mutationPath = "fenced-agent-publication"
		if len(agentBlockers) > 0 {
			mutationPath = "fenced-agent-required"
		}
		mutationModes = []string{mutationPath}
		blockingRequirements = append(blockingRequirements, agentBlockers...)
		if status == "ready_with_adapter" {
			status = "ready_with_agent_publication"
			if len(agentBlockers) > 0 {
				status = "agent_delivery_required"
			}
		}
	}
	if zoneInput != "" {
		if !validACMEDNS01ExactText(zoneInput) {
			writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_ZONE_INVALID", "zone must not include surrounding whitespace", "zone")
			return
		}
		if zoneInput != strings.ToLower(zoneInput) {
			writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_ZONE_INVALID", "zone must be lowercase", "zone")
			return
		}
		zone, err := s.zoneByNameOrID(r.Context(), zoneInput)
		if err != nil {
			s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not find zone")
			return
		}
		if !s.authorizeACMEDNS01Zone(w, r, rbac.PermissionDNS01Read, zone) {
			return
		}
		managed, err := s.store.IsZoneChangeSetManaged(r.Context(), zone.ID)
		if err != nil {
			s.writeStoreError(w, r, err, "ZONE_DESIRED_STATE_GET_FAILED", "could not inspect zone desired-state ownership")
			return
		}
		if managed && !agentPublicationReady {
			mutationPath = "zone-change-set-required"
			if !slices.Contains(mutationModes, mutationPath) {
				mutationModes = append(mutationModes, mutationPath)
			}
			blockingRequirements = append(blockingRequirements, "zone_change_set_mutation_lane")
			if status == "ready_with_adapter" || status == "agent_delivery_required" {
				status = "zone_change_set_required"
			}
		}
		zoneMutation = map[string]any{
			"zone":                  zone.Name,
			"zoneId":                zone.ID,
			"managedByChangeSets":   managed,
			"legacyMutationAllowed": !managed && !s.requireAgentZoneDeliveryFences,
		}
	}
	response := map[string]any{
		"integration":       "acme-dns01",
		"status":            status,
		"provider":          s.dnsProvider.Name(),
		"permissions":       []string{string(rbac.PermissionDNS01Read), string(rbac.PermissionDNS01Present), string(rbac.PermissionDNS01Cleanup), string(rbac.PermissionDNS01Check)},
		"zoneScopePattern":  "dns01:zone:<zone-name>",
		"allowedZoneScopes": dns01ZoneScopes(actor.Scopes),
		"allowedRecordType": string(models.RecordTypeTXT),
		"allowedNamePrefix": "_acme-challenge",
		"ttl": map[string]int{
			"min":     acmeDNS01MinTTL,
			"max":     acmeDNS01MaxTTL,
			"default": acmeDNS01DefaultTTL,
		},
		"propagationVerification": map[string]any{
			"providerExport":                  "required",
			"authoritativeDNSQuery":           authoritativeUsable,
			"authoritativeDNSQueryConfigured": authoritativeConfigured,
			"authoritativeDNSQueryValid":      authoritativeConfigValid,
			"authoritativeDNSQueryRequired":   true,
			"configuration":                   "HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER (use an authoritative server, not a recursive resolver)",
		},
		"transportRequirement": "Production HexShield/cert-manager webhook integrations must use HTTPS or mTLS to the Manager API; lab HTTP is not production posture.",
		"mutationPath":         mutationPath,
		"mutationModes":        mutationModes,
		"blockingRequirements": blockingRequirements,
		"agentPublication":     s.acmeDNS01AgentPublicationStatus(),
		"evidence": map[string]any{
			"source":                    "manager-runtime-configuration-and-store",
			"status":                    status,
			"mode":                      mutationPath,
			"mutationModes":             mutationModes,
			"blockingRequirements":      blockingRequirements,
			"freshness":                 "request-time",
			"hexDNSCertificateRole":     "acme-dns01-txt-proof-only",
			"certificateLifecycleOwner": "hexshield-or-site-pki",
		},
	}
	if zoneMutation != nil {
		response["zoneMutation"] = zoneMutation
	}
	writeJSON(w, r, http.StatusOK, response)
}

func (s *Server) acmeDNS01AgentPublicationStatus() map[string]any {
	signingEnabled := s.desiredStateSigner != nil && s.desiredStateSigner.Enabled()
	valueCustodyEnabled := s.secretsManager != nil && s.secretsManager.Enabled()
	blockingRequirements := s.acmeDNS01AgentPublicationBlockingRequirements()
	status := "not_required"
	if s.requireAgentZoneDeliveryFences {
		status = "blocked"
		if len(blockingRequirements) == 0 {
			status = "ready"
		}
	}
	return map[string]any{
		"required":                     s.requireAgentZoneDeliveryFences,
		"status":                       status,
		"zoneRecordSetsEnabled":        s.enableAgentZoneRecordSets,
		"desiredStateSigningEnabled":   signingEnabled,
		"desiredStateExpiryEnforced":   s.desiredStateExpiryEnforced,
		"encryptedValueCustodyEnabled": valueCustodyEnabled,
		"publicationLaneImplemented":   true,
		"hexDNSCertificateRole":        "acme-dns01-txt-proof-only",
		"certificateLifecycleOwner":    "hexshield-or-site-pki",
		"remainingImplementationWork":  "",
		"remainingValidationWork":      "broader QA/UAT, production acceptance, and clean-target T0398 evidence",
		"blockingRequirements":         blockingRequirements,
	}
}

func (s *Server) acmeDNS01AgentPublicationBlockingRequirements() []string {
	if !s.requireAgentZoneDeliveryFences {
		return []string{}
	}
	requirements := []string{}
	if !s.enableAgentZoneRecordSets {
		requirements = append(requirements, "agent_zone_record_sets_configuration")
	}
	if s.desiredStateSigner == nil || !s.desiredStateSigner.Enabled() || !s.desiredStateExpiryEnforced {
		requirements = append(requirements, "signed_expiring_desired_state")
	}
	if s.secretsManager == nil || !s.secretsManager.Enabled() {
		requirements = append(requirements, "encrypted_challenge_value_custody")
	}
	if len(requirements) > 0 {
		return append([]string{"fenced_agent_dns01_publication"}, requirements...)
	}
	return []string{}
}

func acmeDNS01CapabilityZoneQuery(w http.ResponseWriter, r *http.Request) (string, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "zone")
		return "", false
	}
	for name := range query {
		if name != "zone" {
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "zone is the only supported ACME DNS-01 capabilities query parameter", name)
			return "", false
		}
	}
	values, present := query["zone"]
	if !present {
		return "", true
	}
	if len(values) != 1 || values[0] == "" {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "zone must be supplied at most once when provided", "zone")
		return "", false
	}
	return values[0], true
}

func acmeDNS01RejectPostQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	slices.Sort(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "ACME DNS-01 POST endpoints do not support query parameters; supply zone and challenge fields in the JSON body", field)
	return true
}

func acmeDNS01RejectStatusQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	slices.Sort(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "ACME DNS-01 status reads do not support query parameters; supply the intent identifier in the path", field)
	return true
}

func (s *Server) acmeDNS01Present(w http.ResponseWriter, r *http.Request) {
	if acmeDNS01RejectPostQuery(w, r) {
		return
	}
	var payload acmeDNS01PresentRequest
	if !decodeRequiredJSON(w, r, &payload, acmeDNS01MaxBodySize) {
		return
	}
	idempotencyKey, ok := acmeDNS01IdempotencyKey(w, r, payload.RequestID)
	if !ok {
		return
	}
	zone, recordName, challengeFQDN, ok := s.validateACMEDNS01Target(w, r, payload.Zone, payload.FQDN, payload.ChallengeFQDN)
	if !ok {
		return
	}
	if !s.authorizeACMEDNS01Zone(w, r, rbac.PermissionDNS01Present, zone) {
		return
	}
	if s.requireAgentZoneDeliveryFences && s.acmeDNS01AgentIntentRecordingEnabled() {
		s.acmeDNS01PresentIntent(w, r, payload, idempotencyKey, zone, recordName, challengeFQDN)
		return
	}
	if s.rejectZoneChangeSetManagedMutation(w, r, zone) {
		return
	}
	if s.rejectACMEDNS01AgentFence(w, r, idempotencyKey, "acme_dns01.present", zone, recordName, challengeFQDN) {
		return
	}
	ttl := acmeDNS01DefaultTTL
	if payload.TTL.set {
		ttl = payload.TTL.value
	}
	if err := validation.ValidateTTLRange(ttl, acmeDNS01MinTTL, acmeDNS01MaxTTL); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_TTL_INVALID", err.Error(), "ttl")
		return
	}
	value, err := normalizeACMEDNS01Value(payload.Value)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_VALUE_INVALID", err.Error(), "value")
		return
	}

	existing, err := s.findACMEDNS01Record(r.Context(), zone.ID, recordName, value, false)
	if err == nil {
		if !acmeDNS01AutomationOwned(existing) {
			writeError(w, r, http.StatusConflict, "ACME_DNS01_VALUE_NOT_AUTOMATION_OWNED", "matching TXT value already exists but is not automation-owned")
			return
		}
		if existing.Status == models.RecordStatusActive {
			providerSynced, observedSOASerial, readErr := s.acmeDNS01ProviderRRSetSynced(r.Context(), zone, recordName)
			if readErr != nil {
				s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_PROVIDER_READBACK_FAILED", readErr.Error())
				s.writeDNSError(w, r, readErr, "ACME_DNS01_PROVIDER_READBACK_FAILED", "could not verify ACME DNS-01 TXT record from authoritative provider")
				return
			}
			if !providerSynced {
				syncResult, syncErr := s.syncACMEDNS01RRSet(r.Context(), zone, recordName, idempotencyKey)
				if syncErr != nil {
					s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED", syncErr.Error())
					s.writeDNSError(w, r, syncErr, "ACME_DNS01_PROVIDER_SYNC_FAILED", "could not sync ACME DNS-01 TXT record to authoritative provider")
					return
				}
				observedSOASerial = acmeDNS01ObservedSOASerial(syncResult)
			}
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present.idempotent", zone, recordName, challengeFQDN, "success", "", "")
			writeJSON(w, r, http.StatusOK, acmeDNS01RecordResponse{
				Zone:                   zone.Name,
				ChallengeFQDN:          challengeFQDN,
				RecordName:             recordName,
				RecordID:               existing.ID,
				TTL:                    existing.TTL,
				ValuePresent:           true,
				AutomationOwned:        true,
				Provider:               s.dnsProvider.Name(),
				ProviderStatus:         "synced",
				PropagationState:       "pending_check",
				AuditEvidenceReference: acmeDNS01RecordAuditEvidenceReference(existing.ID),
				Evidence:               acmeDNS01ProviderReadbackEvidence(observedSOASerial),
			})
			return
		}
		if existing.Status == models.RecordStatusPending && existing.TTL != ttl {
			existing, err = s.store.UpdateACMEDNS01PendingRecordTTL(r.Context(), existing.ID, ttl, s.auditEvent(r, idempotencyKey, "acme_dns01.present.pending_ttl_update", "record", existing.ID))
			if err != nil {
				s.writeStoreError(w, r, err, "ACME_DNS01_PENDING_UPDATE_FAILED", "could not update retained ACME DNS-01 pending intent")
				return
			}
		}
		syncResult, syncErr := s.syncACMEDNS01RRSetIncludingPending(r.Context(), zone, recordName, idempotencyKey, existing.ID)
		if syncErr != nil {
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED", syncErr.Error())
			s.writeDNSError(w, r, syncErr, "ACME_DNS01_PROVIDER_SYNC_FAILED", "could not sync ACME DNS-01 TXT record to authoritative provider")
			return
		}
		activated, activationErr := s.activateACMEDNS01Record(r.Context(), existing.ID, r, idempotencyKey)
		if activationErr != nil {
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_MANAGER_ACTIVATION_FAILED", activationErr.Error())
			s.writeDNSError(w, r, activationErr, "ACME_DNS01_MANAGER_ACTIVATION_FAILED", "could not finalize the verified ACME DNS-01 Manager state")
			return
		}
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present.idempotent", zone, recordName, challengeFQDN, "success", "", "")
		writeJSON(w, r, http.StatusOK, acmeDNS01RecordResponse{
			Zone:                   zone.Name,
			ChallengeFQDN:          challengeFQDN,
			RecordName:             recordName,
			RecordID:               activated.ID,
			TTL:                    activated.TTL,
			ValuePresent:           true,
			AutomationOwned:        true,
			Provider:               s.dnsProvider.Name(),
			ProviderStatus:         "synced",
			PropagationState:       "pending_check",
			AuditEvidenceReference: acmeDNS01RecordAuditEvidenceReference(activated.ID),
			Evidence:               acmeDNS01ProviderReadbackEvidence(acmeDNS01ObservedSOASerial(syncResult)),
		})
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.writeStoreError(w, r, err, "ACME_DNS01_RECORD_LOOKUP_FAILED", "could not inspect existing ACME DNS-01 records")
		return
	}

	record, err := s.store.CreateACMEDNS01Record(r.Context(), zone.ID, store.RecordCreate{
		Name:   recordName,
		Type:   models.RecordTypeTXT,
		TTL:    ttl,
		Value:  value,
		Status: models.RecordStatusPending,
		Owner:  acmeDNS01Owner,
	}, s.auditEvent(r, idempotencyKey, "acme_dns01.present", "record", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "ACME_DNS01_PRESENT_FAILED", "could not create ACME DNS-01 TXT value")
		return
	}
	syncResult, err := s.syncACMEDNS01RRSetIncludingPending(r.Context(), zone, recordName, idempotencyKey, record.ID)
	if err != nil {
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED", err.Error())
		s.writeDNSError(w, r, err, "ACME_DNS01_PROVIDER_SYNC_FAILED", "could not sync ACME DNS-01 TXT record to authoritative provider")
		return
	}
	record, err = s.activateACMEDNS01Record(r.Context(), record.ID, r, idempotencyKey)
	if err != nil {
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_MANAGER_ACTIVATION_FAILED", err.Error())
		s.writeDNSError(w, r, err, "ACME_DNS01_MANAGER_ACTIVATION_FAILED", "could not finalize the verified ACME DNS-01 Manager state")
		return
	}
	s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.present", zone, recordName, challengeFQDN, "success", "", "")
	writeJSON(w, r, http.StatusCreated, acmeDNS01RecordResponse{
		Zone:                   zone.Name,
		ChallengeFQDN:          challengeFQDN,
		RecordName:             recordName,
		RecordID:               record.ID,
		TTL:                    record.TTL,
		ValuePresent:           true,
		AutomationOwned:        true,
		Provider:               s.dnsProvider.Name(),
		ProviderStatus:         "synced",
		PropagationState:       "pending_check",
		AuditEvidenceReference: acmeDNS01RecordAuditEvidenceReference(record.ID),
		Evidence:               acmeDNS01ProviderReadbackEvidence(acmeDNS01ObservedSOASerial(syncResult)),
	})
}

func (s *Server) acmeDNS01AgentIntentRecordingEnabled() bool {
	return s.requireAgentZoneDeliveryFences &&
		s.enableAgentZoneRecordSets &&
		s.desiredStateSigner != nil &&
		s.desiredStateSigner.Enabled() &&
		s.desiredStateExpiryEnforced &&
		s.secretsManager != nil &&
		s.secretsManager.Enabled()
}

func (s *Server) acmeDNS01PresentIntent(w http.ResponseWriter, r *http.Request, payload acmeDNS01PresentRequest, idempotencyKey string, zone models.Zone, recordName string, challengeFQDN string) {
	ttl := acmeDNS01DefaultTTL
	if payload.TTL.set {
		ttl = payload.TTL.value
	}
	if err := validation.ValidateTTLRange(ttl, acmeDNS01MinTTL, acmeDNS01MaxTTL); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_TTL_INVALID", err.Error(), "ttl")
		return
	}
	protected, err := s.prepareACMEDNS01ProtectedValueForStorage(payload.Value)
	if err != nil {
		if errors.Is(err, secrets.ErrDisabled) {
			writeError(w, r, http.StatusConflict, "ACME_DNS01_VALUE_ENCRYPTION_REQUIRED", "ACME DNS-01 Agent publication requires encrypted challenge-value custody")
			return
		}
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_VALUE_INVALID", err.Error(), "value")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	requesterIdentity := actor.ID
	if requesterIdentity == "" {
		requesterIdentity = "acme-dns01-api"
	}
	if _, err := s.store.MarkACMEDNS01ChallengeIntentsExpired(
		r.Context(),
		zone.ID,
		challengeFQDN,
		protected.valueFingerprint,
		s.auditEventForActor(r, actor, idempotencyKey, "acme_dns01.intent.expired", "acme_dns01_challenge_intent", ""),
	); err != nil {
		s.writeStoreError(w, r, err, "ACME_DNS01_INTENT_EXPIRY_RECORD_FAILED", "could not record expired ACME DNS-01 challenge intent evidence")
		return
	}
	intent, err := s.store.CreateACMEDNS01ChallengeIntent(r.Context(), store.ACMEDNS01ChallengeIntentCreate{
		ZoneID:              zone.ID,
		ChallengeFQDN:       challengeFQDN,
		ValueFingerprint:    protected.valueFingerprint,
		ProtectedValue:      protected.protectedValue,
		ProtectedValueKeyID: protected.protectedValueKeyID,
		Owner:               acmeDNS01Owner,
		RequesterIdentity:   requesterIdentity,
		TTL:                 ttl,
		ExpiresAt:           time.Now().UTC().Add(acmeDNS01IntentExpiry),
		IdempotencyKey:      idempotencyKey,
	}, s.auditEventForActor(r, actor, idempotencyKey, "acme_dns01.intent.created", "acme_dns01_challenge_intent", ""))
	if err != nil {
		if errors.Is(err, store.ErrACMEDNS01IntentReplayNotPending) {
			writeError(w, r, http.StatusConflict, "ACME_DNS01_INTENT_REPLAY_NOT_PENDING", "retained ACME DNS-01 intent is no longer pending Agent publication; poll the intent status or use a new idempotency key")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, r, http.StatusConflict, "ACME_DNS01_INTENT_CONFLICT", "durable ACME DNS-01 intent conflicts with a retained idempotency key or active challenge value")
			return
		}
		s.writeStoreError(w, r, err, "ACME_DNS01_INTENT_CREATE_FAILED", "could not create durable ACME DNS-01 challenge intent")
		return
	}
	if intent.Replayed && !acmeDNS01PresentIntentReplayPending(intent) {
		writeError(w, r, http.StatusConflict, "ACME_DNS01_INTENT_REPLAY_NOT_PENDING", "retained ACME DNS-01 intent is no longer pending Agent publication; poll the intent status or use a new idempotency key")
		return
	}
	if enqueued, enqueueErr := s.enqueueACMEDNS01AgentDesiredStateForZone(r.Context(), actor, idempotencyKey, requestID(r), zone, "present", intent.ID); enqueueErr != nil {
		s.writeStoreError(w, r, enqueueErr, "ACME_DNS01_INTENT_ENQUEUE_FAILED", "could not enqueue ACME DNS-01 Agent desired state")
		return
	} else if enqueued {
		if refreshed, refreshErr := s.store.GetACMEDNS01ChallengeIntent(r.Context(), intent.ID); refreshErr == nil {
			intent = refreshed
		}
	}
	writeJSON(w, r, http.StatusAccepted, acmeDNS01RecordResponse{
		Zone:                   zone.Name,
		ChallengeFQDN:          challengeFQDN,
		RecordName:             recordName,
		IntentID:               intent.ID,
		IntentStatus:           string(intent.Status),
		TTL:                    intent.TTL,
		ValuePresent:           false,
		AutomationOwned:        true,
		Provider:               s.dnsProvider.Name(),
		ProviderStatus:         "intent_recorded",
		PropagationState:       "awaiting_agent_publication",
		Retryable:              true,
		AuditEvidenceReference: acmeDNS01IntentAuditEvidenceReference(intent.ID),
		Evidence: acmeDNS01MutationEvidence{
			Source:                    "manager-durable-intent",
			Mode:                      "fenced-agent-intent",
			Freshness:                 "request-time",
			HexDNSCertificateRole:     "acme-dns01-txt-proof-only",
			CertificateLifecycleOwner: "hexshield-or-site-pki",
		},
	})
}

func (s *Server) enqueueACMEDNS01AgentDesiredStateForZone(ctx context.Context, actor auth.Actor, idempotencyKey string, correlationID string, zone models.Zone, operation string, intentID string) (bool, error) {
	if !s.acmeDNS01AgentIntentRecordingEnabled() {
		return false, nil
	}
	normalizedZone, err := validation.NormalizeZoneName(zone.Name)
	if err != nil {
		return false, err
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return false, err
	}
	enqueued := false
	for _, node := range nodes {
		if node.Status == models.NodeStatusDisabled || !containsNodeRole(node.Roles, models.NodeRoleAuthPrimary) {
			continue
		}
		desired, err := s.store.GetNodeDesiredState(ctx, node.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return false, err
		}
		if desired.Generation <= 0 || desired.Nonce == "" || !containsNodeRole(desired.Roles, models.NodeRoleAuthPrimary) || !nodeDesiredStateIncludesZone(desired.InternalZones, normalizedZone.Name) {
			continue
		}
		input := nodeDesiredStateSetFromExisting(desired)
		input.ConfigVersion = acmeDNS01AgentDesiredStateConfigVersion(operation, intentID)
		input.CreatedBy = actor.ID
		input, err = s.prepareDesiredStateForStorageWithZoneDeliveryFences(ctx, node.ID, input, nil, desiredStatePrepareContext{
			Actor: actor, IdempotencyKey: idempotencyKey, CorrelationID: correlationID,
		})
		if err != nil {
			return false, err
		}
		if _, err := s.store.SetNodeDesiredState(ctx, node.ID, input, audit.Event{
			CorrelationID:    correlationID,
			EventType:        "manager_api.mutation",
			ActorUserID:      actorUserID(actor),
			ActorID:          actor.ID,
			ActorType:        actor.Type,
			ActorDisplayName: actor.DisplayName,
			Action:           "node.desired_state.set",
			ObjectType:       "node",
			ObjectID:         node.ID,
			IdempotencyKey:   idempotencyKey,
			Result:           "success",
		}); err != nil {
			return false, err
		}
		enqueued = true
	}
	return enqueued, nil
}

func nodeDesiredStateIncludesZone(zones []string, zoneName string) bool {
	for _, candidate := range zones {
		normalized, err := validation.NormalizeZoneName(candidate)
		if err == nil && normalized.Name == zoneName {
			return true
		}
	}
	return false
}

func nodeDesiredStateSetFromExisting(desired models.NodeDesiredState) store.NodeDesiredStateSet {
	return store.NodeDesiredStateSet{
		Roles:              append([]models.NodeRole(nil), desired.Roles...),
		Site:               desired.Site,
		InternalZones:      append([]string(nil), desired.InternalZones...),
		TrustedCIDRs:       append([]string(nil), desired.TrustedCIDRs...),
		AuthServers:        append([]string(nil), desired.AuthServers...),
		ResolverPool:       append([]string(nil), desired.ResolverPool...),
		TrustAnchors:       append([]models.TrustAnchor(nil), desired.TrustAnchors...),
		SecureDNSListeners: append([]models.SecureDNSListener(nil), desired.SecureDNSListeners...),
		ActivationProbes:   cloneDesiredStateActivationProbes(desired.ActivationProbes),
		ServicePorts:       cloneStringIntMap(desired.ServicePorts),
		StrictAirgap:       desired.StrictAirgap,
		RenderedConfig:     cloneStringMap(desired.RenderedConfig),
		Checksum:           desired.Checksum,
	}
}

func acmeDNS01AgentDesiredStateConfigVersion(operation string, intentID string) string {
	suffix := strings.ReplaceAll(intentID, "-", "")
	if len(suffix) > 12 {
		suffix = suffix[:12]
	}
	if suffix == "" {
		suffix = "unknown"
	}
	return "acme-dns01-" + operation + "-" + suffix
}

func cloneStringIntMap(input map[string]int) map[string]int {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]int, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

func cloneStringMap(input map[string]string) map[string]string {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]string, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

func acmeDNS01PresentIntentReplayPending(intent store.ACMEDNS01ChallengeIntent) bool {
	if intent.FailureCode != "" ||
		intent.FailureReason != "" ||
		intent.ObservedAt != "" ||
		intent.CleanupRequestedAt != "" ||
		intent.CleanupGeneration != 0 ||
		intent.CleanupDeliveredAt != "" ||
		intent.CleanedAt != "" ||
		!acmeDNS01IntentHasExpiryDeadlineProof(intent) ||
		acmeDNS01IntentExpired(intent, time.Now().UTC()) {
		return false
	}
	switch intent.Status {
	case store.ACMEDNS01ChallengeIntentRequested:
		return intent.DesiredGeneration == 0 &&
			intent.DeliveryID == "" &&
			intent.AgentAcknowledgedAt == "" &&
			intent.ObservationPendingAt == ""
	case store.ACMEDNS01ChallengeIntentDesired,
		store.ACMEDNS01ChallengeIntentQueued,
		store.ACMEDNS01ChallengeIntentDelivered:
		return intent.DesiredGeneration > 0 &&
			validACMEDNS01IntentDeliveryID(intent.DeliveryID) &&
			intent.AgentAcknowledgedAt == "" &&
			intent.ObservationPendingAt == ""
	case store.ACMEDNS01ChallengeIntentAgentAcknowledged:
		return acmeDNS01IntentHasAgentAcknowledgementProof(intent) &&
			intent.ObservationPendingAt == ""
	default:
		return false
	}
}

func acmeDNS01IntentExpired(intent store.ACMEDNS01ChallengeIntent, now time.Time) bool {
	expiresAt, err := time.Parse(time.RFC3339Nano, intent.ExpiresAt)
	return err != nil || !expiresAt.After(now)
}

func (s *Server) acmeDNS01Status(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	if acmeDNS01RejectStatusQuery(w, r) {
		return
	}
	intentID := r.PathValue("intentId")
	if !validACMEDNS01StatusIntentID(intentID) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_INTENT_ID_INVALID", "intentId must be a non-empty exact path identifier without surrounding whitespace, commas, or control characters", "intentId")
		return
	}
	intent, err := s.store.GetACMEDNS01ChallengeIntent(r.Context(), intentID)
	if err != nil {
		s.writeStoreError(w, r, err, "ACME_DNS01_INTENT_GET_FAILED", "could not find ACME DNS-01 challenge intent")
		return
	}
	zone, err := s.zoneByNameOrID(r.Context(), intent.ZoneID)
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not find zone for ACME DNS-01 challenge intent")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if actor.Type == auth.ActorTypeAPIToken &&
		rbac.HasAnyRolePermission(actor.Roles, actor.Scopes, rbac.PermissionDNS01Read) &&
		!dns01ScopeAllowsZone(actor.Scopes, zone.Name) {
		s.auditDenied(r, actor, "acme_dns01.status.denied", "zone", zone.ID, "NOT_FOUND", "API token attempted out-of-zone ACME DNS-01 status lookup")
		s.writeStoreError(w, r, store.ErrNotFound, "ACME_DNS01_INTENT_GET_FAILED", "could not find ACME DNS-01 challenge intent")
		return
	}
	if !s.authorizeACMEDNS01Zone(w, r, rbac.PermissionDNS01Read, zone) {
		return
	}
	intent, err = s.markExpiredACMEDNS01IntentForStatus(r, zone, intent)
	if err != nil {
		s.writeStoreError(w, r, err, "ACME_DNS01_INTENT_EXPIRY_RECORD_FAILED", "could not record expired ACME DNS-01 challenge intent evidence")
		return
	}
	retainedPublicationProof, err := s.acmeDNS01RetainedPublicationIdentityProof(r.Context(), intent, zone.Name)
	if err != nil {
		s.writeStoreError(w, r, err, "ACME_DNS01_INTENT_GET_FAILED", "could not verify ACME DNS-01 challenge intent proof")
		return
	}
	writeJSON(w, r, http.StatusOK, s.acmeDNS01StatusResponseWithRetainedPublicationProof(zone, intent, retainedPublicationProof))
}

func (s *Server) markExpiredACMEDNS01IntentForStatus(r *http.Request, zone models.Zone, intent store.ACMEDNS01ChallengeIntent) (store.ACMEDNS01ChallengeIntent, error) {
	if !acmeDNS01IntentExpired(intent, time.Now().UTC()) {
		return intent, nil
	}
	if _, _, ok := acmeDNS01IntentChallengeIdentityProof(intent, zone); !ok {
		return intent, nil
	}
	if !validACMEDNS01ValueFingerprint(intent.ValueFingerprint) {
		return intent, nil
	}
	if !validACMEDNS01IntentOwner(intent.Owner) {
		return intent, nil
	}
	if !validACMEDNS01RetainedIdentityMetadata(intent) {
		return intent, nil
	}
	if !validACMEDNS01ProofTimestamp(intent.PresentRequestedAt) {
		return intent, nil
	}
	if !acmeDNS01IntentHasExpiryDeadlineProof(intent) {
		return intent, nil
	}
	if !validACMEDNS01LifecycleTimestamps(intent) {
		return intent, nil
	}
	actor, _ := auth.ActorFromContext(r.Context())
	expired, err := s.store.MarkACMEDNS01ChallengeIntentsExpired(
		r.Context(),
		zone.ID,
		intent.ChallengeFQDN,
		intent.ValueFingerprint,
		s.auditEventForActor(r, actor, "", "acme_dns01.intent.expired", "acme_dns01_challenge_intent", intent.ID),
	)
	if err != nil {
		return store.ACMEDNS01ChallengeIntent{}, err
	}
	for _, candidate := range expired {
		if candidate.ID == intent.ID {
			return candidate, nil
		}
	}
	return intent, nil
}

func validACMEDNS01StatusIntentID(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || strings.Contains(value, ",") || strings.ContainsAny(value, `/\`) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func (s *Server) acmeDNS01StatusResponse(zone models.Zone, intent store.ACMEDNS01ChallengeIntent) acmeDNS01StatusResponse {
	return s.acmeDNS01StatusResponseWithRetainedPublicationProof(zone, intent, true)
}

func (s *Server) acmeDNS01StatusResponseWithRetainedPublicationProof(zone models.Zone, intent store.ACMEDNS01ChallengeIntent, retainedPublicationProof bool) acmeDNS01StatusResponse {
	providerStatus, agentStatus, propagationState := acmeDNS01IntentStatusProviderState(intent.Status)
	challengeFQDN, recordName, challengeIdentityProof := acmeDNS01IntentChallengeIdentityProof(intent, zone)
	intentIDProof := validACMEDNS01StatusIntentID(intent.ID)
	ttl := intent.TTL
	ttlProof := validation.ValidateTTLRange(intent.TTL, acmeDNS01MinTTL, acmeDNS01MaxTTL) == nil
	valueFingerprintProof := validACMEDNS01ValueFingerprint(intent.ValueFingerprint)
	ownerProof := validACMEDNS01IntentOwner(intent.Owner)
	identityMetadataProof := validACMEDNS01RetainedIdentityMetadata(intent)
	presentRequestedAtProof := validACMEDNS01ProofTimestamp(intent.PresentRequestedAt)
	expiresAtProof := validACMEDNS01ProofTimestamp(intent.ExpiresAt)
	expiryDeadlineProof := acmeDNS01IntentHasExpiryDeadlineProof(intent)
	lifecycleTimestampProof := validACMEDNS01LifecycleTimestamps(intent)
	expiredTimeProof := acmeDNS01IntentHasExpiredTimeProof(intent, time.Now().UTC())
	agentAcknowledgementProof := acmeDNS01IntentHasAgentAcknowledgementProof(intent)
	agentPublicationProof := acmeDNS01IntentHasAgentPublicationProof(intent)
	authoritativeObserved := acmeDNS01IntentHasPresentObservationProof(intent)
	cleanupRequestProof := acmeDNS01IntentHasCleanupRequestProof(intent)
	cleanupDeliveryProof := acmeDNS01IntentHasCleanupDeliveryProof(intent)
	cleanupObserved := acmeDNS01IntentHasCleanupAbsenceProof(intent)
	ambiguousProof := acmeDNS01IntentStatusHasContradictoryProof(intent, expiredTimeProof, agentAcknowledgementProof, agentPublicationProof, authoritativeObserved, cleanupRequestProof, cleanupDeliveryProof, cleanupObserved)
	if !expiresAtProof {
		ambiguousProof = true
	}
	if !intentIDProof {
		ambiguousProof = true
	}
	if !retainedPublicationProof {
		ambiguousProof = true
	}
	if !expiryDeadlineProof {
		ambiguousProof = true
	}
	if !ttlProof {
		ambiguousProof = true
		ttl = acmeDNS01DefaultTTL
	}
	if !challengeIdentityProof {
		ambiguousProof = true
		challengeFQDN = ""
		recordName = ""
	}
	if !valueFingerprintProof {
		ambiguousProof = true
	}
	if !ownerProof {
		ambiguousProof = true
	}
	if !identityMetadataProof {
		ambiguousProof = true
	}
	if !presentRequestedAtProof {
		ambiguousProof = true
	}
	if !lifecycleTimestampProof {
		ambiguousProof = true
	}
	if ambiguousProof {
		providerStatus, agentStatus, propagationState = "ambiguous", "ambiguous", "ambiguous"
	}
	intentStatus := string(intent.Status)
	cleanupRequested := !ambiguousProof && (intent.CleanupRequestedAt != "" || intent.Status == store.ACMEDNS01ChallengeIntentCleanupRequested ||
		intent.Status == store.ACMEDNS01ChallengeIntentCleanupDesired ||
		intent.Status == store.ACMEDNS01ChallengeIntentCleanupDelivered ||
		intent.Status == store.ACMEDNS01ChallengeIntentCleaned)
	cleanupDelivered := !ambiguousProof && (intent.CleanupDeliveredAt != "" || intent.Status == store.ACMEDNS01ChallengeIntentCleanupDelivered ||
		intent.Status == store.ACMEDNS01ChallengeIntentCleaned)
	agentAcknowledged := !ambiguousProof && (agentAcknowledgementProof || agentPublicationProof || authoritativeObserved || cleanupObserved)
	reportedAuthoritativeObserved := !ambiguousProof && authoritativeObserved
	reportedCleanupObserved := !ambiguousProof && cleanupObserved
	desiredGeneration := intent.DesiredGeneration
	cleanupGeneration := intent.CleanupGeneration
	deliveryID := intent.DeliveryID
	intentID := intent.ID
	agentAcknowledgedAt := intent.AgentAcknowledgedAt
	observedAt := intent.ObservedAt
	cleanupRequestedAt := intent.CleanupRequestedAt
	cleanupDeliveredAt := intent.CleanupDeliveredAt
	cleanedAt := intent.CleanedAt
	failureCode := intent.FailureCode
	failureReason := intent.FailureReason
	expiresAt := acmeDNS01PublicStatusTimestamp(intent.ExpiresAt)
	createdAt := acmeDNS01PublicStatusTimestamp(intent.CreatedAt)
	updatedAt := acmeDNS01PublicStatusTimestamp(intent.UpdatedAt)
	auditEvidenceReference := acmeDNS01IntentAuditEvidenceReference(intent.ID)
	evidenceSource := "manager-durable-intent"
	if acmeDNS01IntentUsesCleanupEvidenceSource(intent.Status) {
		evidenceSource = "manager-durable-cleanup-intent"
	}
	if ambiguousProof {
		intentStatus = string(store.ACMEDNS01ChallengeIntentAmbiguous)
		desiredGeneration = 0
		cleanupGeneration = 0
		deliveryID = ""
		agentAcknowledgedAt = ""
		observedAt = ""
		cleanupRequestedAt = ""
		cleanupDeliveredAt = ""
		cleanedAt = ""
		failureCode = ""
		failureReason = ""
		if !intentIDProof {
			intentID = ""
		}
		auditEvidenceReference = ""
		if !expiryDeadlineProof {
			expiresAt = ""
		}
		if !lifecycleTimestampProof {
			createdAt = ""
			updatedAt = ""
		}
		evidenceSource = "manager-durable-intent"
	}
	return acmeDNS01StatusResponse{
		Zone:                             zone.Name,
		ChallengeFQDN:                    challengeFQDN,
		RecordName:                       recordName,
		IntentID:                         intentID,
		IntentStatus:                     intentStatus,
		TTL:                              ttl,
		Provider:                         s.dnsProvider.Name(),
		ProviderStatus:                   providerStatus,
		AgentStatus:                      agentStatus,
		PropagationState:                 propagationState,
		DesiredGeneration:                desiredGeneration,
		CleanupGeneration:                cleanupGeneration,
		DeliveryID:                       deliveryID,
		AgentAcknowledged:                agentAcknowledged,
		AgentAcknowledgedAt:              agentAcknowledgedAt,
		AuthoritativeObservationRequired: true,
		AuthoritativeObservationPending:  !ambiguousProof && acmeDNS01IntentNeedsPresentObservation(intent.Status),
		AuthoritativeObserved:            reportedAuthoritativeObserved,
		ObservedAt:                       observedAt,
		CleanupRequested:                 cleanupRequested,
		CleanupRequestedAt:               cleanupRequestedAt,
		CleanupDelivered:                 cleanupDelivered,
		CleanupDeliveredAt:               cleanupDeliveredAt,
		CleanupObservationPending:        !ambiguousProof && acmeDNS01IntentNeedsCleanupObservation(intent.Status),
		CleanupObserved:                  reportedCleanupObserved,
		CleanedAt:                        cleanedAt,
		FailureCode:                      failureCode,
		FailureReason:                    failureReason,
		Retryable:                        !ambiguousProof && acmeDNS01IntentRetryable(intent.Status),
		ExpiresAt:                        expiresAt,
		CreatedAt:                        createdAt,
		UpdatedAt:                        updatedAt,
		AuditEvidenceReference:           auditEvidenceReference,
		Evidence: acmeDNS01MutationEvidence{
			Source:                           evidenceSource,
			Mode:                             "fenced-agent-status",
			Freshness:                        "request-time",
			ProviderReadbackObserved:         false,
			ProviderAbsenceObserved:          reportedCleanupObserved,
			ObservedSOASerial:                0,
			IndependentAuthoritativeObserved: reportedAuthoritativeObserved || reportedCleanupObserved,
			CleanupAbsenceObserved:           reportedCleanupObserved,
			HexDNSCertificateRole:            "acme-dns01-txt-proof-only",
			CertificateLifecycleOwner:        "hexshield-or-site-pki",
		},
	}
}

func (s *Server) acmeDNS01RetainedPublicationIdentityProof(ctx context.Context, intent store.ACMEDNS01ChallengeIntent, zoneName string) (bool, error) {
	proofStore, ok := s.store.(acmeDNS01RetainedPublicationProofStore)
	if !ok {
		return true, nil
	}
	return proofStore.ACMEDNS01ChallengeIntentHasRetainedPublicationIdentityProof(ctx, intent, zoneName)
}

func acmeDNS01IntentChallengeIdentityProof(intent store.ACMEDNS01ChallengeIntent, zone models.Zone) (string, string, bool) {
	if !validACMEDNS01ExactText(intent.ChallengeFQDN) || intent.ChallengeFQDN != strings.ToLower(intent.ChallengeFQDN) {
		return "", "", false
	}
	recordName, err := validation.NormalizeRecordName(intent.ChallengeFQDN, zone.Name)
	if err != nil || !acmeDNS01RecordName(recordName) {
		return "", "", false
	}
	if absoluteRecordName(recordName, zone.Name) != intent.ChallengeFQDN {
		return "", "", false
	}
	return intent.ChallengeFQDN, recordName, true
}

func acmeDNS01IntentUsesCleanupEvidenceSource(status store.ACMEDNS01ChallengeIntentStatus) bool {
	switch status {
	case store.ACMEDNS01ChallengeIntentCleanupRequested,
		store.ACMEDNS01ChallengeIntentCleanupDesired,
		store.ACMEDNS01ChallengeIntentCleanupDelivered,
		store.ACMEDNS01ChallengeIntentCleaned:
		return true
	default:
		return false
	}
}

func acmeDNS01PublicStatusTimestamp(value string) string {
	if !validACMEDNS01ProofTimestamp(value) {
		return ""
	}
	return value
}

func acmeDNS01IntentStatusHasContradictoryProof(intent store.ACMEDNS01ChallengeIntent, expiredTimeProof bool, agentAcknowledgementProof bool, agentPublicationProof bool, authoritativeObserved bool, cleanupRequestProof bool, cleanupDeliveryProof bool, cleanupObserved bool) bool {
	hasDesiredDeliveryMarker := intent.DesiredGeneration != 0 || intent.DeliveryID != ""
	hasAgentAcknowledgementMarker := intent.AgentAcknowledgedAt != ""
	hasAgentPublicationMarker := intent.ObservationPendingAt != ""
	hasPresentObservationMarker := intent.ObservedAt != ""
	hasCleanupRequestedMarker := intent.CleanupRequestedAt != ""
	hasCleanupGenerationMarker := intent.CleanupGeneration != 0
	hasCleanupDeliveredMarker := intent.CleanupDeliveredAt != ""
	hasCleanedMarker := intent.CleanedAt != ""
	hasCleanupMarker := hasCleanupRequestedMarker || hasCleanupGenerationMarker || hasCleanupDeliveredMarker || hasCleanedMarker
	hasFailureMarker := intent.FailureCode != "" || intent.FailureReason != ""
	hasTerminalFailureProof := acmeDNS01IntentHasTerminalFailureProof(intent)
	hasMalformedProgressMarker := (hasAgentAcknowledgementMarker && !agentAcknowledgementProof) ||
		(hasAgentPublicationMarker && !agentPublicationProof) ||
		(hasPresentObservationMarker && !authoritativeObserved)

	switch intent.Status {
	case store.ACMEDNS01ChallengeIntentRequested:
		return hasDesiredDeliveryMarker || hasAgentAcknowledgementMarker || hasAgentPublicationMarker || hasPresentObservationMarker || hasCleanupMarker || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentDesired,
		store.ACMEDNS01ChallengeIntentQueued,
		store.ACMEDNS01ChallengeIntentDelivered:
		return !acmeDNS01IntentHasDesiredDeliveryProof(intent) || hasAgentAcknowledgementMarker || hasAgentPublicationMarker || hasPresentObservationMarker || hasCleanupMarker || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentAgentAcknowledged:
		return !agentAcknowledgementProof || hasAgentPublicationMarker || hasPresentObservationMarker || hasCleanupMarker || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentObservationPending:
		return !agentPublicationProof || hasPresentObservationMarker || hasCleanupMarker || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentObserved:
		return !authoritativeObserved || hasCleanupMarker || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentCleanupRequested:
		return !cleanupRequestProof || hasCleanupGenerationMarker || hasCleanupDeliveredMarker || hasCleanedMarker || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentCleanupDesired:
		return !cleanupRequestProof || !acmeDNS01IntentHasCleanupGenerationProof(intent) || !validACMEDNS01IntentDeliveryID(intent.DeliveryID) || hasCleanupDeliveredMarker || hasCleanedMarker || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentCleanupDelivered:
		return !cleanupDeliveryProof || hasCleanedMarker || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentCleaned:
		return !cleanupObserved || hasFailureMarker
	case store.ACMEDNS01ChallengeIntentFailed:
		return !hasTerminalFailureProof || intent.FailureCode == "ACME_DNS01_INTENT_EXPIRED" || !acmeDNS01IntentHasTerminalProgressProof(intent) || hasMalformedProgressMarker || authoritativeObserved || hasCleanupMarker || cleanupDeliveryProof || cleanupObserved
	case store.ACMEDNS01ChallengeIntentExpired:
		return intent.FailureCode != "ACME_DNS01_INTENT_EXPIRED" || !validACMEDNS01FailureReason(intent.FailureReason) || !expiredTimeProof || !acmeDNS01IntentHasTerminalProgressProof(intent) || hasMalformedProgressMarker || authoritativeObserved || hasCleanupMarker || cleanupDeliveryProof || cleanupObserved
	case store.ACMEDNS01ChallengeIntentAmbiguous:
		return true
	default:
		return true
	}
}

func acmeDNS01IntentHasExpiredTimeProof(intent store.ACMEDNS01ChallengeIntent, now time.Time) bool {
	if !validACMEDNS01ProofTimestamp(intent.ExpiresAt) {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, intent.ExpiresAt)
	return err == nil &&
		!expiresAt.After(now) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.ExpiresAt)
}

func acmeDNS01IntentHasTerminalProgressProof(intent store.ACMEDNS01ChallengeIntent) bool {
	if intent.DesiredGeneration == 0 {
		return intent.DeliveryID == "" &&
			intent.AgentAcknowledgedAt == "" &&
			intent.ObservationPendingAt == ""
	}
	if intent.DesiredGeneration < 0 || !validACMEDNS01IntentDeliveryID(intent.DeliveryID) {
		return false
	}
	if intent.AgentAcknowledgedAt == "" && intent.ObservationPendingAt == "" {
		return true
	}
	if validACMEDNS01ProofTimestamp(intent.AgentAcknowledgedAt) && intent.ObservationPendingAt == "" {
		return acmeDNS01ProofTimestampAfter(intent.PresentRequestedAt, intent.AgentAcknowledgedAt) &&
			acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.AgentAcknowledgedAt)
	}
	return validACMEDNS01ProofTimestamp(intent.AgentAcknowledgedAt) &&
		acmeDNS01ProofTimestampAfter(intent.PresentRequestedAt, intent.AgentAcknowledgedAt) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.AgentAcknowledgedAt) &&
		validACMEDNS01ProofTimestamp(intent.ObservationPendingAt) &&
		acmeDNS01ProofTimestampAfter(intent.AgentAcknowledgedAt, intent.ObservationPendingAt) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.ObservationPendingAt)
}

func acmeDNS01IntentHasExpiryDeadlineProof(intent store.ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.PresentRequestedAt) || !validACMEDNS01ProofTimestamp(intent.ExpiresAt) {
		return false
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, intent.ExpiresAt)
	if err != nil {
		return false
	}
	return expiresAt.After(presentRequestedAt)
}

func acmeDNS01IntentHasDesiredDeliveryProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return intent.DesiredGeneration > 0 &&
		validACMEDNS01IntentDeliveryID(intent.DeliveryID) &&
		acmeDNS01IntentHasDeliveryTransitionUpdatedAtProof(intent)
}

func acmeDNS01IntentHasDeliveryTransitionUpdatedAtProof(intent store.ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.PresentRequestedAt) || !validACMEDNS01ProofTimestamp(intent.UpdatedAt) {
		return false
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, intent.UpdatedAt)
	if err != nil {
		return false
	}
	return updatedAt.After(presentRequestedAt)
}

func validACMEDNS01TerminalFailureCode(value string) bool {
	switch value {
	case "ACME_DNS01_CLEANUP_PROOF_FAILED",
		"ACME_DNS01_CLEANUP_READBACK_FAILED",
		"ACME_DNS01_INTENT_NOT_CLEANUP_DELIVERED",
		"ACME_DNS01_INTENT_NOT_OBSERVED",
		"ACME_DNS01_MANAGER_ACTIVATION_FAILED",
		"ACME_DNS01_MANAGER_CLEANUP_FINALIZATION_FAILED",
		"ACME_DNS01_OBSERVATION_RECORD_FAILED",
		"ACME_DNS01_PRESENT_FAILED",
		"ACME_DNS01_PROPAGATION_NOT_VERIFIED",
		"ACME_DNS01_PROVIDER_READBACK_FAILED",
		"ACME_DNS01_PROVIDER_SYNC_FAILED":
		return true
	default:
		return false
	}
}

func validACMEDNS01FailureReason(value string) bool {
	return value != "" && value == strings.TrimSpace(value) &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func acmeDNS01IntentHasTerminalFailureProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return validACMEDNS01TerminalFailureCode(intent.FailureCode) &&
		validACMEDNS01FailureReason(intent.FailureReason) &&
		acmeDNS01IntentHasTerminalFailureUpdatedAtProof(intent)
}

func acmeDNS01IntentHasTerminalFailureUpdatedAtProof(intent store.ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.PresentRequestedAt) ||
		!validACMEDNS01ProofTimestamp(intent.UpdatedAt) {
		return false
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, intent.UpdatedAt)
	if err != nil {
		return false
	}
	return updatedAt.After(presentRequestedAt)
}

func acmeDNS01IntentHasAgentAcknowledgementProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return validACMEDNS01LifecycleTimestamps(intent) &&
		validACMEDNS01ProofTimestamp(intent.AgentAcknowledgedAt) &&
		acmeDNS01ProofTimestampAfter(intent.PresentRequestedAt, intent.AgentAcknowledgedAt) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.AgentAcknowledgedAt) &&
		intent.DesiredGeneration > 0 &&
		validACMEDNS01IntentDeliveryID(intent.DeliveryID)
}

func acmeDNS01IntentHasAgentPublicationProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return acmeDNS01IntentHasAgentAcknowledgementProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.ObservationPendingAt) &&
		acmeDNS01ProofTimestampAfter(intent.AgentAcknowledgedAt, intent.ObservationPendingAt) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.ObservationPendingAt)
}

func acmeDNS01IntentHasPresentObservationProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return acmeDNS01IntentHasAgentPublicationProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.ObservedAt) &&
		acmeDNS01ProofTimestampAfter(intent.ObservationPendingAt, intent.ObservedAt) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.ObservedAt)
}

func acmeDNS01IntentHasCleanupDeliveryProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return acmeDNS01IntentHasCleanupRequestProof(intent) &&
		acmeDNS01IntentHasCleanupGenerationProof(intent) &&
		validACMEDNS01IntentDeliveryID(intent.DeliveryID) &&
		validACMEDNS01ProofTimestamp(intent.CleanupDeliveredAt) &&
		acmeDNS01IntentHasCleanupDeliveredAfterRequestProof(intent) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.CleanupDeliveredAt)
}

func acmeDNS01IntentHasCleanupDeliveredAfterRequestProof(intent store.ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) || !validACMEDNS01ProofTimestamp(intent.CleanupDeliveredAt) {
		return false
	}
	cleanupRequestedAt, err := time.Parse(time.RFC3339Nano, intent.CleanupRequestedAt)
	if err != nil {
		return false
	}
	cleanupDeliveredAt, err := time.Parse(time.RFC3339Nano, intent.CleanupDeliveredAt)
	if err != nil {
		return false
	}
	return cleanupDeliveredAt.After(cleanupRequestedAt)
}

func acmeDNS01IntentHasCleanupGenerationProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return intent.DesiredGeneration > 0 &&
		intent.CleanupGeneration > intent.DesiredGeneration &&
		acmeDNS01IntentHasCleanupGenerationUpdatedAtProof(intent)
}

func acmeDNS01IntentHasCleanupGenerationUpdatedAtProof(intent store.ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) || !validACMEDNS01ProofTimestamp(intent.UpdatedAt) {
		return false
	}
	cleanupRequestedAt, err := time.Parse(time.RFC3339Nano, intent.CleanupRequestedAt)
	if err != nil {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, intent.UpdatedAt)
	if err != nil {
		return false
	}
	return updatedAt.After(cleanupRequestedAt)
}

func acmeDNS01IntentHasCleanupRequestProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return acmeDNS01IntentHasPresentObservationProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) &&
		acmeDNS01ProofTimestampAfter(intent.ObservedAt, intent.CleanupRequestedAt) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.CleanupRequestedAt) &&
		validACMEDNS01IntentDeliveryID(intent.DeliveryID)
}

func acmeDNS01IntentHasCleanupAbsenceProof(intent store.ACMEDNS01ChallengeIntent) bool {
	return intent.Status == store.ACMEDNS01ChallengeIntentCleaned &&
		validACMEDNS01ProofTimestamp(intent.CleanedAt) &&
		acmeDNS01IntentHasCleanedAfterDeliveryProof(intent) &&
		acmeDNS01ProofTimestampCoveredByUpdatedAt(intent, intent.CleanedAt) &&
		acmeDNS01IntentHasCleanupDeliveryProof(intent)
}

func acmeDNS01IntentHasCleanedAfterDeliveryProof(intent store.ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.CleanupDeliveredAt) || !validACMEDNS01ProofTimestamp(intent.CleanedAt) {
		return false
	}
	cleanupDeliveredAt, err := time.Parse(time.RFC3339Nano, intent.CleanupDeliveredAt)
	if err != nil {
		return false
	}
	cleanedAt, err := time.Parse(time.RFC3339Nano, intent.CleanedAt)
	if err != nil {
		return false
	}
	return cleanedAt.After(cleanupDeliveredAt)
}

func validACMEDNS01ProofTimestamp(value string) bool {
	if value == "" || value != strings.TrimSpace(value) {
		return false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && !parsed.IsZero() && parsed.UTC().Format(time.RFC3339Nano) == value
}

func acmeDNS01ProofTimestampNotBefore(previous string, next string) bool {
	if !validACMEDNS01ProofTimestamp(previous) || !validACMEDNS01ProofTimestamp(next) {
		return false
	}
	previousTime, err := time.Parse(time.RFC3339Nano, previous)
	if err != nil {
		return false
	}
	nextTime, err := time.Parse(time.RFC3339Nano, next)
	if err != nil {
		return false
	}
	return !nextTime.Before(previousTime)
}

func acmeDNS01ProofTimestampAfter(previous string, next string) bool {
	if !validACMEDNS01ProofTimestamp(previous) || !validACMEDNS01ProofTimestamp(next) {
		return false
	}
	previousTime, err := time.Parse(time.RFC3339Nano, previous)
	if err != nil {
		return false
	}
	nextTime, err := time.Parse(time.RFC3339Nano, next)
	if err != nil {
		return false
	}
	return nextTime.After(previousTime)
}

func acmeDNS01ProofTimestampCoveredByUpdatedAt(intent store.ACMEDNS01ChallengeIntent, value string) bool {
	return validACMEDNS01ProofTimestamp(intent.UpdatedAt) &&
		validACMEDNS01ProofTimestamp(value) &&
		acmeDNS01ProofTimestampNotBefore(value, intent.UpdatedAt)
}

func validACMEDNS01LifecycleTimestamps(intent store.ACMEDNS01ChallengeIntent) bool {
	createdAt, err := time.Parse(time.RFC3339Nano, intent.CreatedAt)
	if err != nil || createdAt.IsZero() || createdAt.UTC().Format(time.RFC3339Nano) != intent.CreatedAt {
		return false
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil || presentRequestedAt.IsZero() || presentRequestedAt.UTC().Format(time.RFC3339Nano) != intent.PresentRequestedAt {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, intent.UpdatedAt)
	if err != nil || updatedAt.IsZero() || updatedAt.UTC().Format(time.RFC3339Nano) != intent.UpdatedAt {
		return false
	}
	return !presentRequestedAt.Before(createdAt) && !updatedAt.Before(presentRequestedAt)
}

func validACMEDNS01IntentDeliveryID(value string) bool {
	if !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || value == "" || value != strings.TrimSpace(value) || utf8.RuneCountInString(value) > 128 || strings.Contains(value, ",") {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validACMEDNS01ValueFingerprint(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validACMEDNS01IntentOwner(value string) bool {
	return value == acmeDNS01Owner
}

func validACMEDNS01RetainedIdentityMetadata(intent store.ACMEDNS01ChallengeIntent) bool {
	return validACMEDNS01RetainedIdentity(intent.RequesterIdentity) &&
		validACMEDNS01RetainedIdempotencyKey(intent.IdempotencyKey) &&
		validACMEDNS01OptionalRetainedIdentity(intent.CertificateRequestID) &&
		validACMEDNS01OptionalRetainedIdentity(intent.CorrelationID)
}

func validACMEDNS01OptionalRetainedIdentity(value string) bool {
	return value == "" || validACMEDNS01RetainedIdentity(value)
}

func validACMEDNS01RetainedIdentity(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || strings.Contains(value, ",") || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return false
	}
	if utf8.RuneCountInString(value) > 256 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validACMEDNS01RetainedIdempotencyKey(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.Contains(value, ",") {
		return false
	}
	length := utf8.RuneCountInString(value)
	if length < 8 || length > 512 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func acmeDNS01IntentStatusProviderState(status store.ACMEDNS01ChallengeIntentStatus) (string, string, string) {
	switch status {
	case store.ACMEDNS01ChallengeIntentRequested,
		store.ACMEDNS01ChallengeIntentDesired,
		store.ACMEDNS01ChallengeIntentQueued,
		store.ACMEDNS01ChallengeIntentDelivered,
		store.ACMEDNS01ChallengeIntentAgentAcknowledged:
		return "intent_recorded", "pending_agent_delivery", "awaiting_agent_publication"
	case store.ACMEDNS01ChallengeIntentObservationPending:
		return "agent_applied", "agent_applied", "awaiting_authoritative_observation"
	case store.ACMEDNS01ChallengeIntentObserved:
		return "authoritative_observed", "observed", "observed"
	case store.ACMEDNS01ChallengeIntentCleanupRequested,
		store.ACMEDNS01ChallengeIntentCleanupDesired:
		return "cleanup_intent_recorded", "pending_agent_cleanup", "awaiting_agent_cleanup"
	case store.ACMEDNS01ChallengeIntentCleanupDelivered:
		return "cleanup_agent_applied", "cleanup_agent_applied", "awaiting_cleanup_observation"
	case store.ACMEDNS01ChallengeIntentCleaned:
		return "cleanup_observed", "cleaned", "cleaned"
	case store.ACMEDNS01ChallengeIntentFailed:
		return "failed", "failed", "failed"
	case store.ACMEDNS01ChallengeIntentExpired:
		return "expired", "expired", "expired"
	case store.ACMEDNS01ChallengeIntentAmbiguous:
		return "ambiguous", "ambiguous", "ambiguous"
	default:
		return "unknown", "unknown", "unknown"
	}
}

func acmeDNS01IntentNeedsPresentObservation(status store.ACMEDNS01ChallengeIntentStatus) bool {
	switch status {
	case store.ACMEDNS01ChallengeIntentObservationPending:
		return true
	default:
		return false
	}
}

func acmeDNS01IntentNeedsCleanupObservation(status store.ACMEDNS01ChallengeIntentStatus) bool {
	return status == store.ACMEDNS01ChallengeIntentCleanupDelivered
}

func acmeDNS01IntentRetryable(status store.ACMEDNS01ChallengeIntentStatus) bool {
	switch status {
	case store.ACMEDNS01ChallengeIntentRequested,
		store.ACMEDNS01ChallengeIntentDesired,
		store.ACMEDNS01ChallengeIntentQueued,
		store.ACMEDNS01ChallengeIntentDelivered,
		store.ACMEDNS01ChallengeIntentAgentAcknowledged,
		store.ACMEDNS01ChallengeIntentObservationPending,
		store.ACMEDNS01ChallengeIntentCleanupRequested,
		store.ACMEDNS01ChallengeIntentCleanupDesired,
		store.ACMEDNS01ChallengeIntentCleanupDelivered:
		return true
	case store.ACMEDNS01ChallengeIntentObserved,
		store.ACMEDNS01ChallengeIntentCleaned,
		store.ACMEDNS01ChallengeIntentFailed,
		store.ACMEDNS01ChallengeIntentExpired,
		store.ACMEDNS01ChallengeIntentAmbiguous:
		return false
	default:
		return false
	}
}

func (s *Server) activateACMEDNS01Record(ctx context.Context, id string, r *http.Request, idempotencyKey string) (models.DNSRecord, error) {
	record, err := s.store.ActivateACMEDNS01Record(ctx, id, s.auditEvent(r, idempotencyKey, "acme_dns01.present.activated", "record", id))
	if err != nil {
		// The provider has already been verified. A projection-finalization
		// failure is therefore an uncertain cross-system outcome and must not be
		// reported as a normal validation or provider rejection.
		return models.DNSRecord{}, dns.MutationOutcomeUnknownError{Cause: errors.New("ACME DNS-01 Manager projection activation failed")}
	}
	return record, nil
}

func (s *Server) acmeDNS01Cleanup(w http.ResponseWriter, r *http.Request) {
	if acmeDNS01RejectPostQuery(w, r) {
		return
	}
	var payload acmeDNS01CleanupRequest
	if !decodeRequiredJSON(w, r, &payload, acmeDNS01MaxBodySize) {
		return
	}
	idempotencyKey, ok := acmeDNS01IdempotencyKey(w, r, payload.RequestID)
	if !ok {
		return
	}
	zone, recordName, challengeFQDN, ok := s.validateACMEDNS01Target(w, r, payload.Zone, payload.FQDN, payload.ChallengeFQDN)
	if !ok {
		return
	}
	if !s.authorizeACMEDNS01Zone(w, r, rbac.PermissionDNS01Cleanup, zone) {
		return
	}
	if s.requireAgentZoneDeliveryFences && s.acmeDNS01AgentIntentRecordingEnabled() {
		s.acmeDNS01CleanupIntent(w, r, payload, idempotencyKey, zone, recordName, challengeFQDN)
		return
	}
	if s.rejectZoneChangeSetManagedMutation(w, r, zone) {
		return
	}
	if s.rejectACMEDNS01AgentFence(w, r, idempotencyKey, "acme_dns01.cleanup", zone, recordName, challengeFQDN) {
		return
	}
	value, err := normalizeACMEDNS01Value(payload.Value)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_VALUE_INVALID", err.Error(), "value")
		return
	}
	record, err := s.findACMEDNS01Record(r.Context(), zone.ID, recordName, value, true)
	if errors.Is(err, store.ErrNotFound) {
		// Manager state may already be clean after a prior provider failure while
		// the authoritative provider still serves the challenge. Read first so an
		// idempotent cleanup retries deletion when stale provider state exists but
		// does not turn an already-absent provider record into a false failure.
		observedSOASerial, _, syncErr := s.reconcileACMEDNS01ProviderAbsence(r.Context(), zone, recordName, value, idempotencyKey)
		if syncErr != nil {
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED", syncErr.Error())
			s.writeDNSError(w, r, syncErr, "ACME_DNS01_PROVIDER_SYNC_FAILED", "could not sync ACME DNS-01 cleanup to authoritative provider")
			return
		}
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup.idempotent", zone, recordName, challengeFQDN, "success", "", "")
		writeJSON(w, r, http.StatusOK, acmeDNS01RecordResponse{
			Zone:                   zone.Name,
			ChallengeFQDN:          challengeFQDN,
			RecordName:             recordName,
			ValuePresent:           false,
			AutomationOwned:        false,
			Provider:               s.dnsProvider.Name(),
			ProviderStatus:         "synced",
			PropagationState:       "pending_check",
			AuditEvidenceReference: acmeDNS01RecordAuditEvidenceReference(""),
			Evidence:               acmeDNS01ProviderReadbackEvidence(observedSOASerial),
		})
		return
	}
	if err != nil {
		s.writeStoreError(w, r, err, "ACME_DNS01_RECORD_LOOKUP_FAILED", "could not inspect ACME DNS-01 TXT value")
		return
	}
	if !acmeDNS01AutomationOwned(record) {
		writeError(w, r, http.StatusConflict, "ACME_DNS01_VALUE_NOT_AUTOMATION_OWNED", "cleanup may only remove automation-owned ACME DNS-01 TXT values")
		return
	}
	if record.Status == models.RecordStatusDisabled {
		observedSOASerial, _, syncErr := s.reconcileACMEDNS01ProviderAbsence(r.Context(), zone, recordName, value, idempotencyKey)
		if syncErr != nil {
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED", syncErr.Error())
			s.writeDNSError(w, r, syncErr, "ACME_DNS01_PROVIDER_SYNC_FAILED", "could not sync ACME DNS-01 cleanup to authoritative provider")
			return
		}
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup.idempotent", zone, recordName, challengeFQDN, "success", "", "")
		writeJSON(w, r, http.StatusOK, acmeDNS01RecordResponse{
			Zone:                   zone.Name,
			ChallengeFQDN:          challengeFQDN,
			RecordName:             recordName,
			RecordID:               record.ID,
			ValuePresent:           false,
			AutomationOwned:        false,
			Provider:               s.dnsProvider.Name(),
			ProviderStatus:         "synced",
			PropagationState:       "pending_check",
			AuditEvidenceReference: acmeDNS01RecordAuditEvidenceReference(record.ID),
			Evidence:               acmeDNS01ProviderReadbackEvidence(observedSOASerial),
		})
		return
	}
	// Remove the value from the authoritative provider while the Manager still
	// has the active record.  Finalizing Manager state first would leave the
	// projection disabled if the remote mutation failed or became ambiguous.
	syncResult, err := s.syncACMEDNS01RRSetExcluding(r.Context(), zone, recordName, idempotencyKey, record.ID)
	if err != nil {
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED", err.Error())
		s.writeDNSError(w, r, err, "ACME_DNS01_PROVIDER_SYNC_FAILED", "could not sync ACME DNS-01 cleanup to authoritative provider")
		return
	}
	deleted, err := s.store.SoftDeleteACMEDNS01Record(r.Context(), record.ID, s.auditEvent(r, idempotencyKey, "acme_dns01.cleanup", "record", record.ID))
	if err != nil {
		unknown := dns.MutationOutcomeUnknownError{Cause: errors.New("ACME DNS-01 provider cleanup succeeded but Manager finalization failed")}
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_MANAGER_CLEANUP_FINALIZATION_FAILED", unknown.Error())
		s.writeDNSError(w, r, unknown, "ACME_DNS01_MANAGER_CLEANUP_FINALIZATION_FAILED", "could not finalize the verified ACME DNS-01 Manager cleanup state")
		return
	}
	s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup", zone, recordName, challengeFQDN, "success", "", "")
	writeJSON(w, r, http.StatusOK, acmeDNS01RecordResponse{
		Zone:                   zone.Name,
		ChallengeFQDN:          challengeFQDN,
		RecordName:             recordName,
		RecordID:               deleted.ID,
		ValuePresent:           false,
		AutomationOwned:        true,
		Provider:               s.dnsProvider.Name(),
		ProviderStatus:         "synced",
		PropagationState:       "pending_check",
		AuditEvidenceReference: acmeDNS01RecordAuditEvidenceReference(deleted.ID),
		Evidence:               acmeDNS01ProviderReadbackEvidence(acmeDNS01ObservedSOASerial(syncResult)),
	})
}

func (s *Server) acmeDNS01CleanupIntent(w http.ResponseWriter, r *http.Request, payload acmeDNS01CleanupRequest, idempotencyKey string, zone models.Zone, recordName string, challengeFQDN string) {
	value, err := normalizeACMEDNS01Value(payload.Value)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_VALUE_INVALID", err.Error(), "value")
		return
	}
	fingerprint := sha256.Sum256([]byte(value))
	intents, err := s.store.MarkACMEDNS01ChallengeIntentsCleanupRequested(
		r.Context(),
		zone.ID,
		challengeFQDN,
		hex.EncodeToString(fingerprint[:]),
		s.auditEvent(r, idempotencyKey, "acme_dns01.intent.cleanup_requested", "acme_dns01_challenge_intent", ""),
	)
	if err != nil {
		s.writeStoreError(w, r, err, "ACME_DNS01_CLEANUP_INTENT_FAILED", "could not record durable ACME DNS-01 cleanup intent")
		return
	}
	if len(intents) == 0 {
		observedSOASerial, absent, err := s.observeACMEDNS01CleanupAbsence(r.Context(), zone, recordName, value)
		if err != nil {
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_CLEANUP_READBACK_FAILED", err.Error())
			s.writeDNSError(w, r, err, "ACME_DNS01_CLEANUP_READBACK_FAILED", "could not verify ACME DNS-01 cleanup from independent read-back evidence")
			return
		}
		if !absent {
			writeError(w, r, http.StatusConflict, "ACME_DNS01_INTENT_NOT_OBSERVED", "ACME DNS-01 cleanup requires a matching observed Agent-published challenge intent")
			return
		}
		cleaned, err := s.store.MarkACMEDNS01ChallengeIntentsCleaned(
			r.Context(),
			zone.ID,
			challengeFQDN,
			hex.EncodeToString(fingerprint[:]),
			s.auditEvent(r, idempotencyKey, "acme_dns01.intent.cleaned", "acme_dns01_challenge_intent", ""),
		)
		if err != nil {
			s.writeStoreError(w, r, err, "ACME_DNS01_CLEANUP_PROOF_FAILED", "could not record durable ACME DNS-01 cleanup proof")
			return
		}
		if len(cleaned) == 0 {
			writeError(w, r, http.StatusConflict, "ACME_DNS01_INTENT_NOT_CLEANUP_DELIVERED", "ACME DNS-01 cleanup proof requires a matching Agent-delivered cleanup intent")
			return
		}
		intent := cleaned[0]
		writeJSON(w, r, http.StatusOK, acmeDNS01RecordResponse{
			Zone:                   zone.Name,
			ChallengeFQDN:          challengeFQDN,
			RecordName:             recordName,
			IntentID:               intent.ID,
			IntentStatus:           string(intent.Status),
			TTL:                    intent.TTL,
			ValuePresent:           false,
			AutomationOwned:        true,
			Provider:               s.dnsProvider.Name(),
			ProviderStatus:         "cleanup_observed",
			PropagationState:       "cleaned",
			AuditEvidenceReference: acmeDNS01IntentAuditEvidenceReference(intent.ID),
			Evidence:               acmeDNS01CleanupReadbackEvidence(observedSOASerial),
		})
		return
	}
	intent := intents[0]
	actor, _ := auth.ActorFromContext(r.Context())
	if enqueued, enqueueErr := s.enqueueACMEDNS01AgentDesiredStateForZone(r.Context(), actor, idempotencyKey, requestID(r), zone, "cleanup", intent.ID); enqueueErr != nil {
		s.writeStoreError(w, r, enqueueErr, "ACME_DNS01_CLEANUP_INTENT_ENQUEUE_FAILED", "could not enqueue ACME DNS-01 Agent cleanup desired state")
		return
	} else if enqueued {
		if refreshed, refreshErr := s.store.GetACMEDNS01ChallengeIntent(r.Context(), intent.ID); refreshErr == nil {
			intent = refreshed
		}
	}
	writeJSON(w, r, http.StatusAccepted, acmeDNS01RecordResponse{
		Zone:                   zone.Name,
		ChallengeFQDN:          challengeFQDN,
		RecordName:             recordName,
		IntentID:               intent.ID,
		IntentStatus:           string(intent.Status),
		TTL:                    intent.TTL,
		ValuePresent:           true,
		AutomationOwned:        true,
		Provider:               s.dnsProvider.Name(),
		ProviderStatus:         "cleanup_intent_recorded",
		PropagationState:       "awaiting_agent_cleanup",
		Retryable:              true,
		AuditEvidenceReference: acmeDNS01IntentAuditEvidenceReference(intent.ID),
		Evidence:               acmeDNS01CleanupIntentEvidence(),
	})
}

func acmeDNS01AgentIntentEvidence() acmeDNS01MutationEvidence {
	return acmeDNS01MutationEvidence{
		Source:                    "manager-durable-intent",
		Mode:                      "fenced-agent-intent",
		Freshness:                 "request-time",
		HexDNSCertificateRole:     "acme-dns01-txt-proof-only",
		CertificateLifecycleOwner: "hexshield-or-site-pki",
	}
}

func acmeDNS01CleanupIntentEvidence() acmeDNS01MutationEvidence {
	evidence := acmeDNS01AgentIntentEvidence()
	evidence.Source = "manager-durable-cleanup-intent"
	return evidence
}

func acmeDNS01ProviderReadbackEvidence(observedSOASerial int64) acmeDNS01MutationEvidence {
	return acmeDNS01MutationEvidence{
		Source:                           "manager-store-and-provider-readback",
		Mode:                             "manager-provider-compatibility",
		Freshness:                        "request-time",
		ProviderReadbackObserved:         true,
		ObservedSOASerial:                observedSOASerial,
		IndependentAuthoritativeObserved: false,
		HexDNSCertificateRole:            "acme-dns01-txt-proof-only",
		CertificateLifecycleOwner:        "hexshield-or-site-pki",
	}
}

func acmeDNS01CleanupReadbackEvidence(observedSOASerial int64) acmeDNS01MutationEvidence {
	return acmeDNS01MutationEvidence{
		Source:                           "manager-dns-provider-readback-and-authoritative-query",
		Mode:                             "fenced-agent-cleanup-observation",
		Freshness:                        "request-time",
		ProviderReadbackObserved:         true,
		ProviderAbsenceObserved:          true,
		ObservedSOASerial:                observedSOASerial,
		IndependentAuthoritativeObserved: true,
		CleanupAbsenceObserved:           true,
		HexDNSCertificateRole:            "acme-dns01-txt-proof-only",
		CertificateLifecycleOwner:        "hexshield-or-site-pki",
	}
}

func acmeDNS01StoreOnlyEvidence() acmeDNS01MutationEvidence {
	return acmeDNS01MutationEvidence{
		Source:                           "manager-store",
		Mode:                             "manager-retained-state",
		Freshness:                        "request-time",
		ProviderReadbackObserved:         false,
		ObservedSOASerial:                0,
		IndependentAuthoritativeObserved: false,
		HexDNSCertificateRole:            "acme-dns01-txt-proof-only",
		CertificateLifecycleOwner:        "hexshield-or-site-pki",
	}
}

func acmeDNS01ObservedSOASerial(result dns.ApplyResult) int64 {
	if result.Readback == nil {
		return 0
	}
	return result.Readback.ObservedSerial
}

func acmeDNS01IntentAuditEvidenceReference(intentID string) string {
	return "acme_dns01_intent:" + intentID
}

func acmeDNS01RecordAuditEvidenceReference(recordID string) string {
	if recordID == "" {
		return "acme_dns01_audit:record_absent"
	}
	return "acme_dns01_record:" + recordID
}

func acmeDNS01ActionAuditEvidenceReference(action string, zoneID string, recordName string) string {
	return "acme_dns01_audit:" + action + ":" + zoneID + ":" + recordName
}

func (s *Server) acmeDNS01Check(w http.ResponseWriter, r *http.Request) {
	if acmeDNS01RejectPostQuery(w, r) {
		return
	}
	var payload acmeDNS01CheckRequest
	if !decodeRequiredJSON(w, r, &payload, acmeDNS01MaxBodySize) {
		return
	}
	idempotencyKey, ok := acmeDNS01IdempotencyKey(w, r, payload.RequestID)
	if !ok {
		return
	}
	zone, recordName, challengeFQDN, ok := s.validateACMEDNS01Target(w, r, payload.Zone, payload.FQDN, payload.ChallengeFQDN)
	if !ok {
		return
	}
	if !s.authorizeACMEDNS01Zone(w, r, rbac.PermissionDNS01Check, zone) {
		return
	}
	expected, err := normalizeACMEDNS01Value(payload.ExpectedValue)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_VALUE_INVALID", err.Error(), "expected_value")
		return
	}
	timeoutSeconds := acmeDNS01DefaultWait
	if payload.TimeoutSeconds.set {
		timeoutSeconds = payload.TimeoutSeconds.value
		if timeoutSeconds < 1 || timeoutSeconds > 300 {
			writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_TIMEOUT_INVALID", "timeout_seconds must be between 1 and 300 when provided", "timeout_seconds")
			return
		}
	}
	result := s.waitForACMEDNS01Propagation(r.Context(), zone, recordName, expected, time.Duration(timeoutSeconds)*time.Second)
	action := "acme_dns01.check"
	status := "success"
	errorCode := ""
	errorMessage := ""
	if !result.Propagated {
		status = "failure"
		errorCode = "ACME_DNS01_PROPAGATION_NOT_VERIFIED"
		errorMessage = strings.Join(result.Diagnostics, "; ")
		if !result.Retryable {
			fingerprint := sha256.Sum256([]byte(expected))
			expired, err := s.store.MarkACMEDNS01ChallengeIntentsExpired(
				r.Context(),
				zone.ID,
				challengeFQDN,
				hex.EncodeToString(fingerprint[:]),
				s.auditEvent(r, idempotencyKey, "acme_dns01.intent.expired", "acme_dns01_challenge_intent", ""),
			)
			if err != nil {
				s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.check.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_EXPIRY_RECORD_FAILED", err.Error())
				s.writeDNSError(w, r, err, "ACME_DNS01_EXPIRY_RECORD_FAILED", "could not record ACME DNS-01 expired intent evidence")
				return
			}
			if len(expired) > 0 {
				result.FailureCode = "ACME_DNS01_INTENT_EXPIRED"
				result.Diagnostics = append(result.Diagnostics, "retained ACME DNS-01 intent expired before authoritative observation")
				errorCode = result.FailureCode
				errorMessage = strings.Join(result.Diagnostics, "; ")
			}
		}
	} else if result.Evidence.AuthoritativeDNSQueryObserved {
		fingerprint := sha256.Sum256([]byte(expected))
		observed, err := s.store.MarkACMEDNS01ChallengeIntentsObserved(
			r.Context(),
			zone.ID,
			challengeFQDN,
			hex.EncodeToString(fingerprint[:]),
			s.auditEvent(r, idempotencyKey, "acme_dns01.intent.observed", "acme_dns01_challenge_intent", ""),
		)
		if err != nil {
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.check.failed", zone, recordName, challengeFQDN, "failure", "ACME_DNS01_OBSERVATION_RECORD_FAILED", err.Error())
			s.writeDNSError(w, r, err, "ACME_DNS01_OBSERVATION_RECORD_FAILED", "could not record ACME DNS-01 authoritative observation proof")
			return
		}
		if s.acmeDNS01AgentIntentRecordingEnabled() && len(observed) == 0 {
			result.Propagated = false
			result.Retryable = false
			result.FailureCode = "ACME_DNS01_INTENT_NOT_OBSERVED"
			result.Diagnostics = append(result.Diagnostics, "independent authoritative DNS query verified but no matching Agent-published ACME DNS-01 intent was retained")
			status = "failure"
			errorCode = result.FailureCode
			errorMessage = strings.Join(result.Diagnostics, "; ")
		} else if len(observed) > 0 {
			result.Evidence.RetainedAgentIntentObserved = true
		}
	}
	s.auditACMEDNS01(r, idempotencyKey, action, zone, recordName, challengeFQDN, status, errorCode, errorMessage)
	writeJSON(w, r, http.StatusOK, result.withChallengeFQDNAndAuditEvidenceReference(
		challengeFQDN,
		acmeDNS01ActionAuditEvidenceReference(action, zone.ID, recordName),
	))
}

func (s *Server) acmeDNS01CleanupStale(w http.ResponseWriter, r *http.Request) {
	if acmeDNS01RejectPostQuery(w, r) {
		return
	}
	var payload acmeDNS01CleanupStaleRequest
	if !decodeRequiredJSON(w, r, &payload, acmeDNS01MaxBodySize) {
		return
	}
	idempotencyKey, ok := acmeDNS01IdempotencyKey(w, r, payload.RequestID)
	if !ok {
		return
	}
	if !validACMEDNS01ExactText(payload.Zone) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_ZONE_INVALID", "zone must not include surrounding whitespace", "zone")
		return
	}
	if payload.Zone != strings.ToLower(payload.Zone) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_ZONE_INVALID", "zone must be lowercase", "zone")
		return
	}
	zone, err := s.zoneByNameOrID(r.Context(), payload.Zone)
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not find zone")
		return
	}
	if !s.authorizeACMEDNS01Zone(w, r, rbac.PermissionDNS01Cleanup, zone) {
		return
	}
	if s.requireAgentZoneDeliveryFences && s.acmeDNS01AgentIntentRecordingEnabled() {
		olderThan, ok := acmeDNS01CleanupStaleThreshold(w, r, payload)
		if !ok {
			return
		}
		s.acmeDNS01CleanupStaleIntent(w, r, idempotencyKey, zone, olderThan)
		return
	}
	if s.rejectZoneChangeSetManagedMutation(w, r, zone) {
		return
	}
	if s.rejectACMEDNS01AgentFence(w, r, idempotencyKey, "acme_dns01.cleanup_stale", zone, "_acme-challenge", absoluteRecordName("_acme-challenge", zone.Name)) {
		return
	}
	olderThan, ok := acmeDNS01CleanupStaleThreshold(w, r, payload)
	if !ok {
		return
	}
	cutoff := time.Now().UTC().Add(-time.Duration(olderThan) * time.Second)
	records, err := s.store.SearchRecords(r.Context(), store.RecordSearchFilter{ZoneID: zone.ID, Type: models.RecordTypeTXT, IncludeDisabled: true})
	if err != nil {
		s.writeStoreError(w, r, err, "ACME_DNS01_STALE_SEARCH_FAILED", "could not search ACME DNS-01 records")
		return
	}
	candidates := []models.DNSRecord{}
	for _, record := range records {
		if !acmeDNS01AutomationOwned(record) || !acmeDNS01RecordName(record.Name) {
			continue
		}
		if record.Status != models.RecordStatusActive && record.Status != models.RecordStatusDisabled {
			conflict := fmt.Errorf("%w: malformed automation-owned ACME DNS-01 status", store.ErrConflict)
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.failed", zone, record.Name, absoluteRecordName(record.Name, zone.Name), "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD", conflict.Error())
			writeError(w, r, http.StatusConflict, "ACME_DNS01_MALFORMED_AUTOMATION_RECORD", "stale ACME DNS-01 cleanup found malformed retained automation state")
			return
		}
		changedAt, err := time.Parse(time.RFC3339Nano, record.LastChanged)
		if err != nil {
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.failed", zone, record.Name, absoluteRecordName(record.Name, zone.Name), "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD", "malformed automation-owned ACME DNS-01 timestamp")
			writeError(w, r, http.StatusConflict, "ACME_DNS01_MALFORMED_AUTOMATION_RECORD", "stale ACME DNS-01 cleanup found malformed retained automation state")
			return
		}
		if _, err := normalizeACMEDNS01Value(record.Value); err != nil {
			conflict := fmt.Errorf("%w: malformed automation-owned ACME DNS-01 TXT value", store.ErrConflict)
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.failed", zone, record.Name, absoluteRecordName(record.Name, zone.Name), "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD", conflict.Error())
			writeError(w, r, http.StatusConflict, "ACME_DNS01_MALFORMED_AUTOMATION_RECORD", "stale ACME DNS-01 cleanup found malformed retained automation state")
			return
		}
		if err := validation.ValidateTTLRange(record.TTL, acmeDNS01MinTTL, acmeDNS01MaxTTL); err != nil {
			conflict := fmt.Errorf("%w: malformed automation-owned ACME DNS-01 TXT TTL", store.ErrConflict)
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.failed", zone, record.Name, absoluteRecordName(record.Name, zone.Name), "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD", conflict.Error())
			writeError(w, r, http.StatusConflict, "ACME_DNS01_MALFORMED_AUTOMATION_RECORD", "stale ACME DNS-01 cleanup found malformed retained automation state")
			return
		}
		if changedAt.After(cutoff) {
			continue
		}
		candidates = append(candidates, record)
	}
	cleanedIDs := []string{}
	observedSOASerial := int64(0)
	for _, record := range candidates {
		// Keep the Manager projection active until the provider has verified the
		// RRset without this value.  This makes a failed stale cleanup retryable
		// instead of silently hiding a still-served challenge from the Manager.
		// Include the record identity in this internal provider key.  A single
		// RRset can contain more than one stale automation value; each
		// provider-first deletion has a different expected post-mutation RRset
		// after the preceding Manager finalization.
		recordMutationKey := acmeDNS01StaleRecordMutationKey(idempotencyKey, record.ID)
		if record.Status == models.RecordStatusDisabled {
			observed, removed, err := s.reconcileACMEDNS01ProviderAbsence(r.Context(), zone, record.Name, record.Value, recordMutationKey)
			if err != nil {
				s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.failed", zone, record.Name, absoluteRecordName(record.Name, zone.Name), "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED", err.Error())
				s.writeDNSError(w, r, err, "ACME_DNS01_PROVIDER_SYNC_FAILED", "could not sync stale ACME DNS-01 cleanup to authoritative provider")
				return
			}
			observedSOASerial = observed
			if removed {
				s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.idempotent", zone, record.Name, absoluteRecordName(record.Name, zone.Name), "success", "", "")
				cleanedIDs = append(cleanedIDs, record.ID)
			}
			continue
		}
		syncResult, err := s.syncACMEDNS01RRSetExcluding(r.Context(), zone, record.Name, recordMutationKey, record.ID)
		if err != nil {
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.failed", zone, record.Name, absoluteRecordName(record.Name, zone.Name), "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED", err.Error())
			s.writeDNSError(w, r, err, "ACME_DNS01_PROVIDER_SYNC_FAILED", "could not sync stale ACME DNS-01 cleanup to authoritative provider")
			return
		}
		observedSOASerial = acmeDNS01ObservedSOASerial(syncResult)
		deleted, err := s.store.SoftDeleteACMEDNS01Record(r.Context(), record.ID, s.auditEvent(r, idempotencyKey, "acme_dns01.cleanup_stale", "record", record.ID))
		if err != nil {
			unknown := dns.MutationOutcomeUnknownError{Cause: errors.New("ACME DNS-01 provider stale cleanup succeeded but Manager finalization failed")}
			s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.failed", zone, record.Name, absoluteRecordName(record.Name, zone.Name), "failure", "ACME_DNS01_MANAGER_CLEANUP_FINALIZATION_FAILED", unknown.Error())
			s.writeDNSError(w, r, unknown, "ACME_DNS01_MANAGER_CLEANUP_FINALIZATION_FAILED", "could not finalize the verified stale ACME DNS-01 Manager cleanup state")
			return
		}
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale", zone, deleted.Name, absoluteRecordName(deleted.Name, zone.Name), "success", "", "")
		cleanedIDs = append(cleanedIDs, deleted.ID)
	}
	evidence := acmeDNS01ProviderReadbackEvidence(observedSOASerial)
	if len(cleanedIDs) == 0 && observedSOASerial == 0 {
		evidence = acmeDNS01StoreOnlyEvidence()
	}
	writeJSON(w, r, http.StatusOK, acmeDNS01CleanupStaleResponse{
		Zone:                   zone.Name,
		CleanedRecords:         len(cleanedIDs),
		RecordIDs:              cleanedIDs,
		Provider:               s.dnsProvider.Name(),
		Retryable:              false,
		AuditEvidenceReference: acmeDNS01ActionAuditEvidenceReference("acme_dns01.cleanup_stale", zone.ID, "_acme-challenge"),
		Evidence:               evidence,
	})
}

func acmeDNS01CleanupStaleThreshold(w http.ResponseWriter, r *http.Request, payload acmeDNS01CleanupStaleRequest) (int, bool) {
	olderThan := 3600
	if !payload.OlderThanSeconds.set {
		return olderThan, true
	}
	olderThan = payload.OlderThanSeconds.value
	if olderThan < 300 || olderThan > acmeDNS01MaxStaleAge {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_STALE_THRESHOLD_INVALID", fmt.Sprintf("older_than_seconds must be between 300 and %d", acmeDNS01MaxStaleAge), "older_than_seconds")
		return 0, false
	}
	return olderThan, true
}

func (s *Server) acmeDNS01CleanupStaleIntent(w http.ResponseWriter, r *http.Request, idempotencyKey string, zone models.Zone, olderThan int) {
	cutoff := time.Now().UTC().Add(-time.Duration(olderThan) * time.Second)
	intents, err := s.store.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(
		r.Context(),
		zone.ID,
		cutoff,
		s.auditEvent(r, idempotencyKey, "acme_dns01.intent.cleanup_requested", "acme_dns01_challenge_intent", ""),
	)
	if err != nil {
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.failed", zone, "_acme-challenge", absoluteRecordName("_acme-challenge", zone.Name), "failure", "ACME_DNS01_STALE_INTENT_CLEANUP_FAILED", err.Error())
		s.writeStoreError(w, r, err, "ACME_DNS01_STALE_INTENT_CLEANUP_FAILED", "could not record stale ACME DNS-01 cleanup intents")
		return
	}
	intentIDs := make([]string, 0, len(intents))
	for _, intent := range intents {
		intentIDs = append(intentIDs, intent.ID)
	}
	if len(intentIDs) == 0 {
		s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.noop", zone, "_acme-challenge", absoluteRecordName("_acme-challenge", zone.Name), "success", "", "")
		writeJSON(w, r, http.StatusOK, acmeDNS01CleanupStaleResponse{
			Zone:                   zone.Name,
			CleanedRecords:         0,
			IntentCount:            0,
			Provider:               s.dnsProvider.Name(),
			ProviderStatus:         "no_stale_intents",
			PropagationState:       "no_stale_intents",
			Retryable:              false,
			AuditEvidenceReference: acmeDNS01ActionAuditEvidenceReference("acme_dns01.cleanup_stale.noop", zone.ID, "_acme-challenge"),
			Evidence:               acmeDNS01StoreOnlyEvidence(),
		})
		return
	}
	s.auditACMEDNS01(r, idempotencyKey, "acme_dns01.cleanup_stale.intent", zone, "_acme-challenge", absoluteRecordName("_acme-challenge", zone.Name), "success", "", "")
	writeJSON(w, r, http.StatusAccepted, acmeDNS01CleanupStaleResponse{
		Zone:                   zone.Name,
		CleanedRecords:         0,
		IntentCount:            len(intentIDs),
		IntentIDs:              intentIDs,
		Provider:               s.dnsProvider.Name(),
		ProviderStatus:         "cleanup_intent_recorded",
		PropagationState:       "awaiting_agent_cleanup",
		Retryable:              true,
		AuditEvidenceReference: acmeDNS01ActionAuditEvidenceReference("acme_dns01.cleanup_stale.intent", zone.ID, "_acme-challenge"),
		Evidence:               acmeDNS01CleanupIntentEvidence(),
	})
}

func (s *Server) rejectZoneChangeSetManagedMutation(w http.ResponseWriter, r *http.Request, zone models.Zone) bool {
	managed, err := s.store.IsZoneChangeSetManaged(r.Context(), zone.ID)
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_DESIRED_STATE_GET_FAILED", "could not inspect zone desired-state ownership")
		return true
	}
	if !managed {
		return false
	}
	writeError(w, r, http.StatusConflict, "ZONE_CHANGE_SET_REQUIRED", "zone is managed by the change-set concurrency path and rejects the legacy ACME mutation lane")
	return true
}

func validateDNS01ZoneScope(w http.ResponseWriter, r *http.Request, actor auth.Actor, scope string) (string, bool) {
	if !rbac.HasAnyRolePermission(actor.Roles, nil, rbac.PermissionDNS01Present) {
		writeFieldError(w, r, http.StatusForbidden, "TOKEN_SCOPE_FORBIDDEN", "actor cannot grant ACME DNS-01 zone scopes", "scopes")
		return "", false
	}
	canonical, ok := canonicalDNS01ZoneScope(scope)
	if !ok {
		writeFieldError(w, r, http.StatusBadRequest, "TOKEN_SCOPE_INVALID", "ACME DNS-01 zone scope has invalid zone name", "scopes")
		return "", false
	}
	return canonical, true
}

func (s *Server) validateACMEDNS01Target(w http.ResponseWriter, r *http.Request, zoneInput string, fqdnInput string, challengeInput string) (models.Zone, string, string, bool) {
	if !validACMEDNS01ExactText(zoneInput) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_ZONE_INVALID", "zone must not include surrounding whitespace", "zone")
		return models.Zone{}, "", "", false
	}
	if zoneInput != strings.ToLower(zoneInput) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_ZONE_INVALID", "zone must be lowercase", "zone")
		return models.Zone{}, "", "", false
	}
	if !validACMEDNS01ExactText(challengeInput) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_CHALLENGE_INVALID", "challenge_fqdn must not include surrounding whitespace", "challenge_fqdn")
		return models.Zone{}, "", "", false
	}
	if challengeInput != strings.ToLower(challengeInput) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_CHALLENGE_INVALID", "challenge_fqdn must be lowercase", "challenge_fqdn")
		return models.Zone{}, "", "", false
	}
	if fqdnInput != "" && !validACMEDNS01ExactText(fqdnInput) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_FQDN_INVALID", "fqdn must not include surrounding whitespace", "fqdn")
		return models.Zone{}, "", "", false
	}
	if fqdnInput != "" && fqdnInput != strings.ToLower(fqdnInput) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_FQDN_INVALID", "fqdn must be lowercase", "fqdn")
		return models.Zone{}, "", "", false
	}
	zone, err := s.zoneByNameOrID(r.Context(), zoneInput)
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not find zone")
		return models.Zone{}, "", "", false
	}
	challengeName, err := validation.NormalizeRecordName(challengeInput, zone.Name)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_CHALLENGE_INVALID", err.Error(), "challenge_fqdn")
		return models.Zone{}, "", "", false
	}
	if !acmeDNS01RecordName(challengeName) {
		writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_CHALLENGE_INVALID", "challenge_fqdn must be under _acme-challenge", "challenge_fqdn")
		return models.Zone{}, "", "", false
	}
	if strings.TrimSpace(fqdnInput) != "" {
		expected, err := expectedACMEChallengeName(fqdnInput, zone.Name)
		if err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_FQDN_INVALID", err.Error(), "fqdn")
			return models.Zone{}, "", "", false
		}
		if expected != challengeName {
			writeFieldError(w, r, http.StatusBadRequest, "ACME_DNS01_CHALLENGE_MISMATCH", "challenge_fqdn does not match fqdn", "challenge_fqdn")
			return models.Zone{}, "", "", false
		}
	}
	return zone, challengeName, absoluteRecordName(challengeName, zone.Name), true
}

func validACMEDNS01ExactText(value string) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, utf8.RuneError) && value == strings.TrimSpace(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

func (s *Server) authorizeACMEDNS01Zone(w http.ResponseWriter, r *http.Request, permission rbac.Permission, zone models.Zone) bool {
	actor, _ := auth.ActorFromContext(r.Context())
	if !rbac.HasAnyRolePermission(actor.Roles, actor.Scopes, permission) {
		s.auditDenied(r, actor, "authz.denied", "permission", string(permission), "FORBIDDEN", "actor is not authorized")
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "actor is not authorized")
		return false
	}
	if actor.Type == auth.ActorTypeAPIToken && !dns01ScopeAllowsZone(actor.Scopes, zone.Name) {
		s.auditDenied(r, actor, "acme_dns01.zone.denied", "zone", zone.ID, "ACME_DNS01_ZONE_FORBIDDEN", "API token is not allowed for this zone")
		writeError(w, r, http.StatusForbidden, "ACME_DNS01_ZONE_FORBIDDEN", "API token is not allowed for this ACME DNS-01 zone")
		return false
	}
	return true
}

func (s *Server) zoneByNameOrID(ctx context.Context, zoneInput string) (models.Zone, error) {
	value := strings.TrimSpace(zoneInput)
	if value == "" {
		return models.Zone{}, store.ErrNotFound
	}
	if zone, err := s.store.GetZone(ctx, value); err == nil {
		return zone, nil
	}
	normalized, err := validation.NormalizeZoneName(value)
	if err != nil {
		return models.Zone{}, store.ErrNotFound
	}
	normalizedName := dns.CanonicalZoneName(normalized.Name)
	zones, err := s.store.ListZones(ctx)
	if err != nil {
		return models.Zone{}, err
	}
	for _, zone := range zones {
		if strings.EqualFold(dns.CanonicalZoneName(zone.Name), normalizedName) {
			return zone, nil
		}
	}
	return models.Zone{}, store.ErrNotFound
}

func (s *Server) findACMEDNS01Record(ctx context.Context, zoneID string, recordName string, value string, includeDisabled bool) (models.DNSRecord, error) {
	records, err := s.store.SearchRecords(ctx, store.RecordSearchFilter{ZoneID: zoneID, Type: models.RecordTypeTXT, IncludeDisabled: includeDisabled})
	if err != nil {
		return models.DNSRecord{}, err
	}
	for _, record := range records {
		if record.Name == recordName && record.Value == value {
			return record, nil
		}
	}
	return models.DNSRecord{}, store.ErrNotFound
}

func (s *Server) syncACMEDNS01RRSet(ctx context.Context, zone models.Zone, recordName string, idempotencyKey string) (dns.ApplyResult, error) {
	return s.syncACMEDNS01RRSetFiltered(ctx, zone, recordName, idempotencyKey, "", "")
}

func (s *Server) syncACMEDNS01RRSetIncludingPending(ctx context.Context, zone models.Zone, recordName string, idempotencyKey string, includedPendingRecordID string) (dns.ApplyResult, error) {
	return s.syncACMEDNS01RRSetFiltered(ctx, zone, recordName, idempotencyKey, "", includedPendingRecordID)
}

func (s *Server) syncACMEDNS01RRSetExcluding(ctx context.Context, zone models.Zone, recordName string, idempotencyKey string, excludedRecordID string) (dns.ApplyResult, error) {
	return s.syncACMEDNS01RRSetFiltered(ctx, zone, recordName, idempotencyKey, excludedRecordID, "")
}

func (s *Server) syncACMEDNS01RRSetFiltered(ctx context.Context, zone models.Zone, recordName string, idempotencyKey string, excludedRecordID string, includedPendingRecordID string) (dns.ApplyResult, error) {
	var err error
	records, err := s.store.SearchRecords(ctx, store.RecordSearchFilter{ZoneID: zone.ID, Type: models.RecordTypeTXT})
	if err != nil {
		return dns.ApplyResult{}, err
	}
	values := []string{}
	ttl := acmeDNS01DefaultTTL
	includedPendingTTL := 0
	excludedValue := ""
	for _, record := range records {
		if record.Name != recordName {
			continue
		}
		if err := validateACMEDNS01ProviderSyncStatus(record); err != nil {
			return dns.ApplyResult{}, err
		}
		if record.ID == excludedRecordID {
			excludedValue = record.Value
			continue
		}
		if record.Status != models.RecordStatusActive {
			if record.Status != models.RecordStatusPending || record.ID != includedPendingRecordID {
				continue
			}
		}
		value, err := acmeDNS01ProviderSyncValue(record)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		values = append(values, value)
		if record.TTL > 0 {
			if record.ID == includedPendingRecordID {
				includedPendingTTL = record.TTL
			} else if includedPendingTTL == 0 {
				ttl = record.TTL
			}
		}
	}
	if includedPendingTTL > 0 {
		ttl = includedPendingTTL
	}
	values, ttl, err = s.mergeACMEDNS01ProviderTXTValues(ctx, zone, recordName, values, ttl, excludedValue)
	if err != nil {
		return dns.ApplyResult{}, err
	}
	return s.syncACMEDNS01ProviderRRSet(ctx, zone, recordName, values, ttl, idempotencyKey)
}

func validateACMEDNS01ProviderSyncStatus(record models.DNSRecord) error {
	if !acmeDNS01AutomationOwned(record) {
		return nil
	}
	switch record.Status {
	case models.RecordStatusActive, models.RecordStatusDisabled:
		return nil
	case models.RecordStatusPending:
		return nil
	default:
		return fmt.Errorf("%w: malformed automation-owned ACME DNS-01 TXT status", store.ErrConflict)
	}
}

func acmeDNS01ProviderSyncValue(record models.DNSRecord) (string, error) {
	if !acmeDNS01AutomationOwned(record) {
		return record.Value, nil
	}
	if record.Type != models.RecordTypeTXT || !acmeDNS01RecordName(record.Name) {
		return "", fmt.Errorf("%w: malformed automation-owned ACME DNS-01 TXT record", store.ErrConflict)
	}
	if record.TTL < acmeDNS01MinTTL || record.TTL > acmeDNS01MaxTTL {
		return "", fmt.Errorf("%w: malformed automation-owned ACME DNS-01 TXT TTL", store.ErrConflict)
	}
	value, err := normalizeACMEDNS01Value(record.Value)
	if err != nil {
		return "", fmt.Errorf("%w: malformed automation-owned ACME DNS-01 TXT value", store.ErrConflict)
	}
	return value, nil
}

func (s *Server) mergeACMEDNS01ProviderTXTValues(ctx context.Context, zone models.Zone, recordName string, values []string, ttl int, excludedValue string) ([]string, int, error) {
	observed, err := s.dnsProvider.ReadZone(ctx, dns.CanonicalZoneName(zone.Name))
	if err != nil {
		return nil, 0, err
	}
	if err := validateACMEDNS01ProviderZoneReadback(zone, observed); err != nil {
		return nil, 0, err
	}
	return mergeACMEDNS01ProviderTXTValuesFromZone(observed, recordName, values, ttl, excludedValue)
}

func mergeACMEDNS01ProviderTXTValuesFromZone(observed dns.Zone, recordName string, values []string, ttl int, excludedValue string) ([]string, int, error) {
	seen := map[string]struct{}{}
	for _, value := range values {
		seen[value] = struct{}{}
	}
	matches, err := acmeDNS01ProviderTXTReadbackRecordSets(observed, recordName)
	if err != nil {
		return nil, 0, err
	}
	for _, canonical := range matches {
		if len(canonical.Values) == 0 {
			continue
		}
		if len(values) == 0 && canonical.TTL > 0 {
			ttl = canonical.TTL
		}
		for _, providerValue := range canonical.Values {
			if excludedValue != "" && providerValue == excludedValue {
				continue
			}
			if _, ok := seen[providerValue]; ok {
				continue
			}
			values = append(values, providerValue)
			seen[providerValue] = struct{}{}
		}
	}
	return values, ttl, nil
}

func acmeDNS01ProviderTXTReadbackRecordSets(observed dns.Zone, recordName string) ([]dns.RecordSet, error) {
	wantedKey := dns.RecordSetKey(recordName, models.RecordTypeTXT)
	matches := []dns.RecordSet{}
	for _, candidate := range observed.Records {
		candidateName := strings.TrimSpace(candidate.Name)
		candidateType := strings.TrimSpace(string(candidate.Type))
		canonicalName := dns.RelativeRecordName(candidateName)
		canonicalType := strings.ToUpper(candidateType)
		candidateKey := dns.RecordSetKey(candidateName, models.RecordType(canonicalType))
		if candidateKey != wantedKey {
			continue
		}
		if candidate.Name != candidateName || string(candidate.Type) != candidateType || candidate.Name != canonicalName || string(candidate.Type) != canonicalType {
			return nil, dns.MutationOutcomeUnknownError{Cause: errors.New("ACME DNS-01 provider TXT read-back returned malformed RRset identity")}
		}
		if len(matches) > 0 {
			return nil, dns.MutationOutcomeUnknownError{Cause: errors.New("ACME DNS-01 provider TXT read-back returned duplicate RRsets")}
		}
		canonical, err := dns.CanonicalizeReadbackRecordSet(candidate)
		if err != nil {
			return nil, err
		}
		for _, value := range canonical.Values {
			if !validACMEDNS01ProviderTXTReadbackValue(value) {
				return nil, dns.MutationOutcomeUnknownError{Cause: errors.New("ACME DNS-01 provider TXT read-back returned malformed TXT value")}
			}
		}
		matches = append(matches, canonical)
	}
	return matches, nil
}

func validACMEDNS01ProviderTXTReadbackValue(value string) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, utf8.RuneError) && !strings.ContainsFunc(value, unicode.IsControl)
}

func (s *Server) acmeDNS01ProviderRRSetSynced(ctx context.Context, zone models.Zone, recordName string) (bool, int64, error) {
	records, err := s.store.SearchRecords(ctx, store.RecordSearchFilter{ZoneID: zone.ID, Type: models.RecordTypeTXT})
	if err != nil {
		return false, 0, err
	}
	values := []string{}
	ttl := acmeDNS01DefaultTTL
	for _, record := range records {
		if record.Name != recordName {
			continue
		}
		if err := validateACMEDNS01ProviderSyncStatus(record); err != nil {
			return false, 0, err
		}
		if record.Status != models.RecordStatusActive {
			continue
		}
		value, err := acmeDNS01ProviderSyncValue(record)
		if err != nil {
			return false, 0, err
		}
		values = append(values, value)
		if record.TTL > 0 {
			ttl = record.TTL
		}
	}
	if len(values) == 0 {
		return false, 0, nil
	}
	observed, err := s.dnsProvider.ReadZone(ctx, dns.CanonicalZoneName(zone.Name))
	if err != nil {
		return false, 0, err
	}
	if err := validateACMEDNS01ProviderZoneReadback(zone, observed); err != nil {
		return false, 0, err
	}
	values, ttl, err = mergeACMEDNS01ProviderTXTValuesFromZone(observed, recordName, values, ttl, "")
	if err != nil {
		return false, 0, err
	}
	expected, err := dns.CanonicalizeReadbackRecordSet(dns.RecordSet{
		Name:   recordName,
		Type:   models.RecordTypeTXT,
		TTL:    ttl,
		Values: values,
	})
	if err != nil {
		return false, 0, err
	}
	matches, err := acmeDNS01ProviderTXTReadbackRecordSets(observed, recordName)
	if err != nil {
		return false, 0, err
	}
	matched := 0
	for _, canonical := range matches {
		if len(canonical.Values) == 0 {
			continue
		}
		matched++
		if canonical.TTL != expected.TTL || !slices.Equal(canonical.Values, expected.Values) {
			return false, observed.Serial, nil
		}
	}
	return matched == 1, observed.Serial, nil
}

func (s *Server) syncACMEDNS01ProviderRRSet(ctx context.Context, zone models.Zone, recordName string, values []string, ttl int, idempotencyKey string) (dns.ApplyResult, error) {
	managerState, err := s.store.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		return dns.ApplyResult{}, err
	}
	opts := dns.ApplyOptions{
		DryRun:               false,
		CorrelationID:        idempotencyKey,
		IdempotencyKey:       idempotencyKey,
		Reason:               "acme dns-01 automation",
		ProviderMutationLane: store.ZoneProviderMutationLaneACMEDNS01,
	}
	mutation := providerRecordMutation{
		zoneID: zone.ID, managerStateHash: managerState.DesiredZoneHash,
		zone: dns.Zone{
			Name: dns.CanonicalZoneName(zone.Name), Kind: zone.Type,
			DefaultTTL: zone.DefaultTTL, Serial: zone.Serial,
		},
		recordName: recordName, recordType: models.RecordTypeTXT,
	}
	if len(values) > 0 {
		mutation.expected = &dns.RecordSet{Name: recordName, Type: models.RecordTypeTXT, TTL: ttl, Values: values}
	}
	return s.executeAndVerifyProviderRecordMutation(ctx, mutation, opts)
}

func (s *Server) reconcileACMEDNS01ProviderAbsence(ctx context.Context, zone models.Zone, recordName string, value string, idempotencyKey string) (int64, bool, error) {
	observed, err := s.dnsProvider.ReadZone(ctx, dns.CanonicalZoneName(zone.Name))
	if err != nil {
		return 0, false, err
	}
	if err := validateACMEDNS01ProviderZoneReadback(zone, observed); err != nil {
		return 0, false, err
	}
	matches, err := acmeDNS01ProviderTXTReadbackRecordSets(observed, recordName)
	if err != nil {
		return 0, false, err
	}
	for _, canonical := range matches {
		if len(canonical.Values) == 0 {
			continue
		}
		values := make([]string, 0, len(canonical.Values))
		found := false
		for _, candidateValue := range canonical.Values {
			if candidateValue == value {
				found = true
				continue
			}
			values = append(values, candidateValue)
		}
		if !found {
			return observed.Serial, false, nil
		}
		// Manager may have already finalized this value while the provider
		// retained it.  Preserve every other provider value, including values
		// not represented in Manager, and remove only the requested challenge.
		result, err := s.syncACMEDNS01ProviderRRSet(ctx, zone, recordName, values, canonical.TTL, idempotencyKey)
		return acmeDNS01ObservedSOASerial(result), true, err
	}
	return observed.Serial, false, nil
}

func (s *Server) observeACMEDNS01CleanupAbsence(ctx context.Context, zone models.Zone, recordName string, value string) (int64, bool, error) {
	observed, err := s.dnsProvider.ReadZone(ctx, dns.CanonicalZoneName(zone.Name))
	if err != nil {
		return 0, false, err
	}
	if err := validateACMEDNS01ProviderZoneReadback(zone, observed); err != nil {
		return 0, false, err
	}
	matches, err := acmeDNS01ProviderTXTReadbackRecordSets(observed, recordName)
	if err != nil {
		return 0, false, err
	}
	for _, canonical := range matches {
		for _, candidateValue := range canonical.Values {
			if candidateValue == value {
				return observed.Serial, false, nil
			}
		}
	}
	if !s.acmeDNS01AuthoritativeProbeConfigured() {
		return observed.Serial, false, nil
	}
	if err := s.validateACMEDNS01AuthoritativeProbeConfig(); err != nil {
		return observed.Serial, false, err
	}
	probe := s.acmeDNS01Probe
	if probe == nil {
		probe = dnsprobe.Run
	}
	probeResult := probe(ctx, dnsprobe.Probe{
		Server:          s.acmeDNS01AuthoritativeServer,
		Port:            s.acmeDNS01AuthoritativePort,
		Protocol:        s.acmeDNS01AuthoritativeProtocol,
		QueryName:       absoluteRecordName(recordName, zone.Name),
		QueryType:       string(models.RecordTypeTXT),
		ExpectedAnswers: []string{},
		TimeoutMS:       int(s.acmeDNS01AuthoritativeTimeout.Milliseconds()),
	})
	for _, answer := range probeResult.Answers {
		if answer == value {
			return observed.Serial, false, nil
		}
	}
	switch probeResult.RCode {
	case "NXDOMAIN":
		return observed.Serial, true, nil
	case "NOERROR":
		return observed.Serial, probeResult.Status == "passed", nil
	default:
		return observed.Serial, false, nil
	}
}

func validateACMEDNS01ProviderZoneReadback(zone models.Zone, observed dns.Zone) error {
	if observed.Name != dns.CanonicalZoneName(zone.Name) || observed.Kind != zone.Type {
		return dns.MutationOutcomeUnknownError{Cause: errors.New("ACME DNS-01 provider TXT read-back returned different zone metadata")}
	}
	if observed.Serial <= 0 || observed.Serial > acmeDNS01MaxSOASerial {
		return dns.MutationOutcomeUnknownError{Cause: errors.New("ACME DNS-01 provider TXT read-back lacks zone serial evidence")}
	}
	return nil
}

func acmeDNS01StaleRecordMutationKey(idempotencyKey string, recordID string) string {
	scoped := idempotencyKey + "-record-" + recordID
	if utf8.RuneCountInString(scoped) <= maxZoneProviderMutationIdempotencyKeyLength {
		return scoped
	}
	digest := sha256.Sum256([]byte(scoped))
	return "acme-record-sha256:" + hex.EncodeToString(digest[:])
}

func (s *Server) waitForACMEDNS01Propagation(ctx context.Context, zone models.Zone, recordName string, expected string, timeout time.Duration) acmeDNS01CheckResponse {
	if timeout <= 0 {
		timeout = time.Duration(acmeDNS01DefaultWait) * time.Second
	}
	if s.acmeDNS01RequireAuthoritative && !s.acmeDNS01AuthoritativeProbeConfigured() {
		return acmeDNS01CheckResponse{
			Zone:        zone.Name,
			RecordName:  recordName,
			Provider:    s.dnsProvider.Name(),
			Propagated:  false,
			Attempts:    0,
			FailureCode: "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			Evidence:    s.acmeDNS01CheckEvidence(false, false),
			Diagnostics: []string{"independent authoritative DNS observation is required but not configured"},
		}
	}
	if err := s.validateACMEDNS01AuthoritativeProbeConfig(); err != nil {
		return acmeDNS01CheckResponse{
			Zone:        zone.Name,
			RecordName:  recordName,
			Provider:    s.dnsProvider.Name(),
			Propagated:  false,
			Attempts:    0,
			FailureCode: "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			Evidence:    s.acmeDNS01InvalidAuthoritativeConfigEvidence(),
			Diagnostics: []string{err.Error()},
		}
	}
	deadline := time.Now().Add(timeout)
	attempts := 0
	diagnostics := []string{}
	providerExportObserved := false
	for {
		attempts++
		export, err := s.dnsProvider.ExportZone(ctx, dns.CanonicalZoneName(zone.Name))
		exportObserved := err == nil && exportContainsTXTValue(export.Content, zone.Name, recordName, expected)
		if exportObserved {
			providerExportObserved = true
			if !s.acmeDNS01AuthoritativeProbeConfigured() {
				return acmeDNS01CheckResponse{
					Zone:        zone.Name,
					RecordName:  recordName,
					Provider:    s.dnsProvider.Name(),
					Propagated:  false,
					Attempts:    attempts,
					Retryable:   true,
					FailureCode: "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
					Evidence:    s.acmeDNS01CheckEvidence(true, false),
					Diagnostics: append(diagnostics, "provider export verified; independent authoritative DNS query is not configured"),
				}
			}

			probe := s.acmeDNS01Probe
			if probe == nil {
				probe = dnsprobe.Run
			}
			probeResult := probe(ctx, dnsprobe.Probe{
				Server:          s.acmeDNS01AuthoritativeServer,
				Port:            s.acmeDNS01AuthoritativePort,
				Protocol:        s.acmeDNS01AuthoritativeProtocol,
				QueryName:       absoluteRecordName(recordName, zone.Name),
				QueryType:       string(models.RecordTypeTXT),
				ExpectedAnswers: []string{expected},
				TimeoutMS:       int(s.acmeDNS01AuthoritativeTimeout.Milliseconds()),
			})
			if probeResult.Status == "passed" {
				return acmeDNS01CheckResponse{
					Zone:                  zone.Name,
					RecordName:            recordName,
					Provider:              s.dnsProvider.Name(),
					Propagated:            true,
					AuthoritativeObserved: true,
					Attempts:              attempts,
					Evidence:              s.acmeDNS01CheckEvidence(true, true),
					Diagnostics:           append(diagnostics, "provider export and independent authoritative DNS query verified"),
				}
			}
			diagnostics = append(diagnostics, acmeDNS01ProbeDiagnostic(probeResult))
		}
		if err != nil {
			diagnostics = append(diagnostics, safeAuditMessage(err.Error()))
		} else if !exportObserved {
			diagnostics = append(diagnostics, "expected TXT value was not observed from authoritative provider export")
		}
		if time.Now().After(deadline) {
			return acmeDNS01CheckResponse{
				Zone:        zone.Name,
				RecordName:  recordName,
				Provider:    s.dnsProvider.Name(),
				Propagated:  false,
				Attempts:    attempts,
				Retryable:   true,
				FailureCode: "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
				Evidence:    s.acmeDNS01CheckEvidence(providerExportObserved, false),
				Diagnostics: diagnostics,
			}
		}
		wait := 2 * time.Second
		if remaining := time.Until(deadline); remaining < wait {
			wait = remaining
		}
		if wait <= 0 {
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return acmeDNS01CheckResponse{
				Zone:        zone.Name,
				RecordName:  recordName,
				Provider:    s.dnsProvider.Name(),
				Propagated:  false,
				Attempts:    attempts,
				Retryable:   true,
				FailureCode: "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
				Evidence:    s.acmeDNS01CheckEvidence(providerExportObserved, false),
				Diagnostics: append(diagnostics, "request was cancelled"),
			}
		case <-timer.C:
		}
	}
}

func (s *Server) validateACMEDNS01AuthoritativeProbeConfig() error {
	if !s.acmeDNS01AuthoritativeProbeConfigured() {
		return nil
	}
	if !validACMEDNS01AuthoritativeProbeServer(s.acmeDNS01AuthoritativeServer) {
		return errors.New("unsupported authoritative DNS-01 query server")
	}
	if s.acmeDNS01AuthoritativeProtocol != "udp" && s.acmeDNS01AuthoritativeProtocol != "tcp" {
		return errors.New("unsupported authoritative DNS-01 query protocol")
	}
	if s.acmeDNS01AuthoritativePort < 1 || s.acmeDNS01AuthoritativePort > 65535 {
		return errors.New("unsupported authoritative DNS-01 query port")
	}
	if s.acmeDNS01AuthoritativeTimeout <= 0 || s.acmeDNS01AuthoritativeTimeout > time.Minute {
		return errors.New("unsupported authoritative DNS-01 query timeout")
	}
	return nil
}

func validACMEDNS01AuthoritativeProbeServer(value string) bool {
	if value == "" || len(value) > 253 || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		addr = addr.Unmap()
		return !addr.IsUnspecified() && !addr.IsMulticast()
	}
	if strings.ContainsAny(value, ":/@?#[]") {
		return false
	}
	hostname := strings.TrimSuffix(value, ".")
	if hostname == "" {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func (s *Server) acmeDNS01CheckEvidence(providerExportObserved bool, authoritativeObserved bool) acmeDNS01CheckEvidence {
	configured := s.acmeDNS01AuthoritativeProbeConfigured()
	mode := "provider-export-only"
	source := "manager-dns-provider-export"
	if configured {
		mode = "provider-export-plus-authoritative-query"
		source = "manager-dns-provider-export-and-authoritative-query"
	}
	if s.acmeDNS01RequireAuthoritative && !configured {
		mode = "authoritative-query-required-unconfigured"
		source = "manager-runtime-configuration"
	}
	return acmeDNS01CheckEvidence{
		Source:                          source,
		Mode:                            mode,
		Freshness:                       "request-time",
		ProviderExportObserved:          providerExportObserved,
		AuthoritativeDNSQueryConfigured: configured,
		AuthoritativeDNSQueryRequired:   true,
		AuthoritativeDNSQueryObserved:   authoritativeObserved,
	}
}

func (s *Server) acmeDNS01InvalidAuthoritativeConfigEvidence() acmeDNS01CheckEvidence {
	return acmeDNS01CheckEvidence{
		Source:                          "manager-runtime-configuration",
		Mode:                            "authoritative-query-invalid-configuration",
		Freshness:                       "request-time",
		ProviderExportObserved:          false,
		AuthoritativeDNSQueryConfigured: s.acmeDNS01AuthoritativeProbeConfigured(),
		AuthoritativeDNSQueryRequired:   true,
		AuthoritativeDNSQueryObserved:   false,
	}
}

func (s *Server) acmeDNS01AuthoritativeProbeConfigured() bool {
	return strings.TrimSpace(s.acmeDNS01AuthoritativeServer) != ""
}

func acmeDNS01ProbeDiagnostic(result dnsprobe.Result) string {
	if result.RCode != "" && result.RCode != "NOERROR" {
		return "independent authoritative DNS-01 query returned " + result.RCode
	}
	return "independent authoritative DNS-01 query did not verify the expected TXT value"
}

func (r acmeDNS01CheckResponse) withChallengeFQDNAndAuditEvidenceReference(challengeFQDN string, auditEvidenceReference string) acmeDNS01CheckResponse {
	r.ChallengeFQDN = challengeFQDN
	r.AuditEvidenceReference = auditEvidenceReference
	return r
}

func (s *Server) auditACMEDNS01(r *http.Request, idempotencyKey string, action string, zone models.Zone, recordName string, challengeFQDN string, result string, errorCode string, errorMessage string) {
	actor, _ := auth.ActorFromContext(r.Context())
	event := audit.Event{
		CorrelationID:    requestID(r),
		EventType:        "acme_dns01.action",
		ActorUserID:      actorUserID(actor),
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		UserAgent:        r.UserAgent(),
		Action:           action,
		ObjectType:       "acme_dns01",
		ObjectID:         zone.ID,
		IdempotencyKey:   idempotencyKey,
		AfterValue: map[string]any{
			"integration":     "acme-dns01",
			"zone":            zone.Name,
			"zoneId":          zone.ID,
			"recordName":      recordName,
			"challenge_fqdn":  challengeFQDN,
			"operation":       acmeDNS01OperationName(action),
			"result":          result,
			"idempotencyKey":  idempotencyKey,
			"actorType":       actor.Type,
			"automationOwned": acmeDNS01AuditAutomationOwned(action, result),
			"value":           "[redacted:dns01-challenge]",
		},
		Result:       result,
		ErrorCode:    errorCode,
		ErrorMessage: safeAuditMessage(errorMessage),
	}
	if event.Result == "" {
		event.Result = "success"
	}
	_, _ = s.store.AppendAudit(r.Context(), event)
}

func acmeDNS01AuditAutomationOwned(action string, result string) bool {
	action = strings.TrimSpace(action)
	if result != "success" || strings.Contains(action, ".denied") || strings.Contains(action, ".failed") || strings.Contains(action, ".check") {
		return false
	}
	if strings.Contains(action, ".cleanup.idempotent") {
		return false
	}
	return strings.Contains(action, ".present") || strings.Contains(action, ".cleanup")
}

func (s *Server) rejectACMEDNS01AgentFence(w http.ResponseWriter, r *http.Request, idempotencyKey string, action string, zone models.Zone, recordName string, challengeFQDN string) bool {
	if !s.requireAgentZoneDeliveryFences {
		return false
	}
	s.auditACMEDNS01(r, idempotencyKey, action+".denied", zone, recordName, challengeFQDN, "denied", "ACME_DNS01_AGENT_REQUIRED", "ACME DNS-01 provider mutation requires the fenced Agent delivery path")
	writeError(w, r, http.StatusConflict, "ACME_DNS01_AGENT_REQUIRED", "ACME DNS-01 provider mutation requires the fenced Agent delivery path")
	return true
}

func acmeDNS01OperationName(action string) string {
	action = strings.TrimSpace(action)
	if strings.Contains(action, "cleanup_stale") {
		return "cleanup-stale"
	}
	switch {
	case strings.Contains(action, ".present"):
		return "present"
	case strings.Contains(action, ".cleanup"):
		return "cleanup"
	case strings.Contains(action, ".check"):
		return "check"
	default:
		return action
	}
}

func acmeDNS01IdempotencyKey(w http.ResponseWriter, r *http.Request, requestIDValue string) (string, bool) {
	values := r.Header.Values("Idempotency-Key")
	value := ""
	if len(values) > 0 {
		if len(values) != 1 || values[0] == "" {
			writeFieldError(w, r, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "DNS-01 requests require an Idempotency-Key header or request_id containing 8 to 512 characters without surrounding whitespace, commas, or control characters", "Idempotency-Key")
			return "", false
		}
		value = values[0]
		if requestIDValue != "" {
			if !validACMEDNS01IdempotencyKey(requestIDValue) || requestIDValue != value {
				writeFieldError(w, r, http.StatusBadRequest, "IDEMPOTENCY_KEY_CONFLICT", "DNS-01 Idempotency-Key header and request_id body field must match when both are provided", "request_id")
				return "", false
			}
		}
	} else {
		value = requestIDValue
	}
	if !validACMEDNS01IdempotencyKey(value) {
		writeFieldError(w, r, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "DNS-01 requests require an Idempotency-Key header or request_id containing 8 to 512 characters without surrounding whitespace, commas, or control characters", "Idempotency-Key")
		return "", false
	}
	return value, true
}

func validACMEDNS01IdempotencyKey(value string) bool {
	length := utf8.RuneCountInString(value)
	if !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || value != strings.TrimSpace(value) || strings.Contains(value, ",") || length < 8 || length > 512 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func normalizeACMEDNS01Value(value string) (string, error) {
	if !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return "", errors.New("ACME DNS-01 TXT value must be a UTF-8 base64url digest")
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", errors.New("ACME DNS-01 TXT value is required")
	}
	if trimmed != value {
		return "", errors.New("ACME DNS-01 TXT value must not include surrounding whitespace")
	}
	if len(trimmed) != acmeDNS01ValueLength {
		return "", fmt.Errorf("ACME DNS-01 TXT value must be a %d-character base64url SHA-256 digest", acmeDNS01ValueLength)
	}
	for _, character := range trimmed {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' ||
			character == '_' {
			continue
		}
		return "", errors.New("ACME DNS-01 TXT value must use unpadded base64url characters")
	}
	if err := validation.ValidateRecordValue(models.RecordTypeTXT, trimmed); err != nil {
		return "", err
	}
	return trimmed, nil
}

func acmeDNS01RecordName(name string) bool {
	if strings.TrimSpace(name) != name {
		return false
	}
	if name != "_acme-challenge" && !strings.HasPrefix(name, "_acme-challenge.") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !validACMEDNS01RecordLabel(label) {
			return false
		}
	}
	return true
}

func validACMEDNS01RecordLabel(label string) bool {
	if label == "" || label == "*" || len(label) > 63 || strings.TrimSpace(label) != label || strings.ToLower(label) != label {
		return false
	}
	if label == "_acme-challenge" {
		return true
	}
	if label[0] == '_' {
		if len(label) == 1 || !asciiAlphaNumeric(label[1]) || !asciiAlphaNumeric(label[len(label)-1]) {
			return false
		}
		for index := 2; index < len(label)-1; index++ {
			if !asciiAlphaNumeric(label[index]) && label[index] != '-' {
				return false
			}
		}
		return true
	}
	if !asciiAlphaNumeric(label[0]) || !asciiAlphaNumeric(label[len(label)-1]) {
		return false
	}
	for index := 1; index < len(label)-1; index++ {
		if !asciiAlphaNumeric(label[index]) && label[index] != '-' {
			return false
		}
	}
	return true
}

func asciiAlphaNumeric(char byte) bool {
	return (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9')
}

func acmeDNS01AutomationOwned(record models.DNSRecord) bool {
	return record.Owner == acmeDNS01Owner
}

func expectedACMEChallengeName(fqdn string, zoneName string) (string, error) {
	normalizedFQDN := strings.ToLower(strings.TrimSpace(fqdn))
	normalizedFQDN = strings.TrimSuffix(normalizedFQDN, ".")
	normalizedFQDN = strings.TrimPrefix(normalizedFQDN, "*.")
	for _, label := range strings.Split(normalizedFQDN, ".") {
		if label == "*" {
			return "", fmt.Errorf("fqdn wildcard label is supported only as the leading label")
		}
	}
	recordName, err := validation.NormalizeRecordName(normalizedFQDN, zoneName)
	if err != nil {
		return "", err
	}
	if recordName == "@" {
		return "_acme-challenge", nil
	}
	return "_acme-challenge." + recordName, nil
}

func absoluteRecordName(recordName string, zoneName string) string {
	zone := strings.TrimSuffix(zoneName, ".")
	if recordName == "@" {
		return zone + "."
	}
	return strings.TrimSuffix(recordName, ".") + "." + zone + "."
}

func relativeACMEDNS01RecordName(fqdn string, zoneName string) string {
	name := strings.TrimSuffix(fqdn, ".")
	zone := strings.TrimSuffix(zoneName, ".")
	suffix := "." + zone
	if name == zone {
		return "@"
	}
	if strings.HasSuffix(name, suffix) {
		return strings.TrimSuffix(name, suffix)
	}
	return strings.TrimSuffix(fqdn, ".")
}

func dns01ScopeAllowsZone(scopes []string, zoneName string) bool {
	normalized, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		return false
	}
	required := "dns01:zone:" + normalized.Name
	for _, scope := range scopes {
		canonical, ok := canonicalStoredDNS01ZoneScope(scope)
		if ok && canonical == required {
			return true
		}
	}
	return false
}

const dns01ZoneScopePrefix = "dns01:zone:"

func hasDNS01ZoneScopePrefix(scope string) bool {
	value := strings.TrimSpace(scope)
	return len(value) >= len(dns01ZoneScopePrefix) && strings.EqualFold(value[:len(dns01ZoneScopePrefix)], dns01ZoneScopePrefix)
}

func canonicalDNS01ZoneScope(scope string) (string, bool) {
	value := strings.TrimSpace(scope)
	if !hasDNS01ZoneScopePrefix(value) {
		return "", false
	}
	rawZone := strings.TrimSpace(value[len(dns01ZoneScopePrefix):])
	if rawZone == "" || rawZone == "*" {
		return "", false
	}
	zone, err := validation.NormalizeZoneName(rawZone)
	if err != nil {
		return "", false
	}
	return dns01ZoneScopePrefix + zone.Name, true
}

func canonicalStoredDNS01ZoneScope(scope string) (string, bool) {
	if !validACMEDNS01ExactText(scope) || !strings.HasPrefix(scope, dns01ZoneScopePrefix) {
		return "", false
	}
	rawZone := scope[len(dns01ZoneScopePrefix):]
	if rawZone == "" || rawZone == "*" {
		return "", false
	}
	zone, err := validation.NormalizeZoneName(rawZone)
	if err != nil {
		return "", false
	}
	canonical := dns01ZoneScopePrefix + zone.Name
	if scope != canonical {
		return "", false
	}
	return canonical, true
}

func dns01ZoneScopes(scopes []string) []string {
	out := []string{}
	seen := map[string]struct{}{}
	for _, scope := range scopes {
		canonical, ok := canonicalStoredDNS01ZoneScope(scope)
		if !ok {
			continue
		}
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out
}

func exportContainsTXTValue(content string, zoneName string, recordName string, expected string) bool {
	expected = normalizeExportedTXTValue(expected)
	absolute := strings.TrimSuffix(absoluteRecordName(recordName, zoneName), ".")
	origin := strings.TrimSuffix(dns.CanonicalZoneName(zoneName), ".")
	previousOwner := ""
	for _, line := range strings.Split(content, "\n") {
		ownerOmitted := len(line) > 0 && unicode.IsSpace([]rune(line)[0])
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, ";") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 && strings.EqualFold(fields[0], "$ORIGIN") {
			origin = exportedOriginName(fields)
			previousOwner = ""
			continue
		}
		if strings.HasPrefix(trimmed, "$") {
			previousOwner = ""
			continue
		}
		if len(fields) < 2 {
			continue
		}
		owner := previousOwner
		rdataFields := fields
		if ownerOmitted {
			if owner == "" {
				continue
			}
			rdataFields = append([]string{owner}, fields...)
		} else {
			owner = exportedOwnerName(fields[0], origin)
			previousOwner = owner
		}
		if owner != absolute {
			continue
		}
		value, ok := exportedTXTRDATA(rdataFields)
		if ok && value == expected {
			return true
		}
	}
	return false
}

func exportedOriginName(fields []string) string {
	if len(fields) != 2 {
		return ""
	}
	origin, err := validation.NormalizeZoneName(fields[1])
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(origin.Name, ".")
}

func exportedOwnerName(owner string, origin string) string {
	owner = strings.TrimSpace(owner)
	if owner == "@" {
		return strings.TrimSuffix(origin, ".")
	}
	if strings.HasSuffix(owner, ".") {
		return strings.TrimSuffix(owner, ".")
	}
	if origin == "" {
		return strings.TrimSuffix(owner, ".")
	}
	return strings.TrimSuffix(owner, ".") + "." + strings.TrimSuffix(origin, ".")
}

func exportedTXTRDATA(fields []string) (string, bool) {
	if len(fields) < 3 {
		return "", false
	}
	rdataIndex := 1
	sawTTL := false
	sawClass := false
	for rdataIndex < len(fields) {
		if !sawTTL {
			if _, err := strconv.ParseUint(fields[rdataIndex], 10, 32); err == nil {
				sawTTL = true
				rdataIndex++
				continue
			}
		}
		if !sawClass && fields[rdataIndex] == "IN" {
			sawClass = true
			rdataIndex++
			continue
		}
		break
	}
	if rdataIndex >= len(fields) || fields[rdataIndex] != "TXT" {
		return "", false
	}
	rdata := strings.TrimSpace(strings.Join(fields[rdataIndex+1:], " "))
	if rdata == "" {
		return "", false
	}
	return exportedTXTValue(rdata)
}

func exportedTXTValue(rdata string) (string, bool) {
	rdata = strings.TrimSpace(rdata)
	if rdata == "" {
		return "", false
	}
	if !strings.HasPrefix(rdata, `"`) {
		if len(strings.Fields(rdata)) != 1 {
			return "", false
		}
		return rdata, true
	}

	var value strings.Builder
	for rdata != "" {
		rdata = strings.TrimSpace(rdata)
		if !strings.HasPrefix(rdata, `"`) {
			return "", false
		}
		chunk, tail, ok := consumeQuotedZoneString(rdata)
		if !ok {
			return "", false
		}
		value.WriteString(chunk)
		rdata = tail
	}
	if value.Len() == 0 {
		return "", false
	}
	return value.String(), true
}

func consumeQuotedZoneString(value string) (string, string, bool) {
	escaped := false
	for index := 1; index < len(value); index++ {
		switch {
		case escaped:
			escaped = false
		case value[index] == '\\':
			escaped = true
		case value[index] == '"':
			unquoted, err := strconv.Unquote(value[:index+1])
			if err != nil {
				return "", "", false
			}
			return unquoted, value[index+1:], true
		}
	}
	return "", "", false
}

func normalizeExportedTXTValue(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, `"`) {
		if unquoted, err := strconv.Unquote(value); err == nil {
			return unquoted
		}
	}
	return value
}
