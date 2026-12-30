package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
)

func TestACMEDNS01ChallengeIntentCreateReadAndIdempotency(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()

	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	if intent.ID == "" || intent.Status != ACMEDNS01ChallengeIntentRequested {
		t.Fatalf("intent identity/status = %#v, want requested durable intent", intent)
	}
	if intent.ChallengeFQDN != input.ChallengeFQDN || intent.ValueFingerprint != input.ValueFingerprint || intent.TTL != input.TTL {
		t.Fatalf("intent fields = %#v, want normalized input", intent)
	}
	if intent.protectedValue != input.ProtectedValue || intent.protectedValueKeyID != input.ProtectedValueKeyID {
		t.Fatalf("intent protected value custody = %#v, want encrypted internal value and key binding", intent)
	}
	if intent.Owner != acmeDNS01RecordOwner || intent.RequesterIdentity != input.RequesterIdentity || intent.ExpiresAt == "" {
		t.Fatalf("intent custody fields = %#v", intent)
	}

	read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent: %v", err)
	}
	if read != intent {
		t.Fatalf("read intent = %#v, want %#v", read, intent)
	}

	replayed, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("idempotent replay: %v", err)
	}
	if replayed.ID != intent.ID || !replayed.Replayed {
		t.Fatalf("idempotent replay = %#v, want original ID %s with replay marker", replayed, intent.ID)
	}

	changed := input
	changed.ValueFingerprint = strings.Repeat("b", 64)
	if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, changed, acmeDNS01ChallengeIntentCreateTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed idempotency replay error=%v, want ErrConflict", err)
	}
	reencrypted := input
	reencrypted.ProtectedValue = validACMEDNS01ProtectedValue("other-acme-key")
	reencrypted.ProtectedValueKeyID = "other-acme-key"
	if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, reencrypted, acmeDNS01ChallengeIntentCreateTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("reencrypted idempotent replay error=%v, want ErrConflict", err)
	}
	renewedExpiry := input
	renewedExpiry.ExpiresAt = input.ExpiresAt.Add(time.Minute)
	renewedExpiryReplay, err := st.CreateACMEDNS01ChallengeIntent(ctx, renewedExpiry, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("expiry-shifted idempotent replay: %v", err)
	}
	if renewedExpiryReplay.ID != intent.ID || !renewedExpiryReplay.Replayed || renewedExpiryReplay.ExpiresAt != intent.ExpiresAt {
		t.Fatalf("expiry-shifted replay = %#v, want original expiry retained for ID %s", renewedExpiryReplay, intent.ID)
	}
	duplicateValue := input
	duplicateValue.IdempotencyKey = "acme-dns01-intent-create-duplicate-value"
	if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, duplicateValue, acmeDNS01ChallengeIntentCreateTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate live value create error=%v, want ErrConflict", err)
	}
	st.mu.Lock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObserved
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 41
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-create-replay-delivery"
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now
	st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now
	st.acmeDNS01ChallengeIntents[0].ObservedAt = now
	st.mu.Unlock()
	auditCount := len(st.audits)
	if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent()); !errors.Is(err, ErrACMEDNS01IntentReplayNotPending) {
		t.Fatalf("observed idempotency replay error=%v, want ErrACMEDNS01IntentReplayNotPending", err)
	}
	if len(st.audits) != auditCount {
		t.Fatalf("observed idempotency replay wrote audit")
	}

	rawTXTValue := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	protectedCiphertext := `"ciphertext":"ciphertext-for-acme-key"`
	if strings.Contains(fmt.Sprintf("%#v", st.acmeDNS01ChallengeIntents), rawTXTValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.audits), rawTXTValue) {
		t.Fatalf("raw ACME DNS-01 TXT value leaked into intent storage or audit")
	}
	if strings.Contains(fmt.Sprintf("%#v", st.audits), protectedCiphertext) {
		t.Fatalf("protected ACME DNS-01 value leaked into audit")
	}
}

func TestACMEDNS01ChallengeIntentCreateReplayRequiresRetainedPublicationIdentityProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-create-replay-retained-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.acmeDNS01ChallengeIntents[0].protectedValueKeyID = "wrong-acme-key"
	corrupted := st.acmeDNS01ChallengeIntents[0]
	auditCount := len(st.audits)

	replayed, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if !errors.Is(err, ErrACMEDNS01IntentReplayNotPending) {
		t.Fatalf("corrupt retained create replay intent=%#v err=%v, want ErrACMEDNS01IntentReplayNotPending", replayed, err)
	}
	if st.acmeDNS01ChallengeIntents[0] != corrupted {
		t.Fatalf("corrupt retained create replay mutated intent: %#v", st.acmeDNS01ChallengeIntents[0])
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt retained create replay wrote audit")
	}
	read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent: %v", err)
	}
	if read.Replayed {
		t.Fatalf("corrupt retained create replay marked retained row replayed: %#v", read)
	}
}

func TestACMEDNS01ChallengeIntentCreateReplayRejectsChangedProtectedValueKey(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(input ACMEDNS01ChallengeIntentCreate) ACMEDNS01ChallengeIntentCreate
	}{
		{
			name: "protected value key",
			mutate: func(input ACMEDNS01ChallengeIntentCreate) ACMEDNS01ChallengeIntentCreate {
				input.ProtectedValue = validACMEDNS01ProtectedValue("alternate-acme-key")
				input.ProtectedValueKeyID = "alternate-acme-key"
				return input
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := NewSeedStore()
			input := validACMEDNS01ChallengeIntentInput()
			input.IdempotencyKey = "acme-dns01-create-replay-mismatch-" + strings.ReplaceAll(tc.name, " ", "-")

			intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
			if err != nil {
				t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
			}
			mismatched := tc.mutate(input)
			auditCount := len(st.audits)

			replayed, err := st.CreateACMEDNS01ChallengeIntent(ctx, mismatched, acmeDNS01ChallengeIntentCreateTestEvent())
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("mismatched idempotent replay = %#v err=%v, want ErrConflict", replayed, err)
			}
			retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
			if err != nil {
				t.Fatalf("GetACMEDNS01ChallengeIntent: %v", err)
			}
			if retained.Replayed || retained.protectedValue != intent.protectedValue || retained.protectedValueKeyID != intent.protectedValueKeyID || retained.ExpiresAt != intent.ExpiresAt {
				t.Fatalf("mismatched idempotent replay mutated retained intent: retained=%#v original=%#v", retained, intent)
			}
			if len(st.audits) != auditCount {
				t.Fatal("mismatched idempotent replay wrote audit")
			}
		})
	}
}

func TestACMEDNS01ChallengeIntentCreateActiveConflictRequiresRetainedPublicationIdentityProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-active-conflict-retained-proof"

	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].protectedValueKeyID = "wrong-acme-key"
	st.mu.Unlock()

	next := input
	next.IdempotencyKey = "acme-dns01-active-conflict-retained-proof-next"
	created, err := st.CreateACMEDNS01ChallengeIntent(ctx, next, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent with unproven retained conflict: %v", err)
	}
	if created.ID == intent.ID || created.IdempotencyKey != next.IdempotencyKey || created.ValueFingerprint != intent.ValueFingerprint {
		t.Fatalf("replacement intent = %#v, want new durable intent for same DNS-01 value", created)
	}
	if len(st.acmeDNS01ChallengeIntents) != 2 {
		t.Fatalf("retained intents=%d, want corrupt retained row plus new proven row", len(st.acmeDNS01ChallengeIntents))
	}
}

func TestACMEDNS01ChallengeIntentActiveConflictRequiresRetainedRequestTimeProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-active-conflict-request-time-proof"

	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].PresentRequestedAt = "not-a-request-time"
	st.mu.Unlock()

	next := input
	next.IdempotencyKey = "acme-dns01-active-conflict-request-time-proof-next"
	created, err := st.CreateACMEDNS01ChallengeIntent(ctx, next, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent with unproven retained request-time proof: %v", err)
	}
	if created.ID == intent.ID || created.IdempotencyKey != next.IdempotencyKey || created.ValueFingerprint != intent.ValueFingerprint {
		t.Fatalf("replacement intent = %#v, want new durable intent for same DNS-01 value", created)
	}
	if len(st.acmeDNS01ChallengeIntents) != 2 {
		t.Fatalf("retained intents=%d, want corrupt retained row plus new proven row", len(st.acmeDNS01ChallengeIntents))
	}
}

func TestACMEDNS01ChallengeIntentDesiredReplayAndConflictRequireUpdatedAtProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-desired-updated-at-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: 42,
		DeliveryID:        "acme-dns01-desired-updated-at-proof-delivery",
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	st.acmeDNS01ChallengeIntents[0].UpdatedAt = st.acmeDNS01ChallengeIntents[0].PresentRequestedAt
	corrupted := st.acmeDNS01ChallengeIntents[0]
	auditCount := len(st.audits)

	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("desired replay with stale updatedAt proof error=%v, want ErrConflict", err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("desired replay with stale updatedAt mutated intent: retained=%#v corrupted=%#v err=%v", retained, corrupted, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("desired replay with stale updatedAt wrote audit")
	}

	next := input
	next.IdempotencyKey = "acme-dns01-desired-updated-at-proof-next"
	created, err := st.CreateACMEDNS01ChallengeIntent(ctx, next, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent with stale desired updatedAt proof: %v", err)
	}
	if created.ID == intent.ID || created.IdempotencyKey != next.IdempotencyKey || created.ValueFingerprint != intent.ValueFingerprint {
		t.Fatalf("replacement intent = %#v, want new durable intent for same DNS-01 value", created)
	}
	if len(st.acmeDNS01ChallengeIntents) != 2 {
		t.Fatalf("retained intents=%d, want stale retained row plus new proven row", len(st.acmeDNS01ChallengeIntents))
	}
}

func TestACMEDNS01ChallengeIntentRetainedPublicationProofRequiresExactZoneName(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-retained-proof-zone-name"

	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	proven, err := st.ACMEDNS01ChallengeIntentHasRetainedPublicationIdentityProof(ctx, intent, "prod.corp.internal")
	if err != nil || !proven {
		t.Fatalf("SeedStore retained proof with stored zone name = %v err=%v, want true", proven, err)
	}
	for _, zoneName := range []string{" prod.corp.internal", "Prod.corp.internal", "prod.corp.internal "} {
		proven, err := st.ACMEDNS01ChallengeIntentHasRetainedPublicationIdentityProof(ctx, intent, zoneName)
		if err != nil || proven {
			t.Fatalf("SeedStore retained proof with malformed zone name %q = %v err=%v, want false without error", zoneName, proven, err)
		}
		proven, err = (&PostgresStore{}).ACMEDNS01ChallengeIntentHasRetainedPublicationIdentityProof(ctx, intent, zoneName)
		if err != nil || proven {
			t.Fatalf("PostgresStore retained proof with malformed zone name %q = %v err=%v, want false without error", zoneName, proven, err)
		}
	}
}

func TestACMEDNS01ChallengeIntentCreateReplayRejectsExpiredPendingProof(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name   string
		status ACMEDNS01ChallengeIntentStatus
		mutate func(*ACMEDNS01ChallengeIntent, string)
	}{
		{name: "requested", status: ACMEDNS01ChallengeIntentRequested, mutate: func(intent *ACMEDNS01ChallengeIntent, _ string) {
			intent.Status = ACMEDNS01ChallengeIntentRequested
		}},
		{name: "desired", status: ACMEDNS01ChallengeIntentDesired, mutate: func(intent *ACMEDNS01ChallengeIntent, _ string) {
			intent.Status = ACMEDNS01ChallengeIntentDesired
			intent.DesiredGeneration = 41
			intent.DeliveryID = "acme-dns01-expired-desired-replay-delivery"
		}},
		{name: "queued", status: ACMEDNS01ChallengeIntentQueued, mutate: func(intent *ACMEDNS01ChallengeIntent, _ string) {
			intent.Status = ACMEDNS01ChallengeIntentQueued
			intent.DesiredGeneration = 42
			intent.DeliveryID = "acme-dns01-expired-queued-replay-delivery"
		}},
		{name: "delivered", status: ACMEDNS01ChallengeIntentDelivered, mutate: func(intent *ACMEDNS01ChallengeIntent, _ string) {
			intent.Status = ACMEDNS01ChallengeIntentDelivered
			intent.DesiredGeneration = 43
			intent.DeliveryID = "acme-dns01-expired-delivered-replay-delivery"
		}},
		{name: "agent acknowledged", status: ACMEDNS01ChallengeIntentAgentAcknowledged, mutate: func(intent *ACMEDNS01ChallengeIntent, formatted string) {
			intent.Status = ACMEDNS01ChallengeIntentAgentAcknowledged
			intent.DesiredGeneration = 44
			intent.DeliveryID = "acme-dns01-expired-ack-replay-delivery"
			intent.AgentAcknowledgedAt = formatted
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := NewSeedStore()
			input := validACMEDNS01ChallengeIntentInput()
			input.IdempotencyKey = "acme-dns01-expired-replay-" + strings.ReplaceAll(test.name, " ", "-")
			intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
			if err != nil {
				t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
			}
			now := time.Now().UTC()
			formatted := now.Format(time.RFC3339Nano)
			st.mu.Lock()
			for index := range st.acmeDNS01ChallengeIntents {
				if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
					test.mutate(&st.acmeDNS01ChallengeIntents[index], formatted)
					setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[index], now.Add(-time.Minute))
					st.acmeDNS01ChallengeIntents[index].UpdatedAt = formatted
				}
			}
			corrupted := st.acmeDNS01ChallengeIntents[0]
			st.mu.Unlock()
			auditCount := len(st.audits)

			if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent()); !errors.Is(err, ErrACMEDNS01IntentReplayNotPending) {
				t.Fatalf("%s expired replay error=%v, want ErrACMEDNS01IntentReplayNotPending", test.name, err)
			}
			retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
			if err != nil || retained != corrupted || retained.Status != test.status {
				t.Fatalf("%s expired replay mutated intent: intent=%#v retained=%#v err=%v", test.name, corrupted, retained, err)
			}
			if len(st.audits) != auditCount {
				t.Fatalf("%s expired replay wrote audit", test.name)
			}
		})
	}
}

func TestACMEDNS01ChallengeIntentMarkDesired(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
	desired, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if desired.Status != ACMEDNS01ChallengeIntentDesired || desired.DesiredGeneration != desiredInput.DesiredGeneration || desired.DeliveryID != desiredInput.DeliveryID {
		t.Fatalf("desired intent = %#v, want desired generation/delivery binding", desired)
	}
	if desired.ValueFingerprint != intent.ValueFingerprint || desired.ChallengeFQDN != intent.ChallengeFQDN {
		t.Fatalf("desired transition changed challenge custody fields: before=%#v after=%#v", intent, desired)
	}
	read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent after desired: %v", err)
	}
	if read.Status != ACMEDNS01ChallengeIntentDesired || read.DesiredGeneration != desiredInput.DesiredGeneration || read.DeliveryID != desiredInput.DeliveryID {
		t.Fatalf("stored desired intent = %#v", read)
	}
	replayed, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil {
		t.Fatalf("desired replay: %v", err)
	}
	if replayed.ID != intent.ID || !replayed.Replayed {
		t.Fatalf("desired replay = %#v, want original ID %s with replay marker", replayed, intent.ID)
	}
	auditCount := len(st.audits)
	setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[0], time.Now().UTC().Add(-time.Minute))
	expiredDesired := st.acmeDNS01ChallengeIntents[0]
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired desired replay error=%v, want ErrConflict", err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != expiredDesired {
		t.Fatalf("expired desired replay mutated intent: intent=%#v retained=%#v err=%v", expiredDesired, retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("expired desired replay wrote audit")
	}
	setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[0], time.Now().UTC().Add(time.Hour))
	now := time.Now().UTC().Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("desired replay with future Agent acknowledgement error=%v, want ErrConflict", err)
	}
	retained, err = st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.AgentAcknowledgedAt != now || retained.Status != ACMEDNS01ChallengeIntentDesired {
		t.Fatalf("desired replay future proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("desired replay future proof wrote audit")
	}
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = ""
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: 43, DeliveryID: desiredInput.DeliveryID,
	}, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting desired generation error=%v, want ErrConflict", err)
	}
	rawTXTValue := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	if strings.Contains(fmt.Sprintf("%#v", st.acmeDNS01ChallengeIntents), rawTXTValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.audits), rawTXTValue) {
		t.Fatalf("raw ACME DNS-01 TXT value leaked into desired transition storage or audit")
	}
}

func TestACMEDNS01ChallengeIntentRequestedProofRequiresRequestTimeForCompileAndDesired(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(intent *ACMEDNS01ChallengeIntent)
	}{
		{
			name: "malformed present request timestamp",
			mutate: func(intent *ACMEDNS01ChallengeIntent) {
				intent.PresentRequestedAt = "not-rfc3339"
			},
		},
		{
			name: "expiry deadline before present request",
			mutate: func(intent *ACMEDNS01ChallengeIntent) {
				now := time.Now().UTC()
				intent.PresentRequestedAt = now.Add(time.Hour).Format(time.RFC3339Nano)
				intent.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := NewSeedStore()
			input := validACMEDNS01ChallengeIntentInput()
			input.IdempotencyKey = "acme-dns01-request-time-compile-" + strings.ReplaceAll(tc.name, " ", "-")
			intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
			if err != nil {
				t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
			}
			corrupted := ACMEDNS01ChallengeIntent{}
			st.mu.Lock()
			for index := range st.acmeDNS01ChallengeIntents {
				if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
					tc.mutate(&st.acmeDNS01ChallengeIntents[index])
					corrupted = st.acmeDNS01ChallengeIntents[index]
					break
				}
			}
			st.mu.Unlock()
			auditCount := len(st.audits)

			values, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, input.ZoneID, time.Now().UTC())
			if err != nil {
				t.Fatalf("ListRequestedACMEDNS01ChallengeIntentProtectedValues: %v", err)
			}
			if len(values) != 0 {
				t.Fatalf("listed corrupt requested proof for desired-state compile: %#v", values)
			}
			desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-request-time-compile-delivery"}
			if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
				t.Fatalf("MarkACMEDNS01ChallengeIntentDesired with corrupt request-time proof error=%v, want ErrConflict", err)
			}
			retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
			if err != nil || retained != corrupted {
				t.Fatalf("corrupt request-time desired transition mutated intent: intent=%#v retained=%#v err=%v", corrupted, retained, err)
			}
			if len(st.audits) != auditCount {
				t.Fatal("corrupt request-time desired transition wrote audit")
			}
		})
	}
}

func TestACMEDNS01ChallengeIntentRequestedProofRequiresLifecycleOrderForCompileAndDesired(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-requested-lifecycle-order"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil {
		t.Fatalf("parse presentRequestedAt: %v", err)
	}
	corrupted := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].CreatedAt = presentRequestedAt.Add(time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = presentRequestedAt.Add(2 * time.Minute).Format(time.RFC3339Nano)
			corrupted = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	values, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, input.ZoneID, time.Now().UTC())
	if err != nil {
		t.Fatalf("ListRequestedACMEDNS01ChallengeIntentProtectedValues: %v", err)
	}
	if len(values) != 0 {
		t.Fatalf("listed corrupt lifecycle proof for desired-state compile: %#v", values)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-requested-lifecycle-order-delivery"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired with corrupt lifecycle proof error=%v, want ErrConflict", err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("corrupt lifecycle desired transition mutated intent: intent=%#v retained=%#v err=%v", corrupted, retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt lifecycle desired transition wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentDirectTransitionsRequireRetainedPublicationIdentityProof(t *testing.T) {
	ctx := context.Background()

	t.Run("desired transition malformed protected value key", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.IdempotencyKey = "acme-dns01-direct-desired-retained-proof"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].protectedValueKeyID = "wrong-acme-key"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, ACMEDNS01ChallengeIntentDesiredInput{
			DesiredGeneration: 42,
			DeliveryID:        "acme-dns01-direct-desired-retained-proof-delivery",
		}, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
			t.Fatalf("direct desired transition with corrupt retained proof error=%v, want ErrConflict", err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != corrupted {
			t.Fatalf("direct desired transition mutated corrupt intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("direct desired transition wrote audit for corrupt retained proof")
		}
	})

	t.Run("desired replay malformed protected value key", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.IdempotencyKey = "acme-dns01-direct-desired-replay-retained-proof"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{
			DesiredGeneration: 42,
			DeliveryID:        "acme-dns01-direct-desired-replay-retained-proof-delivery",
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].protectedValueKeyID = "wrong-acme-key"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
			t.Fatalf("direct desired replay with corrupt retained proof error=%v, want ErrConflict", err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != corrupted {
			t.Fatalf("direct desired replay mutated corrupt intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("direct desired replay wrote audit for corrupt retained proof")
		}
	})

	t.Run("queued transition malformed owner", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.IdempotencyKey = "acme-dns01-direct-queued-retained-proof"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{
			DesiredGeneration: 42,
			DeliveryID:        "acme-dns01-direct-queued-retained-proof-delivery",
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Owner = "cert-manager"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); !errors.Is(err, ErrConflict) {
			t.Fatalf("direct queued transition with corrupt retained proof error=%v, want ErrConflict", err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != corrupted {
			t.Fatalf("direct queued transition mutated corrupt intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("direct queued transition wrote audit for corrupt retained proof")
		}
	})

	t.Run("queued replay malformed owner", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.IdempotencyKey = "acme-dns01-direct-queued-replay-retained-proof"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{
			DesiredGeneration: 42,
			DeliveryID:        "acme-dns01-direct-queued-replay-retained-proof-delivery",
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Owner = "cert-manager"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); !errors.Is(err, ErrConflict) {
			t.Fatalf("direct queued replay with corrupt retained proof error=%v, want ErrConflict", err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != corrupted {
			t.Fatalf("direct queued replay mutated corrupt intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("direct queued replay wrote audit for corrupt retained proof")
		}
	})
}

func TestACMEDNS01ChallengeIntentDeliveryClaimTransitionsRequireRetainedPublicationIdentityProof(t *testing.T) {
	ctx := context.Background()

	t.Run("queued delivery claim malformed retained id", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.IdempotencyKey = "acme-dns01-delivery-claim-queued-retained-proof"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{
			DesiredGeneration: 42,
			DeliveryID:        "acme-dns01-delivery-claim-queued-retained-proof-delivery",
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].ID = "adci-delivery-claim-queued,bad"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)
		claimNow := time.Now().UTC().Add(time.Second)

		count, err := st.markACMEDNS01ChallengeIntentsQueuedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, claimNow, acmeDNS01ChallengeIntentNodeApplyTestEvent())
		if err != nil || count != 0 {
			t.Fatalf("queued delivery claim with corrupt retained proof count=%d err=%v, want no-op", count, err)
		}
		if st.acmeDNS01ChallengeIntents[0] != corrupted {
			t.Fatalf("queued delivery claim mutated corrupt intent: %#v", st.acmeDNS01ChallengeIntents[0])
		}
		if len(st.audits) != auditCount {
			t.Fatal("queued delivery claim wrote audit for corrupt retained proof")
		}
	})

	t.Run("agent acknowledged delivery claim malformed owner", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.IdempotencyKey = "acme-dns01-delivery-claim-ack-retained-proof"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{
			DesiredGeneration: 42,
			DeliveryID:        "acme-dns01-delivery-claim-ack-retained-proof-delivery",
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Owner = "cert-manager"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)
		claimNow := time.Now().UTC().Add(time.Second)

		count, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, claimNow, acmeDNS01ChallengeIntentNodeApplyTestEvent())
		if err != nil || count != 0 {
			t.Fatalf("agent acknowledged delivery claim with corrupt retained proof count=%d err=%v, want no-op", count, err)
		}
		if st.acmeDNS01ChallengeIntents[0] != corrupted {
			t.Fatalf("agent acknowledged delivery claim mutated corrupt intent: %#v", st.acmeDNS01ChallengeIntents[0])
		}
		if len(st.audits) != auditCount {
			t.Fatal("agent acknowledged delivery claim wrote audit for corrupt retained proof")
		}
	})

	t.Run("observation pending delivery claim malformed requester", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.IdempotencyKey = "acme-dns01-delivery-claim-pending-retained-proof"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{
			DesiredGeneration: 42,
			DeliveryID:        "acme-dns01-delivery-claim-pending-retained-proof-delivery",
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
		}
		ackNow := time.Now().UTC().Add(time.Second)
		if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, ackNow, acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
			t.Fatalf("mark Agent acknowledged: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].RequesterIdentity = "securecomm,acme"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)
		claimNow := ackNow.Add(time.Second)

		count, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, claimNow, acmeDNS01ChallengeIntentNodeApplyTestEvent())
		if err != nil || count != 0 {
			t.Fatalf("observation pending delivery claim with corrupt retained proof count=%d err=%v, want no-op", count, err)
		}
		if st.acmeDNS01ChallengeIntents[0] != corrupted {
			t.Fatalf("observation pending delivery claim mutated corrupt intent: %#v", st.acmeDNS01ChallengeIntents[0])
		}
		if len(st.audits) != auditCount {
			t.Fatal("observation pending delivery claim wrote audit for corrupt retained proof")
		}
	})

	t.Run("cleanup delivered delivery claim malformed protected value key", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.IdempotencyKey = "acme-dns01-delivery-claim-cleanup-delivered-retained-proof"
		if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent()); err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		proofNow := time.Now().UTC().Add(time.Second)
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupDesired
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-delivery-claim-cleanup-delivered-retained-proof-delivery"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = proofNow.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = proofNow.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservedAt = proofNow.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = proofNow.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CleanupGeneration = 44
		st.acmeDNS01ChallengeIntents[0].UpdatedAt = proofNow.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].protectedValueKeyID = "wrong-acme-key"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)
		claimNow := proofNow.Add(time.Second)

		count, err := st.markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryLocked("acme-dns01-delivery-claim-cleanup-delivered-retained-proof-delivery", 44, claimNow, acmeDNS01ChallengeIntentNodeApplyTestEvent())
		if err != nil || count != 0 {
			t.Fatalf("cleanup delivered delivery claim with corrupt retained proof count=%d err=%v, want no-op", count, err)
		}
		if st.acmeDNS01ChallengeIntents[0] != corrupted {
			t.Fatalf("cleanup delivered delivery claim mutated corrupt intent: %#v", st.acmeDNS01ChallengeIntents[0])
		}
		if len(st.audits) != auditCount {
			t.Fatal("cleanup delivered delivery claim wrote audit for corrupt retained proof")
		}
	})
}

func TestACMEDNS01ChallengeIntentMarkQueued(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
	desired, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	queued, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	if queued.Status != ACMEDNS01ChallengeIntentQueued || queued.DesiredGeneration != desiredInput.DesiredGeneration || queued.DeliveryID != desiredInput.DeliveryID {
		t.Fatalf("queued intent = %#v, want queued generation/delivery binding", queued)
	}
	if queued.ValueFingerprint != desired.ValueFingerprint || queued.ChallengeFQDN != desired.ChallengeFQDN {
		t.Fatalf("queued transition changed challenge custody fields: before=%#v after=%#v", desired, queued)
	}
	read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent after queued: %v", err)
	}
	if read.Status != ACMEDNS01ChallengeIntentQueued || read.DesiredGeneration != desiredInput.DesiredGeneration || read.DeliveryID != desiredInput.DeliveryID {
		t.Fatalf("stored queued intent = %#v", read)
	}
	replayed, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent())
	if err != nil {
		t.Fatalf("queued replay: %v", err)
	}
	if replayed.ID != intent.ID || !replayed.Replayed {
		t.Fatalf("queued replay = %#v, want original ID %s with replay marker", replayed, intent.ID)
	}
	auditCount := len(st.audits)
	setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[0], time.Now().UTC().Add(-time.Minute))
	expiredQueued := st.acmeDNS01ChallengeIntents[0]
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired queued replay error=%v, want ErrConflict", err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != expiredQueued {
		t.Fatalf("expired queued replay mutated intent: retained=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("expired queued replay wrote audit")
	}
	setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[0], time.Now().UTC().Add(time.Hour))
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = time.Now().UTC().Format(time.RFC3339Nano)
	corruptQueued := st.acmeDNS01ChallengeIntents[0]
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("corrupt queued replay error=%v, want ErrConflict", err)
	}
	retained, err = st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptQueued {
		t.Fatalf("corrupt queued replay mutated intent: retained=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt queued replay wrote audit")
	}
	rawTXTValue := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	if strings.Contains(fmt.Sprintf("%#v", st.acmeDNS01ChallengeIntents), rawTXTValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.audits), rawTXTValue) {
		t.Fatalf("raw ACME DNS-01 TXT value leaked into queued transition storage or audit")
	}
}

func TestACMEDNS01ChallengeIntentTransitionsRejectBackwardUpdatedAt(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		prepare   func(*SeedStore, string)
		advance   func(*SeedStore, ACMEDNS01ChallengeIntent) (int, error)
		wantError error
	}{
		{
			name: "desired",
			prepare: func(st *SeedStore, id string) {
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				_, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, ACMEDNS01ChallengeIntentDesiredInput{
					DesiredGeneration: 42,
					DeliveryID:        "acme-dns01-backward-desired-delivery",
				}, acmeDNS01ChallengeIntentDesiredTestEvent())
				if err != nil {
					return 0, err
				}
				return 1, nil
			},
			wantError: ErrConflict,
		},
		{
			name: "queued",
			prepare: func(st *SeedStore, id string) {
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentDesired
						st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
						st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-backward-queued-delivery"
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				_, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent())
				if err != nil {
					return 0, err
				}
				return 1, nil
			},
			wantError: ErrConflict,
		},
		{
			name: "agent acknowledged",
			prepare: func(st *SeedStore, id string) {
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentQueued
						st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
						st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-backward-agent-ack-delivery"
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				st.mu.Lock()
				defer st.mu.Unlock()
				return st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(intent.DeliveryID, intent.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent())
			},
		},
		{
			name: "observation pending",
			prepare: func(st *SeedStore, id string) {
				now := time.Now().UTC()
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentAgentAcknowledged
						st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
						st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-backward-observation-pending-delivery"
						st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				st.mu.Lock()
				defer st.mu.Unlock()
				return st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(intent.DeliveryID, intent.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent())
			},
		},
		{
			name: "observed",
			prepare: func(st *SeedStore, id string) {
				now := time.Now().UTC()
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObservationPending
						st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
						st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-backward-observed-delivery"
						st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				advanced, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, intent.ZoneID, intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
				return len(advanced), err
			},
		},
		{
			name: "expired",
			prepare: func(st *SeedStore, id string) {
				now := time.Now().UTC()
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[index], now.Add(-time.Minute))
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				advanced, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, intent.ZoneID, intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
				return len(advanced), err
			},
		},
		{
			name: "cleanup requested",
			prepare: func(st *SeedStore, id string) {
				now := time.Now().UTC()
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObserved
						st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
						st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-backward-cleanup-requested-delivery"
						st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].ObservedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				advanced, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, intent.ZoneID, intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
				return len(advanced), err
			},
		},
		{
			name: "cleanup delivered",
			prepare: func(st *SeedStore, id string) {
				now := time.Now().UTC()
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDesired
						st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
						st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 43
						st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-backward-cleanup-delivered-delivery"
						st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].ObservedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				st.mu.Lock()
				defer st.mu.Unlock()
				return st.markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryLocked(intent.DeliveryID, intent.CleanupGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent())
			},
		},
		{
			name: "cleaned",
			prepare: func(st *SeedStore, id string) {
				now := time.Now().UTC()
				for index := range st.acmeDNS01ChallengeIntents {
					if st.acmeDNS01ChallengeIntents[index].ID == id {
						st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDelivered
						st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
						st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 43
						st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-backward-cleaned-delivery"
						st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].ObservedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].CleanupDeliveredAt = now.Format(time.RFC3339Nano)
						st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Add(time.Hour).Format(time.RFC3339Nano)
						break
					}
				}
			},
			advance: func(st *SeedStore, intent ACMEDNS01ChallengeIntent) (int, error) {
				advanced, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, intent.ZoneID, intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
				return len(advanced), err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := NewSeedStore()
			input := validACMEDNS01ChallengeIntentInput()
			input.IdempotencyKey = "acme-dns01-backward-updated-at-" + strings.ReplaceAll(tc.name, " ", "-")
			intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
			if err != nil {
				t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
			}
			st.mu.Lock()
			tc.prepare(st, intent.ID)
			corrupted := ACMEDNS01ChallengeIntent{}
			for _, retained := range st.acmeDNS01ChallengeIntents {
				if retained.ID == intent.ID {
					corrupted = retained
					break
				}
			}
			st.mu.Unlock()
			auditCount := len(st.audits)

			advanced, err := tc.advance(st, corrupted)
			if tc.wantError != nil {
				if !errors.Is(err, tc.wantError) {
					t.Fatalf("backward %s transition error=%v, want %v", tc.name, err, tc.wantError)
				}
			} else if err != nil {
				t.Fatalf("backward %s transition error=%v, want no-op without error", tc.name, err)
			}
			if advanced != 0 {
				t.Fatalf("backward %s transition advanced %d intents, want none", tc.name, advanced)
			}
			retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
			if err != nil || retained != corrupted {
				t.Fatalf("backward %s transition mutated intent: retained=%#v corrupted=%#v err=%v", tc.name, retained, corrupted, err)
			}
			if len(st.audits) != auditCount {
				t.Fatalf("backward %s transition wrote audit", tc.name)
			}
		})
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedRecordsOnlyPendingMatchingProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	const rawTXTValue = "QbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawTXTValue)
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	st.mu.Lock()
	if count, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
		st.mu.Unlock()
		t.Fatalf("markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked count=%d err=%v", count, err)
	}
	if count, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
		st.mu.Unlock()
		t.Fatalf("markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked count=%d err=%v", count, err)
	}
	st.mu.Unlock()

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}
	if len(observed) != 1 || observed[0].ID != intent.ID || observed[0].Status != ACMEDNS01ChallengeIntentObserved ||
		observed[0].AgentAcknowledgedAt == "" || observed[0].ObservationPendingAt == "" || observed[0].ObservedAt == "" {
		t.Fatalf("observed intents = %#v, want matching observation-pending intent marked observed", observed)
	}
	if observed[0].ChallengeFQDN != input.ChallengeFQDN || observed[0].ValueFingerprint != input.ValueFingerprint {
		t.Fatalf("observed transition changed challenge identity: %#v", observed[0])
	}
	replayed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(replayed) != 1 || replayed[0].ID != intent.ID || !replayed[0].Replayed ||
		replayed[0].Status != ACMEDNS01ChallengeIntentObserved || replayed[0].ObservedAt == "" {
		t.Fatalf("observed replay = %#v err=%v, want retained already-observed proof", replayed, err)
	}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 0
			break
		}
	}
	st.mu.Unlock()
	corruptReplayed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(corruptReplayed) != 0 {
		t.Fatalf("corrupt observed replay = %#v err=%v, want ignored retained proof without Agent publication evidence", corruptReplayed, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.acmeDNS01ChallengeIntents), rawTXTValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.audits), rawTXTValue) {
		t.Fatalf("raw ACME DNS-01 TXT value leaked into observed transition storage or audit")
	}
	if !strings.Contains(fmt.Sprintf("%#v", st.audits), "acme_dns01.intent.observed") {
		t.Fatalf("observed transition audit missing: %#v", st.audits)
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedRejectsPaddedFingerprint(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	const rawTXTValue = "VbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawTXTValue)
	input.IdempotencyKey = "acme-dns01-observed-exact-fingerprint"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-observed-exact-fingerprint-delivery"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	st.mu.Lock()
	if count, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
		st.mu.Unlock()
		t.Fatalf("markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked count=%d err=%v", count, err)
	}
	if count, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
		st.mu.Unlock()
		t.Fatalf("markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked count=%d err=%v", count, err)
	}
	pending := st.acmeDNS01ChallengeIntents[0]
	auditCount := len(st.audits)
	st.mu.Unlock()

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, " "+input.ValueFingerprint+" ", acmeDNS01ChallengeIntentObservedTestEvent())
	if !errors.Is(err, ErrConflict) || len(observed) != 0 {
		t.Fatalf("padded observed fingerprint result=%#v err=%v, want ErrConflict without transition", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != pending {
		t.Fatalf("padded observed fingerprint mutated intent: retained=%#v pending=%#v err=%v", retained, pending, err)
	}
	if len(st.audits) != auditCount {
		t.Fatalf("padded observed fingerprint wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentIDScopeRejectsPaddedID(t *testing.T) {
	ctx := context.Background()

	t.Run("mark desired", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		original, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil {
			t.Fatalf("GetACMEDNS01ChallengeIntent original: %v", err)
		}
		auditCount := len(st.audits)

		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-exact-id-desired"}
		desired, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, " "+intent.ID+" ", desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent())
		if !errors.Is(err, ErrNotFound) || desired != (ACMEDNS01ChallengeIntent{}) {
			t.Fatalf("padded desired id result=%#v err=%v, want ErrNotFound without transition", desired, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != original {
			t.Fatalf("padded desired id mutated intent: retained=%#v original=%#v err=%v", retained, original, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("padded desired id wrote audit")
		}
	})

	t.Run("mark queued", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-exact-id-queued"}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		desired, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil {
			t.Fatalf("GetACMEDNS01ChallengeIntent desired: %v", err)
		}
		auditCount := len(st.audits)

		queued, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, " "+intent.ID+" ", acmeDNS01ChallengeIntentQueuedTestEvent())
		if !errors.Is(err, ErrNotFound) || queued != (ACMEDNS01ChallengeIntent{}) {
			t.Fatalf("padded queued id result=%#v err=%v, want ErrNotFound without transition", queued, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != desired {
			t.Fatalf("padded queued id mutated intent: retained=%#v desired=%#v err=%v", retained, desired, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("padded queued id wrote audit")
		}
	})
}

func TestACMEDNS01ChallengeIntentZoneScopeRejectsPaddedZoneID(t *testing.T) {
	ctx := context.Background()
	const rawValue = "WbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"

	t.Run("requested publication list", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
		input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
		input.IdempotencyKey = "acme-dns01-zone-scope-list"
		if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent()); err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		auditCount := len(st.audits)

		listed, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, " z2 ", time.Now().UTC())
		if !errors.Is(err, ErrConflict) || len(listed) != 0 {
			t.Fatalf("padded zone requested publication list=%#v err=%v, want ErrConflict without values", listed, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("padded zone requested publication list wrote audit")
		}
	})

	t.Run("compile desired", func(t *testing.T) {
		st := NewSeedStore()
		baseline, err := st.GetZoneDesiredState(ctx, "z2")
		if err != nil {
			t.Fatalf("GetZoneDesiredState baseline: %v", err)
		}
		managed, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
			SchemaVersion:           models.ZoneChangeSetSchemaVersion,
			CanonicalizerVersion:    dns.CanonicalizerVersion,
			ExpectedZoneGeneration:  baseline.ZoneGeneration,
			ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
			Operations: []models.ZoneChangeSetOperation{{
				Action: models.ZoneChangeSetReplace,
				Name:   "_acme-challenge.app",
				Type:   models.RecordTypeTXT,
				TTL:    300,
				Values: []string{"manual-proof-sibling"},
			}},
			IdempotencyKey: "acme-dns01-zone-scope-baseline",
			RequestHash:    strings.Repeat("7", 64),
		}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
		if err != nil {
			t.Fatalf("manage zone baseline: %v", err)
		}
		input := validACMEDNS01ChallengeIntentInput()
		input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
		input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
		input.TTL = 60
		input.IdempotencyKey = "acme-dns01-zone-scope-compile"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		auditCount := len(st.audits)

		next, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, " z2 ", ACMEDNS01ChallengeIntentDesiredStateCompile{
			DesiredGeneration: 7,
			DeliveryID:        "acme-dns01-delivery-zone-scope",
			Values: []ACMEDNS01ChallengeIntentDesiredValue{{
				ID:               intent.ID,
				ChallengeFQDN:    intent.ChallengeFQDN,
				ValueFingerprint: intent.ValueFingerprint,
				Value:            rawValue,
				TTL:              60,
			}},
		}, acmeDNS01ChallengeIntentDesiredTestEvent())
		if !errors.Is(err, ErrNotFound) || len(intents) != 0 || next.ZoneGeneration != 0 {
			t.Fatalf("padded zone compile error=%v intents=%#v next=%#v, want ErrNotFound without desired state", err, intents, next)
		}
		read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || read.Status != ACMEDNS01ChallengeIntentRequested || read.DesiredGeneration != 0 || read.DeliveryID != "" {
			t.Fatalf("padded zone compile mutated intent: intent=%#v err=%v", read, err)
		}
		current, err := st.GetZoneDesiredState(ctx, "z2")
		if err != nil || current.ZoneGeneration != managed.ZoneGeneration || current.DesiredZoneHash != managed.DesiredZoneHash {
			t.Fatalf("padded zone compile mutated desired state: current=%#v managed=%#v err=%v", current, managed, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("padded zone compile wrote audit")
		}
	})

	t.Run("observed transition", func(t *testing.T) {
		st := NewSeedStore()
		input := validACMEDNS01ChallengeIntentInput()
		input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
		input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
		input.IdempotencyKey = "acme-dns01-zone-scope-observed"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-zone-scope-observed-delivery"}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
		}
		st.mu.Lock()
		if count, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
			st.mu.Unlock()
			t.Fatalf("markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked count=%d err=%v", count, err)
		}
		if count, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
			st.mu.Unlock()
			t.Fatalf("markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked count=%d err=%v", count, err)
		}
		pending := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)
		st.mu.Unlock()

		observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, " z2 ", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
		if !errors.Is(err, ErrNotFound) || len(observed) != 0 {
			t.Fatalf("padded zone observed transition=%#v err=%v, want ErrNotFound without transition", observed, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != pending {
			t.Fatalf("padded zone observed transition mutated intent: retained=%#v pending=%#v err=%v", retained, pending, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("padded zone observed transition wrote audit")
		}
	})
}

func TestACMEDNS01ChallengeIntentMarkObservedRequiresCanonicalAgentProofTimestamps(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.ChallengeFQDN = "_acme-challenge.timestamp.prod.corp.internal."
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("RbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-timestamp-delivery"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID != intent.ID {
			continue
		}
		st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObservationPending
		st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = "not-a-time"
		st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now
		break
	}
	st.mu.Unlock()

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 0 {
		t.Fatalf("observed transition with malformed Agent proof timestamp = %#v err=%v, want ignored", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentObservationPending || retained.ObservedAt != "" {
		t.Fatalf("retained malformed proof intent = %#v err=%v, want observation_pending without observation proof", retained, err)
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedIgnoresExpiredPendingIntent(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	const rawTXTValue = "SbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawTXTValue)
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge pending intent: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark observation pending: %v", err)
	}
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[index], time.Now().UTC().Add(-time.Minute))
		}
	}
	st.mu.Unlock()

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 0 {
		t.Fatalf("expired observed result = %#v err=%v, want no-op", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentObservationPending || retained.ObservedAt != "" {
		t.Fatalf("expired intent after observed no-op = %#v err=%v", retained, err)
	}
	expired, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsExpired: %v", err)
	}
	if len(expired) != 1 || expired[0].ID != intent.ID || expired[0].Status != ACMEDNS01ChallengeIntentExpired ||
		expired[0].FailureCode != "ACME_DNS01_INTENT_EXPIRED" || expired[0].FailureReason == "" ||
		expired[0].AgentAcknowledgedAt == "" || expired[0].ObservationPendingAt == "" || expired[0].ObservedAt != "" {
		t.Fatalf("expired intents = %#v, want explicit expired state with pending evidence retained", expired)
	}
	replayed, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(replayed) != 1 || replayed[0].ID != intent.ID || !replayed[0].Replayed {
		t.Fatalf("expired replay = %#v err=%v, want existing expired intent replayed", replayed, err)
	}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = st.acmeDNS01ChallengeIntents[index].PresentRequestedAt
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = ""
			break
		}
	}
	st.mu.Unlock()
	staleProgressReplay, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(staleProgressReplay) != 0 {
		t.Fatalf("same-instant terminal progress replay = %#v err=%v, want ignored expired state without causal Agent progress proof", staleProgressReplay, err)
	}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			now := time.Now().UTC().Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservedAt = now
			st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = now
			break
		}
	}
	st.mu.Unlock()
	corruptReplay, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(corruptReplay) != 0 {
		t.Fatalf("corrupt expired replay = %#v err=%v, want ignored expired state with contradictory proof markers", corruptReplay, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.acmeDNS01ChallengeIntents), rawTXTValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.audits), rawTXTValue) {
		t.Fatalf("raw ACME DNS-01 TXT value leaked into expired transition storage or audit")
	}
	if !strings.Contains(fmt.Sprintf("%#v", st.audits), "acme_dns01.intent.expired") {
		t.Fatalf("expired transition audit missing: %#v", st.audits)
	}

	observedInput := validACMEDNS01ChallengeIntentInput()
	observedInput.IdempotencyKey = "acme-dns01-observed-expired-suppression"
	observedInput.ValueFingerprint = strings.Repeat("b", 64)
	observedIntent, err := st.CreateACMEDNS01ChallengeIntent(ctx, observedInput, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent observed: %v", err)
	}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == observedIntent.ID {
			now := time.Now().UTC().Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObserved
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 44
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-expired-suppression-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now
			st.acmeDNS01ChallengeIntents[index].ObservedAt = now
			setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[index], time.Now().UTC().Add(-time.Minute))
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now
		}
	}
	st.mu.Unlock()
	suppressed, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", observedInput.ChallengeFQDN, observedInput.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(suppressed) != 0 {
		t.Fatalf("observed intent expired result = %#v err=%v, want no-op", suppressed, err)
	}
	observedRetained, err := st.GetACMEDNS01ChallengeIntent(ctx, observedIntent.ID)
	if err != nil || observedRetained.Status != ACMEDNS01ChallengeIntentObserved || observedRetained.ObservedAt == "" {
		t.Fatalf("observed intent after expire attempt = %#v err=%v", observedRetained, err)
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedRequiresCleanProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-observed-clean-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	formatted := now.Format(time.RFC3339Nano)
	corruptedPending := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObservationPending
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-clean-proof-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = formatted
			st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = formatted
			st.acmeDNS01ChallengeIntents[index].FailureCode = "publication_failed"
			st.acmeDNS01ChallengeIntents[index].ExpiresAt = now.Add(time.Hour).Format(time.RFC3339Nano)
			corruptedPending = st.acmeDNS01ChallengeIntents[index]
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 0 {
		t.Fatalf("observed corrupt pending proof = %#v err=%v, want no-op", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedPending {
		t.Fatalf("corrupt pending proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt pending proof wrote observed audit")
	}

	replayInput := validACMEDNS01ChallengeIntentInput()
	replayInput.IdempotencyKey = "acme-dns01-observed-clean-proof-replay"
	replayInput.ValueFingerprint = strings.Repeat("c", 64)
	replayIntent, err := st.CreateACMEDNS01ChallengeIntent(ctx, replayInput, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent replay: %v", err)
	}
	corruptedObserved := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == replayIntent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObserved
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 43
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-clean-proof-replay-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservedAt = formatted
			st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = formatted
			st.acmeDNS01ChallengeIntents[index].FailureReason = "cleanup already started"
			corruptedObserved = st.acmeDNS01ChallengeIntents[index]
		}
	}
	st.mu.Unlock()
	auditCount = len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", replayInput.ChallengeFQDN, replayInput.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("observed corrupt replay proof = %#v err=%v, want no-op", replayed, err)
	}
	retainedReplay, err := st.GetACMEDNS01ChallengeIntent(ctx, replayIntent.ID)
	if err != nil || retainedReplay != corruptedObserved {
		t.Fatalf("corrupt observed replay proof mutated intent: intent=%#v err=%v", retainedReplay, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt observed replay proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedRequiresRetainedPublicationIdentityProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-observed-retained-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	formatted := now.Format(time.RFC3339Nano)
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObservationPending
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-observed-retained-proof-delivery"
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = formatted
	st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = formatted
	st.acmeDNS01ChallengeIntents[0].UpdatedAt = formatted
	st.acmeDNS01ChallengeIntents[0].protectedValueKeyID = "wrong-acme-key"
	corruptedPending := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 0 {
		t.Fatalf("observed corrupt retained proof = %#v err=%v, want no-op", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedPending {
		t.Fatalf("corrupt retained proof mutated pending intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt retained proof wrote observed audit")
	}

	replayInput := validACMEDNS01ChallengeIntentInput()
	replayInput.IdempotencyKey = "acme-dns01-observed-retained-proof-replay"
	replayInput.ValueFingerprint = strings.Repeat("d", 64)
	replayIntent, err := st.CreateACMEDNS01ChallengeIntent(ctx, replayInput, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent replay: %v", err)
	}
	corruptedObserved := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == replayIntent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObserved
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 43
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-retained-proof-replay-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservedAt = formatted
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = formatted
			st.acmeDNS01ChallengeIntents[index].protectedValueKeyID = "wrong-acme-key"
			corruptedObserved = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount = len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", replayInput.ChallengeFQDN, replayInput.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("observed replay corrupt retained proof = %#v err=%v, want no-op", replayed, err)
	}
	retainedReplay, err := st.GetACMEDNS01ChallengeIntent(ctx, replayIntent.ID)
	if err != nil || retainedReplay != corruptedObserved {
		t.Fatalf("corrupt retained proof mutated observed replay intent: intent=%#v err=%v", retainedReplay, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt retained proof wrote observed replay audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedRequiresAgentPublicationTimestampOrder(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-observed-agent-publication-order"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	corruptedPending := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObservationPending
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-agent-publication-order-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Add(-time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Format(time.RFC3339Nano)
			corruptedPending = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 0 {
		t.Fatalf("observed transition with reordered Agent publication timestamps = %#v err=%v, want ignored", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedPending {
		t.Fatalf("reordered Agent publication proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("reordered Agent publication proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedRejectsSameInstantAgentPublication(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-observed-agent-publication-same-instant"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	presentRequestedAt := now.Add(-5 * time.Minute)
	agentAcknowledgedAt := now.Add(-4 * time.Minute)
	corruptedPending := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObservationPending
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-agent-publication-same-instant-delivery"
			st.acmeDNS01ChallengeIntents[index].PresentRequestedAt = presentRequestedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = agentAcknowledgedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = agentAcknowledgedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Format(time.RFC3339Nano)
			corruptedPending = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 0 {
		t.Fatalf("observed transition with same-instant Agent publication = %#v err=%v, want ignored", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedPending {
		t.Fatalf("same-instant Agent publication mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("same-instant Agent publication wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedRequiresAgentAcknowledgementAfterRequest(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-observed-agent-ack-after-request"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil {
		t.Fatalf("parse presentRequestedAt: %v", err)
	}
	now := time.Now().UTC()
	corruptedPending := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObservationPending
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-agent-ack-after-request-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = presentRequestedAt.Add(-time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Format(time.RFC3339Nano)
			corruptedPending = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 0 {
		t.Fatalf("observed transition with Agent acknowledgement before request = %#v err=%v, want ignored", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedPending {
		t.Fatalf("Agent acknowledgement before request mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("Agent acknowledgement before request wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedRejectsSameInstantAgentAcknowledgement(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-observed-agent-ack-same-instant"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil {
		t.Fatalf("parse presentRequestedAt: %v", err)
	}
	now := time.Now().UTC()
	corruptedPending := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObservationPending
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-agent-ack-same-instant-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = presentRequestedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Format(time.RFC3339Nano)
			corruptedPending = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 0 {
		t.Fatalf("observed transition with same-instant Agent acknowledgement = %#v err=%v, want ignored", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedPending {
		t.Fatalf("same-instant Agent acknowledgement mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("same-instant Agent acknowledgement wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkObservedAllowsPublicationProofAfterUpdatedAt(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-observed-updated-at-publication-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	createdAt := now.Add(-10 * time.Minute)
	presentRequestedAt := now.Add(-9 * time.Minute)
	agentAcknowledgedAt := now.Add(-8 * time.Minute)
	updatedAt := now.Add(-7 * time.Minute)
	observationPendingAt := now.Add(-6 * time.Minute)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObservationPending
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-observed-updated-at-publication-proof-delivery"
			st.acmeDNS01ChallengeIntents[index].CreatedAt = createdAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].PresentRequestedAt = presentRequestedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = agentAcknowledgedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = observationPendingAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = updatedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ExpiresAt = now.Add(time.Hour).Format(time.RFC3339Nano)
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 1 || observed[0].Status != ACMEDNS01ChallengeIntentObserved || !acmeDNS01ChallengeIntentHasCleanObservedProof(observed[0]) {
		t.Fatalf("observed transition with publication proof after updatedAt = %#v err=%v, want clean observed proof", observed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentObserved || !validACMEDNS01ProofTimestamp(retained.ObservedAt) {
		t.Fatalf("publication proof after updatedAt retained intent=%#v err=%v, want observed proof", retained, err)
	}
	if len(st.audits) != auditCount+1 {
		t.Fatal("publication proof after updatedAt did not write observation audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresPresentObservationTimestampOrder(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-cleanup-request-present-observation-order"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	agentAcknowledgedAt := now.Add(-4 * time.Minute).Format(time.RFC3339Nano)
	observationPendingAt := now.Add(-3 * time.Minute).Format(time.RFC3339Nano)
	observedAt := now.Add(-5 * time.Minute).Format(time.RFC3339Nano)
	corruptedObserved := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObserved
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleanup-request-present-observation-order-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = agentAcknowledgedAt
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = observationPendingAt
			st.acmeDNS01ChallengeIntents[index].ObservedAt = observedAt
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Format(time.RFC3339Nano)
			corruptedObserved = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(requested) != 0 {
		t.Fatalf("cleanup requested with reordered present-observation timestamps = %#v err=%v, want ignored", requested, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedObserved {
		t.Fatalf("reordered present-observation proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("reordered present-observation proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkCleanupRequestedRejectsSameInstantObservation(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-cleanup-request-present-observation-same-instant"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	agentAcknowledgedAt := now.Add(-4 * time.Minute).Format(time.RFC3339Nano)
	observationPendingAt := now.Add(-3 * time.Minute).Format(time.RFC3339Nano)
	corruptedObserved := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObserved
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleanup-request-present-observation-same-instant-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = agentAcknowledgedAt
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = observationPendingAt
			st.acmeDNS01ChallengeIntents[index].ObservedAt = observationPendingAt
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Format(time.RFC3339Nano)
			corruptedObserved = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(requested) != 0 {
		t.Fatalf("cleanup requested with same-instant present-observation proof = %#v err=%v, want ignored", requested, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedObserved {
		t.Fatalf("same-instant present-observation proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("same-instant present-observation proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkCleanedRejectsSameInstantCleanupRequest(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-cleaned-cleanup-request-same-instant"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	observedAt := now.Add(-3 * time.Minute)
	corruptedDelivered := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDelivered
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleaned-cleanup-request-same-instant-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now.Add(-5 * time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Add(-4 * time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservedAt = observedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = observedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 43
			st.acmeDNS01ChallengeIntents[index].CleanupDeliveredAt = now.Add(-time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Format(time.RFC3339Nano)
			corruptedDelivered = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(cleaned) != 0 {
		t.Fatalf("cleaned with same-instant cleanup request = %#v err=%v, want ignored", cleaned, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedDelivered {
		t.Fatalf("same-instant cleanup request proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("same-instant cleanup request proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkCleanedRequiresCleanupTimestampOrder(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-cleaned-cleanup-order"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	corruptedDelivered := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDelivered
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleaned-cleanup-order-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now.Add(-5 * time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = now.Add(-4 * time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservedAt = now.Add(-3 * time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = now.Add(-time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 43
			st.acmeDNS01ChallengeIntents[index].CleanupDeliveredAt = now.Add(-2 * time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now.Format(time.RFC3339Nano)
			corruptedDelivered = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(cleaned) != 0 {
		t.Fatalf("cleaned with reordered cleanup timestamps = %#v err=%v, want ignored", cleaned, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedDelivered {
		t.Fatalf("reordered cleanup proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("reordered cleanup proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkExpiredIgnoresMalformedRetainedIntentID(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-malformed-retained-id"
	_, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].ID = "adci-expired,malformed"
	setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[0], time.Now().UTC().Add(-time.Minute))
	corrupted := st.acmeDNS01ChallengeIntents[0]
	auditCount := len(st.audits)
	st.mu.Unlock()

	expired, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(expired) != 0 {
		t.Fatalf("malformed retained ID expired transition = %#v err=%v, want no-op", expired, err)
	}
	st.mu.Lock()
	if st.acmeDNS01ChallengeIntents[0] != corrupted {
		st.mu.Unlock()
		t.Fatalf("malformed retained ID expired transition mutated row: %#v", st.acmeDNS01ChallengeIntents[0])
	}
	if len(st.audits) != auditCount {
		st.mu.Unlock()
		t.Fatal("malformed retained ID expired transition wrote audit")
	}
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentExpired
	st.acmeDNS01ChallengeIntents[0].FailureCode = "ACME_DNS01_INTENT_EXPIRED"
	st.acmeDNS01ChallengeIntents[0].FailureReason = "ACME DNS-01 challenge intent expired before authoritative observation"
	corrupted = st.acmeDNS01ChallengeIntents[0]
	auditCount = len(st.audits)
	st.mu.Unlock()

	replayed, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("malformed retained ID expired replay = %#v err=%v, want no-op", replayed, err)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.acmeDNS01ChallengeIntents[0] != corrupted {
		t.Fatalf("malformed retained ID expired replay mutated row: %#v", st.acmeDNS01ChallengeIntents[0])
	}
	if len(st.audits) != auditCount {
		t.Fatal("malformed retained ID expired replay wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkExpiredRequiresCleanPendingProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-clean-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	formatted := now.Format(time.RFC3339Nano)
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObservationPending
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-expired-clean-proof-delivery"
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = formatted
	st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = formatted
	st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = formatted
	st.acmeDNS01ChallengeIntents[0].FailureCode = "publication_failed"
	setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[0], now.Add(-time.Minute))
	corrupted := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	expired, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(expired) != 0 {
		t.Fatalf("expired corrupt pending proof = %#v err=%v, want no-op", expired, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("corrupt pending proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatalf("corrupt pending proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkExpiredRequiresCanonicalExpiresAt(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-canonical-expires-at"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].ExpiresAt = "not-a-time"
	st.acmeDNS01ChallengeIntents[0].UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	corrupted := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	expired, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(expired) != 0 {
		t.Fatalf("expired malformed expiresAt proof = %#v err=%v, want no-op", expired, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("malformed expiresAt expiry mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("malformed expiresAt expiry wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkExpiredRequiresExpiryAfterRequest(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-deadline-before-request"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	corrupted := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	expired, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(expired) != 0 {
		t.Fatalf("expired deadline-before-request proof = %#v err=%v, want no-op", expired, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("deadline-before-request expiry mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("deadline-before-request expiry wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentExpiredReplayRequiresFailureProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-replay-failure-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentExpired
			setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[index], time.Now().UTC().Add(-time.Minute))
			st.acmeDNS01ChallengeIntents[index].FailureCode = ""
			st.acmeDNS01ChallengeIntents[index].FailureReason = ""
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now
		}
	}
	corrupted := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("expired replay without failure proof = %#v err=%v, want no-op", replayed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("expired replay without failure proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("expired replay without failure proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentExpiredReplayRequiresCleanFailureReason(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-replay-failure-reason"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentExpired
			setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[index], time.Now().UTC().Add(-time.Minute))
			st.acmeDNS01ChallengeIntents[index].FailureCode = "ACME_DNS01_INTENT_EXPIRED"
			st.acmeDNS01ChallengeIntents[index].FailureReason = "ACME DNS-01 challenge intent expired before authoritative observation\n"
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now
		}
	}
	corrupted := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("expired replay with malformed failure reason = %#v err=%v, want no-op", replayed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("expired replay with malformed failure reason mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("expired replay with malformed failure reason wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentExpiredReplayRequiresValidProgressProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-replay-progress-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentExpired
			setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[index], time.Now().UTC().Add(-time.Minute))
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 41
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "valid-expired-replay-progress-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = now
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = "not-a-time"
			st.acmeDNS01ChallengeIntents[index].FailureCode = "ACME_DNS01_INTENT_EXPIRED"
			st.acmeDNS01ChallengeIntents[index].FailureReason = "ACME DNS-01 challenge intent expired before authoritative observation"
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now
		}
	}
	corrupted := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("expired replay with malformed progress proof = %#v err=%v, want no-op", replayed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("expired replay with malformed progress proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("expired replay with malformed progress proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentExpiredReplayRequiresPastExpiryProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-replay-expiry-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentExpired
			st.acmeDNS01ChallengeIntents[index].ExpiresAt = time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].FailureCode = "ACME_DNS01_INTENT_EXPIRED"
			st.acmeDNS01ChallengeIntents[index].FailureReason = "ACME DNS-01 challenge intent expired before authoritative observation"
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = now
		}
	}
	corrupted := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("expired replay with future expiry proof = %#v err=%v, want no-op", replayed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("expired replay with future expiry proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("expired replay with future expiry proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentExpiredReplayRequiresUpdatedAtCoveringExpiry(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-replay-updated-at-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	expiredAt := time.Now().UTC().Add(-time.Minute)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentExpired
			setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[index], expiredAt)
			st.acmeDNS01ChallengeIntents[index].FailureCode = "ACME_DNS01_INTENT_EXPIRED"
			st.acmeDNS01ChallengeIntents[index].FailureReason = "ACME DNS-01 challenge intent expired before authoritative observation"
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = expiredAt.Add(-time.Minute).Format(time.RFC3339Nano)
		}
	}
	corrupted := st.acmeDNS01ChallengeIntents[0]
	st.mu.Unlock()
	auditCount := len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("expired replay with stale updatedAt proof = %#v err=%v, want no-op", replayed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("expired replay with stale updatedAt proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("expired replay with stale updatedAt proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentMarkExpiredIncludesDeliveredProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-expired-delivered-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	now := time.Now().UTC()
	formatted := now.Format(time.RFC3339Nano)
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentDelivered
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 45
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-expired-delivered-proof-delivery"
	setACMEDNS01IntentExpiresAtForTest(&st.acmeDNS01ChallengeIntents[0], now.Add(-time.Minute))
	st.acmeDNS01ChallengeIntents[0].UpdatedAt = formatted
	st.mu.Unlock()

	expired, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsExpired delivered: %v", err)
	}
	if len(expired) != 1 || expired[0].ID != intent.ID || expired[0].Status != ACMEDNS01ChallengeIntentExpired ||
		expired[0].FailureCode != "ACME_DNS01_INTENT_EXPIRED" || expired[0].FailureReason == "" {
		t.Fatalf("expired delivered intent = %#v, want terminal expiry proof", expired)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentExpired || retained.FailureCode != "ACME_DNS01_INTENT_EXPIRED" {
		t.Fatalf("retained delivered expiry = %#v err=%v, want expired", retained, err)
	}
	foundAudit := false
	for _, event := range st.audits {
		if event.Action == "acme_dns01.intent.expired" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("delivered expiry audit missing: %#v", st.audits)
	}
}

func TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	baseInput := validACMEDNS01ChallengeIntentInput()

	t.Run("agent acknowledged", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].FailureCode = "agent_failed"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		count, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, now, acmeDNS01ChallengeIntentNodeApplyTestEvent())
		if err != nil || count != 0 {
			t.Fatalf("agent acknowledged corrupt queued proof count=%d err=%v, want no-op", count, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != corrupted {
			t.Fatalf("corrupt agent-ack proof chain mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("corrupt agent-ack proof chain wrote audit")
		}
	})

	t.Run("observation pending", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
		}
		if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, now, acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
			t.Fatalf("mark Agent acknowledged: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].FailureCode = "authoritative_mismatch"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		count, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, now, acmeDNS01ChallengeIntentNodeApplyTestEvent())
		if err != nil || count != 0 {
			t.Fatalf("observation pending corrupt Agent-ack proof count=%d err=%v, want no-op", count, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != corrupted {
			t.Fatalf("corrupt observation-pending proof chain mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("corrupt observation-pending proof chain wrote audit")
		}
	})

	t.Run("observed", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObservationPending
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 0
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-delivery-corrupt"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		auditCount := len(st.audits)

		observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
		if err != nil || len(observed) != 0 {
			t.Fatalf("observed corrupt proof chain = %#v err=%v, want no-op", observed, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained.Status != ACMEDNS01ChallengeIntentObservationPending || retained.ObservedAt != "" {
			t.Fatalf("corrupt observed proof chain mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("corrupt observed proof chain wrote audit")
		}
	})

	t.Run("cleanup requested", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObserved
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme\nid"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
		auditCount := len(st.audits)

		requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
		if err != nil || len(requested) != 0 {
			t.Fatalf("cleanup requested corrupt proof chain = %#v err=%v, want no-op", requested, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained.Status != ACMEDNS01ChallengeIntentObserved || retained.CleanupRequestedAt != "" {
			t.Fatalf("corrupt cleanup-request proof chain mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("corrupt cleanup-request proof chain wrote audit")
		}
	})

	t.Run("cleanup requested malformed retained id", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObserved
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-cleanup-request-malformed-id-delivery"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ID = "adci-cleanup,bad"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
		if err != nil || len(requested) != 0 {
			t.Fatalf("cleanup requested malformed retained ID = %#v err=%v, want no-op", requested, err)
		}
		if st.acmeDNS01ChallengeIntents[0] != corrupted {
			t.Fatalf("malformed retained ID cleanup-request mutated intent: %#v", st.acmeDNS01ChallengeIntents[0])
		}
		if len(st.audits) != auditCount {
			t.Fatalf("malformed retained ID cleanup-request wrote audit")
		}
	})

	t.Run("stale cleanup requested", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		staleAt := now.Add(-time.Hour).Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObserved
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 0
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-delivery-corrupt"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CreatedAt = staleAt
		st.acmeDNS01ChallengeIntents[0].PresentRequestedAt = staleAt
		auditCount := len(st.audits)

		requested, err := st.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", now.Add(-30*time.Minute), acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
		if err != nil || len(requested) != 0 {
			t.Fatalf("stale cleanup requested corrupt proof chain = %#v err=%v, want no-op", requested, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained.Status != ACMEDNS01ChallengeIntentObserved || retained.CleanupRequestedAt != "" {
			t.Fatalf("corrupt stale cleanup-request proof chain mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("corrupt stale cleanup-request proof chain wrote audit")
		}
	})

	t.Run("stale cleanup requested malformed retained id", func(t *testing.T) {
		st := NewSeedStore()
		if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent()); err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		staleAt := now.Add(-time.Hour).Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObserved
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-stale-cleanup-malformed-id-delivery"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CreatedAt = staleAt
		st.acmeDNS01ChallengeIntents[0].PresentRequestedAt = staleAt
		st.acmeDNS01ChallengeIntents[0].ID = "adci-stale,bad"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		requested, err := st.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", now.Add(-30*time.Minute), acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
		if err != nil || len(requested) != 0 {
			t.Fatalf("stale cleanup requested malformed retained ID = %#v err=%v, want no-op", requested, err)
		}
		if st.acmeDNS01ChallengeIntents[0] != corrupted {
			t.Fatalf("malformed retained ID stale cleanup-request mutated intent: %#v", st.acmeDNS01ChallengeIntents[0])
		}
		if len(st.audits) != auditCount {
			t.Fatalf("malformed retained ID stale cleanup-request wrote audit")
		}
	})

	t.Run("cleanup delivered", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupDesired
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-cleanup-delivery-042"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CleanupGeneration = 44
		st.acmeDNS01ChallengeIntents[0].CleanupDeliveredAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].FailureCode = "cleanup_failed"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		count, err := st.markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryLocked("acme-dns01-cleanup-delivery-042", 44, now, acmeDNS01ChallengeIntentNodeApplyTestEvent())
		if err != nil || count != 0 {
			t.Fatalf("cleanup delivered corrupt cleanup-desired proof count=%d err=%v, want no-op", count, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != corrupted {
			t.Fatalf("corrupt cleanup-delivered proof chain mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("corrupt cleanup-delivered proof chain wrote audit")
		}
	})

	t.Run("cleaned", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupDelivered
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 0
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-delivery-corrupt"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CleanupGeneration = 44
		st.acmeDNS01ChallengeIntents[0].CleanupDeliveredAt = now.Format(time.RFC3339Nano)
		auditCount := len(st.audits)

		cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
		if err != nil || len(cleaned) != 0 {
			t.Fatalf("cleaned corrupt proof chain = %#v err=%v, want no-op", cleaned, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained.Status != ACMEDNS01ChallengeIntentCleanupDelivered || retained.CleanedAt != "" {
			t.Fatalf("corrupt cleaned proof chain mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("corrupt cleaned proof chain wrote audit")
		}
	})

	t.Run("cleaned rejects future failure proof", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, baseInput, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupDelivered
		st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
		st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-delivery-042"
		st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].CleanupGeneration = 43
		st.acmeDNS01ChallengeIntents[0].CleanupDeliveredAt = now.Format(time.RFC3339Nano)
		st.acmeDNS01ChallengeIntents[0].FailureCode = "cleanup_failed"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
		if err != nil || len(cleaned) != 0 {
			t.Fatalf("cleaned future failure proof = %#v err=%v, want no-op", cleaned, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained != corrupted {
			t.Fatalf("future failure proof mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("future failure proof wrote audit")
		}
	})
}

func TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresObservedProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	const rawTXTValue = "RbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawTXTValue)
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	if requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil || len(requested) != 0 {
		t.Fatalf("cleanup requested before observed = %#v err=%v, want no-op", requested, err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge pending intent: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark observation pending: %v", err)
	}
	st.mu.Unlock()
	if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}

	requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}
	if len(requested) != 1 || requested[0].ID != intent.ID || requested[0].Status != ACMEDNS01ChallengeIntentCleanupRequested ||
		requested[0].AgentAcknowledgedAt == "" || requested[0].ObservationPendingAt == "" || requested[0].ObservedAt == "" || requested[0].CleanupRequestedAt == "" {
		t.Fatalf("cleanup requested intents = %#v, want observed proof retained and cleanup timestamp", requested)
	}
	replayed, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(replayed) != 1 || !replayed[0].Replayed || replayed[0].Status != ACMEDNS01ChallengeIntentCleanupRequested {
		t.Fatalf("cleanup requested replay = %#v err=%v, want retained cleanup request replay", replayed, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.acmeDNS01ChallengeIntents), rawTXTValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.audits), rawTXTValue) {
		t.Fatalf("raw ACME DNS-01 TXT value leaked into cleanup transition storage or audit")
	}
	if !strings.Contains(fmt.Sprintf("%#v", st.audits), "acme_dns01.intent.cleanup_requested") {
		t.Fatalf("cleanup requested audit missing: %#v", st.audits)
	}
}

func TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresCleanObservedProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	formatted := now.Format(time.RFC3339Nano)
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-cleanup-request-clean-observed-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	corruptedObserved := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObserved
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleanup-request-clean-observed-proof-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservedAt = formatted
			st.acmeDNS01ChallengeIntents[index].CleanupDeliveredAt = formatted
			st.acmeDNS01ChallengeIntents[index].FailureCode = "cleanup_state_fragment"
			corruptedObserved = st.acmeDNS01ChallengeIntents[index]
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(requested) != 0 {
		t.Fatalf("cleanup requested corrupt observed proof = %#v err=%v, want no-op", requested, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedObserved {
		t.Fatalf("corrupt observed proof mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt observed proof wrote cleanup-request audit")
	}

	staleInput := validACMEDNS01ChallengeIntentInput()
	staleInput.IdempotencyKey = "acme-dns01-stale-cleanup-request-clean-observed-proof"
	staleInput.ValueFingerprint = strings.Repeat("d", 64)
	staleIntent, err := st.CreateACMEDNS01ChallengeIntent(ctx, staleInput, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent stale: %v", err)
	}
	corruptedStale := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == staleIntent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentObserved
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 43
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-stale-cleanup-request-clean-observed-proof-delivery"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = formatted
			st.acmeDNS01ChallengeIntents[index].ObservedAt = formatted
			st.acmeDNS01ChallengeIntents[index].CreatedAt = now.Add(-time.Hour).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].PresentRequestedAt = now.Add(-time.Hour).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 44
			st.acmeDNS01ChallengeIntents[index].FailureReason = "cleanup generation fragment retained"
			corruptedStale = st.acmeDNS01ChallengeIntents[index]
		}
	}
	st.mu.Unlock()
	auditCount = len(st.audits)

	staleRequested, err := st.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", now.Add(-30*time.Minute), acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(staleRequested) != 0 {
		t.Fatalf("stale cleanup requested corrupt observed proof = %#v err=%v, want no-op", staleRequested, err)
	}
	retainedStale, err := st.GetACMEDNS01ChallengeIntent(ctx, staleIntent.ID)
	if err != nil || retainedStale != corruptedStale {
		t.Fatalf("corrupt stale observed proof mutated intent: intent=%#v err=%v", retainedStale, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("corrupt stale observed proof wrote cleanup-request audit")
	}
}

func TestACMEDNS01ChallengeIntentCleanupRequestedReplayRejectsFutureCleanupProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("UfCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupRequested
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-delivery-042"
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].CleanupDeliveredAt = now.Format(time.RFC3339Nano)
	st.mu.Unlock()
	auditCount := len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("cleanup-request replay with future cleanup proof = %#v err=%v, want ignored retained proof", replayed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentCleanupRequested || retained.CleanupDeliveredAt == "" {
		t.Fatalf("future cleanup proof replay changed retained intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatalf("future cleanup proof replay wrote audit")
	}

	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupDesired
	st.acmeDNS01ChallengeIntents[0].CleanupGeneration = 43
	st.acmeDNS01ChallengeIntents[0].CleanupDeliveredAt = ""
	st.acmeDNS01ChallengeIntents[0].CleanedAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].CreatedAt = now.Add(-time.Hour).Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].PresentRequestedAt = now.Add(-time.Hour).Format(time.RFC3339Nano)
	st.mu.Unlock()
	auditCount = len(st.audits)

	staleReplay, err := st.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", now.Add(-30*time.Minute), acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(staleReplay) != 0 {
		t.Fatalf("stale cleanup-request replay with future cleaned proof = %#v err=%v, want ignored retained proof", staleReplay, err)
	}
	retained, err = st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentCleanupDesired || retained.CleanedAt == "" {
		t.Fatalf("future cleaned proof replay changed retained intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatalf("future cleaned proof replay wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentCleanupRequestedReplayRejectsSameInstantCleanupRequestProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("UhCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	input.IdempotencyKey = "acme-dns01-cleanup-request-replay-same-instant"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	createdAt := now.Add(-10 * time.Minute)
	presentRequestedAt := now.Add(-9 * time.Minute)
	agentAcknowledgedAt := now.Add(-8 * time.Minute)
	observationPendingAt := now.Add(-7 * time.Minute)
	observedAt := now.Add(-6 * time.Minute)
	updatedAt := now.Add(-5 * time.Minute)
	corruptedCleanupRequested := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupRequested
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleanup-request-replay-same-instant-delivery"
			st.acmeDNS01ChallengeIntents[index].CreatedAt = createdAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].PresentRequestedAt = presentRequestedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = agentAcknowledgedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = observationPendingAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservedAt = observedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = observedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = updatedAt.Format(time.RFC3339Nano)
			corruptedCleanupRequested = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount := len(st.audits)

	replayed, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("cleanup-request replay with same-instant cleanup request proof = %#v err=%v, want ignored", replayed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedCleanupRequested {
		t.Fatalf("same-instant cleanup request replay mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("same-instant cleanup request replay wrote audit")
	}

	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDesired
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 43
			corruptedCleanupRequested = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()
	auditCount = len(st.audits)

	staleReplay, err := st.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", now.Add(-8*time.Minute), acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(staleReplay) != 0 {
		t.Fatalf("stale cleanup-request replay with same-instant cleanup request proof = %#v err=%v, want ignored", staleReplay, err)
	}
	retained, err = st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedCleanupRequested {
		t.Fatalf("same-instant stale cleanup request replay mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("same-instant stale cleanup request replay wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentCleanupRequestedListRejectsFutureCleanupProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("UgCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupRequested
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-delivery-042"
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].CleanupDeliveredAt = now.Format(time.RFC3339Nano)
	st.mu.Unlock()

	listed, err := st.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", now)
	if err != nil || len(listed) != 0 {
		t.Fatalf("cleanup-request listing with future cleanup proof = %#v err=%v, want ignored retained proof for intent %s", listed, err, intent.ID)
	}

	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].CleanupDeliveredAt = ""
	st.acmeDNS01ChallengeIntents[0].CleanedAt = now.Format(time.RFC3339Nano)
	st.mu.Unlock()

	listed, err = st.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", now)
	if err != nil || len(listed) != 0 {
		t.Fatalf("cleanup-request listing with future cleaned proof = %#v err=%v, want ignored retained proof for intent %s", listed, err, intent.ID)
	}
}

func TestACMEDNS01ChallengeIntentCleanupRequestedListRejectsSameInstantCleanupRequestProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("UiCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	input.IdempotencyKey = "acme-dns01-cleanup-request-list-same-instant"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	createdAt := now.Add(-10 * time.Minute)
	presentRequestedAt := now.Add(-9 * time.Minute)
	agentAcknowledgedAt := now.Add(-8 * time.Minute)
	observationPendingAt := now.Add(-7 * time.Minute)
	observedAt := now.Add(-6 * time.Minute)
	updatedAt := now.Add(-5 * time.Minute)
	corruptedCleanupRequested := ACMEDNS01ChallengeIntent{}
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupRequested
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleanup-request-list-same-instant-delivery"
			st.acmeDNS01ChallengeIntents[index].CreatedAt = createdAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].PresentRequestedAt = presentRequestedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = agentAcknowledgedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = observationPendingAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].ObservedAt = observedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = observedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = updatedAt.Format(time.RFC3339Nano)
			corruptedCleanupRequested = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	st.mu.Unlock()

	listed, err := st.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", now)
	if err != nil || len(listed) != 0 {
		t.Fatalf("cleanup-request listing with same-instant cleanup request proof = %#v err=%v, want ignored retained proof for intent %s", listed, err, intent.ID)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedCleanupRequested {
		t.Fatalf("same-instant cleanup request listing mutated intent: intent=%#v err=%v", retained, err)
	}
}

func TestACMEDNS01ChallengeIntentCleanupCompileRejectsFutureCleanupProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	cleanupValue := "UgCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	if _, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{"manual-proof-sibling"},
		}},
		IdempotencyKey: "acme-dns01-cleanup-compile-baseline", RequestHash: strings.Repeat("9", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"}); err != nil {
		t.Fatalf("manage zone baseline: %v", err)
	}
	input := validACMEDNS01ChallengeIntentInput()
	input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(cleanupValue)
	input.TTL = 60
	input.IdempotencyKey = "acme-dns01-cleanup-compile-proof-intent"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	published, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 9,
		DeliveryID:        "acme-dns01-delivery-009",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil || len(intents) != 1 {
		t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState intents=%#v err=%v", intents, err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsQueuedForDeliveryLocked("acme-dns01-delivery-009", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("queue ACME intents: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked("acme-dns01-delivery-009", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge ACME intents: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked("acme-dns01-delivery-009", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark ACME intents observation pending: %v", err)
	}
	st.mu.Unlock()
	if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}

	now := time.Now().UTC()
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].CleanupGeneration = 43
	st.mu.Unlock()
	cleanup, updated, err := st.CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: published.ZoneGeneration + 1,
		DeliveryID:        "acme-dns01-delivery-043",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentCleanupDesiredTestEvent())
	if !errors.Is(err, ErrConflict) || len(updated) != 0 || cleanup.ZoneGeneration != 0 {
		t.Fatalf("cleanup compile with future cleanup_generation = generation %d updated=%#v err=%v, want ErrConflict", cleanup.ZoneGeneration, updated, err)
	}

	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].CleanupGeneration = 0
	st.acmeDNS01ChallengeIntents[0].CleanupDeliveredAt = now.Format(time.RFC3339Nano)
	st.mu.Unlock()
	cleanup, updated, err = st.CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: published.ZoneGeneration + 1,
		DeliveryID:        "acme-dns01-delivery-043",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentCleanupDesiredTestEvent())
	if !errors.Is(err, ErrConflict) || len(updated) != 0 || cleanup.ZoneGeneration != 0 {
		t.Fatalf("cleanup compile with future cleanup_delivered_at = generation %d updated=%#v err=%v, want ErrConflict", cleanup.ZoneGeneration, updated, err)
	}
}

func TestACMEDNS01ChallengeIntentCleanupCompileRequiresNewerCleanupGeneration(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	cleanupValue := "YiCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	if _, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{"manual-proof-sibling"},
		}},
		IdempotencyKey: "acme-dns01-cleanup-stale-generation-baseline", RequestHash: strings.Repeat("5", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"}); err != nil {
		t.Fatalf("manage zone baseline: %v", err)
	}
	input := validACMEDNS01ChallengeIntentInput()
	input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(cleanupValue)
	input.TTL = 60
	input.IdempotencyKey = "acme-dns01-cleanup-stale-generation-intent"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	const presentGeneration int64 = 9
	published, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: presentGeneration,
		DeliveryID:        "acme-dns01-delivery-stale-generation-present",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil || len(intents) != 1 {
		t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState intents=%#v err=%v", intents, err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsQueuedForDeliveryLocked("acme-dns01-delivery-stale-generation-present", presentGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("queue ACME intents: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked("acme-dns01-delivery-stale-generation-present", presentGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge ACME intents: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked("acme-dns01-delivery-stale-generation-present", presentGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark ACME intents observation pending: %v", err)
	}
	st.mu.Unlock()
	if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}

	cleanup, updated, err := st.CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: presentGeneration,
		DeliveryID:        "acme-dns01-delivery-stale-generation-cleanup",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentCleanupDesiredTestEvent())
	if !errors.Is(err, ErrConflict) || len(updated) != 0 || cleanup.ZoneGeneration != 0 || published.ZoneGeneration == 0 {
		t.Fatalf("cleanup compile with stale cleanup generation = generation %d updated=%#v err=%v, want ErrConflict", cleanup.ZoneGeneration, updated, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentCleanupRequested || retained.CleanupGeneration != 0 {
		t.Fatalf("stale cleanup generation compile mutated retained intent: intent=%#v err=%v", retained, err)
	}
}

func TestACMEDNS01ChallengeIntentMarkStaleCleanupRequestedSelectsObservedProofs(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()

	createIntent := func(idempotencyKey string, challengeFQDN string, rawValue string) ACMEDNS01ChallengeIntent {
		t.Helper()
		input := validACMEDNS01ChallengeIntentInput()
		input.ChallengeFQDN = challengeFQDN
		input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
		input.IdempotencyKey = idempotencyKey
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent %s: %v", idempotencyKey, err)
		}
		return intent
	}
	markObserved := func(id string, presentRequestedAt time.Time, status ACMEDNS01ChallengeIntentStatus) {
		t.Helper()
		agentAcknowledgedAt := presentRequestedAt.Add(time.Millisecond).Format(time.RFC3339Nano)
		observationPendingAt := presentRequestedAt.Add(2 * time.Millisecond).Format(time.RFC3339Nano)
		observedAt := now.Format(time.RFC3339Nano)
		cleanupRequestedAt := now.Add(time.Millisecond).Format(time.RFC3339Nano)
		cleanupGenerationUpdatedAt := now.Add(2 * time.Millisecond).Format(time.RFC3339Nano)
		st.mu.Lock()
		defer st.mu.Unlock()
		for index := range st.acmeDNS01ChallengeIntents {
			if st.acmeDNS01ChallengeIntents[index].ID != id {
				continue
			}
			st.acmeDNS01ChallengeIntents[index].Status = status
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-delivery-042"
			st.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = agentAcknowledgedAt
			st.acmeDNS01ChallengeIntents[index].ObservationPendingAt = observationPendingAt
			st.acmeDNS01ChallengeIntents[index].ObservedAt = observedAt
			st.acmeDNS01ChallengeIntents[index].CreatedAt = presentRequestedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].PresentRequestedAt = presentRequestedAt.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = observedAt
			if status == ACMEDNS01ChallengeIntentCleanupRequested || status == ACMEDNS01ChallengeIntentCleanupDesired {
				st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = cleanupRequestedAt
				st.acmeDNS01ChallengeIntents[index].UpdatedAt = cleanupRequestedAt
			}
			if status == ACMEDNS01ChallengeIntentCleanupDesired {
				st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 43
				st.acmeDNS01ChallengeIntents[index].UpdatedAt = cleanupGenerationUpdatedAt
			}
			return
		}
		t.Fatalf("intent %s not found", id)
	}

	stale := createIntent("acme-dns01-stale-cleanup-intent-1", "_acme-challenge.stale.prod.corp.internal.", "VbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	fresh := createIntent("acme-dns01-stale-cleanup-intent-2", "_acme-challenge.fresh.prod.corp.internal.", "WbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	replay := createIntent("acme-dns01-stale-cleanup-intent-3", "_acme-challenge.replay.prod.corp.internal.", "XbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	pending := createIntent("acme-dns01-stale-cleanup-intent-4", "_acme-challenge.pending.prod.corp.internal.", "YbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	markObserved(stale.ID, now.Add(-2*time.Hour), ACMEDNS01ChallengeIntentObserved)
	markObserved(fresh.ID, now.Add(-time.Minute), ACMEDNS01ChallengeIntentObserved)
	markObserved(replay.ID, now.Add(-2*time.Hour), ACMEDNS01ChallengeIntentCleanupDesired)
	_ = pending

	requested, err := st.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", now.Add(-300*time.Second), acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil {
		t.Fatalf("MarkStaleACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}
	if len(requested) != 2 || requested[0].ID != replay.ID || !requested[0].Replayed || requested[0].Status != ACMEDNS01ChallengeIntentCleanupDesired ||
		requested[1].ID != stale.ID || requested[1].Status != ACMEDNS01ChallengeIntentCleanupRequested || requested[1].CleanupRequestedAt == "" {
		t.Fatalf("stale cleanup requested intents = %#v, want stale observed transition plus cleanup_desired replay", requested)
	}
	retainedFresh, err := st.GetACMEDNS01ChallengeIntent(ctx, fresh.ID)
	if err != nil || retainedFresh.Status != ACMEDNS01ChallengeIntentObserved {
		t.Fatalf("fresh intent after stale cleanup = %#v err=%v, want observed", retainedFresh, err)
	}
	retainedPending, err := st.GetACMEDNS01ChallengeIntent(ctx, pending.ID)
	if err != nil || retainedPending.Status != ACMEDNS01ChallengeIntentRequested {
		t.Fatalf("pending intent after stale cleanup = %#v err=%v, want requested", retainedPending, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.audits), "VbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE") {
		t.Fatalf("stale cleanup intent audit leaked raw ACME DNS-01 value: %#v", st.audits)
	}
}

func TestACMEDNS01ChallengeIntentMarkStaleCleanupRequestedRejectsFutureCutoff(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()

	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-stale-cleanup-future-cutoff"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}

	formatted := now.Format(time.RFC3339Nano)
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentObserved
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-stale-cleanup-future-cutoff-delivery"
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = formatted
	st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = formatted
	st.acmeDNS01ChallengeIntents[0].ObservedAt = formatted
	st.acmeDNS01ChallengeIntents[0].UpdatedAt = formatted

	requested, err := st.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", now.Add(time.Minute), acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if !errors.Is(err, ErrConflict) || len(requested) != 0 {
		t.Fatalf("future stale cleanup cutoff result=%#v err=%v, want ErrConflict without cleanup intents", requested, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentObserved || retained.CleanupRequestedAt != "" {
		t.Fatalf("future stale cleanup cutoff mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != 1 {
		t.Fatalf("future stale cleanup cutoff wrote audit: %#v", st.audits)
	}
}

func TestACMEDNS01ChallengeIntentMarkCleanedRequiresCleanupDeliveryProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	const rawTXTValue = "ScCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawTXTValue)
	input.IdempotencyKey = "acme-dns01-cleaned-intent"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	if cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent()); err != nil || len(cleaned) != 0 {
		t.Fatalf("cleaned before cleanup delivery = %#v err=%v, want no-op", cleaned, err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge pending intent: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark observation pending: %v", err)
	}
	st.mu.Unlock()
	if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}
	if cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent()); err != nil || len(cleaned) != 0 {
		t.Fatalf("cleaned before cleanup delivered = %#v err=%v, want no-op", cleaned, err)
	}
	cleanupDeliveryID := "acme-dns01-delivery-043"
	cleanupGeneration := int64(43)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDesired
			st.acmeDNS01ChallengeIntents[index].DeliveryID = cleanupDeliveryID
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = cleanupGeneration
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			break
		}
	}
	if _, err := st.markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryLocked(cleanupDeliveryID, cleanupGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark cleanup delivered: %v", err)
	}
	st.mu.Unlock()

	st.mu.Lock()
	corrupted := ACMEDNS01ChallengeIntent{}
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].ID = "adci-cleaned,malformed"
			corrupted = st.acmeDNS01ChallengeIntents[index]
			break
		}
	}
	auditCount := len(st.audits)
	st.mu.Unlock()
	if corrupted.ID == "" {
		t.Fatalf("test setup failed to corrupt retained intent ID")
	}
	malformedCleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(malformedCleaned) != 0 {
		t.Fatalf("malformed retained ID cleaned transition = %#v err=%v, want no-op", malformedCleaned, err)
	}
	st.mu.Lock()
	if st.acmeDNS01ChallengeIntents[0] != corrupted {
		st.mu.Unlock()
		t.Fatalf("malformed retained ID cleaned transition mutated row: %#v", st.acmeDNS01ChallengeIntents[0])
	}
	if len(st.audits) != auditCount {
		st.mu.Unlock()
		t.Fatalf("malformed retained ID cleaned transition wrote audit")
	}
	st.acmeDNS01ChallengeIntents[0].ID = intent.ID
	st.mu.Unlock()

	cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleaned: %v", err)
	}
	if len(cleaned) != 1 || cleaned[0].ID != intent.ID || cleaned[0].Status != ACMEDNS01ChallengeIntentCleaned ||
		cleaned[0].AgentAcknowledgedAt == "" || cleaned[0].ObservationPendingAt == "" || cleaned[0].ObservedAt == "" ||
		cleaned[0].CleanupRequestedAt == "" || cleaned[0].CleanupDeliveredAt == "" || cleaned[0].CleanedAt == "" {
		t.Fatalf("cleaned intents = %#v, want cleanup delivery proof retained and cleaned timestamp", cleaned)
	}
	replayed, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(replayed) != 1 || !replayed[0].Replayed || replayed[0].Status != ACMEDNS01ChallengeIntentCleaned {
		t.Fatalf("cleaned replay = %#v err=%v, want retained cleaned replay", replayed, err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].ID = "adci-cleaned-replay,malformed"
	corrupted = st.acmeDNS01ChallengeIntents[0]
	auditCount = len(st.audits)
	st.mu.Unlock()
	malformedReplay, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(malformedReplay) != 0 {
		t.Fatalf("malformed retained ID cleaned replay = %#v err=%v, want no-op", malformedReplay, err)
	}
	st.mu.Lock()
	if st.acmeDNS01ChallengeIntents[0] != corrupted {
		st.mu.Unlock()
		t.Fatalf("malformed retained ID cleaned replay mutated row: %#v", st.acmeDNS01ChallengeIntents[0])
	}
	if len(st.audits) != auditCount {
		st.mu.Unlock()
		t.Fatalf("malformed retained ID cleaned replay wrote audit")
	}
	st.acmeDNS01ChallengeIntents[0].ID = intent.ID
	st.mu.Unlock()
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].DesiredGeneration = 0
			break
		}
	}
	st.mu.Unlock()
	auditCount = len(st.audits)
	corruptReplay, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(corruptReplay) != 0 {
		t.Fatalf("corrupt cleaned replay = %#v err=%v, want no-op without cleanup proof", corruptReplay, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent after corrupt replay: %v", err)
	}
	if retained.Status != ACMEDNS01ChallengeIntentCleaned || retained.CleanedAt == "" {
		t.Fatalf("corrupt cleaned replay changed retained terminal state: %#v", retained)
	}
	if len(st.audits) != auditCount {
		t.Fatalf("corrupt cleaned replay wrote audit")
	}
	if strings.Contains(fmt.Sprintf("%#v", st.acmeDNS01ChallengeIntents), rawTXTValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.audits), rawTXTValue) {
		t.Fatalf("raw ACME DNS-01 TXT value leaked into cleaned transition storage or audit")
	}
	if !strings.Contains(fmt.Sprintf("%#v", st.audits), "acme_dns01.intent.cleaned") {
		t.Fatalf("cleaned transition audit missing: %#v", st.audits)
	}
}

func TestACMEDNS01ChallengeIntentCleanupDeliveredRequiresNewerCleanupGeneration(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("ZiCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	input.IdempotencyKey = "acme-dns01-cleanup-delivered-newer-generation"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge pending intent: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark observation pending: %v", err)
	}
	st.mu.Unlock()
	if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}
	staleDeliveryID := "acme-dns01-cleanup-stale-generation-delivery"
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDesired
			st.acmeDNS01ChallengeIntents[index].DeliveryID = staleDeliveryID
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = desiredInput.DesiredGeneration
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			break
		}
	}
	corruptedDesired := st.acmeDNS01ChallengeIntents[0]
	auditCount := len(st.audits)
	delivered, err := st.markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryLocked(staleDeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent())
	st.mu.Unlock()
	if err != nil || delivered != 0 {
		t.Fatalf("cleanup delivered with stale cleanup generation = %d err=%v, want ignored", delivered, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corruptedDesired {
		t.Fatalf("stale cleanup generation delivery mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("stale cleanup generation delivery wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentCleanupGenerationRequiresUpdatedAtProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("ZkCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	input.IdempotencyKey = "acme-dns01-cleanup-generation-updated-at-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-cleanup-generation-present-delivery"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge pending intent: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark observation pending: %v", err)
	}
	st.mu.Unlock()
	if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}

	cleanupDeliveryID := "acme-dns01-cleanup-generation-updated-at-delivery"
	cleanupGeneration := int64(43)
	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDesired
			st.acmeDNS01ChallengeIntents[index].DeliveryID = cleanupDeliveryID
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = cleanupGeneration
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt
			break
		}
	}
	corrupted := st.acmeDNS01ChallengeIntents[0]
	auditCount := len(st.audits)
	st.mu.Unlock()

	replayed, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("cleanup requested replay with stale cleanup updatedAt proof = %#v err=%v, want no-op", replayed, err)
	}
	st.mu.Lock()
	delivered, err := st.markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryLocked(cleanupDeliveryID, cleanupGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent())
	st.mu.Unlock()
	if err != nil || delivered != 0 {
		t.Fatalf("cleanup delivered with stale cleanup updatedAt proof = %d err=%v, want no-op", delivered, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("stale cleanup updatedAt proof mutated intent: retained=%#v corrupted=%#v err=%v", retained, corrupted, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("stale cleanup updatedAt proof wrote audit")
	}

	next := input
	next.IdempotencyKey = "acme-dns01-cleanup-generation-updated-at-proof-next"
	created, err := st.CreateACMEDNS01ChallengeIntent(ctx, next, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent with stale cleanup updatedAt proof: %v", err)
	}
	if created.ID == intent.ID || created.IdempotencyKey != next.IdempotencyKey || created.ValueFingerprint != intent.ValueFingerprint {
		t.Fatalf("replacement intent = %#v, want new durable intent for same DNS-01 value", created)
	}
}

func TestACMEDNS01ChallengeIntentCleanupDeliveredRequiresPostRequestTimestampProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("YkCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	input.IdempotencyKey = "acme-dns01-cleanup-delivered-after-request-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-cleanup-delivered-present-delivery"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge pending intent: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark observation pending: %v", err)
	}
	st.mu.Unlock()
	if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}

	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			cleanupRequestedAt, err := time.Parse(time.RFC3339Nano, st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt)
			if err != nil {
				st.mu.Unlock()
				t.Fatalf("parse cleanup requested proof: %v", err)
			}
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDelivered
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleanup-delivered-after-request-delivery"
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 43
			st.acmeDNS01ChallengeIntents[index].CleanupDeliveredAt = st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = cleanupRequestedAt.Add(time.Millisecond).Format(time.RFC3339Nano)
			break
		}
	}
	corrupted := st.acmeDNS01ChallengeIntents[0]
	auditCount := len(st.audits)
	st.mu.Unlock()

	cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(cleaned) != 0 {
		t.Fatalf("cleaned with stale cleanup-delivered timestamp proof = %#v err=%v, want no-op", cleaned, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("stale cleanup-delivered timestamp proof mutated intent: retained=%#v corrupted=%#v err=%v", retained, corrupted, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("stale cleanup-delivered timestamp proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentCleanedReplayRequiresPostDeliveryTimestampProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue("XkCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	input.IdempotencyKey = "acme-dns01-cleaned-after-delivery-proof"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-cleaned-after-delivery-present-delivery"}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge pending intent: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(desiredInput.DeliveryID, desiredInput.DesiredGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark observation pending: %v", err)
	}
	st.mu.Unlock()
	if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
	}

	st.mu.Lock()
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
			cleanupRequestedAt, err := time.Parse(time.RFC3339Nano, st.acmeDNS01ChallengeIntents[index].CleanupRequestedAt)
			if err != nil {
				st.mu.Unlock()
				t.Fatalf("parse cleanup requested proof: %v", err)
			}
			cleanupDeliveredAt := cleanupRequestedAt.Add(time.Millisecond).Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleaned
			st.acmeDNS01ChallengeIntents[index].DeliveryID = "acme-dns01-cleaned-after-delivery-delivery"
			st.acmeDNS01ChallengeIntents[index].CleanupGeneration = 43
			st.acmeDNS01ChallengeIntents[index].CleanupDeliveredAt = cleanupDeliveredAt
			st.acmeDNS01ChallengeIntents[index].CleanedAt = cleanupDeliveredAt
			st.acmeDNS01ChallengeIntents[index].UpdatedAt = cleanupRequestedAt.Add(2 * time.Millisecond).Format(time.RFC3339Nano)
			break
		}
	}
	corrupted := st.acmeDNS01ChallengeIntents[0]
	auditCount := len(st.audits)
	st.mu.Unlock()

	replayed, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, "z2", input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(replayed) != 0 {
		t.Fatalf("cleaned replay with stale cleaned timestamp proof = %#v err=%v, want no-op", replayed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != corrupted {
		t.Fatalf("stale cleaned timestamp proof mutated intent: retained=%#v corrupted=%#v err=%v", retained, corrupted, err)
	}
	if len(st.audits) != auditCount {
		t.Fatal("stale cleaned timestamp proof wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentCompileDesiredStateMergesTXTValuesAndMarksDesired(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	managed, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{"manual-proof-sibling"},
		}},
		IdempotencyKey: "acme-dns01-compile-baseline", RequestHash: strings.Repeat("1", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("manage zone baseline: %v", err)
	}
	const rawValue = "AcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
	input.TTL = 60
	input.IdempotencyKey = "acme-dns01-compile-intent"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	listed, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", time.Now().UTC())
	if err != nil || len(listed) != 1 || listed[0].ID != intent.ID || listed[0].ProtectedValue == "" {
		t.Fatalf("ListRequestedACMEDNS01ChallengeIntentProtectedValues = %#v err=%v", listed, err)
	}
	next, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 7,
		DeliveryID:        "acme-dns01-delivery-007",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            rawValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil {
		t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState: %v", err)
	}
	if next.ZoneGeneration != managed.ZoneGeneration+1 || next.DesiredZoneHash == managed.DesiredZoneHash {
		t.Fatalf("compiled desired state generation/hash = %d/%s, previous=%d/%s", next.ZoneGeneration, next.DesiredZoneHash, managed.ZoneGeneration, managed.DesiredZoneHash)
	}
	compiled := zoneDesiredRecordSetByKey(t, next, "_acme-challenge.app", models.RecordTypeTXT)
	if compiled.TTL != 60 || strings.Join(compiled.Values, ",") != rawValue+",manual-proof-sibling" {
		t.Fatalf("compiled ACME TXT RRset = %#v, want ACME value plus manual sibling with ACME TTL", compiled)
	}
	if len(intents) != 1 || intents[0].Status != ACMEDNS01ChallengeIntentDesired ||
		intents[0].DesiredGeneration != 7 || intents[0].DeliveryID != "acme-dns01-delivery-007" {
		t.Fatalf("compiled intents = %#v, want desired delivery binding", intents)
	}
	read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || read.Status != ACMEDNS01ChallengeIntentDesired || read.ValueFingerprint != intent.ValueFingerprint {
		t.Fatalf("stored compiled intent = %#v err=%v", read, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.audits), rawValue) {
		t.Fatalf("compile desired-state audit leaked raw ACME DNS-01 value: %#v", st.audits)
	}
}

func TestACMEDNS01ChallengeIntentCompileRequiresRetainedPublicationIdentityProof(t *testing.T) {
	ctx := context.Background()

	t.Run("present desired compile", func(t *testing.T) {
		st := NewSeedStore()
		baseline, err := st.GetZoneDesiredState(ctx, "z2")
		if err != nil {
			t.Fatalf("GetZoneDesiredState baseline: %v", err)
		}
		managed, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
			SchemaVersion:           models.ZoneChangeSetSchemaVersion,
			CanonicalizerVersion:    dns.CanonicalizerVersion,
			ExpectedZoneGeneration:  baseline.ZoneGeneration,
			ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
			Operations: []models.ZoneChangeSetOperation{{
				Action: models.ZoneChangeSetReplace,
				Name:   "_acme-challenge.app",
				Type:   models.RecordTypeTXT,
				TTL:    300,
				Values: []string{"manual-proof-sibling"},
			}},
			IdempotencyKey: "acme-dns01-compile-retained-proof-baseline",
			RequestHash:    strings.Repeat("5", 64),
		}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
		if err != nil {
			t.Fatalf("manage zone baseline: %v", err)
		}
		const rawValue = "EcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
		input := validACMEDNS01ChallengeIntentInput()
		input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
		input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
		input.TTL = 60
		input.IdempotencyKey = "acme-dns01-compile-retained-proof-intent"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		st.acmeDNS01ChallengeIntents[0].protectedValueKeyID = "wrong-acme-key"
		corrupted := st.acmeDNS01ChallengeIntents[0]
		auditCount := len(st.audits)

		next, updated, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
			DesiredGeneration: 7,
			DeliveryID:        "acme-dns01-delivery-compile-retained-proof",
			Values: []ACMEDNS01ChallengeIntentDesiredValue{{
				ID:               intent.ID,
				ChallengeFQDN:    intent.ChallengeFQDN,
				ValueFingerprint: intent.ValueFingerprint,
				Value:            rawValue,
				TTL:              60,
			}},
		}, acmeDNS01ChallengeIntentDesiredTestEvent())
		if !errors.Is(err, ErrConflict) || len(updated) != 0 || next.ZoneGeneration != 0 {
			t.Fatalf("compile corrupt retained proof next=%#v updated=%#v err=%v, want ErrConflict without desired state", next, updated, err)
		}
		read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || read != corrupted {
			t.Fatalf("compile corrupt retained proof mutated intent: intent=%#v err=%v", read, err)
		}
		current, err := st.GetZoneDesiredState(ctx, "z2")
		if err != nil || current.ZoneGeneration != managed.ZoneGeneration || current.DesiredZoneHash != managed.DesiredZoneHash {
			t.Fatalf("compile corrupt retained proof mutated desired state: current=%#v managed=%#v err=%v", current, managed, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("compile corrupt retained proof wrote audit")
		}
	})

	t.Run("cleanup desired compile", func(t *testing.T) {
		st := NewSeedStore()
		baseline, err := st.GetZoneDesiredState(ctx, "z2")
		if err != nil {
			t.Fatalf("GetZoneDesiredState baseline: %v", err)
		}
		managed, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
			SchemaVersion:           models.ZoneChangeSetSchemaVersion,
			CanonicalizerVersion:    dns.CanonicalizerVersion,
			ExpectedZoneGeneration:  baseline.ZoneGeneration,
			ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
			Operations: []models.ZoneChangeSetOperation{{
				Action: models.ZoneChangeSetReplace,
				Name:   "_acme-challenge.app",
				Type:   models.RecordTypeTXT,
				TTL:    300,
				Values: []string{"manual-proof-sibling"},
			}},
			IdempotencyKey: "acme-dns01-cleanup-compile-retained-proof-baseline",
			RequestHash:    strings.Repeat("6", 64),
		}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
		if err != nil {
			t.Fatalf("manage zone baseline: %v", err)
		}
		const rawValue = "FcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
		input := validACMEDNS01ChallengeIntentInput()
		input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
		input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
		input.TTL = 60
		input.IdempotencyKey = "acme-dns01-cleanup-compile-retained-proof-intent"
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		published, updated, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
			DesiredGeneration: 9,
			DeliveryID:        "acme-dns01-delivery-compile-retained-proof-publish",
			Values: []ACMEDNS01ChallengeIntentDesiredValue{{
				ID:               intent.ID,
				ChallengeFQDN:    intent.ChallengeFQDN,
				ValueFingerprint: intent.ValueFingerprint,
				Value:            rawValue,
				TTL:              60,
			}},
		}, acmeDNS01ChallengeIntentDesiredTestEvent())
		if err != nil || len(updated) != 1 || published.ZoneGeneration != managed.ZoneGeneration+1 {
			t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState updated=%#v published=%#v err=%v", updated, published, err)
		}
		st.mu.Lock()
		if _, err := st.markACMEDNS01ChallengeIntentsQueuedForDeliveryLocked("acme-dns01-delivery-compile-retained-proof-publish", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
			st.mu.Unlock()
			t.Fatalf("queue ACME intent: %v", err)
		}
		if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked("acme-dns01-delivery-compile-retained-proof-publish", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
			st.mu.Unlock()
			t.Fatalf("acknowledge ACME intent: %v", err)
		}
		if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked("acme-dns01-delivery-compile-retained-proof-publish", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
			st.mu.Unlock()
			t.Fatalf("mark ACME intent observation pending: %v", err)
		}
		st.mu.Unlock()
		if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved: %v", err)
		}
		if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested: %v", err)
		}
		for index := range st.acmeDNS01ChallengeIntents {
			if st.acmeDNS01ChallengeIntents[index].ID == intent.ID {
				st.acmeDNS01ChallengeIntents[index].protectedValueKeyID = "wrong-acme-key"
				break
			}
		}
		corrupted, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil {
			t.Fatalf("GetACMEDNS01ChallengeIntent corrupted: %v", err)
		}
		auditCount := len(st.audits)
		current, err := st.GetZoneDesiredState(ctx, "z2")
		if err != nil {
			t.Fatalf("GetZoneDesiredState before cleanup compile: %v", err)
		}

		cleanup, cleanupUpdated, err := st.CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
			DesiredGeneration: 10,
			DeliveryID:        "acme-dns01-delivery-compile-retained-proof-cleanup",
			Values: []ACMEDNS01ChallengeIntentDesiredValue{{
				ID:               intent.ID,
				ChallengeFQDN:    intent.ChallengeFQDN,
				ValueFingerprint: intent.ValueFingerprint,
				Value:            rawValue,
				TTL:              60,
			}},
		}, acmeDNS01ChallengeIntentCleanupDesiredTestEvent())
		if !errors.Is(err, ErrConflict) || len(cleanupUpdated) != 0 || cleanup.ZoneGeneration != 0 {
			t.Fatalf("cleanup compile corrupt retained proof cleanup=%#v updated=%#v err=%v, want ErrConflict without desired state", cleanup, cleanupUpdated, err)
		}
		read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || read != corrupted {
			t.Fatalf("cleanup compile corrupt retained proof mutated intent: intent=%#v err=%v", read, err)
		}
		after, err := st.GetZoneDesiredState(ctx, "z2")
		if err != nil || after.ZoneGeneration != current.ZoneGeneration || after.DesiredZoneHash != current.DesiredZoneHash {
			t.Fatalf("cleanup compile corrupt retained proof mutated desired state: after=%#v before=%#v err=%v", after, current, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("cleanup compile corrupt retained proof wrote audit")
		}
	})
}

func TestACMEDNS01ChallengeIntentCompileDesiredStateRejectsPaddedProofFields(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name   string
		mutate func(*ACMEDNS01ChallengeIntentDesiredValue)
	}{
		{
			name: "padded challenge fqdn",
			mutate: func(value *ACMEDNS01ChallengeIntentDesiredValue) {
				value.ChallengeFQDN = " " + value.ChallengeFQDN + " "
			},
		},
		{
			name: "padded value fingerprint",
			mutate: func(value *ACMEDNS01ChallengeIntentDesiredValue) {
				value.ValueFingerprint = " " + value.ValueFingerprint + " "
			},
		},
		{
			name: "padded value",
			mutate: func(value *ACMEDNS01ChallengeIntentDesiredValue) {
				value.Value = " " + value.Value + " "
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := NewSeedStore()
			baseline, err := st.GetZoneDesiredState(ctx, "z2")
			if err != nil {
				t.Fatalf("GetZoneDesiredState baseline: %v", err)
			}
			managed, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
				SchemaVersion:           models.ZoneChangeSetSchemaVersion,
				CanonicalizerVersion:    dns.CanonicalizerVersion,
				ExpectedZoneGeneration:  baseline.ZoneGeneration,
				ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
				Operations: []models.ZoneChangeSetOperation{{
					Action: models.ZoneChangeSetReplace,
					Name:   "_acme-challenge.app",
					Type:   models.RecordTypeTXT,
					TTL:    300,
					Values: []string{"manual-proof-sibling"},
				}},
				IdempotencyKey: "acme-dns01-compile-exactness-baseline-" + strings.ReplaceAll(test.name, " ", "-"),
				RequestHash:    strings.Repeat("4", 64),
			}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
			if err != nil {
				t.Fatalf("manage zone baseline: %v", err)
			}
			const rawValue = "DcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
			input := validACMEDNS01ChallengeIntentInput()
			input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
			input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
			input.TTL = 60
			input.IdempotencyKey = "acme-dns01-compile-exactness-intent-" + strings.ReplaceAll(test.name, " ", "-")
			intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
			if err != nil {
				t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
			}
			value := ACMEDNS01ChallengeIntentDesiredValue{
				ID:               intent.ID,
				ChallengeFQDN:    intent.ChallengeFQDN,
				ValueFingerprint: intent.ValueFingerprint,
				Value:            rawValue,
				TTL:              60,
			}
			test.mutate(&value)
			auditCount := len(st.audits)
			next, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
				DesiredGeneration: 7,
				DeliveryID:        "acme-dns01-delivery-compile-exactness-" + strings.ReplaceAll(test.name, " ", "-"),
				Values:            []ACMEDNS01ChallengeIntentDesiredValue{value},
			}, acmeDNS01ChallengeIntentDesiredTestEvent())
			if !errors.Is(err, ErrConflict) || len(intents) != 0 || next.ZoneGeneration != 0 {
				t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState error=%v intents=%#v next=%#v, want ErrConflict without desired state", err, intents, next)
			}
			read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
			if err != nil || read.Status != ACMEDNS01ChallengeIntentRequested || read.DesiredGeneration != 0 || read.DeliveryID != "" {
				t.Fatalf("compile exactness mutated intent: intent=%#v err=%v", read, err)
			}
			current, err := st.GetZoneDesiredState(ctx, "z2")
			if err != nil || current.ZoneGeneration != managed.ZoneGeneration || current.DesiredZoneHash != managed.DesiredZoneHash {
				t.Fatalf("compile exactness mutated desired state: current=%#v managed=%#v err=%v", current, managed, err)
			}
			if len(st.audits) != auditCount {
				t.Fatalf("compile exactness wrote audit on rejected input")
			}
		})
	}
}

func TestACMEDNS01ChallengeIntentRequestedListAndCompileRejectFutureProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	managed, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  baseline.ZoneGeneration,
		ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "@",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{"managed-zone-baseline"},
		}},
		IdempotencyKey: "acme-dns01-requested-proof-baseline",
		RequestHash:    strings.Repeat("8", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("manage zone baseline: %v", err)
	}
	const rawValue = "UhCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-future-delivery"
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = time.Now().UTC().Format(time.RFC3339Nano)
	st.mu.Unlock()

	listed, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", time.Now().UTC())
	if err != nil || len(listed) != 0 {
		t.Fatalf("requested listing with future delivery proof = %#v err=%v, want ignored retained proof", listed, err)
	}
	next, updated, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 43,
		DeliveryID:        "acme-dns01-delivery-043",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            rawValue,
			TTL:              intent.TTL,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err == nil || len(updated) != 0 || next.ZoneGeneration != 0 {
		t.Fatalf("compile requested with future delivery proof next=%#v updated=%#v err=%v, want conflict", next, updated, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentRequested || retained.DesiredGeneration != 42 ||
		retained.DeliveryID != "acme-dns01-future-delivery" || managed.ZoneGeneration == 0 {
		t.Fatalf("future proof compile changed retained intent or invalid baseline: intent=%#v managed=%#v err=%v", retained, managed, err)
	}
}

func TestACMEDNS01ChallengeIntentProtectedValueListsRejectFutureNow(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	input := validACMEDNS01ChallengeIntentInput()
	input.IdempotencyKey = "acme-dns01-list-future-now"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}

	auditCount := len(st.audits)
	listed, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", now.Add(time.Hour))
	if !errors.Is(err, ErrConflict) || len(listed) != 0 {
		t.Fatalf("requested list with future now = %#v err=%v, want ErrConflict without values", listed, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentRequested || retained.DesiredGeneration != 0 || retained.DeliveryID != "" {
		t.Fatalf("future requested-list now mutated intent: intent=%#v err=%v", retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatalf("future requested-list now wrote audit")
	}

	formatted := now.Format(time.RFC3339Nano)
	st.mu.Lock()
	st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupRequested
	st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
	st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-list-future-now-delivery"
	st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = formatted
	st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = formatted
	st.acmeDNS01ChallengeIntents[0].ObservedAt = formatted
	st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = formatted
	beforeCleanup := st.acmeDNS01ChallengeIntents[0]
	auditCount = len(st.audits)
	st.mu.Unlock()

	listed, err = st.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", now.Add(time.Hour))
	if !errors.Is(err, ErrConflict) || len(listed) != 0 {
		t.Fatalf("cleanup list with future now = %#v err=%v, want ErrConflict without values", listed, err)
	}
	retained, err = st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained != beforeCleanup {
		t.Fatalf("future cleanup-list now mutated intent: before=%#v intent=%#v err=%v", beforeCleanup, retained, err)
	}
	if len(st.audits) != auditCount {
		t.Fatalf("future cleanup-list now wrote audit")
	}
}

func TestACMEDNS01ChallengeIntentRequestedListRejectsCorruptPublicationProof(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name   string
		mutate func(*ACMEDNS01ChallengeIntent)
	}{
		{name: "comma intent id", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ID = "adci,requested-proof"
		}},
		{name: "control intent id", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ID = "adci\nrequested-proof"
		}},
		{name: "out of zone challenge", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ChallengeFQDN = "_acme-challenge.prod.example.net."
		}},
		{name: "malformed fingerprint", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ValueFingerprint = strings.Repeat("g", 64)
		}},
		{name: "wrong owner", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.Owner = "manual"
		}},
		{name: "malformed requester", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.RequesterIdentity = "securecomm-acme\n"
		}},
		{name: "comma requester", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.RequesterIdentity = "securecomm,acme"
		}},
		{name: "malformed idempotency key", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.IdempotencyKey = "acme-dns01,requested-publication-proof"
		}},
		{name: "malformed certificate request", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.CertificateRequestID = "certreq\n001"
		}},
		{name: "malformed correlation", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.CorrelationID = "correlation\n001"
		}},
		{name: "invalid ttl", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.TTL = 301
		}},
		{name: "protected value key drift", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.protectedValueKeyID = "other-acme-key"
		}},
		{name: "plaintext protected value", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.protectedValue = "raw-acme-token"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := NewSeedStore()
			input := validACMEDNS01ChallengeIntentInput()
			input.IdempotencyKey = "acme-dns01-requested-publication-proof-" + strings.ReplaceAll(test.name, " ", "-")
			intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
			if err != nil {
				t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
			}
			test.mutate(&st.acmeDNS01ChallengeIntents[0])

			listed, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", time.Now().UTC())
			if err != nil {
				t.Fatalf("ListRequestedACMEDNS01ChallengeIntentProtectedValues: %v", err)
			}
			if len(listed) != 0 {
				t.Fatalf("listed corrupt requested publication proof for intent %s: %#v", intent.ID, listed)
			}
		})
	}
}

func TestACMEDNS01ChallengeIntentCompileDesiredStateRejectsManualValueCollision(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	const rawValue = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	managed, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{rawValue},
		}},
		IdempotencyKey: "acme-dns01-manual-collision-baseline", RequestHash: strings.Repeat("4", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("manage zone manual collision baseline: %v", err)
	}
	input := validACMEDNS01ChallengeIntentInput()
	input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
	input.TTL = 60
	input.IdempotencyKey = "acme-dns01-manual-collision-intent"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent collision: %v", err)
	}
	next, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 8,
		DeliveryID:        "acme-dns01-delivery-008",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            rawValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if !errors.Is(err, ErrConflict) || len(intents) != 0 || next.ZoneID != "" {
		t.Fatalf("manual value collision compile = next=%#v intents=%#v err=%v, want ErrConflict with no output", next, intents, err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentRequested || retained.DesiredGeneration != 0 || retained.DeliveryID != "" {
		t.Fatalf("manual value collision mutated intent = %#v err=%v", retained, err)
	}
	after, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil || after.ZoneGeneration != managed.ZoneGeneration || after.DesiredZoneHash != managed.DesiredZoneHash {
		t.Fatalf("manual value collision mutated desired state: before=%#v after=%#v err=%v", managed, after, err)
	}
}

func TestACMEDNS01ChallengeIntentCompileCleanupDesiredStateRemovesExactValueOnly(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	managed, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{"manual-proof-sibling"},
		}},
		IdempotencyKey: "acme-dns01-cleanup-compile-baseline", RequestHash: strings.Repeat("3", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("manage zone baseline: %v", err)
	}
	const cleanupValue = "BcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const retainedValue = "ZcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ChallengeFQDN = "_acme-challenge.app.prod.corp.internal."
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(cleanupValue)
	input.TTL = 60
	input.IdempotencyKey = "acme-dns01-cleanup-compile-intent-1"
	cleanupIntent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent cleanup: %v", err)
	}
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(retainedValue)
	input.IdempotencyKey = "acme-dns01-cleanup-compile-intent-2"
	retainedIntent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent retained: %v", err)
	}
	published, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 9,
		DeliveryID:        "acme-dns01-delivery-009",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               cleanupIntent.ID,
			ChallengeFQDN:    cleanupIntent.ChallengeFQDN,
			ValueFingerprint: cleanupIntent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}, {
			ID:               retainedIntent.ID,
			ChallengeFQDN:    retainedIntent.ChallengeFQDN,
			ValueFingerprint: retainedIntent.ValueFingerprint,
			Value:            retainedValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil || len(intents) != 2 {
		t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState intents=%#v err=%v", intents, err)
	}
	if published.ZoneGeneration != managed.ZoneGeneration+1 {
		t.Fatalf("published generation=%d, want %d", published.ZoneGeneration, managed.ZoneGeneration+1)
	}
	st.mu.Lock()
	if _, err := st.markACMEDNS01ChallengeIntentsQueuedForDeliveryLocked("acme-dns01-delivery-009", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("queue ACME intents: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked("acme-dns01-delivery-009", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("acknowledge ACME intents: %v", err)
	}
	if _, err := st.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked("acme-dns01-delivery-009", 9, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil {
		st.mu.Unlock()
		t.Fatalf("mark ACME intents observation pending: %v", err)
	}
	st.mu.Unlock()
	for _, intent := range []ACMEDNS01ChallengeIntent{cleanupIntent, retainedIntent} {
		if _, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, "z2", intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent()); err != nil {
			t.Fatalf("MarkACMEDNS01ChallengeIntentsObserved(%s): %v", intent.ID, err)
		}
	}
	expiredAt := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	for index := range st.acmeDNS01ChallengeIntents {
		if st.acmeDNS01ChallengeIntents[index].ID == cleanupIntent.ID {
			st.acmeDNS01ChallengeIntents[index].ExpiresAt = expiredAt
			break
		}
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, "z2", cleanupIntent.ChallengeFQDN, cleanupIntent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested expired observed intent: %v", err)
	}
	listed, err := st.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", time.Now().UTC())
	if err != nil || len(listed) != 1 || listed[0].ID != cleanupIntent.ID || listed[0].ProtectedValue == "" {
		t.Fatalf("ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues for expired cleanup = %#v err=%v", listed, err)
	}
	cleanup, updated, err := st.CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx, "z2", ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 10,
		DeliveryID:        "acme-dns01-delivery-010",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               cleanupIntent.ID,
			ChallengeFQDN:    cleanupIntent.ChallengeFQDN,
			ValueFingerprint: cleanupIntent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentCleanupDesiredTestEvent())
	if err != nil {
		t.Fatalf("CompileACMEDNS01ChallengeIntentCleanupDesiredState expired observed intent: %v", err)
	}
	if cleanup.ZoneGeneration != published.ZoneGeneration+1 || cleanup.DesiredZoneHash == published.DesiredZoneHash {
		t.Fatalf("cleanup desired state generation/hash = %d/%s, previous=%d/%s", cleanup.ZoneGeneration, cleanup.DesiredZoneHash, published.ZoneGeneration, published.DesiredZoneHash)
	}
	compiled := zoneDesiredRecordSetByKey(t, cleanup, "_acme-challenge.app", models.RecordTypeTXT)
	if len(compiled.Values) != 2 ||
		!containsString(compiled.Values, retainedValue) ||
		!containsString(compiled.Values, "manual-proof-sibling") ||
		containsString(compiled.Values, cleanupValue) {
		t.Fatalf("cleanup compiled ACME TXT RRset = %#v, want retained ACME plus manual sibling only", compiled)
	}
	if len(updated) != 1 || updated[0].ID != cleanupIntent.ID ||
		updated[0].Status != ACMEDNS01ChallengeIntentCleanupDesired ||
		updated[0].CleanupGeneration != 10 ||
		updated[0].DeliveryID != "acme-dns01-delivery-010" ||
		updated[0].DesiredGeneration != 9 ||
		updated[0].ObservedAt == "" ||
		updated[0].CleanupRequestedAt == "" {
		t.Fatalf("cleanup desired intents = %#v, want cleanup delivery binding with observed proof retained", updated)
	}
	storedCleanup, err := st.GetACMEDNS01ChallengeIntent(ctx, cleanupIntent.ID)
	if err != nil || storedCleanup.Status != ACMEDNS01ChallengeIntentCleanupDesired {
		t.Fatalf("stored cleanup intent = %#v err=%v", storedCleanup, err)
	}
	storedRetained, err := st.GetACMEDNS01ChallengeIntent(ctx, retainedIntent.ID)
	if err != nil || storedRetained.Status != ACMEDNS01ChallengeIntentObserved {
		t.Fatalf("stored retained intent = %#v err=%v, want observed and not cleaned", storedRetained, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.audits), cleanupValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.audits), retainedValue) {
		t.Fatalf("cleanup desired audit leaked raw ACME DNS-01 values: %#v", st.audits)
	}
}

func TestACMEDNS01ChallengeIntentCleanupRequestedListRejectsCorruptPublicationProof(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	for _, test := range []struct {
		name   string
		mutate func(*ACMEDNS01ChallengeIntent)
	}{
		{name: "comma intent id", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ID = "adci,cleanup-proof"
		}},
		{name: "control intent id", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ID = "adci\ncleanup-proof"
		}},
		{name: "out of zone challenge", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ChallengeFQDN = "_acme-challenge.prod.example.net."
		}},
		{name: "malformed fingerprint", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ValueFingerprint = strings.Repeat("g", 64)
		}},
		{name: "wrong owner", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.Owner = "manual"
		}},
		{name: "malformed requester", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.RequesterIdentity = "securecomm-acme\n"
		}},
		{name: "comma requester", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.RequesterIdentity = "securecomm,acme"
		}},
		{name: "malformed idempotency key", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.IdempotencyKey = "acme-dns01,cleanup-publication-proof"
		}},
		{name: "invalid ttl", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.TTL = 301
		}},
		{name: "protected value key drift", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.protectedValueKeyID = "other-acme-key"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := NewSeedStore()
			input := validACMEDNS01ChallengeIntentInput()
			input.IdempotencyKey = "acme-dns01-cleanup-publication-proof-" + strings.ReplaceAll(test.name, " ", "-")
			intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
			if err != nil {
				t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
			}
			st.acmeDNS01ChallengeIntents[0].Status = ACMEDNS01ChallengeIntentCleanupRequested
			st.acmeDNS01ChallengeIntents[0].DesiredGeneration = 42
			st.acmeDNS01ChallengeIntents[0].DeliveryID = "acme-dns01-delivery-042"
			st.acmeDNS01ChallengeIntents[0].AgentAcknowledgedAt = now.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[0].ObservationPendingAt = now.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[0].ObservedAt = now.Format(time.RFC3339Nano)
			st.acmeDNS01ChallengeIntents[0].CleanupRequestedAt = now.Format(time.RFC3339Nano)
			test.mutate(&st.acmeDNS01ChallengeIntents[0])

			listed, err := st.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "z2", time.Now().UTC())
			if err != nil {
				t.Fatalf("ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues: %v", err)
			}
			if len(listed) != 0 {
				t.Fatalf("listed corrupt cleanup publication proof for intent %s: %#v", intent.ID, listed)
			}
		})
	}
}

func TestACMEDNS01ChallengeIntentMarkQueuedValidationFailsClosed(t *testing.T) {
	ctx := context.Background()
	t.Run("requested intent", func(t *testing.T) {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
		}
		auditCount := len(st.audits)
		if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); !errors.Is(err, ErrConflict) {
			t.Fatalf("requested queued transition error=%v, want ErrConflict", err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained.Status != ACMEDNS01ChallengeIntentRequested || retained.DesiredGeneration != 0 || retained.DeliveryID != "" {
			t.Fatalf("requested transition mutated intent: intent=%#v err=%v", retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatal("requested transition wrote audit on rejected queued transition")
		}
	})

	for _, test := range []struct {
		name   string
		mutate func(*ACMEDNS01ChallengeIntent)
	}{
		{name: "zero generation", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.DesiredGeneration = 0
		}},
		{name: "invalid delivery id", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.DeliveryID = "acme\nid"
		}},
		{name: "expired", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
		}},
		{name: "future agent acknowledgement marker", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.AgentAcknowledgedAt = time.Now().UTC().Format(time.RFC3339Nano)
		}},
		{name: "future observation marker", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.ObservationPendingAt = time.Now().UTC().Format(time.RFC3339Nano)
		}},
		{name: "future cleanup marker", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.CleanupRequestedAt = time.Now().UTC().Format(time.RFC3339Nano)
		}},
		{name: "failure marker", mutate: func(intent *ACMEDNS01ChallengeIntent) {
			intent.FailureCode = "agent_failed"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := NewSeedStore()
			intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
			if err != nil {
				t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
			}
			desiredInput := ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 42, DeliveryID: "acme-dns01-delivery-042"}
			if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, desiredInput, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
				t.Fatalf("MarkACMEDNS01ChallengeIntentDesired: %v", err)
			}
			before := st.acmeDNS01ChallengeIntents[0]
			test.mutate(&st.acmeDNS01ChallengeIntents[0])
			corrupted := st.acmeDNS01ChallengeIntents[0]
			auditCount := len(st.audits)
			if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); !errors.Is(err, ErrConflict) {
				t.Fatalf("%s queued transition error=%v, want ErrConflict", test.name, err)
			}
			retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
			if err != nil || retained != corrupted || retained.Status != ACMEDNS01ChallengeIntentDesired {
				t.Fatalf("%s transition mutated intent: before=%#v retained=%#v err=%v", test.name, before, retained, err)
			}
			if len(st.audits) != auditCount {
				t.Fatalf("%s wrote audit on rejected queued transition", test.name)
			}
		})
	}
}

func zoneDesiredRecordSetByKey(t *testing.T, state models.ZoneDesiredState, name string, recordType models.RecordType) models.ZoneDesiredRecordSet {
	t.Helper()
	for _, recordSet := range state.RecordSets {
		if recordSet.Name == name && recordSet.Type == recordType {
			return recordSet
		}
	}
	t.Fatalf("record set %s|%s not found in %#v", name, recordType, state.RecordSets)
	return models.ZoneDesiredRecordSet{}
}

func TestACMEDNS01ChallengeIntentMarkDesiredValidationFailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name  string
		input ACMEDNS01ChallengeIntentDesiredInput
	}{
		{name: "zero generation", input: ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 0, DeliveryID: "acme-dns01-delivery-001"}},
		{name: "negative generation", input: ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: -1, DeliveryID: "acme-dns01-delivery-001"}},
		{name: "empty delivery id", input: ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 1, DeliveryID: ""}},
		{name: "padded delivery id", input: ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 1, DeliveryID: " acme-dns01-delivery-001"}},
		{name: "comma delivery id", input: ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 1, DeliveryID: "acme-dns01-delivery,001"}},
		{name: "control delivery id", input: ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 1, DeliveryID: "acme\nid"}},
		{name: "oversized delivery id", input: ACMEDNS01ChallengeIntentDesiredInput{DesiredGeneration: 1, DeliveryID: strings.Repeat("d", 129)}},
	} {
		st := NewSeedStore()
		intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
		if err != nil {
			t.Fatalf("%s create intent: %v", test.name, err)
		}
		auditCount := len(st.audits)
		if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, test.input, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s error=%v, want ErrConflict", test.name, err)
		}
		retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
		if err != nil || retained.Status != ACMEDNS01ChallengeIntentRequested || retained.DesiredGeneration != 0 || retained.DeliveryID != "" {
			t.Fatalf("%s mutated intent after rejected desired transition: intent=%#v err=%v", test.name, retained, err)
		}
		if len(st.audits) != auditCount {
			t.Fatalf("%s wrote audit on rejected desired transition", test.name)
		}
	}
}

func TestACMEDNS01ChallengeIntentMarkDesiredRejectsExpiredRequestedIntent(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	st.acmeDNS01ChallengeIntents[0].ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: 1, DeliveryID: "acme-dns01-delivery-expired",
	}, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired requested desired transition error=%v, want ErrConflict", err)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != ACMEDNS01ChallengeIntentRequested || retained.DesiredGeneration != 0 || retained.DeliveryID != "" {
		t.Fatalf("expired transition mutated intent: intent=%#v err=%v", retained, err)
	}
}

func TestACMEDNS01ChallengeIntentValidationFailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name  string
		input func() ACMEDNS01ChallengeIntentCreate
	}{
		{
			name: "non acme challenge fqdn",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ChallengeFQDN = "www.prod.corp.internal."
				return input
			},
		},
		{
			name: "relative challenge name",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ChallengeFQDN = "_acme-challenge"
				return input
			},
		},
		{
			name: "outside zone",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ChallengeFQDN = "_acme-challenge.other.corp.internal."
				return input
			},
		},
		{
			name: "uppercase fqdn",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ChallengeFQDN = "_acme-challenge.Prod.corp.internal."
				return input
			},
		},
		{
			name: "wildcard fqdn",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ChallengeFQDN = "_acme-challenge.*.prod.corp.internal."
				return input
			},
		},
		{
			name: "raw challenge instead of fingerprint",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ValueFingerprint = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
				return input
			},
		},
		{
			name: "padded fingerprint",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ValueFingerprint = " " + input.ValueFingerprint + " "
				return input
			},
		},
		{
			name: "missing protected value",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ProtectedValue = ""
				return input
			},
		},
		{
			name: "raw protected value",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ProtectedValue = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
				return input
			},
		},
		{
			name: "padded protected value",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ProtectedValue = " " + input.ProtectedValue + " "
				return input
			},
		},
		{
			name: "protected value key mismatch",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ProtectedValueKeyID = "different-acme-key"
				return input
			},
		},
		{
			name: "control protected value key id",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ProtectedValueKeyID = "acme\nkey"
				return input
			},
		},
		{
			name: "padded protected value key id",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ProtectedValueKeyID = " " + input.ProtectedValueKeyID + " "
				return input
			},
		},
		{
			name: "uppercase fingerprint",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ValueFingerprint = strings.Repeat("A", 64)
				return input
			},
		},
		{
			name: "invalid owner",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.Owner = "cert-manager"
				return input
			},
		},
		{
			name: "padded owner",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.Owner = " " + input.Owner + " "
				return input
			},
		},
		{
			name: "invalid ttl",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.TTL = 301
				return input
			},
		},
		{
			name: "expired",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.ExpiresAt = time.Now().UTC().Add(-time.Minute)
				return input
			},
		},
		{
			name: "invalid idempotency key",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.IdempotencyKey = "short"
				return input
			},
		},
		{
			name: "comma idempotency key",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.IdempotencyKey = "acme-dns01,intent-create-001"
				return input
			},
		},
		{
			name: "control requester",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.RequesterIdentity = "securecomm\nacme"
				return input
			},
		},
		{
			name: "padded requester",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.RequesterIdentity = " " + input.RequesterIdentity + " "
				return input
			},
		},
		{
			name: "comma requester",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.RequesterIdentity = "securecomm,acme"
				return input
			},
		},
		{
			name: "padded certificate request identity",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.CertificateRequestID = " " + input.CertificateRequestID + " "
				return input
			},
		},
		{
			name: "comma certificate request identity",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.CertificateRequestID = "certreq-20260724,001"
				return input
			},
		},
		{
			name: "padded correlation identity",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.CorrelationID = " " + input.CorrelationID + " "
				return input
			},
		},
		{
			name: "comma correlation identity",
			input: func() ACMEDNS01ChallengeIntentCreate {
				input := validACMEDNS01ChallengeIntentInput()
				input.CorrelationID = "acme-correlation,001"
				return input
			},
		},
	} {
		st := NewSeedStore()
		if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, test.input(), acmeDNS01ChallengeIntentCreateTestEvent()); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s error=%v, want ErrConflict", test.name, err)
		}
		if len(st.acmeDNS01ChallengeIntents) != 0 || len(st.audits) != 0 {
			t.Fatalf("%s mutated store/audit on rejected input", test.name)
		}
	}
}

func TestACMEDNS01ChallengeIntentAuditEvidenceFailsClosed(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.present", Result: "success",
	}); err == nil {
		t.Fatal("CreateACMEDNS01ChallengeIntent accepted unrelated audit action")
	}
	if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "failure",
	}); err == nil {
		t.Fatal("CreateACMEDNS01ChallengeIntent accepted failed audit result")
	}
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, validACMEDNS01ChallengeIntentInput(), acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent valid: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: 1, DeliveryID: "acme-dns01-delivery-audit",
	}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "success"}); err == nil {
		t.Fatal("MarkACMEDNS01ChallengeIntentDesired accepted create audit action")
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.desired", Result: "success",
	}); err == nil {
		t.Fatal("MarkACMEDNS01ChallengeIntentQueued accepted desired audit action")
	}
	if _, err := st.GetACMEDNS01ChallengeIntent(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing intent error=%v, want ErrNotFound", err)
	}
}

func validACMEDNS01ChallengeIntentInput() ACMEDNS01ChallengeIntentCreate {
	return ACMEDNS01ChallengeIntentCreate{
		ZoneID:               "z2",
		ChallengeFQDN:        "_acme-challenge.prod.corp.internal.",
		ValueFingerprint:     strings.Repeat("a", 64),
		ProtectedValue:       validACMEDNS01ProtectedValue("acme-key"),
		ProtectedValueKeyID:  "acme-key",
		Owner:                acmeDNS01RecordOwner,
		RequesterIdentity:    "securecomm-acme",
		CertificateRequestID: "certreq-20260724-001",
		TTL:                  60,
		ExpiresAt:            time.Now().UTC().Add(15 * time.Minute),
		IdempotencyKey:       "acme-dns01-intent-create-001",
		CorrelationID:        "acme-correlation-001",
	}
}

func setACMEDNS01IntentExpiresAtForTest(intent *ACMEDNS01ChallengeIntent, expiresAt time.Time) {
	expiresAt = expiresAt.UTC()
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err == nil && !expiresAt.After(presentRequestedAt) {
		presentRequestedAt = expiresAt.Add(-time.Minute)
		intent.PresentRequestedAt = presentRequestedAt.Format(time.RFC3339Nano)
		intent.CreatedAt = presentRequestedAt.Format(time.RFC3339Nano)
		if updatedAt, err := time.Parse(time.RFC3339Nano, intent.UpdatedAt); err != nil || updatedAt.Before(presentRequestedAt) {
			intent.UpdatedAt = presentRequestedAt.Format(time.RFC3339Nano)
		}
	}
	intent.ExpiresAt = expiresAt.Format(time.RFC3339Nano)
}

func validACMEDNS01ProtectedValue(keyID string) string {
	return `{"algorithm":"AES-256-GCM","keyId":"` + keyID + `","nonce":"nonce-for-` + keyID + `","ciphertext":"ciphertext-for-` + keyID + `"}`
}

func acmeDNS01ChallengeIntentCreateTestEvent() audit.Event {
	return audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "success",
	}
}

func acmeDNS01ChallengeIntentDesiredTestEvent() audit.Event {
	return audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.desired", Result: "success",
	}
}

func acmeDNS01ChallengeIntentQueuedTestEvent() audit.Event {
	return audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.queued", Result: "success",
	}
}

func acmeDNS01ChallengeIntentObservedTestEvent() audit.Event {
	return audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.observed", Result: "success",
	}
}

func acmeDNS01ChallengeIntentExpiredTestEvent() audit.Event {
	return audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.expired", Result: "success",
	}
}

func acmeDNS01ChallengeIntentCleanupRequestedTestEvent() audit.Event {
	return audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.cleanup_requested", Result: "success",
	}
}

func acmeDNS01ChallengeIntentCleanupDesiredTestEvent() audit.Event {
	return audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.cleanup_desired", Result: "success",
	}
}

func acmeDNS01ChallengeIntentCleanedTestEvent() audit.Event {
	return audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.cleaned", Result: "success",
	}
}

func acmeDNS01ChallengeIntentNodeApplyTestEvent() audit.Event {
	return audit.Event{
		ActorID: "node-agent-1", ActorType: "node", Action: "node.config.apply", Result: "success",
	}
}
