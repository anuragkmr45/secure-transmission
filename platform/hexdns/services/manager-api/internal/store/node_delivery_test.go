package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/signing"
)

func TestSeedNodeDesiredStateZoneDeliveryFencesAreAtomicMonotonicAndNodeBound(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	managed := makeSeedZoneManagedForDeliveryFence(t, seed, "z2", "seed-fence-z2", "a")
	now := time.Now().UTC().Truncate(time.Second)
	request := NodeDesiredStateZoneDeliveryFenceRequest{
		ZoneID: managed.ZoneID, ZoneName: managed.ZoneName,
		ZoneGeneration: managed.ZoneGeneration, DesiredZoneHash: managed.DesiredZoneHash,
	}
	first, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-auth1", []NodeDesiredStateZoneDeliveryFenceRequest{request}, now, now.Add(time.Minute))
	if err != nil || len(first) != 1 || first[0].FencingToken != 1 || first[0].ZoneEpoch != 1 || first[0].RecoveryEpoch != 1 {
		t.Fatalf("first zone delivery fence = %#v, error %v", first, err)
	}
	second, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-auth1", []NodeDesiredStateZoneDeliveryFenceRequest{request}, now.Add(time.Minute), now.Add(2*time.Minute))
	if err != nil || len(second) != 1 || second[0].FencingToken != 2 {
		t.Fatalf("second zone delivery fence = %#v, error %v", second, err)
	}
	staleTokenGeneration, err := seed.AllocateNodeDesiredStateGeneration(ctx, "node-dc1-auth1")
	if err != nil {
		t.Fatalf("allocate stale-token desired-state generation: %v", err)
	}
	if _, err := seed.SetNodeDesiredState(ctx, "node-dc1-auth1", NodeDesiredStateSet{
		ConfigVersion: "stale-zone-fence-token", Generation: staleTokenGeneration,
		Roles: []models.NodeRole{models.NodeRoleAuthPrimary}, InternalZones: []string{managed.ZoneName},
		ZoneDeliveryFences: first, IssuedAt: first[0].NotBefore,
		ExpiresAt: first[0].ExpiresAt, Nonce: "stale-zone-fence-token-delivery",
	}, audit.Event{}); !errors.Is(err, ErrZoneDeliveryFenceStale) {
		t.Fatalf("stale zone fence token commit error = %v, want ErrZoneDeliveryFenceStale", err)
	}
	retainedAfterStaleToken, err := seed.GetNodeDesiredState(ctx, "node-dc1-auth1")
	if err != nil || retainedAfterStaleToken.Generation != 0 || len(retainedAfterStaleToken.ZoneDeliveryFences) != 0 {
		t.Fatalf("stale zone fence token mutated desired state: desired=%#v error=%v", retainedAfterStaleToken, err)
	}

	managedOther := makeSeedZoneManagedForDeliveryFence(t, seed, "z3", "seed-fence-z3", "b")
	otherRequest := NodeDesiredStateZoneDeliveryFenceRequest{
		ZoneID: managedOther.ZoneID, ZoneName: managedOther.ZoneName,
		ZoneGeneration: managedOther.ZoneGeneration, DesiredZoneHash: managedOther.DesiredZoneHash,
	}
	staleBeforeCommit, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-auth1", []NodeDesiredStateZoneDeliveryFenceRequest{otherRequest}, now.Add(2*time.Minute), now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("allocate pre-race zone delivery fence: %v", err)
	}
	advancedOther, err := seed.ApplyZoneChangeSet(ctx, managedOther.ZoneID, ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: managedOther.ZoneGeneration, ExpectedDesiredZoneHash: managedOther.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "_delivery-fence-race", Type: models.RecordTypeTXT,
			TTL: 60, Values: []string{"advanced"},
		}},
		IdempotencyKey: "seed-fence-z3-advanced", RequestHash: strings.Repeat("c", 64),
	}, audit.Event{})
	if err != nil || advancedOther.ZoneGeneration != managedOther.ZoneGeneration+1 {
		t.Fatalf("advance zone after fence allocation = %#v, error %v", advancedOther, err)
	}
	deliveryGeneration, err := seed.AllocateNodeDesiredStateGeneration(ctx, "node-dc1-auth1")
	if err != nil {
		t.Fatalf("allocate stale desired-state generation: %v", err)
	}
	if _, err := seed.SetNodeDesiredState(ctx, "node-dc1-auth1", NodeDesiredStateSet{
		ConfigVersion: "stale-zone-fence", Generation: deliveryGeneration,
		Roles: []models.NodeRole{models.NodeRoleAuthPrimary}, InternalZones: []string{managedOther.ZoneName},
		ZoneDeliveryFences: staleBeforeCommit, IssuedAt: staleBeforeCommit[0].NotBefore,
		ExpiresAt: staleBeforeCommit[0].ExpiresAt, Nonce: "stale-zone-fence-delivery",
	}, audit.Event{}); !errors.Is(err, ErrZoneDeliveryFenceStale) {
		t.Fatalf("zone change between allocation and commit error = %v, want ErrZoneDeliveryFenceStale", err)
	}
	retained, err := seed.GetNodeDesiredState(ctx, "node-dc1-auth1")
	if err != nil || retained.Generation != 0 || len(retained.ZoneDeliveryFences) != 0 {
		t.Fatalf("stale zone fence mutated desired state: desired=%#v error=%v", retained, err)
	}
	staleOther := NodeDesiredStateZoneDeliveryFenceRequest{
		ZoneID: managedOther.ZoneID, ZoneName: managedOther.ZoneName,
		ZoneGeneration: advancedOther.ZoneGeneration + 1, DesiredZoneHash: advancedOther.DesiredZoneHash,
	}
	if _, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-auth1", []NodeDesiredStateZoneDeliveryFenceRequest{request, staleOther}, now.Add(2*time.Minute), now.Add(3*time.Minute)); !errors.Is(err, ErrZoneDeliveryFenceStale) {
		t.Fatalf("stale multi-zone allocation error = %v, want ErrZoneDeliveryFenceStale", err)
	}
	third, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-auth1", []NodeDesiredStateZoneDeliveryFenceRequest{request}, now.Add(3*time.Minute), now.Add(4*time.Minute))
	if err != nil || third[0].ZoneEpoch != 1 || third[0].RecoveryEpoch != 2 || third[0].FencingToken != 3 {
		t.Fatalf("failed multi-zone allocation was not atomic: fences=%#v error=%v", third, err)
	}
	recovered, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-auth1", []NodeDesiredStateZoneDeliveryFenceRequest{request}, now.Add(4*time.Minute+time.Nanosecond), now.Add(5*time.Minute))
	if err != nil || len(recovered) != 1 ||
		recovered[0].ZoneEpoch != 1 || recovered[0].RecoveryEpoch != 3 || recovered[0].FencingToken != 4 {
		t.Fatalf("expired same-node recovery renewal = %#v, error %v", recovered, err)
	}

	roles := []models.NodeRole{models.NodeRoleAuthPrimary}
	if _, err := seed.UpdateNode(ctx, "node-dc2-auth2", NodeUpdate{Roles: &roles}, audit.Event{}); err != nil {
		t.Fatalf("promote second seed node fixture: %v", err)
	}
	if _, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc2-auth2", []NodeDesiredStateZoneDeliveryFenceRequest{request}, now.Add(4*time.Minute+30*time.Second), now.Add(5*time.Minute)); !errors.Is(err, ErrZoneDeliveryFenceOwnership) {
		t.Fatalf("cross-node allocation error = %v, want ErrZoneDeliveryFenceOwnership", err)
	}
	promoted, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc2-auth2", []NodeDesiredStateZoneDeliveryFenceRequest{request}, now.Add(5*time.Minute+time.Nanosecond), now.Add(6*time.Minute))
	if err != nil || len(promoted) != 1 ||
		promoted[0].ZoneEpoch != 2 || promoted[0].RecoveryEpoch != 4 || promoted[0].FencingToken != 5 {
		t.Fatalf("expired cross-node lease promotion = %#v, error %v", promoted, err)
	}
	if _, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-auth1", []NodeDesiredStateZoneDeliveryFenceRequest{request}, now.Add(5*time.Minute+30*time.Second), now.Add(6*time.Minute)); !errors.Is(err, ErrZoneDeliveryFenceOwnership) {
		t.Fatalf("previous writer reacquired live promoted lease error = %v, want ErrZoneDeliveryFenceOwnership", err)
	}
	if _, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-resolver", []NodeDesiredStateZoneDeliveryFenceRequest{request}, now.Add(4*time.Minute), now.Add(5*time.Minute)); !errors.Is(err, ErrZoneDeliveryFenceNodeRole) {
		t.Fatalf("non-primary allocation error = %v, want ErrZoneDeliveryFenceNodeRole", err)
	}
}

func TestNormalizeNodeDesiredStateZoneDeliveryFenceRequestsRejectsDuplicateZoneNames(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	requests := []NodeDesiredStateZoneDeliveryFenceRequest{
		{
			ZoneID: "zone-a", ZoneName: "corp.internal.",
			ZoneGeneration: 1, DesiredZoneHash: strings.Repeat("a", 64),
		},
		{
			ZoneID: "zone-b", ZoneName: "corp.internal.",
			ZoneGeneration: 1, DesiredZoneHash: strings.Repeat("b", 64),
		},
	}
	if _, err := normalizeNodeDesiredStateZoneDeliveryFenceRequests(requests, now, now.Add(time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate zone-name fence requests error = %v, want ErrConflict", err)
	}
}

func TestNormalizeNodeDesiredStateZoneDeliveryFenceRequestsRejectsUnsupportedWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	requests := []NodeDesiredStateZoneDeliveryFenceRequest{{
		ZoneID: "zone-a", ZoneName: "corp.internal.",
		ZoneGeneration: 1, DesiredZoneHash: strings.Repeat("a", 64),
	}}
	if _, err := normalizeNodeDesiredStateZoneDeliveryFenceRequests(requests, now, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("max supported fence window rejected: %v", err)
	}
	if _, err := normalizeNodeDesiredStateZoneDeliveryFenceRequests(requests, now, now.Add(24*time.Hour+time.Nanosecond)); !errors.Is(err, ErrConflict) {
		t.Fatalf("unsupported fence window error = %v, want ErrConflict", err)
	}
}

func TestSeedNodeDesiredStateRejectsMismatchedFenceEnvelopeNotBefore(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	managed := makeSeedZoneManagedForDeliveryFence(t, seed, "z2", "seed-fence-not-before", "d")
	now := time.Now().UTC().Truncate(time.Second)
	fences, err := seed.AllocateNodeDesiredStateZoneDeliveryFences(ctx, "node-dc1-auth1", []NodeDesiredStateZoneDeliveryFenceRequest{{
		ZoneID: managed.ZoneID, ZoneName: managed.ZoneName,
		ZoneGeneration: managed.ZoneGeneration, DesiredZoneHash: managed.DesiredZoneHash,
	}}, now, now.Add(time.Minute))
	if err != nil || len(fences) != 1 {
		t.Fatalf("allocate zone delivery fence = %#v, error %v", fences, err)
	}
	generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, "node-dc1-auth1")
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	if _, err := seed.SetNodeDesiredState(ctx, "node-dc1-auth1", NodeDesiredStateSet{
		ConfigVersion: "mismatched-fence-not-before", Generation: generation,
		Roles: []models.NodeRole{models.NodeRoleAuthPrimary}, InternalZones: []string{managed.ZoneName},
		ZoneDeliveryFences: fences, IssuedAt: fences[0].NotBefore,
		NotBefore: now.Add(time.Second).Format(time.RFC3339Nano),
		ExpiresAt: fences[0].ExpiresAt, Nonce: "mismatched-fence-not-before-delivery",
	}, audit.Event{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched desired-state notBefore error = %v, want ErrConflict", err)
	}
	retained, err := seed.GetNodeDesiredState(ctx, "node-dc1-auth1")
	if err != nil || retained.Generation != 0 || len(retained.ZoneDeliveryFences) != 0 {
		t.Fatalf("mismatched desired-state notBefore mutated state: desired=%#v error=%v", retained, err)
	}
}

func TestSeedNodeDesiredStateRejectsUnsupportedEnvelopeWindow(t *testing.T) {
	ctx := context.Background()
	issuedAt := "2026-07-21T12:00:00Z"

	for _, test := range []struct {
		name      string
		expiresAt string
	}{
		{
			name:      "same instant expiry",
			expiresAt: "2026-07-21T12:00:00Z",
		},
		{
			name:      "backward expiry",
			expiresAt: "2026-07-21T11:59:59Z",
		},
		{
			name:      "beyond maximum envelope",
			expiresAt: "2026-07-22T12:00:00.000000001Z",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, NodeDesiredStateSet{
				ConfigVersion: "unsupported-envelope-window-" + strings.ReplaceAll(test.name, " ", "-"),
				Generation:    generation,
				Roles:         []models.NodeRole{models.NodeRoleResolver},
				IssuedAt:      issuedAt,
				ExpiresAt:     test.expiresAt,
				Nonce:         "unsupported-envelope-window-" + strings.ReplaceAll(test.name, " ", "-") + "-delivery",
			}, audit.Event{}); !errors.Is(err, ErrConflict) {
				t.Fatalf("unsupported desired-state envelope error = %v, want ErrConflict", err)
			}
			retained, err := seed.GetNodeDesiredState(ctx, nodeID)
			if err != nil || retained.Generation != 0 {
				t.Fatalf("unsupported desired-state envelope mutated state: desired=%#v error=%v", retained, err)
			}
		})
	}
}

func TestSeedNodeDesiredStateRejectsIncompleteSignatureEnvelope(t *testing.T) {
	ctx := context.Background()
	issuedAt := "2026-07-21T12:00:00Z"
	expiresAt := "2026-07-21T12:05:00Z"
	validSignature := validDesiredStateSignatureForStorageTest(issuedAt)
	for _, test := range []struct {
		name string
		edit func(*NodeDesiredStateSet)
	}{
		{
			name: "missing expiry",
			edit: func(input *NodeDesiredStateSet) {
				input.ExpiresAt = ""
			},
		},
		{
			name: "missing signature",
			edit: func(input *NodeDesiredStateSet) {
				input.Signature = nil
			},
		},
		{
			name: "mismatched signing key",
			edit: func(input *NodeDesiredStateSet) {
				input.Signature.KeyID = "manager-signing-key-v2"
			},
		},
		{
			name: "mismatched payload hash",
			edit: func(input *NodeDesiredStateSet) {
				input.Signature.PayloadHash = strings.Repeat("c", 64)
			},
		},
		{
			name: "mismatched signature time",
			edit: func(input *NodeDesiredStateSet) {
				input.Signature.SignedAt = "2026-07-21T12:00:01Z"
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			input := NodeDesiredStateSet{
				ConfigVersion: "incomplete-signature-envelope-" + strings.ReplaceAll(test.name, " ", "-"),
				Generation:    generation,
				Roles:         []models.NodeRole{models.NodeRoleResolver},
				IssuedAt:      issuedAt,
				ExpiresAt:     expiresAt,
				Nonce:         "incomplete-signature-envelope-" + strings.ReplaceAll(test.name, " ", "-") + "-delivery",
				SigningKeyID:  validSignature.KeyID,
				PayloadHash:   validSignature.PayloadHash,
				Signature:     &validSignature,
			}
			test.edit(&input)
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, input, audit.Event{}); !errors.Is(err, ErrConflict) {
				t.Fatalf("incomplete signed desired-state envelope error = %v, want ErrConflict", err)
			}
			retained, err := seed.GetNodeDesiredState(ctx, nodeID)
			if err != nil || retained.Generation != 0 {
				t.Fatalf("incomplete signed desired-state envelope mutated state: desired=%#v error=%v", retained, err)
			}
		})
	}
}

func TestSeedNodeDesiredStateRejectsMalformedSignatureEnvelope(t *testing.T) {
	ctx := context.Background()
	issuedAt := "2026-07-21T12:00:00Z"
	expiresAt := "2026-07-21T12:05:00Z"
	validSignature := validDesiredStateSignatureForStorageTest(issuedAt)
	rawPublicKey, err := base64.StdEncoding.DecodeString(validSignature.PublicKey)
	if err != nil {
		t.Fatalf("decode valid signature public key: %v", err)
	}
	rawSignature, err := base64.StdEncoding.DecodeString(validSignature.Signature)
	if err != nil {
		t.Fatalf("decode valid signature: %v", err)
	}
	for _, test := range []struct {
		name string
		edit func(*NodeDesiredStateSet)
	}{
		{
			name: "unsupported algorithm",
			edit: func(input *NodeDesiredStateSet) {
				input.Signature.Algorithm = "ed25519"
			},
		},
		{
			name: "padded signing key",
			edit: func(input *NodeDesiredStateSet) {
				input.SigningKeyID = " " + input.SigningKeyID
				input.Signature.KeyID = input.SigningKeyID
			},
		},
		{
			name: "uppercase payload hash",
			edit: func(input *NodeDesiredStateSet) {
				input.PayloadHash = strings.ToUpper(input.PayloadHash)
				input.Signature.PayloadHash = input.PayloadHash
			},
		},
		{
			name: "noncanonical signature base64",
			edit: func(input *NodeDesiredStateSet) {
				input.Signature.Signature = base64.RawStdEncoding.EncodeToString(rawSignature)
			},
		},
		{
			name: "truncated signature",
			edit: func(input *NodeDesiredStateSet) {
				input.Signature.Signature = base64.StdEncoding.EncodeToString(rawSignature[:len(rawSignature)-1])
			},
		},
		{
			name: "invalid embedded public key",
			edit: func(input *NodeDesiredStateSet) {
				input.Signature.PublicKey = base64.StdEncoding.EncodeToString(rawPublicKey[:len(rawPublicKey)-1])
			},
		},
		{
			name: "mismatched embedded public key id",
			edit: func(input *NodeDesiredStateSet) {
				mismatched := append([]byte(nil), rawPublicKey...)
				mismatched[0] ^= 1
				input.Signature.PublicKey = base64.StdEncoding.EncodeToString(mismatched)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			input := NodeDesiredStateSet{
				ConfigVersion: "malformed-signature-envelope-" + strings.ReplaceAll(test.name, " ", "-"),
				Generation:    generation,
				Roles:         []models.NodeRole{models.NodeRoleResolver},
				IssuedAt:      issuedAt,
				ExpiresAt:     expiresAt,
				Nonce:         "malformed-signature-envelope-" + strings.ReplaceAll(test.name, " ", "-") + "-delivery",
				SigningKeyID:  validSignature.KeyID,
				PayloadHash:   validSignature.PayloadHash,
				Signature:     &validSignature,
			}
			test.edit(&input)
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, input, audit.Event{}); !errors.Is(err, ErrConflict) {
				t.Fatalf("malformed signed desired-state envelope error = %v, want ErrConflict", err)
			}
			retained, err := seed.GetNodeDesiredState(ctx, nodeID)
			if err != nil || retained.Generation != 0 {
				t.Fatalf("malformed signed desired-state envelope mutated state: desired=%#v error=%v", retained, err)
			}
		})
	}
}

func TestSeedNodeDesiredStateRejectsInvalidSignaturePayload(t *testing.T) {
	ctx := context.Background()
	issuedAt := "2026-07-21T12:00:00Z"
	expiresAt := "2026-07-21T12:05:00Z"
	validSignature := validDesiredStateSignatureForStorageTest(issuedAt)
	for _, test := range []struct {
		name string
		edit func(*NodeDesiredStateSet)
	}{
		{
			name: "payload hash mismatch",
			edit: func(input *NodeDesiredStateSet) {
				input.PayloadHash = strings.Repeat("b", 64)
				input.Signature.PayloadHash = input.PayloadHash
			},
		},
		{
			name: "signature mismatch",
			edit: func(input *NodeDesiredStateSet) {
				rawSignature, err := base64.StdEncoding.DecodeString(input.Signature.Signature)
				if err != nil {
					t.Fatalf("decode signature: %v", err)
				}
				rawSignature[0] ^= 1
				input.Signature.Signature = base64.StdEncoding.EncodeToString(rawSignature)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			input := signedDesiredStateSetForStorageTest(t, nodeID, generation, "invalid-signature-payload-"+strings.ReplaceAll(test.name, " ", "-"), issuedAt, expiresAt, validSignature)
			test.edit(&input)
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, input, audit.Event{}); !errors.Is(err, ErrConflict) {
				t.Fatalf("invalid signed desired-state payload error = %v, want ErrConflict", err)
			}
			retained, err := seed.GetNodeDesiredState(ctx, nodeID)
			if err != nil || retained.Generation != 0 {
				t.Fatalf("invalid signed desired-state payload mutated state: desired=%#v error=%v", retained, err)
			}
		})
	}
}

func TestSeedNodeDesiredStateAcceptsValidEmbeddedSignaturePayload(t *testing.T) {
	ctx := context.Background()
	issuedAt := "2026-07-21T12:00:00Z"
	expiresAt := "2026-07-21T12:05:00Z"
	validSignature := validDesiredStateSignatureForStorageTest(issuedAt)
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	input := signedDesiredStateSetForStorageTest(t, nodeID, generation, "valid-embedded-signature-payload", issuedAt, expiresAt, validSignature)
	desired, err := seed.SetNodeDesiredState(ctx, nodeID, input, audit.Event{})
	if err != nil {
		t.Fatalf("valid embedded signed desired-state payload error = %v", err)
	}
	if desired.Signature == nil || desired.Signature.PayloadHash != desired.PayloadHash {
		t.Fatalf("valid embedded signed desired-state payload was not retained: %#v", desired)
	}
}

func signedDesiredStateSetForStorageTest(t *testing.T, nodeID string, generation int64, configVersion string, issuedAt string, expiresAt string, signature models.DesiredStateSignature) NodeDesiredStateSet {
	t.Helper()
	input := NodeDesiredStateSet{
		SchemaVersion:   models.NodeDesiredStateSchemaVersion,
		ContractVersion: models.NodeDesiredStateContractVersion,
		Environment:     models.NodeDesiredStateEnvironmentLab,
		ConfigVersion:   configVersion,
		Generation:      generation,
		Roles:           []models.NodeRole{models.NodeRoleResolver},
		Site:            "dc1",
		IssuedAt:        issuedAt,
		NotBefore:       issuedAt,
		ExpiresAt:       expiresAt,
		Nonce:           configVersion + "-delivery",
		SigningKeyID:    signature.KeyID,
		Signature:       &signature,
	}
	draft := nodeDesiredStateSetDeliveryModel(nodeID, input)
	draft.PayloadHash = ""
	draft.Signature = nil
	privateKey := desiredStateSignaturePrivateKeyForStorageTest()
	canonical, err := signing.CanonicalJSON(draft)
	if err != nil {
		t.Fatalf("canonicalize desired-state payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	signedAt := mustParseNodeDeliveryTimeForTest(t, issuedAt).UTC().Format(time.RFC3339Nano)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	keySum := sha256.Sum256(publicKey)
	keyID := "ed25519-" + hex.EncodeToString(keySum[:8])
	payloadHash := hex.EncodeToString(sum[:])
	rawSignature := ed25519.Sign(privateKey, canonical)
	input.PayloadHash = payloadHash
	input.Signature = &models.DesiredStateSignature{
		Algorithm: "Ed25519", KeyID: keyID,
		Signature: base64.StdEncoding.EncodeToString(rawSignature), PayloadHash: payloadHash,
		SignedAt: signedAt, PublicKey: base64.StdEncoding.EncodeToString(publicKey),
	}
	input.SigningKeyID = keyID
	return input
}

func mustParseNodeDeliveryTimeForTest(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatalf("parse test time: %v", err)
	}
	return parsed
}

func validDesiredStateSignatureForStorageTest(issuedAt string) models.DesiredStateSignature {
	publicKey := desiredStateSignaturePrivateKeyForStorageTest().Public().(ed25519.PublicKey)
	keySum := sha256.Sum256(publicKey)
	signatureBytes := make([]byte, 64)
	return models.DesiredStateSignature{
		Algorithm:   "Ed25519",
		KeyID:       "ed25519-" + hex.EncodeToString(keySum[:8]),
		Signature:   base64.StdEncoding.EncodeToString(signatureBytes),
		PayloadHash: strings.Repeat("b", 64),
		SignedAt:    issuedAt,
		PublicKey:   base64.StdEncoding.EncodeToString(publicKey),
	}
}

func desiredStateSignaturePrivateKeyForStorageTest() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
}

func TestValidateNodeDesiredStateZoneDeliveryFencesRejectsNonCanonicalTimes(t *testing.T) {
	for _, test := range []struct {
		name      string
		issuedAt  string
		expiresAt string
	}{
		{
			name:      "offset timestamps",
			issuedAt:  "2026-07-21T17:30:00+05:30",
			expiresAt: "2026-07-21T17:35:00+05:30",
		},
		{
			name:      "padded fractional timestamps",
			issuedAt:  "2026-07-21T12:00:00.000Z",
			expiresAt: "2026-07-21T12:05:00.000Z",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := NodeDesiredStateSet{
				Roles:         []models.NodeRole{models.NodeRoleAuthPrimary},
				InternalZones: []string{"example.com."},
				IssuedAt:      test.issuedAt,
				ExpiresAt:     test.expiresAt,
				ZoneDeliveryFences: []models.DesiredStateZoneDeliveryFence{{
					ZoneID: "zone-1", ZoneName: "example.com.",
					ZoneGeneration: 1, DesiredZoneHash: strings.Repeat("a", 64),
					ZoneEpoch: 1, RecoveryEpoch: 1, FencingToken: 1,
					NotBefore: test.issuedAt, ExpiresAt: test.expiresAt,
				}},
			}
			if err := validateNodeDesiredStateZoneDeliveryFencesForStorage(input); !errors.Is(err, ErrConflict) {
				t.Fatalf("non-canonical fence window error = %v, want ErrConflict", err)
			}
		})
	}
}

func makeSeedZoneManagedForDeliveryFence(t *testing.T, seed *SeedStore, zoneID string, key string, hashByte string) models.ZoneDesiredState {
	t.Helper()
	baseline, err := seed.GetZoneDesiredState(context.Background(), zoneID)
	if err != nil {
		t.Fatalf("get %s baseline: %v", zoneID, err)
	}
	result, err := seed.ApplyZoneChangeSet(context.Background(), zoneID, ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "_delivery-fence", Type: models.RecordTypeTXT,
			TTL: 60, Values: []string{"managed"},
		}},
		IdempotencyKey: key, RequestHash: strings.Repeat(hashByte, 64),
	}, audit.Event{})
	if err != nil {
		t.Fatalf("manage %s: %v", zoneID, err)
	}
	return result.ZoneDesiredState
}

func TestNodeDesiredStateDeliveryDispositionValidationFailsClosed(t *testing.T) {
	valid := NodeDesiredStateDeliveryDisposition{
		Action: NodeDesiredStateDispositionRetry,
		Reason: "operator confirmed safe retry",
	}
	if err := ValidateNodeDesiredStateDeliveryDisposition(valid); err != nil {
		t.Fatalf("valid disposition rejected: %v", err)
	}
	invalid := []NodeDesiredStateDeliveryDisposition{
		{Action: "replay", Reason: valid.Reason},
		{Action: NodeDesiredStateDispositionRetry, Reason: "too short"},
		{Action: NodeDesiredStateDispositionRetry, Reason: "operator confirmed " + string([]byte{0xff}) + " safe retry"},
		{Action: NodeDesiredStateDispositionRetry, Reason: "operator confirmed \ufffd unsafe retry"},
		{Action: NodeDesiredStateDispositionRetry, Reason: " operator confirmed safe retry"},
		{Action: NodeDesiredStateDispositionRetry, Reason: "operator confirmed\nunsafe retry"},
		{Action: NodeDesiredStateDispositionRetry, Reason: strings.Repeat("x", 513)},
	}
	for index, candidate := range invalid {
		if err := ValidateNodeDesiredStateDeliveryDisposition(candidate); err == nil {
			t.Fatalf("invalid disposition %d accepted: %#v", index, candidate)
		}
	}
}

func TestSeedNodeDesiredStateRejectsPathLikeConfigVersions(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name          string
		configVersion string
	}{
		{name: "current directory", configVersion: "."},
		{name: "parent directory", configVersion: ".."},
		{name: "forward slash", configVersion: "versions/current"},
		{name: "backslash", configVersion: `versions\current`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			before, err := seed.GetNodeDesiredState(ctx, nodeID)
			if err != nil {
				t.Fatalf("GetNodeDesiredState before: %v", err)
			}
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, NodeDesiredStateSet{
				ConfigVersion: tc.configVersion,
				Generation:    generation,
				Nonce:         "path-like-config-version-delivery",
			}, testNodeDeliveryAudit("node.desired_state.set")); !errors.Is(err, ErrConflict) {
				t.Fatalf("path-like config version error = %v, want ErrConflict", err)
			}
			after, err := seed.GetNodeDesiredState(ctx, nodeID)
			if err != nil {
				t.Fatalf("GetNodeDesiredState after: %v", err)
			}
			if after.Generation != before.Generation || after.ConfigVersion != before.ConfigVersion {
				t.Fatalf("path-like config version mutated desired state: before=%#v after=%#v", before, after)
			}
		})
	}
}

func TestNodeDesiredStateClaimsAreOrderedAndRejectLateWorkers(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	first := issueSeedDesiredState(t, seed, nodeID, "ordered-v1", "ordered-delivery-v1")
	second := issueSeedDesiredState(t, seed, nodeID, "ordered-v2", "ordered-delivery-v2")
	base := time.Now().UTC().Add(time.Minute)

	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, base, time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil || claim.DesiredState.Nonce != first || claim.Attempt != 1 {
		t.Fatalf("first ordered claim = %#v, error %v", claim, err)
	}
	if _, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, base.Add(500*time.Millisecond), time.Second, testNodeDeliveryAudit("node.desired_state.claimed")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("active lease was stolen: %v", err)
	}

	expiredAt := base.Add(2 * time.Second)
	if _, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, expiredAt, time.Second, testNodeDeliveryAudit("node.desired_state.claimed")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired claim ignored retry backoff: %v", err)
	}
	reclaimed, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, expiredAt.Add(5*time.Second), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil || reclaimed.DesiredState.Nonce != first || reclaimed.Attempt != 2 || reclaimed.ClaimToken == claim.ClaimToken {
		t.Fatalf("reclaimed delivery = %#v, error %v", reclaimed, err)
	}
	lateResult := NodeConfigApplyResult{
		DeliveryID: first, DeliveryClaimToken: claim.ClaimToken,
		ConfigVersion: "ordered-v1", Status: "succeeded", Result: map[string]any{"manifestChecksum": "sha256:late"},
	}
	if _, err := seed.RecordNodeConfigApply(ctx, nodeID, lateResult, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("late worker result = %v, want ErrDeliveryClaim", err)
	}
	result := NodeConfigApplyResult{
		DeliveryID: first, DeliveryClaimToken: reclaimed.ClaimToken,
		ConfigVersion: "ordered-v1", Status: "succeeded", Result: map[string]any{"manifestChecksum": "sha256:current"},
	}
	stored, err := seed.RecordNodeConfigApply(ctx, nodeID, result, testNodeDeliveryAudit("node.config_apply_result"))
	if err != nil {
		t.Fatalf("record current worker result: %v", err)
	}
	replayed, err := seed.RecordNodeConfigApply(ctx, nodeID, result, testNodeDeliveryAudit("node.config_apply_result"))
	if err != nil || replayed.ID != stored.ID {
		t.Fatalf("terminal acknowledgement replay = %#v, error %v", replayed, err)
	}
	next, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, expiredAt.Add(6*time.Second), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil || next.DesiredState.Nonce != second || next.Attempt != 1 {
		t.Fatalf("next ordered delivery = %#v, error %v", next, err)
	}
}

func TestCompleteZoneRecordSetDesiredStateSupersedesOlderUnclaimedDeliveries(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	first := issueSeedDesiredState(t, seed, nodeID, "config-only-v1", "config-only-delivery-v1")
	second := issueSeedZoneRecordSetDesiredState(t, seed, nodeID, "zone-snapshot-v2", "zone-snapshot-delivery-v2")
	third := issueSeedZoneRecordSetDesiredState(t, seed, nodeID, "zone-snapshot-v3", "zone-snapshot-delivery-v3")

	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC().Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("claim latest zone snapshot delivery: %v", err)
	}
	if claim.DesiredState.Nonce != third || claim.Attempt != 1 {
		t.Fatalf("claimed delivery nonce=%q attempt=%d, want %q attempt 1", claim.DesiredState.Nonce, claim.Attempt, third)
	}
	for _, task := range seed.nodeDesiredStateTasks {
		switch task.DeliveryID {
		case first, second:
			if task.Status != NodeDesiredStateTaskSuperseded || task.LastErrorCode != "SUPERSEDED_BY_COMPLETE_ZONE_RECORD_SET_SNAPSHOT" {
				t.Fatalf("older task %q status=%q error=%q, want superseded by zone snapshot", task.DeliveryID, task.Status, task.LastErrorCode)
			}
		case third:
			if task.Status != NodeDesiredStateTaskClaimed {
				t.Fatalf("latest task status=%q, want claimed", task.Status)
			}
		}
	}
}

func TestLatestZoneRecordSetDesiredStateSupersedesExpiredClaimRetryBacklog(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	now := time.Now().UTC().Add(time.Minute)
	first := issueSeedZoneRecordSetDesiredState(t, seed, nodeID, "zone-snapshot-v1", "zone-snapshot-delivery-v1")
	firstClaim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, now, time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("claim first zone snapshot delivery: %v", err)
	}
	if firstClaim.DesiredState.Nonce != first {
		t.Fatalf("first claimed delivery nonce=%q, want %q", firstClaim.DesiredState.Nonce, first)
	}
	second := issueSeedZoneRecordSetDesiredState(t, seed, nodeID, "zone-snapshot-v2", "zone-snapshot-delivery-v2")

	secondClaim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, now.Add(2*time.Second), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("claim latest zone snapshot after first expiry: %v", err)
	}
	if secondClaim.DesiredState.Nonce != second || secondClaim.Attempt != 1 {
		t.Fatalf("claimed delivery nonce=%q attempt=%d, want %q attempt 1", secondClaim.DesiredState.Nonce, secondClaim.Attempt, second)
	}
	for _, task := range seed.nodeDesiredStateTasks {
		switch task.DeliveryID {
		case first:
			if task.Status != NodeDesiredStateTaskSuperseded || task.LastErrorCode != "SUPERSEDED_BY_COMPLETE_ZONE_RECORD_SET_SNAPSHOT" {
				t.Fatalf("expired first task status=%q error=%q, want superseded by latest zone snapshot", task.Status, task.LastErrorCode)
			}
		case second:
			if task.Status != NodeDesiredStateTaskClaimed {
				t.Fatalf("latest task status=%q, want claimed", task.Status)
			}
		}
	}
}

func TestNodeDesiredStateClaimQueuesBoundACMEDNS01Intents(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	deliveryID := "acme-dns01-delivery-claim"
	generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	if _, err := seed.SetNodeDesiredState(ctx, nodeID, NodeDesiredStateSet{
		ConfigVersion: "acme-dns01-claim-v1", Generation: generation, Nonce: deliveryID,
		IssuedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, testNodeDeliveryAudit("node.desired_state.set")); err != nil {
		t.Fatalf("set desired state: %v", err)
	}

	matchingInput := validACMEDNS01ChallengeIntentInput()
	matchingInput.IdempotencyKey = "acme-dns01-claim-matching"
	matching, err := seed.CreateACMEDNS01ChallengeIntent(ctx, matchingInput, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("create matching intent: %v", err)
	}
	if _, err := seed.MarkACMEDNS01ChallengeIntentDesired(ctx, matching.ID, ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: generation, DeliveryID: deliveryID,
	}, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("mark matching intent desired: %v", err)
	}

	otherInput := validACMEDNS01ChallengeIntentInput()
	otherInput.IdempotencyKey = "acme-dns01-claim-other"
	otherInput.ValueFingerprint = strings.Repeat("b", 64)
	other, err := seed.CreateACMEDNS01ChallengeIntent(ctx, otherInput, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("create other intent: %v", err)
	}
	if _, err := seed.MarkACMEDNS01ChallengeIntentDesired(ctx, other.ID, ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: generation, DeliveryID: "acme-dns01-other-delivery",
	}, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("mark other intent desired: %v", err)
	}

	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC(), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("claim desired-state delivery: %v", err)
	}
	if claim.DesiredState.Nonce != deliveryID {
		t.Fatalf("claimed delivery nonce=%q want %q", claim.DesiredState.Nonce, deliveryID)
	}
	readMatching, err := seed.GetACMEDNS01ChallengeIntent(ctx, matching.ID)
	if err != nil || readMatching.Status != ACMEDNS01ChallengeIntentQueued {
		t.Fatalf("matching intent after claim = %#v err=%v, want queued", readMatching, err)
	}
	readOther, err := seed.GetACMEDNS01ChallengeIntent(ctx, other.ID)
	if err != nil || readOther.Status != ACMEDNS01ChallengeIntentDesired {
		t.Fatalf("unbound intent after claim = %#v err=%v, want desired", readOther, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, claim.ClaimToken) {
		t.Fatalf("claim token leaked into audit: %s", auditJSON)
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.queued") {
		t.Fatalf("ACME queued audit missing after claim: %s", auditJSON)
	}
}

func TestNodeConfigApplyAcknowledgesQueuedACMEDNS01Intents(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	deliveryID := "acme-dns01-ack-delivery"
	generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	state, err := seed.SetNodeDesiredState(ctx, nodeID, NodeDesiredStateSet{
		ConfigVersion:  "acme-dns01-ack-v1",
		Generation:     generation,
		Nonce:          deliveryID,
		IssuedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		ZoneRecordSets: testNodeDesiredStateZoneRecordSets(t, "z2", "corp.internal."),
	}, testNodeDeliveryAudit("node.desired_state.set"))
	if err != nil {
		t.Fatalf("set desired state: %v", err)
	}
	intentInput := validACMEDNS01ChallengeIntentInput()
	intentInput.IdempotencyKey = "acme-dns01-ack-intent"
	intent, err := seed.CreateACMEDNS01ChallengeIntent(ctx, intentInput, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("create ACME intent: %v", err)
	}
	if _, err := seed.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: state.Generation,
		DeliveryID:        deliveryID,
	}, acmeDNS01ChallengeIntentDesiredTestEvent()); err != nil {
		t.Fatalf("mark ACME intent desired: %v", err)
	}
	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC(), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("claim desired-state delivery: %v", err)
	}
	queued, err := seed.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || queued.Status != ACMEDNS01ChallengeIntentQueued {
		t.Fatalf("intent after claim = %#v err=%v, want queued", queued, err)
	}
	hash := claim.DesiredState.ZoneRecordSets[0].DesiredZoneHash
	apply := NodeConfigApplyResult{
		DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
		ConfigVersion: "acme-dns01-ack-v1", Status: "succeeded",
		Result: map[string]any{"zoneWriter": map[string]any{
			"status": "succeeded",
			"results": []any{map[string]any{
				"zoneId": "z2", "zoneName": "corp.internal.",
				"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
			}},
		}},
	}
	if _, err := seed.RecordNodeConfigApply(ctx, nodeID, apply, testNodeDeliveryAudit("node.config_apply_result")); err != nil {
		t.Fatalf("record successful apply: %v", err)
	}
	pending, err := seed.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || pending.Status != ACMEDNS01ChallengeIntentObservationPending || pending.AgentAcknowledgedAt == "" || pending.ObservationPendingAt == "" || pending.ObservedAt != "" {
		t.Fatalf("intent after successful apply = %#v err=%v, want observation_pending with Agent ACK timestamp and no observation proof", pending, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, claim.ClaimToken) {
		t.Fatalf("claim token leaked into audit: %s", auditJSON)
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.agent_acknowledged") {
		t.Fatalf("ACME acknowledgement audit missing after apply: %s", auditJSON)
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.observation_pending") {
		t.Fatalf("ACME observation-pending audit missing after apply: %s", auditJSON)
	}
}

func TestNodeConfigApplyMarksCleanupDesiredACMEDNS01IntentsDelivered(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	deliveryID := "acme-dns01-cleanup-delivery"
	presentGeneration, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate present desired-state generation: %v", err)
	}
	generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate cleanup desired-state generation: %v", err)
	}
	state, err := seed.SetNodeDesiredState(ctx, nodeID, NodeDesiredStateSet{
		ConfigVersion:  "acme-dns01-cleanup-delivery-v1",
		Generation:     generation,
		Nonce:          deliveryID,
		IssuedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		ZoneRecordSets: testNodeDesiredStateZoneRecordSets(t, "z2", "corp.internal."),
	}, testNodeDeliveryAudit("node.desired_state.set"))
	if err != nil {
		t.Fatalf("set desired state: %v", err)
	}
	intentInput := validACMEDNS01ChallengeIntentInput()
	intentInput.IdempotencyKey = "acme-dns01-cleanup-delivery-intent"
	intent, err := seed.CreateACMEDNS01ChallengeIntent(ctx, intentInput, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("create ACME intent: %v", err)
	}
	proofBase := time.Now().UTC().Add(-10 * time.Millisecond)
	for index := range seed.acmeDNS01ChallengeIntents {
		if seed.acmeDNS01ChallengeIntents[index].ID != intent.ID {
			continue
		}
		seed.acmeDNS01ChallengeIntents[index].Status = ACMEDNS01ChallengeIntentCleanupDesired
		seed.acmeDNS01ChallengeIntents[index].CreatedAt = proofBase.Format(time.RFC3339Nano)
		seed.acmeDNS01ChallengeIntents[index].PresentRequestedAt = proofBase.Add(time.Millisecond).Format(time.RFC3339Nano)
		seed.acmeDNS01ChallengeIntents[index].DesiredGeneration = presentGeneration
		seed.acmeDNS01ChallengeIntents[index].DeliveryID = deliveryID
		seed.acmeDNS01ChallengeIntents[index].AgentAcknowledgedAt = proofBase.Add(2 * time.Millisecond).Format(time.RFC3339Nano)
		seed.acmeDNS01ChallengeIntents[index].ObservationPendingAt = proofBase.Add(3 * time.Millisecond).Format(time.RFC3339Nano)
		seed.acmeDNS01ChallengeIntents[index].ObservedAt = proofBase.Add(4 * time.Millisecond).Format(time.RFC3339Nano)
		seed.acmeDNS01ChallengeIntents[index].CleanupRequestedAt = proofBase.Add(5 * time.Millisecond).Format(time.RFC3339Nano)
		seed.acmeDNS01ChallengeIntents[index].CleanupGeneration = state.Generation
		seed.acmeDNS01ChallengeIntents[index].ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
		seed.acmeDNS01ChallengeIntents[index].UpdatedAt = proofBase.Add(6 * time.Millisecond).Format(time.RFC3339Nano)
		break
	}
	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC(), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("claim desired-state delivery: %v", err)
	}
	hash := claim.DesiredState.ZoneRecordSets[0].DesiredZoneHash
	apply := NodeConfigApplyResult{
		DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
		ConfigVersion: "acme-dns01-cleanup-delivery-v1", Status: "succeeded",
		Result: map[string]any{"zoneWriter": map[string]any{
			"status": "succeeded",
			"results": []any{map[string]any{
				"zoneId": "z2", "zoneName": "corp.internal.",
				"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
			}},
		}},
	}
	if _, err := seed.RecordNodeConfigApply(ctx, nodeID, apply, testNodeDeliveryAudit("node.config_apply_result")); err != nil {
		t.Fatalf("record successful cleanup apply: %v", err)
	}
	delivered, err := seed.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil ||
		delivered.Status != ACMEDNS01ChallengeIntentCleanupDelivered ||
		delivered.CleanupDeliveredAt == "" ||
		delivered.CleanedAt != "" ||
		delivered.AgentAcknowledgedAt == "" ||
		delivered.ObservationPendingAt == "" ||
		delivered.ObservedAt == "" ||
		delivered.CleanupRequestedAt == "" ||
		delivered.CleanupGeneration != state.Generation {
		t.Fatalf("intent after cleanup apply = %#v err=%v, want cleanup_delivered with prior proof retained and no cleaned proof", delivered, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, claim.ClaimToken) {
		t.Fatalf("claim token leaked into audit: %s", auditJSON)
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.cleanup_delivered") {
		t.Fatalf("ACME cleanup-delivered audit missing after apply: %s", auditJSON)
	}
}

func TestSeedNodeConfigApplyResultRequiresDeliveryClaimToken(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	before, err := seed.GetNodeHealth(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetNodeHealth before: %v", err)
	}
	deliveryID := issueSeedDesiredState(t, seed, nodeID, "claim-required-v1", "claim-required-delivery-v1")
	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC().Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("claim desired state: %v", err)
	}
	input := NodeConfigApplyResult{
		DeliveryID:    deliveryID,
		ConfigVersion: "claim-required-v1",
		Status:        "succeeded",
		Result:        map[string]any{"manifestChecksum": "sha256:tokenless"},
	}
	if _, err := seed.RecordNodeConfigApply(ctx, nodeID, input, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("tokenless apply result = %v, want ErrDeliveryClaim", err)
	}
	health, err := seed.GetNodeHealth(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetNodeHealth after: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != before.Node.ConfigVersion {
		t.Fatalf("tokenless apply result mutated node state: %#v", health)
	}
	tasks, err := seed.ListNodeDesiredStateDeliveryTasks(ctx, nodeID, NodeDesiredStateDeliveryTaskFilter{})
	if err != nil {
		t.Fatalf("ListNodeDesiredStateDeliveryTasks: %v", err)
	}
	if len(tasks) != 1 || tasks[0].ID != claim.TaskID || tasks[0].Status != NodeDesiredStateTaskClaimed || tasks[0].DeliveredAt != "" || tasks[0].LastErrorCode != "" {
		t.Fatalf("tokenless apply result mutated task state: %#v", tasks)
	}
}

func TestSeedNodeConfigApplyResultRequiresDeliveryIdentity(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	before, err := seed.GetNodeHealth(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetNodeHealth before: %v", err)
	}
	input := NodeConfigApplyResult{
		ConfigVersion: "identity-required-v1",
		Status:        "succeeded",
		Result:        map[string]any{"manifestChecksum": "sha256:identity-free"},
	}
	if _, err := seed.RecordNodeConfigApply(ctx, nodeID, input, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("identity-free apply result = %v, want ErrDeliveryClaim", err)
	}
	health, err := seed.GetNodeHealth(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetNodeHealth after: %v", err)
	}
	if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != before.Node.ConfigVersion {
		t.Fatalf("identity-free apply result mutated node state: %#v", health)
	}
}

func TestSeedNodeConfigApplyResultRejectsPaddedProtocolStatuses(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		edit func(*NodeConfigApplyResult)
	}{
		{name: "status", edit: func(input *NodeConfigApplyResult) { input.Status = " succeeded " }},
		{name: "delivery id whitespace", edit: func(input *NodeConfigApplyResult) { input.DeliveryID = " " + input.DeliveryID }},
		{name: "claim token whitespace", edit: func(input *NodeConfigApplyResult) { input.DeliveryClaimToken += " " }},
		{name: "config version whitespace", edit: func(input *NodeConfigApplyResult) { input.ConfigVersion = " " + input.ConfigVersion }},
		{name: "config version current directory", edit: func(input *NodeConfigApplyResult) { input.ConfigVersion = "." }},
		{name: "config version parent directory", edit: func(input *NodeConfigApplyResult) { input.ConfigVersion = ".." }},
		{name: "config version forward slash", edit: func(input *NodeConfigApplyResult) { input.ConfigVersion = "versions/current" }},
		{name: "config version backslash", edit: func(input *NodeConfigApplyResult) { input.ConfigVersion = `versions\current` }},
		{name: "signature", edit: func(input *NodeConfigApplyResult) { input.SignatureStatus = " verified " }},
		{name: "health gate", edit: func(input *NodeConfigApplyResult) { input.HealthGateStatus = " passed " }},
		{name: "service reload", edit: func(input *NodeConfigApplyResult) { input.ServiceReloadStatus = " succeeded " }},
		{name: "rollback", edit: func(input *NodeConfigApplyResult) { input.RollbackStatus = " succeeded " }},
		{name: "validation", edit: func(input *NodeConfigApplyResult) { input.ValidationStatus = " passed " }},
		{name: "dns probe", edit: func(input *NodeConfigApplyResult) { input.DNSProbeStatus = " skipped " }},
		{name: "certificate fingerprint whitespace", edit: func(input *NodeConfigApplyResult) { input.CertFingerprint = " " + strings.Repeat("A", 64) }},
		{name: "certificate fingerprint lowercase", edit: func(input *NodeConfigApplyResult) { input.CertFingerprint = strings.Repeat("a", 64) }},
		{name: "started timestamp whitespace", edit: func(input *NodeConfigApplyResult) { input.StartedAt = " 2026-07-21T12:00:00Z" }},
		{name: "finished timestamp offset", edit: func(input *NodeConfigApplyResult) { input.FinishedAt = "2026-07-21T17:30:00+05:30" }},
		{name: "finished timestamp before started", edit: func(input *NodeConfigApplyResult) {
			input.StartedAt = "2026-07-21T12:00:01Z"
			input.FinishedAt = "2026-07-21T12:00:00Z"
		}},
		{name: "dry run flag string", edit: func(input *NodeConfigApplyResult) {
			input.Result = map[string]any{"dryRun": "true"}
		}},
		{name: "dry run flag failed status", edit: func(input *NodeConfigApplyResult) {
			input.Status = "failed"
			input.Result = map[string]any{"dryRun": true}
		}},
		{name: "unsupported result evidence field", edit: func(input *NodeConfigApplyResult) {
			input.Result = map[string]any{"manifestChecksum": "sha256:metadata", "operatorNote": "unreviewed"}
		}},
		{name: "string lease evidence", edit: func(input *NodeConfigApplyResult) {
			input.Result = map[string]any{"leased": "true"}
		}},
		{name: "object service reload evidence", edit: func(input *NodeConfigApplyResult) {
			input.Result = map[string]any{"serviceReload": map[string]any{"status": "skipped"}}
		}},
		{name: "scalar service plan evidence", edit: func(input *NodeConfigApplyResult) {
			input.Result = map[string]any{"servicePlan": "reload unbound"}
		}},
		{name: "scalar service action evidence", edit: func(input *NodeConfigApplyResult) {
			input.Result = map[string]any{"serviceActions": []any{"reload"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			before, err := seed.GetNodeHealth(ctx, nodeID)
			if err != nil {
				t.Fatalf("GetNodeHealth before: %v", err)
			}
			slug := strings.ReplaceAll(tc.name, " ", "-")
			deliveryID := issueSeedDesiredState(t, seed, nodeID, "apply-status-"+slug+"-v1", "apply-status-"+slug+"-delivery")
			claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC().Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
			if err != nil {
				t.Fatalf("claim desired state: %v", err)
			}
			input := NodeConfigApplyResult{
				DeliveryID:         deliveryID,
				DeliveryClaimToken: claim.ClaimToken,
				ConfigVersion:      "apply-status-" + slug + "-v1",
				Status:             "succeeded",
				Result:             map[string]any{"manifestChecksum": "sha256:status-boundary"},
			}
			tc.edit(&input)
			if _, err := seed.RecordNodeConfigApply(ctx, nodeID, input, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
				t.Fatalf("padded %s apply result = %v, want ErrDeliveryResultInvalid", tc.name, err)
			}
			health, err := seed.GetNodeHealth(ctx, nodeID)
			if err != nil {
				t.Fatalf("GetNodeHealth: %v", err)
			}
			if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != before.Node.ConfigVersion {
				t.Fatalf("padded %s apply result mutated node state: %#v", tc.name, health)
			}
		})
	}
}

func TestNodeConfigApplyReplayMatchesScannedJSONNumberEvidence(t *testing.T) {
	hash := strings.Repeat("a", 64)
	input := NodeConfigApplyResult{
		DeliveryID: "delivery-1", ConfigVersion: "writer-v1", Status: "succeeded",
		Result: map[string]any{
			"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId":            "zone-1",
					"zoneName":          "example.com.",
					"applied":           true,
					"desiredStateHash":  hash,
					"observedStateHash": hash,
					"observedSoaSerial": json.Number("17"),
				}},
			},
		},
	}
	apply := models.NodeConfigApply{
		DeliveryID: "delivery-1", ConfigVersion: "writer-v1", Status: "succeeded",
		Result: map[string]any{
			"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId":            "zone-1",
					"zoneName":          "example.com.",
					"applied":           true,
					"desiredStateHash":  hash,
					"observedStateHash": hash,
					"observedSoaSerial": float64(17),
				}},
			},
		},
	}
	if !nodeConfigApplyMatchesInput(apply, input) {
		t.Fatalf("apply replay comparison rejected equivalent scanned JSON number evidence")
	}
}

func TestSeedNodeConfigApplyResultRejectsUnboundZoneWriterEvidence(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		result map[string]any
	}{
		{
			name: "skipped writer evidence without delivery",
			result: map[string]any{"zoneWriter": map[string]any{
				"status": "skipped",
			}},
		},
		{
			name: "successful writer evidence without delivery",
			result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.", "applied": true,
					"desiredStateHash": strings.Repeat("a", 64), "observedStateHash": strings.Repeat("a", 64),
					"observedSoaSerial": 17,
				}},
			}},
		},
		{
			name:   "malformed writer evidence without delivery",
			result: map[string]any{"zoneWriter": "unsupported"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			before, err := seed.GetNodeHealth(ctx, nodeID)
			if err != nil {
				t.Fatalf("GetNodeHealth before: %v", err)
			}
			input := NodeConfigApplyResult{
				ConfigVersion: "unbound-writer-v1",
				Status:        "succeeded",
				Result:        tc.result,
			}
			if _, err := seed.RecordNodeConfigApply(ctx, nodeID, input, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
				t.Fatalf("unbound zoneWriter evidence = %v, want ErrDeliveryResultInvalid", err)
			}
			health, err := seed.GetNodeHealth(ctx, nodeID)
			if err != nil {
				t.Fatalf("GetNodeHealth after: %v", err)
			}
			if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != before.Node.ConfigVersion {
				t.Fatalf("unbound zoneWriter evidence mutated node state: %#v", health)
			}
		})
	}
}

func TestNodeDesiredStateClaimRenewalExtendsOnlyTheCurrentLiveLease(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	issueSeedDesiredState(t, seed, nodeID, "renew-v1", "renew-delivery-v1")
	base := time.Now().UTC().Add(time.Minute)
	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, base, time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("claim desired state: %v", err)
	}

	if _, err := seed.RenewNodeDesiredStateDeliveryClaim(ctx, nodeID, claim.TaskID, claim.ClaimToken, base, time.Second, testNodeDeliveryAudit("node.desired_state.claim_renewed")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("non-advancing renewal = %v, want ErrDeliveryClaim", err)
	}
	renewed, err := seed.RenewNodeDesiredStateDeliveryClaim(ctx, nodeID, claim.TaskID, claim.ClaimToken, base.Add(500*time.Millisecond), 2*time.Second, testNodeDeliveryAudit("node.desired_state.claim_renewed"))
	if err != nil {
		t.Fatalf("renew live claim: %v", err)
	}
	wantExpiry := base.Add(2500 * time.Millisecond).Format(time.RFC3339Nano)
	if renewed.TaskID != claim.TaskID || renewed.ClaimExpiresAt != wantExpiry {
		t.Fatalf("renewed claim = %#v, want task=%q expiry=%q", renewed, claim.TaskID, wantExpiry)
	}
	if _, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, base.Add(1500*time.Millisecond), time.Second, testNodeDeliveryAudit("node.desired_state.claimed")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("renewed live lease was reclaimed: %v", err)
	}
	if _, err := seed.RenewNodeDesiredStateDeliveryClaim(ctx, nodeID, claim.TaskID, "wrong-token", base.Add(time.Second), 2*time.Second, testNodeDeliveryAudit("node.desired_state.claim_renewed")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("wrong-token renewal = %v, want ErrDeliveryClaim", err)
	}
	if _, err := seed.RenewNodeDesiredStateDeliveryClaim(ctx, nodeID, claim.TaskID+"\n", claim.ClaimToken, base.Add(time.Second), 2*time.Second, testNodeDeliveryAudit("node.desired_state.claim_renewed")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("control-character task renewal = %v, want ErrDeliveryClaim", err)
	}
	if _, err := seed.RenewNodeDesiredStateDeliveryClaim(ctx, nodeID, claim.TaskID, claim.ClaimToken+"\n", base.Add(time.Second), 2*time.Second, testNodeDeliveryAudit("node.desired_state.claim_renewed")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("control-character token renewal = %v, want ErrDeliveryClaim", err)
	}
	if _, err := seed.RenewNodeDesiredStateDeliveryClaim(ctx, nodeID, claim.TaskID+"\ufffd", claim.ClaimToken, base.Add(time.Second), 2*time.Second, testNodeDeliveryAudit("node.desired_state.claim_renewed")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("replacement-rune task renewal = %v, want ErrDeliveryClaim", err)
	}
	if _, err := seed.RenewNodeDesiredStateDeliveryClaim(ctx, nodeID, claim.TaskID, claim.ClaimToken+"\ufffd", base.Add(time.Second), 2*time.Second, testNodeDeliveryAudit("node.desired_state.claim_renewed")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("replacement-rune token renewal = %v, want ErrDeliveryClaim", err)
	}
	if _, err := seed.RenewNodeDesiredStateDeliveryClaim(ctx, nodeID, claim.TaskID, claim.ClaimToken, base.Add(3*time.Second), 2*time.Second, testNodeDeliveryAudit("node.desired_state.claim_renewed")); !errors.Is(err, ErrDeliveryClaim) {
		t.Fatalf("expired renewal = %v, want ErrDeliveryClaim", err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, claim.ClaimToken) {
		t.Fatalf("claim token leaked into audit: %s", auditJSON)
	}
}

func TestNodeDesiredStatePoisonDeliveryDeadLettersAfterBoundedAttempts(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	poison := issueSeedDesiredState(t, seed, nodeID, "poison-v1", "poison-delivery-v1")
	nextDelivery := issueSeedDesiredState(t, seed, nodeID, "poison-v2", "poison-delivery-v2")
	now := time.Now().UTC().Add(time.Minute)
	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, now, time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil || claim.DesiredState.Nonce != poison || claim.Attempt != 1 {
		t.Fatalf("initial poison claim = %#v, error %v", claim, err)
	}

	for attempt := 2; attempt <= DefaultNodeDesiredStateDeliveryMaxAttempts; attempt++ {
		expiresAt, parseErr := time.Parse(time.RFC3339Nano, claim.ClaimExpiresAt)
		if parseErr != nil {
			t.Fatalf("parse claim expiry: %v", parseErr)
		}
		recoveryAt := expiresAt.Add(time.Millisecond)
		if _, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, recoveryAt, time.Second, testNodeDeliveryAudit("node.desired_state.claimed")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("attempt %d recovery bypassed backoff: %v", attempt-1, err)
		}
		claim, err = seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, recoveryAt.Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
		if err != nil || claim.DesiredState.Nonce != poison || claim.Attempt != attempt {
			t.Fatalf("poison attempt %d = %#v, error %v", attempt, claim, err)
		}
	}

	lastExpiry, err := time.Parse(time.RFC3339Nano, claim.ClaimExpiresAt)
	if err != nil {
		t.Fatalf("parse last claim expiry: %v", err)
	}
	afterDeadLetter, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, lastExpiry.Add(time.Millisecond), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil || afterDeadLetter.DesiredState.Nonce != nextDelivery || afterDeadLetter.Attempt != 1 {
		t.Fatalf("delivery after poison dead letter = %#v, error %v", afterDeadLetter, err)
	}
}

func TestNodeDesiredStateDeadLetterDispositionIsExplicitAndAudited(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	deliveryID := issueSeedDesiredState(t, seed, nodeID, "repair-v1", "repair-delivery-v1")
	now := time.Now().UTC().Add(time.Minute)
	deadLetterSeedDelivery(t, seed, nodeID, now)

	tasks, err := seed.ListNodeDesiredStateDeliveryTasks(ctx, nodeID, NodeDesiredStateDeliveryTaskFilter{Status: NodeDesiredStateTaskDeadLetter})
	if err != nil || len(tasks) != 1 {
		t.Fatalf("dead-letter inventory = %#v, error %v", tasks, err)
	}
	if tasks[0].DeliveryID != deliveryID || tasks[0].Status != NodeDesiredStateTaskDeadLetter || tasks[0].AttemptCount != DefaultNodeDesiredStateDeliveryMaxAttempts || tasks[0].LastErrorCode == "" {
		t.Fatalf("dead-letter task is incomplete: %#v", tasks[0])
	}

	retried, err := seed.DispositionNodeDesiredStateDelivery(ctx, nodeID, tasks[0].ID, NodeDesiredStateDeliveryDisposition{
		Action: NodeDesiredStateDispositionRetry,
		Reason: "operator confirmed the Agent never activated this generation",
	}, testNodeDispositionAudit("retry-repair-v1"))
	if err != nil {
		t.Fatalf("retry dead letter: %v", err)
	}
	if retried.Status != NodeDesiredStateTaskPending || retried.AttemptCount != 0 || retried.LastErrorCode != "" || retried.DeadLetteredAt != "" {
		t.Fatalf("retried task was not reset safely: %#v", retried)
	}
	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, now.Add(time.Hour), time.Minute, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil || claim.DesiredState.Nonce != deliveryID || claim.Attempt != 1 {
		t.Fatalf("retried task claim = %#v, error %v", claim, err)
	}

	if _, err := seed.DispositionNodeDesiredStateDelivery(ctx, nodeID, tasks[0].ID, NodeDesiredStateDeliveryDisposition{
		Action: NodeDesiredStateDispositionRetry, Reason: "duplicate operator retry",
	}, testNodeDispositionAudit("retry-repair-v2")); !errors.Is(err, ErrConflict) {
		t.Fatalf("non-dead-letter disposition = %v, want ErrConflict", err)
	}
	if got := seed.AuditEvents(); len(got) == 0 || got[len(got)-2].Action != "node.desired_state.delivery.dispositioned" {
		t.Fatalf("disposition audit was not retained: %#v", got)
	}
}

func TestNodeDesiredStateDeadLetterCanBeSupersededWithoutReplayingIt(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	poison := issueSeedDesiredState(t, seed, nodeID, "supersede-v1", "supersede-delivery-v1")
	now := time.Now().UTC().Add(time.Minute)
	deadLetterSeedDelivery(t, seed, nodeID, now)
	next := issueSeedDesiredState(t, seed, nodeID, "supersede-v2", "supersede-delivery-v2")
	tasks, err := seed.ListNodeDesiredStateDeliveryTasks(ctx, nodeID, NodeDesiredStateDeliveryTaskFilter{Status: NodeDesiredStateTaskDeadLetter})
	if err != nil || len(tasks) != 1 || tasks[0].DeliveryID != poison {
		t.Fatalf("dead-letter inventory = %#v, error %v", tasks, err)
	}
	disposed, err := seed.DispositionNodeDesiredStateDelivery(ctx, nodeID, tasks[0].ID, NodeDesiredStateDeliveryDisposition{
		Action: NodeDesiredStateDispositionSupersede,
		Reason: "a newer approved generation replaces the quarantined delivery",
	}, testNodeDispositionAudit("supersede-poison-v1"))
	if err != nil || disposed.Status != NodeDesiredStateTaskSuperseded || disposed.SupersededAt == "" {
		t.Fatalf("supersede dead letter = %#v, error %v", disposed, err)
	}
	claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, now.Add(time.Hour), time.Minute, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil || claim.DesiredState.Nonce != next {
		t.Fatalf("claim after supersede = %#v, error %v", claim, err)
	}
}

func deadLetterSeedDelivery(t *testing.T, seed *SeedStore, nodeID string, now time.Time) {
	t.Helper()
	claim, err := seed.ClaimNodeDesiredStateDelivery(context.Background(), nodeID, now, time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("initial claim: %v", err)
	}
	for attempt := 1; attempt <= DefaultNodeDesiredStateDeliveryMaxAttempts; attempt++ {
		expiresAt, parseErr := time.Parse(time.RFC3339Nano, claim.ClaimExpiresAt)
		if parseErr != nil {
			t.Fatalf("parse claim expiry: %v", parseErr)
		}
		if attempt == DefaultNodeDesiredStateDeliveryMaxAttempts {
			_, _ = seed.ClaimNodeDesiredStateDelivery(context.Background(), nodeID, expiresAt.Add(time.Millisecond), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
			return
		}
		recoveryAt := expiresAt.Add(time.Millisecond)
		if _, recoveryErr := seed.ClaimNodeDesiredStateDelivery(context.Background(), nodeID, recoveryAt, time.Second, testNodeDeliveryAudit("node.desired_state.claimed")); !errors.Is(recoveryErr, ErrNotFound) {
			t.Fatalf("expire attempt %d: %v", attempt, recoveryErr)
		}
		claim, err = seed.ClaimNodeDesiredStateDelivery(context.Background(), nodeID, recoveryAt.Add(time.Hour), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
		if err != nil {
			t.Fatalf("reclaim attempt %d: %v", attempt+1, err)
		}
	}
}

func firstSeedNodeID(t *testing.T, seed *SeedStore) string {
	t.Helper()
	nodes, err := seed.ListNodes(context.Background())
	if err != nil || len(nodes) == 0 {
		t.Fatalf("list seed nodes: nodes=%d error=%v", len(nodes), err)
	}
	return nodes[0].ID
}

func testNodeDesiredStateZoneRecordSets(t *testing.T, zoneID string, zoneName string) []models.NodeDesiredStateZone {
	t.Helper()
	recordSets := []dns.RecordSet{
		{
			Name: zoneName, Type: models.RecordTypeSOA, TTL: 300,
			Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"},
		},
		{
			Name: "www." + zoneName, Type: models.RecordTypeA, TTL: 300,
			Values: []string{"10.20.30.40"},
		},
	}
	desiredRecordSets := make([]models.ZoneDesiredRecordSet, 0, len(recordSets))
	for _, recordSet := range recordSets {
		canonical, err := dns.CanonicalizeRecordSet(recordSet)
		if err != nil {
			t.Fatalf("canonicalize test record set: %v", err)
		}
		hash, err := dns.CanonicalRecordSetHash(canonical)
		if err != nil {
			t.Fatalf("hash test record set: %v", err)
		}
		desiredRecordSets = append(desiredRecordSets, models.ZoneDesiredRecordSet{
			Name: recordSet.Name, Type: canonical.Type, TTL: canonical.TTL,
			Values: append([]string(nil), canonical.Values...), RecordSetHash: hash,
		})
	}
	zoneHash, err := dns.CanonicalZoneHash(dns.Zone{Name: zoneName, Records: recordSets})
	if err != nil {
		t.Fatalf("hash test desired zone: %v", err)
	}
	return []models.NodeDesiredStateZone{{
		ZoneID: zoneID, ZoneName: dns.CanonicalZoneName(zoneName), ZoneGeneration: 7,
		DesiredZoneHash: zoneHash, RecordSets: desiredRecordSets,
	}}
}

func TestSeedNodeDesiredStateRoundTripsCompleteZoneRecordSets(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	expected := testNodeDesiredStateZoneRecordSets(t, "zone-1", "example.com.")
	input := NodeDesiredStateSet{
		ConfigVersion: "zone-record-sets-v1", Generation: generation, Nonce: "zone-record-sets-delivery-v1",
		ZoneRecordSets: expected,
	}
	stored, err := seed.SetNodeDesiredState(ctx, nodeID, input, testNodeDeliveryAudit("node.desired_state.set"))
	if err != nil {
		t.Fatalf("set desired state: %v", err)
	}
	if len(stored.ZoneRecordSets) != 1 || len(stored.ZoneRecordSets[0].RecordSets) != 2 {
		t.Fatalf("stored zone record sets = %#v", stored.ZoneRecordSets)
	}
	if len(stored.ZoneDigests) != 1 || stored.ZoneDigests[0].ZoneID != expected[0].ZoneID ||
		stored.ZoneDigests[0].DesiredZoneHash != expected[0].DesiredZoneHash {
		t.Fatalf("stored zone digests = %#v, want binding for %#v", stored.ZoneDigests, expected[0])
	}
	if len(stored.RecordSetDigests) != len(expected[0].RecordSets) ||
		stored.RecordSetDigests[0].RecordSetHash != expected[0].RecordSets[0].RecordSetHash ||
		stored.RecordSetDigests[1].RecordSetHash != expected[0].RecordSets[1].RecordSetHash {
		t.Fatalf("stored record-set digests = %#v, want bindings for %#v", stored.RecordSetDigests, expected[0].RecordSets)
	}
	stored.ZoneRecordSets[0].RecordSets[1].Values[0] = "mutated"
	stored.RecordSetDigests[1].RecordSetHash = "mutated"
	reloaded, err := seed.GetNodeDesiredState(ctx, nodeID)
	if err != nil {
		t.Fatalf("get desired state: %v", err)
	}
	if got := reloaded.ZoneRecordSets[0].RecordSets[1].Values[0]; got != "10.20.30.40" {
		t.Fatalf("stored zone record set was not cloned: %q", got)
	}
	if got := reloaded.RecordSetDigests[1].RecordSetHash; got != expected[0].RecordSets[1].RecordSetHash {
		t.Fatalf("stored record-set digest was not cloned: %q", got)
	}
}

func TestSeedNodeDesiredStateRejectsZoneRecordSetHashMismatch(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		edit func([]models.NodeDesiredStateZone)
	}{
		{
			name: "missing record-set hash",
			edit: func(zones []models.NodeDesiredStateZone) {
				zones[0].RecordSets[1].RecordSetHash = ""
			},
		},
		{
			name: "mismatched record-set hash",
			edit: func(zones []models.NodeDesiredStateZone) {
				zones[0].RecordSets[1].RecordSetHash = strings.Repeat("b", 64)
			},
		},
		{
			name: "mismatched desired-zone hash",
			edit: func(zones []models.NodeDesiredStateZone) {
				zones[0].DesiredZoneHash = strings.Repeat("a", 64)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			zones := testNodeDesiredStateZoneRecordSets(t, "zone-1", "example.com.")
			test.edit(zones)
			input := NodeDesiredStateSet{
				ConfigVersion: "zone-record-sets-hash-mismatch-v1", Generation: generation, Nonce: "zone-record-sets-hash-mismatch-delivery-v1",
				ZoneRecordSets: zones,
			}
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, input, testNodeDeliveryAudit("node.desired_state.set")); !errors.Is(err, ErrConflict) {
				t.Fatalf("set hash-mismatched zone record sets = %v, want ErrConflict", err)
			}
		})
	}
}

func TestSeedNodeDesiredStateRejectsZoneRecordSetDigestMismatch(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		edit func(*NodeDesiredStateSet)
	}{
		{
			name: "extra zone digest",
			edit: func(input *NodeDesiredStateSet) {
				input.ZoneDigests = append(normalizeNodeDesiredStateZoneDigestsFromRecordSets(input.ZoneRecordSets), models.DesiredStateZoneDigest{})
			},
		},
		{
			name: "mismatched zone digest",
			edit: func(input *NodeDesiredStateSet) {
				input.ZoneDigests = normalizeNodeDesiredStateZoneDigestsFromRecordSets(input.ZoneRecordSets)
				input.ZoneDigests[0].DesiredZoneHash = strings.Repeat("b", 64)
			},
		},
		{
			name: "short record-set digest",
			edit: func(input *NodeDesiredStateSet) {
				input.RecordSetDigests = normalizeNodeDesiredStateRecordSetDigestsFromRecordSets(input.ZoneRecordSets)[:1]
			},
		},
		{
			name: "mismatched record-set digest",
			edit: func(input *NodeDesiredStateSet) {
				input.RecordSetDigests = normalizeNodeDesiredStateRecordSetDigestsFromRecordSets(input.ZoneRecordSets)
				input.RecordSetDigests[0].RecordSetHash = strings.Repeat("b", 64)
			},
		},
		{
			name: "extra zone digest without zone record sets",
			edit: func(input *NodeDesiredStateSet) {
				input.ZoneDigests = normalizeNodeDesiredStateZoneDigestsFromRecordSets(input.ZoneRecordSets)
				input.ZoneRecordSets = nil
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			input := NodeDesiredStateSet{
				ConfigVersion: "zone-record-sets-digest-mismatch-v1", Generation: generation, Nonce: "zone-record-sets-digest-mismatch-delivery-v1",
				ZoneRecordSets: testNodeDesiredStateZoneRecordSets(t, "zone-1", "example.com."),
			}
			test.edit(&input)
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, input, testNodeDeliveryAudit("node.desired_state.set")); !errors.Is(err, ErrConflict) {
				t.Fatalf("set digest-mismatched zone record sets = %v, want ErrConflict", err)
			}
		})
	}
}

func TestSeedNodeDesiredStateRejectsIncompleteZoneRecordSets(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	nodeID := firstSeedNodeID(t, seed)
	generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	input := NodeDesiredStateSet{
		ConfigVersion: "zone-record-sets-invalid-v1", Generation: generation, Nonce: "zone-record-sets-invalid-delivery-v1",
		ZoneRecordSets: []models.NodeDesiredStateZone{{
			ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 7,
			DesiredZoneHash: strings.Repeat("a", 64),
			RecordSets: []models.ZoneDesiredRecordSet{{
				Name: "www.example.com.", Type: models.RecordTypeA, TTL: 300,
				Values: []string{"10.20.30.40"}, RecordSetHash: strings.Repeat("b", 64),
			}},
		}},
	}
	if _, err := seed.SetNodeDesiredState(ctx, nodeID, input, testNodeDeliveryAudit("node.desired_state.set")); !errors.Is(err, ErrConflict) {
		t.Fatalf("set incomplete zone record sets = %v, want ErrConflict", err)
	}
}

func TestSeedNodeDesiredStateRejectsDuplicateCanonicalZoneRecordSetValues(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name      string
		recordSet models.ZoneDesiredRecordSet
	}{
		{
			name: "canonical duplicate AAAA values",
			recordSet: models.ZoneDesiredRecordSet{
				Name: "www.example.com.", Type: models.RecordTypeAAAA, TTL: 300,
				Values: []string{"2001:0db8::1", "2001:db8::1"}, RecordSetHash: strings.Repeat("b", 64),
			},
		},
		{
			name: "exact duplicate TXT values",
			recordSet: models.ZoneDesiredRecordSet{
				Name: "txt.example.com.", Type: models.RecordTypeTXT, TTL: 300,
				Values: []string{"duplicate", "duplicate"}, RecordSetHash: strings.Repeat("b", 64),
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			input := NodeDesiredStateSet{
				ConfigVersion: "zone-record-sets-duplicate-v1", Generation: generation, Nonce: "zone-record-sets-duplicate-delivery-v1",
				ZoneRecordSets: []models.NodeDesiredStateZone{{
					ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 7,
					DesiredZoneHash: strings.Repeat("a", 64),
					RecordSets: []models.ZoneDesiredRecordSet{
						{
							Name: "example.com.", Type: models.RecordTypeSOA, TTL: 300,
							Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"}, RecordSetHash: strings.Repeat("c", 64),
						},
						test.recordSet,
					},
				}},
			}
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, input, testNodeDeliveryAudit("node.desired_state.set")); !errors.Is(err, ErrConflict) {
				t.Fatalf("set duplicate canonical zone record set values = %v, want ErrConflict", err)
			}
		})
	}
}

func TestSeedNodeDesiredStateRejectsNonCanonicalZoneRecordSetValues(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name      string
		recordSet models.ZoneDesiredRecordSet
	}{
		{
			name: "noncanonical AAAA value",
			recordSet: models.ZoneDesiredRecordSet{
				Name: "www.example.com.", Type: models.RecordTypeAAAA, TTL: 300,
				Values: []string{"2001:0db8::1"}, RecordSetHash: strings.Repeat("b", 64),
			},
		},
		{
			name: "noncanonical CNAME target",
			recordSet: models.ZoneDesiredRecordSet{
				Name: "alias.example.com.", Type: models.RecordTypeCNAME, TTL: 300,
				Values: []string{"API.Example.COM"}, RecordSetHash: strings.Repeat("b", 64),
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := NewSeedStore()
			nodeID := firstSeedNodeID(t, seed)
			generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
			if err != nil {
				t.Fatalf("allocate desired-state generation: %v", err)
			}
			input := NodeDesiredStateSet{
				ConfigVersion: "zone-record-sets-canonical-v1", Generation: generation, Nonce: "zone-record-sets-canonical-delivery-v1",
				ZoneRecordSets: []models.NodeDesiredStateZone{{
					ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 7,
					DesiredZoneHash: strings.Repeat("a", 64),
					RecordSets: []models.ZoneDesiredRecordSet{
						{
							Name: "example.com.", Type: models.RecordTypeSOA, TTL: 300,
							Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"}, RecordSetHash: strings.Repeat("c", 64),
						},
						test.recordSet,
					},
				}},
			}
			if _, err := seed.SetNodeDesiredState(ctx, nodeID, input, testNodeDeliveryAudit("node.desired_state.set")); !errors.Is(err, ErrConflict) {
				t.Fatalf("set noncanonical zone record set values = %v, want ErrConflict", err)
			}
		})
	}
}

func TestSeedNodeConfigApplyResultMustMatchZoneRecordSetDelivery(t *testing.T) {
	ctx := context.Background()
	t.Run("zone delivery cannot be acknowledged as skipped success", func(t *testing.T) {
		seed := NewSeedStore()
		nodeID := firstSeedNodeID(t, seed)
		before, err := seed.GetNodeHealth(ctx, nodeID)
		if err != nil {
			t.Fatalf("GetNodeHealth before: %v", err)
		}
		deliveryID := issueSeedZoneRecordSetDesiredState(t, seed, nodeID, "writer-match-v1", "writer-match-delivery-v1")
		claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC().Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
		if err != nil {
			t.Fatalf("claim desired state: %v", err)
		}

		skipped := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{"status": "skipped"}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, skipped, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("skipped writer success = %v, want ErrDeliveryResultInvalid", err)
		}
		health, err := seed.GetNodeHealth(ctx, nodeID)
		if err != nil {
			t.Fatalf("GetNodeHealth: %v", err)
		}
		if len(health.ConfigApplies) != 0 || health.Node.ConfigVersion != before.Node.ConfigVersion {
			t.Fatalf("invalid writer result mutated node state: %#v", health)
		}

		hash := claim.DesiredState.ZoneRecordSets[0].DesiredZoneHash
		missingIdentity := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, missingIdentity, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("missing writer zone identity = %v, want ErrDeliveryResultInvalid", err)
		}

		paddedZoneID := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": " zone-1 ", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, paddedZoneID, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("padded writer zone identity = %v, want ErrDeliveryResultInvalid", err)
		}

		wrongHash := strings.Repeat("c", 64)
		mismatchedHash := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": wrongHash, "observedStateHash": wrongHash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, mismatchedHash, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("mismatched writer hash = %v, want ErrDeliveryResultInvalid", err)
		}

		mismatchedSerial := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 18,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, mismatchedSerial, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("mismatched writer SOA serial = %v, want ErrDeliveryResultInvalid", err)
		}

		floatSerial := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": float64(17),
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, floatSerial, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("float writer SOA serial = %v, want ErrDeliveryResultInvalid", err)
		}

		notApplied := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": false, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, notApplied, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("not-applied writer result = %v, want ErrDeliveryResultInvalid", err)
		}

		malformedIdempotent := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "idempotent": "true", "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, malformedIdempotent, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("malformed writer idempotent flag = %v, want ErrDeliveryResultInvalid", err)
		}

		nonCanonicalZoneName := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "Example.COM.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, nonCanonicalZoneName, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("non-canonical writer zone name = %v, want ErrDeliveryResultInvalid", err)
		}

		unsupportedReportField := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded", "credential": "redacted",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, unsupportedReportField, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("unsupported writer report field = %v, want ErrDeliveryResultInvalid", err)
		}

		unsupportedResultField := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.", "credential": "redacted",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, unsupportedResultField, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("unsupported writer result field = %v, want ErrDeliveryResultInvalid", err)
		}

		malformedResults := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "partial": true, "error": "writer gateway rejected request", "results": "not an array",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, malformedResults, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("malformed writer results = %v, want ErrDeliveryResultInvalid", err)
		}

		unsupportedApplyStatus := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "verified",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "skipped",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, unsupportedApplyStatus, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("unsupported apply status = %v, want ErrDeliveryResultInvalid", err)
		}

		malformedZoneWriter := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": "unsupported"},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, malformedZoneWriter, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("malformed writer evidence object = %v, want ErrDeliveryResultInvalid", err)
		}

		succeededWithoutResults := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, succeededWithoutResults, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("succeeded writer without result evidence = %v, want ErrDeliveryResultInvalid", err)
		}

		skippedWithResult := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "skipped",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, skippedWithResult, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("skipped writer with retained result evidence = %v, want ErrDeliveryResultInvalid", err)
		}

		failedWithoutPartial := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "error": "writer gateway rejected request",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, failedWithoutPartial, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("failed writer result without partial = %v, want ErrDeliveryResultInvalid", err)
		}

		partialWithoutResult := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "partial": true, "error": "writer gateway rejected request",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, partialWithoutResult, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("partial writer result without retained result = %v, want ErrDeliveryResultInvalid", err)
		}

		failedWithoutError := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, failedWithoutError, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("failed writer result without error = %v, want ErrDeliveryResultInvalid", err)
		}

		failedWithFormFeedError := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "error": "writer gateway rejected\frequest",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, failedWithFormFeedError, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("failed writer result with form-feed error = %v, want ErrDeliveryResultInvalid", err)
		}

		successWithFailedWriter := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "error": "writer gateway rejected request",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, successWithFailedWriter, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("successful apply with failed writer result = %v, want ErrDeliveryResultInvalid", err)
		}

		unsupportedStatus := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "verified",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, unsupportedStatus, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("unsupported writer status = %v, want ErrDeliveryResultInvalid", err)
		}

		nonBooleanPartial := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "partial": "true", "error": "writer gateway rejected request",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, nonBooleanPartial, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("non-boolean writer partial = %v, want ErrDeliveryResultInvalid", err)
		}

		skippedWithError := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "skipped", "error": "not allowed",
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, skippedWithError, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("skipped writer with error evidence = %v, want ErrDeliveryResultInvalid", err)
		}

		valid := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-match-v1", Status: "succeeded",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, valid, testNodeDeliveryAudit("node.config_apply_result")); err != nil {
			t.Fatalf("valid writer result after semantic denial: %v", err)
		}
	})

	t.Run("partial failed writer delivery is retained as terminal evidence", func(t *testing.T) {
		seed := NewSeedStore()
		nodeID := firstSeedNodeID(t, seed)
		deliveryID := issueSeedZoneRecordSetDesiredState(t, seed, nodeID, "writer-partial-v1", "writer-partial-delivery-v1")
		claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC().Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
		if err != nil {
			t.Fatalf("claim desired state: %v", err)
		}
		hash := claim.DesiredState.ZoneRecordSets[0].DesiredZoneHash
		partialFailed := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-partial-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "partial": true, "error": "writer gateway rejected request",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, partialFailed, testNodeDeliveryAudit("node.config_apply_result")); err != nil {
			t.Fatalf("valid partial failed writer result: %v", err)
		}
		health, err := seed.GetNodeHealth(ctx, nodeID)
		if err != nil {
			t.Fatalf("GetNodeHealth after partial failure: %v", err)
		}
		if len(health.ConfigApplies) != 1 || health.ConfigApplies[0].Status != "failed" {
			t.Fatalf("partial failed writer result was not retained as terminal evidence: %#v", health.ConfigApplies)
		}
		tasks, err := seed.ListNodeDesiredStateDeliveryTasks(ctx, nodeID, NodeDesiredStateDeliveryTaskFilter{Status: NodeDesiredStateTaskDeadLetter})
		if err != nil {
			t.Fatalf("ListNodeDesiredStateDeliveryTasks: %v", err)
		}
		if len(tasks) != 1 || tasks[0].DeliveryID != deliveryID || tasks[0].LastErrorCode != "DESIRED_STATE_APPLY_FAILED" {
			t.Fatalf("partial failed writer result did not dead-letter delivery: %#v", tasks)
		}
	})

	t.Run("partial failed writer delivery matches retained zone identity", func(t *testing.T) {
		seed := NewSeedStore()
		nodeID := firstSeedNodeID(t, seed)
		generation, err := seed.AllocateNodeDesiredStateGeneration(ctx, nodeID)
		if err != nil {
			t.Fatalf("allocate desired-state generation: %v", err)
		}
		zones := append(
			testNodeDesiredStateZoneRecordSets(t, "zone-1", "example.com."),
			testNodeDesiredStateZoneRecordSets(t, "zone-2", "corp.internal.")...,
		)
		state, err := seed.SetNodeDesiredState(ctx, nodeID, NodeDesiredStateSet{
			ConfigVersion:  "writer-partial-identity-v1",
			Generation:     generation,
			Nonce:          "writer-partial-identity-delivery-v1",
			IssuedAt:       time.Now().UTC().Format(time.RFC3339Nano),
			ZoneRecordSets: zones,
		}, testNodeDeliveryAudit("node.desired_state.set"))
		if err != nil {
			t.Fatalf("issue multi-zone desired state: %v", err)
		}
		claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC().Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
		if err != nil {
			t.Fatalf("claim desired state: %v", err)
		}
		zone := claim.DesiredState.ZoneRecordSets[1]
		partialFailed := NodeConfigApplyResult{
			DeliveryID: state.Nonce, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-partial-identity-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "partial": true, "error": "writer gateway rejected request",
				"results": []any{map[string]any{
					"zoneId": zone.ZoneID, "zoneName": zone.ZoneName,
					"applied": true, "desiredStateHash": zone.DesiredZoneHash, "observedStateHash": zone.DesiredZoneHash, "observedSoaSerial": 17,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, partialFailed, testNodeDeliveryAudit("node.config_apply_result")); err != nil {
			t.Fatalf("valid partial writer result for retained zone identity: %v", err)
		}
		health, err := seed.GetNodeHealth(ctx, nodeID)
		if err != nil {
			t.Fatalf("GetNodeHealth after partial identity failure: %v", err)
		}
		if len(health.ConfigApplies) != 1 || health.ConfigApplies[0].Status != "failed" {
			t.Fatalf("partial writer identity result was not retained as terminal evidence: %#v", health.ConfigApplies)
		}
	})

	t.Run("writer acknowledgement requires signed digest metadata", func(t *testing.T) {
		tests := []struct {
			name     string
			mutate   func(*models.NodeDesiredState)
			delivery string
		}{
			{
				name:     "missing zone digests",
				delivery: "writer-missing-zone-digests-delivery-v1",
				mutate: func(desired *models.NodeDesiredState) {
					desired.ZoneDigests = nil
				},
			},
			{
				name:     "missing record-set digests",
				delivery: "writer-missing-record-set-digests-delivery-v1",
				mutate: func(desired *models.NodeDesiredState) {
					desired.RecordSetDigests = nil
				},
			},
			{
				name:     "mismatched record-set digest",
				delivery: "writer-mismatched-record-set-digest-delivery-v1",
				mutate: func(desired *models.NodeDesiredState) {
					desired.RecordSetDigests[0].RecordSetHash = strings.Repeat("e", 64)
				},
			},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				seed := NewSeedStore()
				nodeID := firstSeedNodeID(t, seed)
				deliveryID := issueSeedZoneRecordSetDesiredState(t, seed, nodeID, "writer-digest-ack-v1", test.delivery)
				corruptSeedDesiredStateDelivery(t, seed, nodeID, deliveryID, test.mutate)
				claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC().Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
				if err != nil {
					t.Fatalf("claim desired state: %v", err)
				}
				hash := claim.DesiredState.ZoneRecordSets[0].DesiredZoneHash
				validWriterEvidence := NodeConfigApplyResult{
					DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
					ConfigVersion: "writer-digest-ack-v1", Status: "succeeded",
					Result: map[string]any{"zoneWriter": map[string]any{
						"status": "succeeded",
						"results": []any{map[string]any{
							"zoneId": "zone-1", "zoneName": "example.com.",
							"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
						}},
					}},
				}
				if _, err := seed.RecordNodeConfigApply(ctx, nodeID, validWriterEvidence, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
					t.Fatalf("writer acknowledgement with malformed digest metadata = %v, want ErrDeliveryResultInvalid", err)
				}
				health, err := seed.GetNodeHealth(ctx, nodeID)
				if err != nil {
					t.Fatalf("GetNodeHealth: %v", err)
				}
				if len(health.ConfigApplies) != 0 {
					t.Fatalf("malformed digest metadata mutated node state: %#v", health.ConfigApplies)
				}
			})
		}
	})

	t.Run("config-only delivery cannot claim writer mutation evidence", func(t *testing.T) {
		seed := NewSeedStore()
		nodeID := firstSeedNodeID(t, seed)
		deliveryID := issueSeedDesiredState(t, seed, nodeID, "writer-empty-v1", "writer-empty-delivery-v1")
		claim, err := seed.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC().Add(time.Minute), time.Second, testNodeDeliveryAudit("node.desired_state.claimed"))
		if err != nil {
			t.Fatalf("claim desired state: %v", err)
		}
		hash := strings.Repeat("d", 64)
		invalid := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-empty-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "succeeded",
				"results": []any{map[string]any{
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 18,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, invalid, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("config-only writer success = %v, want ErrDeliveryResultInvalid", err)
		}

		failedPartial := NodeConfigApplyResult{
			DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
			ConfigVersion: "writer-empty-v1", Status: "failed",
			Result: map[string]any{"zoneWriter": map[string]any{
				"status": "failed", "partial": true, "error": "writer gateway rejected request",
				"results": []any{map[string]any{
					"zoneId": "zone-1", "zoneName": "example.com.",
					"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 18,
				}},
			}},
		}
		if _, err := seed.RecordNodeConfigApply(ctx, nodeID, failedPartial, testNodeDeliveryAudit("node.config_apply_result")); !errors.Is(err, ErrDeliveryResultInvalid) {
			t.Fatalf("config-only partial writer evidence = %v, want ErrDeliveryResultInvalid", err)
		}
	})
}

func issueSeedDesiredState(t *testing.T, seed *SeedStore, nodeID string, configVersion string, deliveryID string) string {
	t.Helper()
	generation, err := seed.AllocateNodeDesiredStateGeneration(context.Background(), nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	state, err := seed.SetNodeDesiredState(context.Background(), nodeID, NodeDesiredStateSet{
		ConfigVersion: configVersion, Generation: generation, Nonce: deliveryID, IssuedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, testNodeDeliveryAudit("node.desired_state.set"))
	if err != nil {
		t.Fatalf("issue desired state %q: %v", configVersion, err)
	}
	return state.Nonce
}

func corruptSeedDesiredStateDelivery(t *testing.T, seed *SeedStore, nodeID string, deliveryID string, mutate func(*models.NodeDesiredState)) {
	t.Helper()
	for index := range seed.nodeDesiredStateDeliveries {
		delivery := &seed.nodeDesiredStateDeliveries[index]
		if delivery.NodeID == nodeID && delivery.DeliveryID == deliveryID {
			mutate(&delivery.DesiredState)
			return
		}
	}
	t.Fatalf("desired-state delivery %q for node %q not found", deliveryID, nodeID)
}

func issueSeedZoneRecordSetDesiredState(t *testing.T, seed *SeedStore, nodeID string, configVersion string, deliveryID string) string {
	t.Helper()
	generation, err := seed.AllocateNodeDesiredStateGeneration(context.Background(), nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	state, err := seed.SetNodeDesiredState(context.Background(), nodeID, NodeDesiredStateSet{
		ConfigVersion:  configVersion,
		Generation:     generation,
		Nonce:          deliveryID,
		IssuedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		ZoneRecordSets: testNodeDesiredStateZoneRecordSets(t, "zone-1", "example.com."),
	}, testNodeDeliveryAudit("node.desired_state.set"))
	if err != nil {
		t.Fatalf("issue desired state %q: %v", configVersion, err)
	}
	return state.Nonce
}

func testNodeDeliveryAudit(action string) audit.Event {
	return audit.Event{Action: action, ObjectType: "node", Result: "success"}
}

func testNodeDispositionAudit(idempotencyKey string) audit.Event {
	return audit.Event{
		EventType: "node.desired_state.delivery.dispositioned", ActorID: "operator-1", ActorType: "user",
		Action: "node.desired_state.delivery.dispositioned", ObjectType: "node", IdempotencyKey: idempotencyKey, Result: "success",
	}
}
