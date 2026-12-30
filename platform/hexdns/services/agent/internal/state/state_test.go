package state

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func deliveryPayloadHashForTest(label string) string {
	sum := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestSaveLoadState(t *testing.T) {
	dir := t.TempDir()
	input := State{
		NodeID:                     "node-1",
		NodeCredential:             "secret",
		CredentialPrefix:           "hexdns_node_abc",
		CredentialExpiresAt:        "2026-07-25T00:00:00Z",
		ActiveConfigVersion:        "v1",
		LastKnownGoodVersion:       "v1",
		PendingConfigVersion:       "v2",
		PendingApplyPhase:          ApplyPhaseApplying,
		LastAttemptedConfigVersion: "v1",
		LastAttemptStatus:          AttemptStatusSucceeded,
		PendingApplyResultJSON:     `{"deliveryId":"delivery-v1","status":"succeeded"}`,
		DeliveryInboxPrunedEntries: 4,
		DeliveryInboxPrunedDigest:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		DeliveryInboxLastPrunedAt:  "2026-07-15T23:59:57Z",
		DeliveryInbox: []DeliveryInboxEntry{{
			DeliveryID:     "delivery-v1",
			ConfigVersion:  "v1",
			PayloadHash:    deliveryPayloadHashForTest("content-v1"),
			Status:         InboxStatusCompleted,
			ResultJSON:     `{"deliveryId":"delivery-v1","status":"succeeded"}`,
			ReceivedAt:     "2026-07-15T23:59:58Z",
			UpdatedAt:      "2026-07-15T23:59:59Z",
			AcknowledgedAt: "2026-07-15T23:59:59Z",
		}},
		ZoneDeliveryFenceHighWater: map[string]ZoneDeliveryFenceHighWater{
			"zone-1": {
				ZoneID:          "zone-1",
				ZoneName:        "corp.internal.",
				ZoneGeneration:  7,
				DesiredZoneHash: strings.Repeat("a", 64),
				ZoneEpoch:       1,
				RecoveryEpoch:   1,
				FencingToken:    9,
				DeliveryID:      "delivery-v1",
				UpdatedAt:       "2026-07-15T23:59:58Z",
			},
		},
		LastReconcileAt:     "2026-07-15T00:00:00Z",
		LastReconcileStatus: "succeeded",
	}
	if err := Save(dir, input); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if !reflect.DeepEqual(loaded, input) {
		t.Fatalf("loaded state mismatch: %#v != %#v", loaded, input)
	}
	info, err := os.Stat(Path(dir))
	if err != nil {
		t.Fatalf("stat state: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestLoadRejectsInvalidReconcileMetadata(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{
			name: "unknown last attempt status",
			data: `{"lastAttemptedConfigVersion":"v2","lastAttemptStatus":"invented"}`,
		},
		{
			name: "last attempt status without version",
			data: `{"lastAttemptStatus":"failed"}`,
		},
		{
			name: "unknown pending phase",
			data: `{"pendingConfigVersion":"v2","pendingApplyPhase":"invented"}`,
		},
		{
			name: "pending phase without version",
			data: `{"pendingApplyPhase":"applying"}`,
		},
		{
			name: "pending version without phase",
			data: `{"pendingConfigVersion":"v2"}`,
		},
		{
			name: "malformed reconcile timestamp",
			data: `{"lastReconcileAt":"2026-07-21 00:00:00Z","lastReconcileStatus":"failed"}`,
		},
		{
			name: "lowercase certificate fingerprint",
			data: `{"certFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","certExpiresAt":"2026-07-21T00:00:00Z"}`,
		},
		{
			name: "malformed certificate expiry",
			data: `{"certFingerprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","certExpiresAt":"2026-07-21 00:00:00Z"}`,
		},
		{
			name: "malformed credential expiry",
			data: `{"credentialExpiresAt":"2026-07-21 00:00:00Z"}`,
		},
		{
			name: "certificate fingerprint without expiry",
			data: `{"certFingerprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
		},
		{
			name: "certificate expiry without fingerprint",
			data: `{"certExpiresAt":"2026-07-21T00:00:00Z"}`,
		},
		{
			name: "unknown reconcile status",
			data: `{"lastReconcileAt":"2026-07-21T00:00:00Z","lastReconcileStatus":"invented"}`,
		},
		{
			name: "reconcile status without timestamp",
			data: `{"lastReconcileStatus":"failed"}`,
		},
		{
			name: "reconcile timestamp without status",
			data: `{"lastReconcileAt":"2026-07-21T00:00:00Z"}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(Path(dir), []byte(test.data), 0o600); err != nil {
				t.Fatalf("write state: %v", err)
			}
			if _, err := Load(dir); err == nil {
				t.Fatal("Load accepted invalid reconcile metadata")
			}
		})
	}
}

func TestLoadRejectsUnknownOrTrailingStateDocument(t *testing.T) {
	hash := strings.Repeat("a", 64)
	tests := []struct {
		name string
		data string
	}{
		{
			name: "unknown field",
			data: `{"nodeId":"node-1","unexpectedControl":"ignored-before"}`,
		},
		{
			name: "trailing document",
			data: `{"nodeId":"node-1"}{"nodeId":"node-2"}`,
		},
		{
			name: "duplicate generation high-water",
			data: `{"highestSeenGeneration":0,"highestSeenGeneration":2}`,
		},
		{
			name: "case-variant generation high-water",
			data: `{"HighestSeenGeneration":0,"highestSeenGeneration":2}`,
		},
		{
			name: "duplicate retained delivery generation",
			data: fmt.Sprintf(`{"highestSeenGeneration":2,"deliveryInbox":[{"deliveryId":"delivery-1","generation":1,"generation":2,"configVersion":"config-1","payloadHash":%q,"status":"received","receivedAt":"2026-07-16T00:00:00Z","updatedAt":"2026-07-16T00:00:00Z"}]}`, deliveryPayloadHashForTest("payload-1")),
		},
		{
			name: "case-variant retained delivery generation",
			data: fmt.Sprintf(`{"highestSeenGeneration":2,"deliveryInbox":[{"deliveryId":"delivery-1","Generation":1,"generation":2,"configVersion":"config-1","payloadHash":%q,"status":"received","receivedAt":"2026-07-16T00:00:00Z","updatedAt":"2026-07-16T00:00:00Z"}]}`, deliveryPayloadHashForTest("payload-1")),
		},
		{
			name: "duplicate zone fence high-water token",
			data: fmt.Sprintf(`{"zoneDeliveryFenceHighWater":{"zone-1":{"zoneId":"zone-1","zoneName":"example.com.","zoneGeneration":1,"desiredZoneHash":%q,"zoneEpoch":1,"recoveryEpoch":1,"fencingToken":0,"fencingToken":1,"deliveryId":"delivery-1","updatedAt":"2026-07-16T00:00:00Z"}}}`, hash),
		},
		{
			name: "case-variant zone fence high-water token",
			data: fmt.Sprintf(`{"zoneDeliveryFenceHighWater":{"zone-1":{"zoneId":"zone-1","zoneName":"example.com.","zoneGeneration":1,"desiredZoneHash":%q,"zoneEpoch":1,"recoveryEpoch":1,"FencingToken":0,"fencingToken":1,"deliveryId":"delivery-1","updatedAt":"2026-07-16T00:00:00Z"}}}`, hash),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(Path(dir), []byte(test.data), 0o600); err != nil {
				t.Fatalf("write state: %v", err)
			}
			if _, err := Load(dir); err == nil {
				t.Fatal("Load accepted non-canonical state JSON")
			}
		})
	}
}

func TestLoadRejectsOversizedStateFileBeforeDecode(t *testing.T) {
	dir := t.TempDir()
	statePath := Path(dir)
	file, err := os.OpenFile(statePath, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("create oversized state: %v", err)
	}
	if err := file.Truncate(MaxStateFileBytes + 1); err != nil {
		_ = file.Close()
		t.Fatalf("truncate oversized state: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close oversized state: %v", err)
	}

	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted an oversized state file")
	}
}

func TestSaveRejectsInvalidReconcileMetadata(t *testing.T) {
	tests := []struct {
		name string
		st   State
	}{
		{
			name: "unknown last attempt status",
			st:   State{LastAttemptedConfigVersion: "v2", LastAttemptStatus: "invented"},
		},
		{
			name: "last attempt status without version",
			st:   State{LastAttemptStatus: AttemptStatusFailed},
		},
		{
			name: "unknown pending phase",
			st:   State{PendingConfigVersion: "v2", PendingApplyPhase: "invented"},
		},
		{
			name: "pending phase without version",
			st:   State{PendingApplyPhase: ApplyPhaseApplying},
		},
		{
			name: "pending version without phase",
			st:   State{PendingConfigVersion: "v2"},
		},
		{
			name: "malformed reconcile timestamp",
			st:   State{LastReconcileAt: "2026-07-21 00:00:00Z", LastReconcileStatus: ReconcileStatusFailed},
		},
		{
			name: "lowercase certificate fingerprint",
			st:   State{CertFingerprint: strings.Repeat("a", 64), CertExpiresAt: "2026-07-21T00:00:00Z"},
		},
		{
			name: "malformed certificate expiry",
			st:   State{CertFingerprint: strings.Repeat("A", 64), CertExpiresAt: "2026-07-21 00:00:00Z"},
		},
		{
			name: "certificate fingerprint without expiry",
			st:   State{CertFingerprint: strings.Repeat("A", 64)},
		},
		{
			name: "certificate expiry without fingerprint",
			st:   State{CertExpiresAt: "2026-07-21T00:00:00Z"},
		},
		{
			name: "unknown reconcile status",
			st:   State{LastReconcileAt: "2026-07-21T00:00:00Z", LastReconcileStatus: "invented"},
		},
		{
			name: "reconcile status without timestamp",
			st:   State{LastReconcileStatus: ReconcileStatusFailed},
		},
		{
			name: "reconcile timestamp without status",
			st:   State{LastReconcileAt: "2026-07-21T00:00:00Z"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := Save(dir, test.st); err == nil {
				t.Fatal("Save accepted invalid reconcile metadata")
			}
			if _, err := os.Lstat(Path(dir)); !os.IsNotExist(err) {
				t.Fatalf("Save wrote invalid state, lstat error = %v", err)
			}
		})
	}
}

func TestSaveAtomicallyReplacesStateSymlinkWithoutFollowingIt(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside-secret")
	if err := os.WriteFile(outside, []byte("do-not-overwrite"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.Symlink(outside, Path(dir)); err != nil {
		t.Fatalf("create state symlink: %v", err)
	}

	want := State{NodeID: "node-safe", NodeCredential: "new-credential"}
	if err := Save(dir, want); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}
	outsideData, err := os.ReadFile(outside)
	if err != nil {
		t.Fatalf("read outside file: %v", err)
	}
	if string(outsideData) != "do-not-overwrite" {
		t.Fatalf("Save followed state symlink and changed outside file: %q", outsideData)
	}
	info, err := os.Lstat(Path(dir))
	if err != nil {
		t.Fatalf("lstat state path: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("state path remained a symlink")
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if !reflect.DeepEqual(loaded, want) {
		t.Fatalf("loaded state mismatch: %#v != %#v", loaded, want)
	}
}

func TestLoadRejectsStateSymlinkWithoutReadingTarget(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside-state")
	if err := os.WriteFile(outside, []byte(`{"nodeId":"outside"}`), 0o600); err != nil {
		t.Fatalf("write outside state: %v", err)
	}
	if err := os.Symlink(outside, Path(dir)); err != nil {
		t.Fatalf("create state symlink: %v", err)
	}

	if _, err := Load(dir); err == nil {
		t.Fatal("Load followed a state symlink")
	}
	data, err := os.ReadFile(outside)
	if err != nil {
		t.Fatalf("read outside state: %v", err)
	}
	if string(data) != `{"nodeId":"outside"}` {
		t.Fatalf("Load changed outside state: %q", data)
	}
}

func TestLoadRejectsGroupReadableStateFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(Path(dir), []byte(`{"nodeId":"node-leaky","nodeCredential":"secret"}`), 0o644); err != nil {
		t.Fatalf("write group-readable state: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted a group-readable state file")
	}
}

func TestLoadRejectsGroupWritableStateDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(Path(dir), []byte(`{"nodeId":"node-leaky","nodeCredential":"secret"}`), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatalf("chmod state dir: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted a group-writable state directory")
	}
}

func TestLoadRejectsWrongOwnerStateFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(Path(dir), []byte(`{"nodeId":"node-leaky","nodeCredential":"secret"}`), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	chownToDifferentUID(t, Path(dir))
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted a state file owned by another uid")
	}
}

func TestLoadRejectsWrongOwnerStateDirectory(t *testing.T) {
	dir := t.TempDir()
	chownToDifferentUID(t, dir)
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted a state directory owned by another uid")
	}
}

func TestLoadRejectsNonCanonicalStateDirectory(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "state")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatalf("create nested state directory: %v", err)
	}
	tests := []struct {
		name string
		path string
	}{
		{name: "spaced", path: nested + " "},
		{name: "relative", path: "relative-state"},
		{name: "unclean", path: nested + string(filepath.Separator) + ".." + string(filepath.Separator) + "state"},
		{name: "directory marker", path: nested + string(filepath.Separator) + "."},
		{name: "root", path: string(filepath.Separator)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Load(test.path); err == nil {
				t.Fatalf("Load accepted %s state directory %q", test.name, test.path)
			}
		})
	}
}

func TestSaveRejectsWrongOwnerStateDirectory(t *testing.T) {
	dir := t.TempDir()
	chownToDifferentUID(t, dir)
	if err := Save(dir, State{NodeID: "must-not-write"}); err == nil {
		t.Fatal("Save accepted a state directory owned by another uid")
	}
	if _, err := os.Lstat(Path(dir)); !os.IsNotExist(err) {
		t.Fatalf("Save wrote state in wrong-owner directory, lstat error = %v", err)
	}
}

func TestSaveRejectsNonCanonicalStateDirectory(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "state")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatalf("create nested state directory: %v", err)
	}
	for _, path := range []string{
		nested + " ",
		"relative-state",
		nested + string(filepath.Separator) + ".." + string(filepath.Separator) + "state",
		nested + string(filepath.Separator) + ".",
		string(filepath.Separator),
	} {
		if err := Save(path, State{NodeID: "must-not-write"}); err == nil {
			t.Fatalf("Save accepted noncanonical state directory %q", path)
		}
	}
	if _, err := os.Lstat(filepath.Join(nested, "state.json")); !os.IsNotExist(err) {
		t.Fatalf("Save wrote state under canonical directory despite invalid input, lstat error = %v", err)
	}
}

func chownToDifferentUID(t *testing.T, path string) {
	t.Helper()
	currentUID := os.Geteuid()
	if currentUID != 0 {
		t.Skip("requires root to validate wrong-owner rejection")
	}
	differentUID := 65534
	if currentUID == differentUID {
		differentUID = 65533
	}
	if err := os.Chown(path, differentUID, differentUID); err != nil {
		t.Fatalf("chown %s to uid %d: %v", path, differentUID, err)
	}
}

func TestSaveRejectsGroupWritableStateDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatalf("chmod state dir: %v", err)
	}
	if err := Save(dir, State{NodeID: "must-not-write"}); err == nil {
		t.Fatal("Save accepted a group-writable state directory")
	}
	if _, err := os.Lstat(Path(dir)); !os.IsNotExist(err) {
		t.Fatalf("Save wrote state in group-writable directory, lstat error = %v", err)
	}
}

func TestLoadRejectsCorruptRetainedDeliveryState(t *testing.T) {
	dir := t.TempDir()
	data := []byte(fmt.Sprintf(`{"deliveryInbox":[{"deliveryId":"delivery-corrupt","configVersion":"config-corrupt","payloadHash":%q,"status":"invented","receivedAt":"2026-07-16T00:00:00Z","updatedAt":"2026-07-16T00:00:00Z"}]}`, deliveryPayloadHashForTest("corrupt")))
	if err := os.WriteFile(Path(dir), data, 0o600); err != nil {
		t.Fatalf("write corrupt state: %v", err)
	}
	if _, err := Load(dir); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("Load corrupt retained delivery error = %v, want ErrDeliveryTransition", err)
	}
}

func TestSaveRejectsCorruptRetainedDeliveryState(t *testing.T) {
	dir := t.TempDir()
	corrupt := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:    "delivery-corrupt",
		ConfigVersion: "config-corrupt",
		PayloadHash:   deliveryPayloadHashForTest("corrupt"),
		Status:        "invented",
		ReceivedAt:    "2026-07-16T00:00:00Z",
		UpdatedAt:     "2026-07-16T00:00:00Z",
	}}}
	if err := Save(dir, corrupt); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("Save corrupt retained delivery error = %v, want ErrDeliveryTransition", err)
	}
	if _, err := os.Lstat(Path(dir)); !os.IsNotExist(err) {
		t.Fatalf("Save wrote corrupt state, lstat error = %v", err)
	}
}

func TestLoadRejectsStateDirectorySymlinkWithoutReadingTarget(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside-state")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatalf("create outside directory: %v", err)
	}
	if err := os.WriteFile(Path(outside), []byte(`{"nodeId":"outside"}`), 0o600); err != nil {
		t.Fatalf("write outside state: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatalf("create state directory symlink: %v", err)
	}

	if _, err := Load(dir); err == nil {
		t.Fatal("Load followed a state directory symlink")
	}
	data, err := os.ReadFile(Path(outside))
	if err != nil {
		t.Fatalf("read outside state: %v", err)
	}
	if string(data) != `{"nodeId":"outside"}` {
		t.Fatalf("Load changed outside state: %q", data)
	}
}

func TestSaveRejectsStateDirectorySymlinkWithoutWritingTarget(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside-state")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatalf("create outside directory: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatalf("create state directory symlink: %v", err)
	}

	if err := Save(dir, State{NodeID: "must-not-write"}); err == nil {
		t.Fatal("Save followed a state directory symlink")
	}
	if _, err := os.Lstat(Path(outside)); !os.IsNotExist(err) {
		t.Fatalf("Save wrote through state directory symlink, lstat error = %v", err)
	}
}

func TestStateDirectoryRejectsNonDirectoryPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("write state directory path: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted a regular file as the state directory")
	}
	if err := Save(dir, State{NodeID: "must-not-write"}); err == nil {
		t.Fatal("Save accepted a regular file as the state directory")
	}
}

func TestStateDirectoryRejectsSymlinkedParentPath(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside-state")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatalf("create outside directory: %v", err)
	}
	root := t.TempDir()
	parent := filepath.Join(root, "state-parent")
	if err := os.Symlink(outside, parent); err != nil {
		t.Fatalf("create parent directory symlink: %v", err)
	}
	dir := filepath.Join(parent, "nested")

	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted a state path with a symlinked parent")
	}
	if err := Save(dir, State{NodeID: "must-not-write"}); err == nil {
		t.Fatal("Save accepted a state path with a symlinked parent")
	}
	if _, err := os.Lstat(filepath.Join(outside, "nested")); !os.IsNotExist(err) {
		t.Fatalf("Save wrote through symlinked parent, lstat error = %v", err)
	}
}

func TestStateDirectoryRejectsWritableAncestorPath(t *testing.T) {
	root := t.TempDir()
	writable := filepath.Join(root, "writable")
	if err := os.Mkdir(writable, 0o700); err != nil {
		t.Fatalf("create writable ancestor: %v", err)
	}
	if err := os.Chmod(writable, 0o777); err != nil {
		t.Fatalf("chmod writable ancestor: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writable, 0o700)
	})
	dir := filepath.Join(writable, "agent-state")

	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted a state path below a non-sticky group/world-writable ancestor")
	}
	if err := Save(dir, State{NodeID: "must-not-write"}); err == nil {
		t.Fatal("Save accepted a state path below a non-sticky group/world-writable ancestor")
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("Save created state directory below unsafe ancestor, lstat error = %v", err)
	}
}

func TestSaveLeavesNoTemporaryFileAfterReplacement(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{NodeID: "node-1"}); err != nil {
		t.Fatalf("first Save returned error: %v", err)
	}
	if err := Save(dir, State{NodeID: "node-2"}); err != nil {
		t.Fatalf("second Save returned error: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir returned error: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("unexpected state directory entries: %#v", entries)
	}
}

func TestDeliveryInboxIsIdempotentContentBoundAndOrdered(t *testing.T) {
	st := State{}
	duplicate, err := ReceiveDelivery(&st, "delivery-v1", 0, "config-v1", deliveryPayloadHashForTest("content-v1"), "2026-07-16T00:00:00Z")
	if err != nil || duplicate {
		t.Fatalf("first ReceiveDelivery = duplicate %t, error %v", duplicate, err)
	}
	duplicate, err = ReceiveDelivery(&st, "delivery-v1", 0, "config-v1", deliveryPayloadHashForTest("content-v1"), "2026-07-16T00:01:00Z")
	if err != nil || !duplicate {
		t.Fatalf("exact ReceiveDelivery replay = duplicate %t, error %v", duplicate, err)
	}
	if _, err := ReceiveDelivery(&st, "delivery-v1", 0, "config-v2", deliveryPayloadHashForTest("content-v2"), "2026-07-16T00:02:00Z"); !errors.Is(err, ErrDeliveryIdentityConflict) {
		t.Fatalf("changed delivery identity error = %v, want ErrDeliveryIdentityConflict", err)
	}
	if _, err := ReceiveDelivery(&st, "delivery-v2", 0, "config-v2", deliveryPayloadHashForTest("content-v2"), "2026-07-16T00:03:00Z"); !errors.Is(err, ErrDeliveryInProgress) {
		t.Fatalf("overtaking delivery error = %v, want ErrDeliveryInProgress", err)
	}
	if err := MarkDeliveryApplying(&st, "delivery-v1", "2026-07-16T00:04:00Z"); err != nil {
		t.Fatalf("MarkDeliveryApplying: %v", err)
	}
	if err := RecordDeliveryResult(&st, "delivery-v1", InboxStatusCompleted, `{"deliveryId":"delivery-v1","deliveryClaimToken":"claim-secret","status":"succeeded"}`, "2026-07-16T00:05:00Z"); err != nil {
		t.Fatalf("RecordDeliveryResult: %v", err)
	}
	if !strings.Contains(st.DeliveryInbox[0].ResultJSON, "claim-secret") {
		t.Fatalf("unacknowledged result did not retain the claim for response-loss retry: %s", st.DeliveryInbox[0].ResultJSON)
	}
	if err := AcknowledgeDelivery(&st, "delivery-v1", "2026-07-16T00:06:00Z"); err != nil {
		t.Fatalf("AcknowledgeDelivery: %v", err)
	}
	if strings.Contains(st.DeliveryInbox[0].ResultJSON, "claim-secret") || strings.Contains(st.DeliveryInbox[0].ResultJSON, "deliveryClaimToken") {
		t.Fatalf("acknowledged result retained claim material: %s", st.DeliveryInbox[0].ResultJSON)
	}
	if !strings.Contains(st.DeliveryInbox[0].ResultJSON, `"deliveryId":"delivery-v1"`) || !strings.Contains(st.DeliveryInbox[0].ResultJSON, `"status":"succeeded"`) {
		t.Fatalf("acknowledged result lost non-secret terminal evidence: %s", st.DeliveryInbox[0].ResultJSON)
	}
	caseVariantClaim := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:    "delivery-case-claim",
		ConfigVersion: "config-case-claim",
		PayloadHash:   deliveryPayloadHashForTest("case-claim"),
		Status:        InboxStatusCompleted,
		ResultJSON:    `{"deliveryId":"delivery-case-claim","DeliveryClaimToken":"claim-case-secret","status":"succeeded"}`,
		ReceivedAt:    "2026-07-16T00:00:00Z",
		UpdatedAt:     "2026-07-16T00:00:01Z",
	}}}
	if err := AcknowledgeDelivery(&caseVariantClaim, "delivery-case-claim", "2026-07-16T00:00:02Z"); err != nil {
		t.Fatalf("case-variant claim acknowledgement: %v", err)
	}
	if strings.Contains(caseVariantClaim.DeliveryInbox[0].ResultJSON, "claim-case-secret") || strings.Contains(caseVariantClaim.DeliveryInbox[0].ResultJSON, "DeliveryClaimToken") {
		t.Fatalf("acknowledged result retained case-variant claim material: %s", caseVariantClaim.DeliveryInbox[0].ResultJSON)
	}
	ambiguousClaim := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:    "delivery-ambiguous-claim",
		ConfigVersion: "config-ambiguous-claim",
		PayloadHash:   deliveryPayloadHashForTest("ambiguous-claim"),
		Status:        InboxStatusCompleted,
		ResultJSON:    `{"deliveryId":"delivery-ambiguous-claim","DeliveryClaimToken":"claim-case-secret","deliveryClaimToken":"claim-secret","status":"succeeded"}`,
		ReceivedAt:    "2026-07-16T00:00:00Z",
		UpdatedAt:     "2026-07-16T00:00:01Z",
	}}}
	if err := AcknowledgeDelivery(&ambiguousClaim, "delivery-ambiguous-claim", "2026-07-16T00:00:02Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("ambiguous claim acknowledgement error = %v, want ErrDeliveryTransition", err)
	}
	if ambiguousClaim.DeliveryInbox[0].AcknowledgedAt != "" || !strings.Contains(ambiguousClaim.DeliveryInbox[0].ResultJSON, "claim-secret") {
		t.Fatalf("ambiguous claim acknowledgement changed retained evidence: %#v", ambiguousClaim.DeliveryInbox[0])
	}
	ambiguousEvidence := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:    "delivery-ambiguous-evidence",
		ConfigVersion: "config-ambiguous-evidence",
		PayloadHash:   deliveryPayloadHashForTest("ambiguous-evidence"),
		Status:        InboxStatusCompleted,
		ResultJSON:    `{"deliveryId":"delivery-ambiguous-evidence","status":"failed","Status":"succeeded"}`,
		ReceivedAt:    "2026-07-16T00:00:00Z",
		UpdatedAt:     "2026-07-16T00:00:01Z",
	}}}
	if err := AcknowledgeDelivery(&ambiguousEvidence, "delivery-ambiguous-evidence", "2026-07-16T00:00:02Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("ambiguous evidence acknowledgement error = %v, want ErrDeliveryTransition", err)
	}
	if ambiguousEvidence.DeliveryInbox[0].AcknowledgedAt != "" {
		t.Fatalf("ambiguous evidence acknowledgement changed retained evidence: %#v", ambiguousEvidence.DeliveryInbox[0])
	}
	if duplicate, err := ReceiveDelivery(&st, "delivery-v2", 0, "config-v2", deliveryPayloadHashForTest("content-v2"), "2026-07-16T00:07:00Z"); err != nil || duplicate {
		t.Fatalf("delivery after terminal predecessor = duplicate %t, error %v", duplicate, err)
	}
	if len(st.DeliveryInbox) != 2 {
		t.Fatalf("delivery inbox entries = %d, want 2", len(st.DeliveryInbox))
	}
	first := st.DeliveryInbox[0]
	if first.Status != InboxStatusCompleted || first.ResultJSON == "" || first.AcknowledgedAt == "" {
		t.Fatalf("completed delivery evidence is incomplete: %#v", first)
	}
}

func TestDeliveryInboxFailsClosedOnCorruptionOrCapacity(t *testing.T) {
	corrupt := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:    "delivery-corrupt",
		ConfigVersion: "config-corrupt",
		PayloadHash:   deliveryPayloadHashForTest("corrupt"),
		Status:        "invented",
		ReceivedAt:    "2026-07-16T00:00:00Z",
		UpdatedAt:     "2026-07-16T00:00:00Z",
	}}}
	if _, err := ReceiveDelivery(&corrupt, "delivery-next", 0, "config-next", deliveryPayloadHashForTest("next"), "2026-07-16T00:01:00Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("corrupt inbox error = %v, want ErrDeliveryTransition", err)
	}
	if _, err := ReceiveDelivery(&State{}, "delivery-control\nid", 0, "config-control", deliveryPayloadHashForTest("control"), "2026-07-16T00:00:00Z"); !errors.Is(err, ErrDeliveryInvalid) {
		t.Fatalf("control-character delivery identity error = %v, want ErrDeliveryInvalid", err)
	}
	if _, err := ReceiveDelivery(&State{}, "delivery-"+string([]byte{0xff})+"id", 0, "config-control", deliveryPayloadHashForTest("control"), "2026-07-16T00:00:00Z"); !errors.Is(err, ErrDeliveryInvalid) {
		t.Fatalf("invalid UTF-8 delivery identity error = %v, want ErrDeliveryInvalid", err)
	}
	if _, err := ReceiveDelivery(&State{}, "delivery-\ufffdid", 0, "config-control", deliveryPayloadHashForTest("control"), "2026-07-16T00:00:00Z"); !errors.Is(err, ErrDeliveryInvalid) {
		t.Fatalf("replacement-rune delivery identity error = %v, want ErrDeliveryInvalid", err)
	}
	if _, err := ReceiveDelivery(&State{}, "delivery-bad-payload", 0, "config-control", "sha256:control", "2026-07-16T00:00:00Z"); !errors.Is(err, ErrDeliveryInvalid) {
		t.Fatalf("noncanonical delivery payload hash error = %v, want ErrDeliveryInvalid", err)
	}
	for _, test := range []struct {
		name  string
		entry DeliveryInboxEntry
	}{
		{
			name: "control delivery id",
			entry: DeliveryInboxEntry{
				DeliveryID:    "delivery-retained\ncontrol",
				ConfigVersion: "config-retained-control",
				PayloadHash:   deliveryPayloadHashForTest("retained-control"),
				Status:        InboxStatusReceived,
				ReceivedAt:    "2026-07-16T00:00:00Z",
				UpdatedAt:     "2026-07-16T00:00:00Z",
			},
		},
		{
			name: "received at",
			entry: DeliveryInboxEntry{
				DeliveryID:    "delivery-bad-received",
				ConfigVersion: "config-bad-received",
				PayloadHash:   deliveryPayloadHashForTest("bad-received"),
				Status:        InboxStatusReceived,
				ReceivedAt:    "not-a-timestamp",
				UpdatedAt:     "2026-07-16T00:00:00Z",
			},
		},
		{
			name: "payload hash",
			entry: DeliveryInboxEntry{
				DeliveryID:    "delivery-bad-payload-retained",
				ConfigVersion: "config-bad-payload-retained",
				PayloadHash:   "sha256:retained-control",
				Status:        InboxStatusReceived,
				ReceivedAt:    "2026-07-16T00:00:00Z",
				UpdatedAt:     "2026-07-16T00:00:00Z",
			},
		},
		{
			name: "updated at",
			entry: DeliveryInboxEntry{
				DeliveryID:    "delivery-bad-updated",
				ConfigVersion: "config-bad-updated",
				PayloadHash:   deliveryPayloadHashForTest("bad-updated"),
				Status:        InboxStatusReceived,
				ReceivedAt:    "2026-07-16T00:00:00Z",
				UpdatedAt:     "not-a-timestamp",
			},
		},
		{
			name: "received at noncanonical",
			entry: DeliveryInboxEntry{
				DeliveryID:    "delivery-noncanonical-received",
				ConfigVersion: "config-noncanonical-received",
				PayloadHash:   deliveryPayloadHashForTest("noncanonical-received"),
				Status:        InboxStatusReceived,
				ReceivedAt:    "2026-07-16T00:00:00+00:00",
				UpdatedAt:     "2026-07-16T00:00:00Z",
			},
		},
		{
			name: "acknowledged at",
			entry: DeliveryInboxEntry{
				DeliveryID:     "delivery-bad-ack",
				ConfigVersion:  "config-bad-ack",
				PayloadHash:    deliveryPayloadHashForTest("bad-ack"),
				Status:         InboxStatusCompleted,
				ResultJSON:     `{"deliveryId":"delivery-bad-ack","status":"succeeded"}`,
				ReceivedAt:     "2026-07-16T00:00:00Z",
				UpdatedAt:      "2026-07-16T00:00:01Z",
				AcknowledgedAt: "not-a-timestamp",
			},
		},
	} {
		t.Run("malformed timestamp "+test.name, func(t *testing.T) {
			malformed := State{DeliveryInbox: []DeliveryInboxEntry{test.entry}}
			suffix := strings.ReplaceAll(test.name, " ", "-")
			if _, err := ReceiveDelivery(&malformed, "delivery-after-"+suffix, 0, "config-after-"+suffix, deliveryPayloadHashForTest("after-"+suffix), "2026-07-16T00:01:00Z"); !errors.Is(err, ErrDeliveryInvalid) {
				t.Fatalf("malformed timestamp error = %v, want ErrDeliveryInvalid", err)
			}
		})
	}
	malformedResult := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:    "delivery-malformed-result",
		ConfigVersion: "config-malformed-result",
		PayloadHash:   deliveryPayloadHashForTest("malformed-result"),
		Status:        InboxStatusCompleted,
		ResultJSON:    "not-json",
		ReceivedAt:    "2026-07-16T00:00:00Z",
		UpdatedAt:     "2026-07-16T00:00:01Z",
	}}}
	if err := AcknowledgeDelivery(&malformedResult, "delivery-malformed-result", "2026-07-16T00:00:02Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("malformed terminal result acknowledgement error = %v, want ErrDeliveryTransition", err)
	}
	if malformedResult.DeliveryInbox[0].AcknowledgedAt != "" {
		t.Fatalf("malformed terminal result was acknowledged: %#v", malformedResult.DeliveryInbox[0])
	}
	claimRetaining := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:     "delivery-acknowledged-claim",
		ConfigVersion:  "config-acknowledged-claim",
		PayloadHash:    deliveryPayloadHashForTest("acknowledged-claim"),
		Status:         InboxStatusCompleted,
		ResultJSON:     `{"deliveryId":"delivery-acknowledged-claim","deliveryClaimToken":"must-not-prune","status":"succeeded"}`,
		ReceivedAt:     "2026-07-16T00:00:00Z",
		UpdatedAt:      "2026-07-16T00:00:01Z",
		AcknowledgedAt: "2026-07-16T00:00:01Z",
	}}}
	if _, err := ReceiveDelivery(&claimRetaining, "delivery-after-claim", 0, "config-after-claim", deliveryPayloadHashForTest("after-claim"), "2026-07-16T00:00:02Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("acknowledged claim-retaining state error = %v, want ErrDeliveryTransition", err)
	}
	if len(claimRetaining.DeliveryInbox) != 1 || !strings.Contains(claimRetaining.DeliveryInbox[0].ResultJSON, "must-not-prune") {
		t.Fatalf("corrupt acknowledged claim state was changed: %#v", claimRetaining)
	}
	caseVariantClaimRetaining := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:     "delivery-acknowledged-case-claim",
		ConfigVersion:  "config-acknowledged-case-claim",
		PayloadHash:    deliveryPayloadHashForTest("acknowledged-case-claim"),
		Status:         InboxStatusCompleted,
		ResultJSON:     `{"deliveryId":"delivery-acknowledged-case-claim","DeliveryClaimToken":"must-not-prune","status":"succeeded"}`,
		ReceivedAt:     "2026-07-16T00:00:00Z",
		UpdatedAt:      "2026-07-16T00:00:01Z",
		AcknowledgedAt: "2026-07-16T00:00:01Z",
	}}}
	if _, err := ReceiveDelivery(&caseVariantClaimRetaining, "delivery-after-case-claim", 0, "config-after-case-claim", deliveryPayloadHashForTest("after-case-claim"), "2026-07-16T00:00:02Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("acknowledged case-variant claim-retaining state error = %v, want ErrDeliveryTransition", err)
	}
	if len(caseVariantClaimRetaining.DeliveryInbox) != 1 || !strings.Contains(caseVariantClaimRetaining.DeliveryInbox[0].ResultJSON, "must-not-prune") {
		t.Fatalf("corrupt acknowledged case-variant claim state was changed: %#v", caseVariantClaimRetaining)
	}
	ambiguousEvidenceRetaining := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:     "delivery-acknowledged-ambiguous-evidence",
		ConfigVersion:  "config-acknowledged-ambiguous-evidence",
		PayloadHash:    deliveryPayloadHashForTest("acknowledged-ambiguous-evidence"),
		Status:         InboxStatusCompleted,
		ResultJSON:     `{"deliveryId":"delivery-acknowledged-ambiguous-evidence","status":"failed","Status":"succeeded"}`,
		ReceivedAt:     "2026-07-16T00:00:00Z",
		UpdatedAt:      "2026-07-16T00:00:01Z",
		AcknowledgedAt: "2026-07-16T00:00:01Z",
	}}}
	if _, err := ReceiveDelivery(&ambiguousEvidenceRetaining, "delivery-after-ambiguous-evidence", 0, "config-after-ambiguous-evidence", deliveryPayloadHashForTest("after-ambiguous-evidence"), "2026-07-16T00:00:02Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("acknowledged ambiguous evidence state error = %v, want ErrDeliveryTransition", err)
	}
	if len(ambiguousEvidenceRetaining.DeliveryInbox) != 1 {
		t.Fatalf("corrupt acknowledged ambiguous evidence state was changed: %#v", ambiguousEvidenceRetaining)
	}

	timestampBound := State{}
	if _, err := ReceiveDelivery(&timestampBound, "delivery-noncanonical-receive", 0, "config-noncanonical-receive", deliveryPayloadHashForTest("noncanonical-receive"), "2026-07-16T00:00:00+00:00"); !errors.Is(err, ErrDeliveryInvalid) {
		t.Fatalf("noncanonical receive timestamp error = %v, want ErrDeliveryInvalid", err)
	}
	if len(timestampBound.DeliveryInbox) != 0 {
		t.Fatalf("noncanonical receive timestamp changed state: %#v", timestampBound)
	}
	if duplicate, err := ReceiveDelivery(&timestampBound, "delivery-canonical", 0, "config-canonical", deliveryPayloadHashForTest("canonical"), "2026-07-16T00:00:00Z"); err != nil || duplicate {
		t.Fatalf("canonical receive = duplicate %t, error %v", duplicate, err)
	}
	if err := MarkDeliveryApplying(&timestampBound, "delivery-canonical", "2026-07-16T00:00:01+00:00"); !errors.Is(err, ErrDeliveryInvalid) {
		t.Fatalf("noncanonical applying timestamp error = %v, want ErrDeliveryInvalid", err)
	}
	if timestampBound.DeliveryInbox[0].Status != InboxStatusReceived {
		t.Fatalf("noncanonical applying timestamp changed state: %#v", timestampBound.DeliveryInbox[0])
	}
	if err := MarkDeliveryApplying(&timestampBound, "delivery-canonical", "2026-07-16T00:00:01Z"); err != nil {
		t.Fatalf("canonical applying timestamp: %v", err)
	}
	if err := RecordDeliveryResult(&timestampBound, "delivery-canonical", InboxStatusCompleted, `{"deliveryId":"delivery-canonical","status":"succeeded"}`, "2026-07-16T00:00:02+00:00"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("noncanonical result timestamp error = %v, want ErrDeliveryTransition", err)
	}
	if timestampBound.DeliveryInbox[0].Status != InboxStatusApplying {
		t.Fatalf("noncanonical result timestamp changed state: %#v", timestampBound.DeliveryInbox[0])
	}
	if err := RecordDeliveryResult(&timestampBound, "delivery-canonical", InboxStatusCompleted, `{"deliveryId":"delivery-canonical","status":"succeeded"}`, "2026-07-16T00:00:02Z"); err != nil {
		t.Fatalf("canonical result timestamp: %v", err)
	}
	if err := AcknowledgeDelivery(&timestampBound, "delivery-canonical", "2026-07-16T00:00:03+00:00"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("noncanonical acknowledge timestamp error = %v, want ErrDeliveryTransition", err)
	}
	if timestampBound.DeliveryInbox[0].AcknowledgedAt != "" {
		t.Fatalf("noncanonical acknowledgement timestamp changed state: %#v", timestampBound.DeliveryInbox[0])
	}

	chronologyBound := State{}
	if _, err := ReceiveDelivery(&chronologyBound, "delivery-chronology", 0, "config-chronology", deliveryPayloadHashForTest("chronology"), "2026-07-16T00:10:00Z"); err != nil {
		t.Fatalf("receive chronology delivery: %v", err)
	}
	if err := MarkDeliveryApplying(&chronologyBound, "delivery-chronology", "2026-07-16T00:09:59Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("backward applying timestamp error = %v, want ErrDeliveryTransition", err)
	}
	if chronologyBound.DeliveryInbox[0].Status != InboxStatusReceived || chronologyBound.DeliveryInbox[0].UpdatedAt != chronologyBound.DeliveryInbox[0].ReceivedAt {
		t.Fatalf("backward applying timestamp changed state: %#v", chronologyBound.DeliveryInbox[0])
	}
	if err := MarkDeliveryApplying(&chronologyBound, "delivery-chronology", "2026-07-16T00:10:01Z"); err != nil {
		t.Fatalf("mark chronology delivery applying: %v", err)
	}
	if err := RecordDeliveryResult(&chronologyBound, "delivery-chronology", InboxStatusCompleted, `{"deliveryId":"delivery-chronology","status":"succeeded"}`, "2026-07-16T00:10:00Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("backward result timestamp error = %v, want ErrDeliveryTransition", err)
	}
	if chronologyBound.DeliveryInbox[0].Status != InboxStatusApplying || chronologyBound.DeliveryInbox[0].ResultJSON != "" {
		t.Fatalf("backward result timestamp changed state: %#v", chronologyBound.DeliveryInbox[0])
	}
	if err := RecordDeliveryResult(&chronologyBound, "delivery-chronology", InboxStatusCompleted, `{"deliveryId":"delivery-chronology","status":"succeeded"}`, "2026-07-16T00:10:02Z"); err != nil {
		t.Fatalf("record chronology delivery result: %v", err)
	}
	if err := AcknowledgeDelivery(&chronologyBound, "delivery-chronology", "2026-07-16T00:10:01Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("backward acknowledgement timestamp error = %v, want ErrDeliveryTransition", err)
	}
	if chronologyBound.DeliveryInbox[0].AcknowledgedAt != "" || chronologyBound.DeliveryInbox[0].UpdatedAt != "2026-07-16T00:10:02Z" {
		t.Fatalf("backward acknowledgement timestamp changed state: %#v", chronologyBound.DeliveryInbox[0])
	}

	retainedBackwardUpdate := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:    "delivery-retained-backward-update",
		ConfigVersion: "config-retained-backward-update",
		PayloadHash:   deliveryPayloadHashForTest("retained-backward-update"),
		Status:        InboxStatusReceived,
		ReceivedAt:    "2026-07-16T00:10:00Z",
		UpdatedAt:     "2026-07-16T00:09:59Z",
	}}}
	if _, err := ReceiveDelivery(&retainedBackwardUpdate, "delivery-after-retained-backward-update", 0, "config-after-retained-backward-update", deliveryPayloadHashForTest("after-retained-backward-update"), "2026-07-16T00:10:03Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("retained backward update error = %v, want ErrDeliveryTransition", err)
	}
	if len(retainedBackwardUpdate.DeliveryInbox) != 1 {
		t.Fatalf("retained backward update state was changed: %#v", retainedBackwardUpdate)
	}

	retainedBackwardAck := State{DeliveryInbox: []DeliveryInboxEntry{{
		DeliveryID:     "delivery-retained-backward-ack",
		ConfigVersion:  "config-retained-backward-ack",
		PayloadHash:    deliveryPayloadHashForTest("retained-backward-ack"),
		Status:         InboxStatusCompleted,
		ResultJSON:     `{"deliveryId":"delivery-retained-backward-ack","status":"succeeded"}`,
		ReceivedAt:     "2026-07-16T00:10:00Z",
		UpdatedAt:      "2026-07-16T00:10:02Z",
		AcknowledgedAt: "2026-07-16T00:10:01Z",
	}}}
	if _, err := ReceiveDelivery(&retainedBackwardAck, "delivery-after-retained-backward-ack", 0, "config-after-retained-backward-ack", deliveryPayloadHashForTest("after-retained-backward-ack"), "2026-07-16T00:10:03Z"); !errors.Is(err, ErrDeliveryTransition) {
		t.Fatalf("retained backward acknowledgement error = %v, want ErrDeliveryTransition", err)
	}
	if len(retainedBackwardAck.DeliveryInbox) != 1 {
		t.Fatalf("retained backward acknowledgement state was changed: %#v", retainedBackwardAck)
	}

	full := State{
		HighestSeenGeneration: MaxDeliveryInboxEntries,
		DeliveryInbox:         make([]DeliveryInboxEntry, 0, MaxDeliveryInboxEntries),
	}
	for i := 0; i < MaxDeliveryInboxEntries; i++ {
		identity := fmt.Sprintf("delivery-%04d", i)
		full.DeliveryInbox = append(full.DeliveryInbox, DeliveryInboxEntry{
			DeliveryID:     identity,
			Generation:     int64(i + 1),
			ConfigVersion:  fmt.Sprintf("config-%04d", i),
			PayloadHash:    deliveryPayloadHashForTest(fmt.Sprintf("%04d", i)),
			Status:         InboxStatusCompleted,
			ResultJSON:     fmt.Sprintf(`{"deliveryId":%q,"status":"succeeded"}`, identity),
			ReceivedAt:     "2026-07-16T00:00:00Z",
			UpdatedAt:      "2026-07-16T00:00:01Z",
			AcknowledgedAt: "2026-07-16T00:00:01Z",
		})
	}
	if duplicate, err := ReceiveDelivery(&full, "delivery-1025", MaxDeliveryInboxEntries+1, "config-1025", deliveryPayloadHashForTest("1025"), "2026-07-16T00:02:00Z"); err != nil || duplicate {
		t.Fatalf("full acknowledged inbox repair = duplicate %t, error %v", duplicate, err)
	}
	wantPruned := int64(MaxDeliveryInboxEntries - DeliveryInboxCompactionTarget)
	if len(full.DeliveryInbox) != DeliveryInboxCompactionTarget+1 || full.DeliveryInboxPrunedEntries != wantPruned {
		t.Fatalf("compacted inbox entries=%d pruned=%d, want entries=%d pruned=%d", len(full.DeliveryInbox), full.DeliveryInboxPrunedEntries, DeliveryInboxCompactionTarget+1, wantPruned)
	}
	if full.DeliveryInbox[0].Generation != wantPruned+1 || full.HighestSeenGeneration != MaxDeliveryInboxEntries+1 {
		t.Fatalf("compaction changed ordering or generation high-water: %#v", full)
	}
	if full.DeliveryInboxLastPrunedAt != "2026-07-16T00:02:00Z" || !strings.HasPrefix(full.DeliveryInboxPrunedDigest, "sha256:") || len(full.DeliveryInboxPrunedDigest) != len("sha256:")+64 {
		t.Fatalf("compaction summary is incomplete: %#v", full)
	}
	firstPruneDigest := full.DeliveryInboxPrunedDigest
	for generation := MaxDeliveryInboxEntries + 2; generation <= MaxDeliveryInboxEntries+(MaxDeliveryInboxEntries-DeliveryInboxCompactionTarget); generation++ {
		latest := &full.DeliveryInbox[len(full.DeliveryInbox)-1]
		latest.Status = InboxStatusCompleted
		latest.ResultJSON = fmt.Sprintf(`{"deliveryId":%q,"status":"succeeded"}`, latest.DeliveryID)
		latest.UpdatedAt = "2026-07-16T00:02:03Z"
		latest.AcknowledgedAt = "2026-07-16T00:02:03Z"
		identity := fmt.Sprintf("delivery-%04d", generation)
		if duplicate, err := ReceiveDelivery(&full, identity, int64(generation), fmt.Sprintf("config-%04d", generation), deliveryPayloadHashForTest(fmt.Sprintf("%04d", generation)), "2026-07-16T00:02:02Z"); err != nil || duplicate {
			t.Fatalf("refill compacted inbox generation %d = duplicate %t, error %v", generation, duplicate, err)
		}
	}
	latest := &full.DeliveryInbox[len(full.DeliveryInbox)-1]
	latest.Status = InboxStatusCompleted
	latest.ResultJSON = fmt.Sprintf(`{"deliveryId":%q,"status":"succeeded"}`, latest.DeliveryID)
	latest.UpdatedAt = "2026-07-16T00:02:03Z"
	latest.AcknowledgedAt = "2026-07-16T00:02:03Z"
	if duplicate, err := ReceiveDelivery(&full, "delivery-second-compaction", MaxDeliveryInboxEntries+(MaxDeliveryInboxEntries-DeliveryInboxCompactionTarget)+1, "config-second-compaction", deliveryPayloadHashForTest("second-compaction"), "2026-07-16T00:02:04Z"); err != nil || duplicate {
		t.Fatalf("second acknowledged inbox repair = duplicate %t, error %v", duplicate, err)
	}
	if full.DeliveryInboxPrunedEntries != wantPruned*2 || full.DeliveryInboxPrunedDigest == firstPruneDigest || full.DeliveryInboxLastPrunedAt != "2026-07-16T00:02:04Z" {
		t.Fatalf("second compaction did not extend prune history: %#v", full)
	}
	if _, err := ReceiveDelivery(&full, "delivery-pruned-replay", 1, "config-pruned", deliveryPayloadHashForTest("pruned"), "2026-07-16T00:02:01Z"); !errors.Is(err, ErrDeliveryStaleGeneration) {
		t.Fatalf("pruned stale generation error = %v, want ErrDeliveryStaleGeneration", err)
	}

	malformedSummary := State{
		DeliveryInboxPrunedEntries: 1,
		DeliveryInboxPrunedDigest:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		DeliveryInboxLastPrunedAt:  "not-a-timestamp",
	}
	if _, err := ReceiveDelivery(&malformedSummary, "delivery-after-malformed-summary", 0, "config-after-malformed-summary", deliveryPayloadHashForTest("after-malformed-summary"), "2026-07-16T00:02:05Z"); !errors.Is(err, ErrDeliveryInvalid) {
		t.Fatalf("malformed prune summary error = %v, want ErrDeliveryInvalid", err)
	}
	noncanonicalSummary := malformedSummary
	noncanonicalSummary.DeliveryInboxLastPrunedAt = "2026-07-16T00:02:05+00:00"
	if _, err := ReceiveDelivery(&noncanonicalSummary, "delivery-after-noncanonical-summary", 0, "config-after-noncanonical-summary", deliveryPayloadHashForTest("after-noncanonical-summary"), "2026-07-16T00:02:06Z"); !errors.Is(err, ErrDeliveryInvalid) {
		t.Fatalf("noncanonical prune summary error = %v, want ErrDeliveryInvalid", err)
	}

	blocked := State{DeliveryInbox: make([]DeliveryInboxEntry, 0, MaxDeliveryInboxEntries)}
	for i := 0; i < MaxDeliveryInboxEntries; i++ {
		identity := fmt.Sprintf("delivery-unacknowledged-%04d", i)
		blocked.DeliveryInbox = append(blocked.DeliveryInbox, DeliveryInboxEntry{
			DeliveryID:    identity,
			ConfigVersion: fmt.Sprintf("config-unacknowledged-%04d", i),
			PayloadHash:   deliveryPayloadHashForTest(fmt.Sprintf("unacknowledged-%04d", i)),
			Status:        InboxStatusCompleted,
			ResultJSON:    fmt.Sprintf(`{"deliveryId":%q,"deliveryClaimToken":"claim-%04d","status":"succeeded"}`, identity, i),
			ReceivedAt:    "2026-07-16T00:00:00Z",
			UpdatedAt:     "2026-07-16T00:00:01Z",
		})
	}
	if _, err := ReceiveDelivery(&blocked, "delivery-blocked", 0, "config-blocked", deliveryPayloadHashForTest("blocked"), "2026-07-16T00:02:00Z"); !errors.Is(err, ErrDeliveryInboxFull) {
		t.Fatalf("unacknowledged full inbox error = %v, want ErrDeliveryInboxFull", err)
	}
	if len(blocked.DeliveryInbox) != MaxDeliveryInboxEntries || blocked.DeliveryInboxPrunedEntries != 0 || blocked.DeliveryInboxPrunedDigest != "" {
		t.Fatalf("failed compaction changed unacknowledged evidence: %#v", blocked)
	}

	resultBound := State{}
	if _, err := ReceiveDelivery(&resultBound, "delivery-large", 0, "config-large", deliveryPayloadHashForTest("large"), "2026-07-16T00:03:00Z"); err != nil {
		t.Fatalf("receive large-result delivery: %v", err)
	}
	if err := RecordDeliveryResult(&resultBound, "delivery-large", InboxStatusRejected, strings.Repeat("x", MaxDeliveryResultBytes+1), "2026-07-16T00:04:00Z"); !errors.Is(err, ErrDeliveryResultTooLarge) {
		t.Fatalf("large result error = %v, want ErrDeliveryResultTooLarge", err)
	}
}

func TestDeliveryInboxPersistsHighWaterAndRejectsStaleGeneration(t *testing.T) {
	st := State{}
	duplicate, err := ReceiveDelivery(&st, "delivery-v2", 2, "config-v2", deliveryPayloadHashForTest("content-v2"), "2026-07-16T01:00:00Z")
	if err != nil || duplicate {
		t.Fatalf("receive generation 2 = duplicate %t, error %v", duplicate, err)
	}
	if st.HighestSeenGeneration != 2 || st.DeliveryInbox[0].Generation != 2 {
		t.Fatalf("generation high-water was not retained: %#v", st)
	}
	if err := RecordDeliveryResult(&st, "delivery-v2", InboxStatusCompleted, `{"status":"succeeded"}`, "2026-07-16T01:01:00Z"); err != nil {
		t.Fatalf("complete generation 2: %v", err)
	}
	if duplicate, err := ReceiveDelivery(&st, "delivery-v2", 2, "config-v2", deliveryPayloadHashForTest("content-v2"), "2026-07-16T01:02:00Z"); err != nil || !duplicate {
		t.Fatalf("exact retained replay = duplicate %t, error %v", duplicate, err)
	}
	if _, err := ReceiveDelivery(&st, "delivery-v1", 1, "config-v1", deliveryPayloadHashForTest("content-v1"), "2026-07-16T01:03:00Z"); !errors.Is(err, ErrDeliveryStaleGeneration) {
		t.Fatalf("older generation error = %v, want ErrDeliveryStaleGeneration", err)
	}
	if _, err := ReceiveDelivery(&st, "delivery-legacy", 0, "config-legacy", deliveryPayloadHashForTest("legacy"), "2026-07-16T01:04:00Z"); !errors.Is(err, ErrDeliveryStaleGeneration) {
		t.Fatalf("legacy generation after high-water error = %v, want ErrDeliveryStaleGeneration", err)
	}
	if _, err := ReceiveDelivery(&st, "delivery-generation-reused", 2, "config-reused", deliveryPayloadHashForTest("reused"), "2026-07-16T01:05:00Z"); !errors.Is(err, ErrDeliveryIdentityConflict) {
		t.Fatalf("reused generation error = %v, want ErrDeliveryIdentityConflict", err)
	}
	if duplicate, err := ReceiveDelivery(&st, "delivery-v3", 3, "config-v3", deliveryPayloadHashForTest("content-v3"), "2026-07-16T01:06:00Z"); err != nil || duplicate {
		t.Fatalf("receive generation 3 = duplicate %t, error %v", duplicate, err)
	}
	if st.HighestSeenGeneration != 3 {
		t.Fatalf("generation high-water = %d, want 3", st.HighestSeenGeneration)
	}
}

func TestDeliveryInboxPersistsPerZoneFenceHighWaterAndRejectsReplay(t *testing.T) {
	base := ZoneDeliveryFence{
		ZoneID:          "zone-1",
		ZoneName:        "corp.internal.",
		ZoneGeneration:  7,
		DesiredZoneHash: strings.Repeat("a", 64),
		ZoneEpoch:       1,
		RecoveryEpoch:   1,
		FencingToken:    11,
		NotBefore:       "2026-07-16T01:00:00Z",
		ExpiresAt:       "2026-07-16T01:05:00Z",
	}
	st := State{}
	duplicate, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:01Z", []ZoneDeliveryFence{base})
	if err != nil || duplicate {
		t.Fatalf("first fenced delivery = duplicate %t, error %v", duplicate, err)
	}
	highWater := st.ZoneDeliveryFenceHighWater[base.ZoneID]
	if highWater.FencingToken != base.FencingToken || highWater.ZoneGeneration != base.ZoneGeneration ||
		highWater.NotBefore != base.NotBefore || highWater.ExpiresAt != base.ExpiresAt ||
		highWater.DeliveryID != "delivery-zone-v1" {
		t.Fatalf("zone fence high-water was not retained: %#v", highWater)
	}
	if err := RecordDeliveryResult(&st, "delivery-zone-v1", InboxStatusCompleted, `{"status":"succeeded"}`, "2026-07-16T01:00:02Z"); err != nil {
		t.Fatalf("complete first fenced delivery: %v", err)
	}
	if duplicate, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:03Z", []ZoneDeliveryFence{base}); err != nil || !duplicate {
		t.Fatalf("exact fenced replay = duplicate %t, error %v", duplicate, err)
	}
	shiftedWindowReplay := base
	shiftedWindowReplay.NotBefore = "2026-07-16T01:00:02Z"
	shiftedWindowReplay.ExpiresAt = "2026-07-16T01:05:02Z"
	beforeShiftedWindowReplay := Clone(st)
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:03Z", []ZoneDeliveryFence{shiftedWindowReplay}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("shifted-window duplicate replay error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if !reflect.DeepEqual(st, beforeShiftedWindowReplay) {
		t.Fatalf("shifted-window duplicate replay changed retained state: %#v", st)
	}
	beforeMissingFenceReplay := Clone(st)
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:03Z", nil); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("missing-fence duplicate replay error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if !reflect.DeepEqual(st, beforeMissingFenceReplay) {
		t.Fatalf("missing-fence duplicate replay changed retained state: %#v", st)
	}
	tamperedReplay := base
	tamperedReplay.DesiredZoneHash = strings.Repeat("b", 64)
	beforeTamperedReplay := Clone(st)
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:03Z", []ZoneDeliveryFence{tamperedReplay}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("tampered-fence duplicate replay error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if !reflect.DeepEqual(st, beforeTamperedReplay) {
		t.Fatalf("tampered-fence duplicate replay changed retained state: %#v", st)
	}
	extraReplay := base
	extraReplay.ZoneID = "zone-2"
	extraReplay.ZoneName = "other.internal."
	extraReplay.ZoneGeneration = 1
	extraReplay.DesiredZoneHash = strings.Repeat("c", 64)
	extraReplay.FencingToken = 1
	beforeExtraReplay := Clone(st)
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:03Z", []ZoneDeliveryFence{base, extraReplay}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("extra-fence duplicate replay error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if !reflect.DeepEqual(st, beforeExtraReplay) {
		t.Fatalf("extra-fence duplicate replay changed retained state: %#v", st)
	}

	reused := base
	reused.NotBefore = "2026-07-16T01:01:00Z"
	reused.ExpiresAt = "2026-07-16T01:06:00Z"
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-reused", 2, "config-zone-reused", deliveryPayloadHashForTest("zone-reused"), "2026-07-16T01:01:01Z", []ZoneDeliveryFence{reused}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("reused zone fence error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if st.HighestSeenGeneration != 1 || len(st.DeliveryInbox) != 1 {
		t.Fatalf("rejected zone-fence replay changed node delivery state: %#v", st)
	}

	identityChurn := reused
	identityChurn.ZoneID = "zone-2"
	identityChurn.ZoneGeneration++
	identityChurn.FencingToken++
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-identity-churn", 2, "config-zone-identity-churn", deliveryPayloadHashForTest("zone-identity-churn"), "2026-07-16T01:01:01Z", []ZoneDeliveryFence{identityChurn}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("zone identity churn error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if st.HighestSeenGeneration != 1 || len(st.DeliveryInbox) != 1 || len(st.ZoneDeliveryFenceHighWater) != 1 {
		t.Fatalf("rejected zone identity churn changed node delivery state: %#v", st)
	}

	tokenOnly := reused
	tokenOnly.FencingToken++
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-token-only", 2, "config-zone-token-only", deliveryPayloadHashForTest("zone-token-only"), "2026-07-16T01:01:02Z", []ZoneDeliveryFence{tokenOnly}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("zone token-only advance error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if st.HighestSeenGeneration != 1 || st.ZoneDeliveryFenceHighWater[base.ZoneID].FencingToken != base.FencingToken {
		t.Fatalf("rejected token-only advance changed retained high-water: %#v", st)
	}

	sameHashAdvance := tokenOnly
	sameHashAdvance.ZoneGeneration++
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-same-hash", 2, "config-zone-same-hash", deliveryPayloadHashForTest("zone-same-hash"), "2026-07-16T01:01:02Z", []ZoneDeliveryFence{sameHashAdvance}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("same-hash zone generation advance error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if st.HighestSeenGeneration != 1 || st.ZoneDeliveryFenceHighWater[base.ZoneID].FencingToken != base.FencingToken {
		t.Fatalf("rejected same-hash advance changed retained high-water: %#v", st)
	}

	advanced := sameHashAdvance
	advanced.DesiredZoneHash = strings.Repeat("c", 64)
	if duplicate, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v2", 2, "config-zone-v2", deliveryPayloadHashForTest("zone-v2"), "2026-07-16T01:01:02Z", []ZoneDeliveryFence{advanced}); err != nil || duplicate {
		t.Fatalf("advanced zone fence = duplicate %t, error %v", duplicate, err)
	}
	if err := RecordDeliveryResult(&st, "delivery-zone-v2", InboxStatusCompleted, `{"status":"succeeded"}`, "2026-07-16T01:01:03Z"); err != nil {
		t.Fatalf("complete advanced fenced delivery: %v", err)
	}

	downgrade := advanced
	downgrade.ZoneGeneration--
	downgrade.DesiredZoneHash = strings.Repeat("b", 64)
	downgrade.FencingToken++
	downgrade.NotBefore = "2026-07-16T01:02:00Z"
	downgrade.ExpiresAt = "2026-07-16T01:07:00Z"
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-downgrade", 3, "config-zone-downgrade", deliveryPayloadHashForTest("zone-downgrade"), "2026-07-16T01:02:01Z", []ZoneDeliveryFence{downgrade}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("zone generation downgrade error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if st.HighestSeenGeneration != 2 || st.ZoneDeliveryFenceHighWater[base.ZoneID].FencingToken != advanced.FencingToken {
		t.Fatalf("rejected downgrade changed retained high-water: %#v", st)
	}

	sameInstantReceiptAdvance := advanced
	sameInstantReceiptAdvance.ZoneGeneration++
	sameInstantReceiptAdvance.DesiredZoneHash = strings.Repeat("d", 64)
	sameInstantReceiptAdvance.FencingToken++
	sameInstantReceiptAdvance.NotBefore = "2026-07-16T01:01:02Z"
	sameInstantReceiptAdvance.ExpiresAt = "2026-07-16T01:06:02Z"
	beforeSameInstantReceiptAdvance := Clone(st)
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-same-instant-receipt", 3, "config-zone-same-instant-receipt", deliveryPayloadHashForTest("zone-same-instant-receipt"), "2026-07-16T01:01:02Z", []ZoneDeliveryFence{sameInstantReceiptAdvance}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("same-instant receipt zone advance error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if !reflect.DeepEqual(st, beforeSameInstantReceiptAdvance) {
		t.Fatalf("same-instant receipt zone advance changed retained state: %#v", st)
	}

	backwardReceiptAdvance := advanced
	backwardReceiptAdvance.ZoneGeneration++
	backwardReceiptAdvance.DesiredZoneHash = strings.Repeat("d", 64)
	backwardReceiptAdvance.FencingToken++
	backwardReceiptAdvance.NotBefore = "2026-07-16T01:00:00Z"
	backwardReceiptAdvance.ExpiresAt = "2026-07-16T01:05:00Z"
	beforeBackwardReceiptAdvance := Clone(st)
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-backward-receipt", 3, "config-zone-backward-receipt", deliveryPayloadHashForTest("zone-backward-receipt"), "2026-07-16T01:01:01Z", []ZoneDeliveryFence{backwardReceiptAdvance}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("backward receipt zone advance error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if !reflect.DeepEqual(st, beforeBackwardReceiptAdvance) {
		t.Fatalf("backward receipt zone advance changed retained state: %#v", st)
	}

	if duplicate, err := ReceiveDeliveryWithZoneFences(&st, "delivery-config-only", 3, "config-only", deliveryPayloadHashForTest("config-only"), "2026-07-16T01:03:00Z", nil); err != nil || duplicate {
		t.Fatalf("unrelated config-only delivery = duplicate %t, error %v", duplicate, err)
	}
	if st.ZoneDeliveryFenceHighWater[base.ZoneID].FencingToken != advanced.FencingToken {
		t.Fatalf("config-only delivery cleared zone high-water: %#v", st.ZoneDeliveryFenceHighWater)
	}
}

func TestDeliveryInboxLegacyZoneFenceHighWaterRequiresReplayWindowCoverOriginalReceipt(t *testing.T) {
	base := ZoneDeliveryFence{
		ZoneID:          "zone-1",
		ZoneName:        "corp.internal.",
		ZoneGeneration:  7,
		DesiredZoneHash: strings.Repeat("a", 64),
		ZoneEpoch:       1,
		RecoveryEpoch:   1,
		FencingToken:    11,
		NotBefore:       "2026-07-16T01:00:00Z",
		ExpiresAt:       "2026-07-16T01:05:00Z",
	}
	st := State{
		HighestSeenGeneration: 1,
		DeliveryInbox: []DeliveryInboxEntry{{
			DeliveryID:    "delivery-zone-v1",
			Generation:    1,
			ConfigVersion: "config-zone-v1",
			PayloadHash:   deliveryPayloadHashForTest("zone-v1"),
			Status:        InboxStatusCompleted,
			ResultJSON:    `{"status":"succeeded"}`,
			ReceivedAt:    "2026-07-16T01:00:01Z",
			UpdatedAt:     "2026-07-16T01:00:02Z",
		}},
		ZoneDeliveryFenceHighWater: map[string]ZoneDeliveryFenceHighWater{
			base.ZoneID: {
				ZoneID: base.ZoneID, ZoneName: base.ZoneName,
				ZoneGeneration: base.ZoneGeneration, DesiredZoneHash: base.DesiredZoneHash,
				ZoneEpoch: base.ZoneEpoch, RecoveryEpoch: base.RecoveryEpoch,
				FencingToken: base.FencingToken, DeliveryID: "delivery-zone-v1",
				UpdatedAt: "2026-07-16T01:00:01Z",
			},
		},
	}
	if duplicate, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:03Z", []ZoneDeliveryFence{base}); err != nil || !duplicate {
		t.Fatalf("legacy exact-window replay = duplicate %t, error %v", duplicate, err)
	}

	shiftedWindowReplay := base
	shiftedWindowReplay.NotBefore = "2026-07-16T01:00:02Z"
	shiftedWindowReplay.ExpiresAt = "2026-07-16T01:05:02Z"
	beforeShiftedWindowReplay := Clone(st)
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:03Z", []ZoneDeliveryFence{shiftedWindowReplay}); !errors.Is(err, ErrDeliveryStaleZoneFence) {
		t.Fatalf("legacy shifted-window duplicate replay error = %v, want ErrDeliveryStaleZoneFence", err)
	}
	if !reflect.DeepEqual(st, beforeShiftedWindowReplay) {
		t.Fatalf("legacy shifted-window duplicate replay changed retained state: %#v", st)
	}
}

func TestDeliveryInboxCurrentZoneFenceHighWaterRequiresRetainedWindowCoverOriginalReceipt(t *testing.T) {
	base := ZoneDeliveryFence{
		ZoneID:          "zone-1",
		ZoneName:        "corp.internal.",
		ZoneGeneration:  7,
		DesiredZoneHash: strings.Repeat("a", 64),
		ZoneEpoch:       1,
		RecoveryEpoch:   1,
		FencingToken:    11,
		NotBefore:       "2026-07-16T01:00:00Z",
		ExpiresAt:       "2026-07-16T01:05:00Z",
	}
	st := State{
		HighestSeenGeneration: 1,
		DeliveryInbox: []DeliveryInboxEntry{{
			DeliveryID:    "delivery-zone-v1",
			Generation:    1,
			ConfigVersion: "config-zone-v1",
			PayloadHash:   deliveryPayloadHashForTest("zone-v1"),
			Status:        InboxStatusCompleted,
			ResultJSON:    `{"status":"succeeded"}`,
			ReceivedAt:    "2026-07-16T01:10:00Z",
			UpdatedAt:     "2026-07-16T01:10:01Z",
		}},
		ZoneDeliveryFenceHighWater: map[string]ZoneDeliveryFenceHighWater{
			base.ZoneID: {
				ZoneID: base.ZoneID, ZoneName: base.ZoneName,
				ZoneGeneration: base.ZoneGeneration, DesiredZoneHash: base.DesiredZoneHash,
				ZoneEpoch: base.ZoneEpoch, RecoveryEpoch: base.RecoveryEpoch,
				FencingToken: base.FencingToken, NotBefore: base.NotBefore, ExpiresAt: base.ExpiresAt,
				DeliveryID: "delivery-zone-v1", UpdatedAt: "2026-07-16T01:00:01Z",
			},
		},
	}
	beforeReplay := Clone(st)
	if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-zone-v1", 1, "config-zone-v1", deliveryPayloadHashForTest("zone-v1"), "2026-07-16T01:00:03Z", []ZoneDeliveryFence{base}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
		t.Fatalf("current retained-window duplicate replay error = %v, want ErrDeliveryInvalidZoneFence", err)
	}
	if !reflect.DeepEqual(st, beforeReplay) {
		t.Fatalf("current retained-window duplicate replay changed retained state: %#v", st)
	}
}

func TestDeliveryInboxRejectsPerZoneFenceOutsideReceiptWindow(t *testing.T) {
	valid := ZoneDeliveryFence{
		ZoneID:          "zone-1",
		ZoneName:        "corp.internal.",
		ZoneGeneration:  1,
		DesiredZoneHash: strings.Repeat("a", 64),
		ZoneEpoch:       1,
		RecoveryEpoch:   1,
		FencingToken:    1,
		NotBefore:       "2026-07-16T01:00:00Z",
		ExpiresAt:       "2026-07-16T01:05:00Z",
	}
	for _, test := range []struct {
		name      string
		received  string
		wantError error
	}{
		{name: "before window", received: "2026-07-16T00:59:59Z", wantError: ErrDeliveryStaleZoneFence},
		{name: "at expiry", received: "2026-07-16T01:05:00Z", wantError: ErrDeliveryStaleZoneFence},
		{name: "after expiry", received: "2026-07-16T01:05:01Z", wantError: ErrDeliveryStaleZoneFence},
		{name: "malformed receipt", received: "2026-07-16T01:00:01+00:00", wantError: ErrDeliveryInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := State{}
			if _, err := ReceiveDeliveryWithZoneFences(&st, "delivery-window-"+strings.ReplaceAll(test.name, " ", "-"), 1, "config-window", deliveryPayloadHashForTest("window"), test.received, []ZoneDeliveryFence{valid}); !errors.Is(err, test.wantError) {
				t.Fatalf("receipt-window error = %v, want %v", err, test.wantError)
			}
			if st.HighestSeenGeneration != 0 || len(st.DeliveryInbox) != 0 || len(st.ZoneDeliveryFenceHighWater) != 0 {
				t.Fatalf("rejected receipt window changed state: %#v", st)
			}
		})
	}
}

func TestDeliveryInboxRejectsMalformedOrCorruptPerZoneFenceState(t *testing.T) {
	valid := ZoneDeliveryFence{
		ZoneID: "zone-1", ZoneName: "corp.internal.", ZoneGeneration: 1,
		DesiredZoneHash: strings.Repeat("a", 64), ZoneEpoch: 1, RecoveryEpoch: 1, FencingToken: 1,
		NotBefore: "2026-07-16T01:00:00Z", ExpiresAt: "2026-07-16T01:05:00Z",
	}
	malformed := []ZoneDeliveryFence{
		{ZoneID: "zone-1"},
		func() ZoneDeliveryFence {
			candidate := valid
			candidate.DesiredZoneHash = strings.Repeat("A", 64)
			return candidate
		}(),
		func() ZoneDeliveryFence { candidate := valid; candidate.ZoneName = "Corp.Internal."; return candidate }(),
		func() ZoneDeliveryFence { candidate := valid; candidate.FencingToken = 0; return candidate }(),
		func() ZoneDeliveryFence {
			candidate := valid
			candidate.ExpiresAt = candidate.NotBefore
			return candidate
		}(),
		func() ZoneDeliveryFence {
			candidate := valid
			candidate.ExpiresAt = "2026-07-17T01:00:01Z"
			return candidate
		}(),
		func() ZoneDeliveryFence {
			candidate := valid
			candidate.NotBefore = "2026-07-16T01:00:00+00:00"
			return candidate
		}(),
	}
	for index, fence := range malformed {
		st := State{}
		if _, err := ReceiveDeliveryWithZoneFences(&st, fmt.Sprintf("malformed-%d", index), int64(index+1), "config-malformed", deliveryPayloadHashForTest("malformed"), "2026-07-16T01:00:01Z", []ZoneDeliveryFence{fence}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
			t.Fatalf("malformed fence %d error = %v, want ErrDeliveryInvalidZoneFence", index, err)
		}
		if len(st.DeliveryInbox) != 0 || st.HighestSeenGeneration != 0 || len(st.ZoneDeliveryFenceHighWater) != 0 {
			t.Fatalf("malformed fence %d changed state: %#v", index, st)
		}
	}

	second := valid
	second.ZoneID = "zone-0"
	second.ZoneName = "zero.internal."
	if _, err := ReceiveDeliveryWithZoneFences(&State{}, "unsorted", 1, "config-unsorted", deliveryPayloadHashForTest("unsorted"), "2026-07-16T01:00:01Z", []ZoneDeliveryFence{valid, second}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
		t.Fatalf("unsorted fences error = %v, want ErrDeliveryInvalidZoneFence", err)
	}

	duplicateName := valid
	duplicateName.ZoneID = "zone-2"
	if _, err := ReceiveDeliveryWithZoneFences(&State{}, "duplicate-zone-name", 1, "config-duplicate-zone-name", deliveryPayloadHashForTest("duplicate-zone-name"), "2026-07-16T01:00:01Z", []ZoneDeliveryFence{valid, duplicateName}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
		t.Fatalf("duplicate zone-name fences error = %v, want ErrDeliveryInvalidZoneFence", err)
	}

	corrupt := State{ZoneDeliveryFenceHighWater: map[string]ZoneDeliveryFenceHighWater{
		"zone-1": {
			ZoneID: "zone-other", ZoneName: "corp.internal.", ZoneGeneration: 1,
			DesiredZoneHash: strings.Repeat("a", 64), ZoneEpoch: 1, RecoveryEpoch: 1,
			FencingToken: 1, DeliveryID: "delivery-old", UpdatedAt: "2026-07-16T00:00:00Z",
		},
	}}
	if _, err := ReceiveDeliveryWithZoneFences(&corrupt, "after-corruption", 1, "config-after-corruption", deliveryPayloadHashForTest("after-corruption"), "2026-07-16T01:00:01Z", []ZoneDeliveryFence{valid}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
		t.Fatalf("corrupt zone high-water error = %v, want ErrDeliveryInvalidZoneFence", err)
	}
	if len(corrupt.DeliveryInbox) != 0 || corrupt.HighestSeenGeneration != 0 {
		t.Fatalf("corrupt high-water receive changed node delivery state: %#v", corrupt)
	}

	duplicateHighWater := State{ZoneDeliveryFenceHighWater: map[string]ZoneDeliveryFenceHighWater{
		"zone-1": {
			ZoneID: "zone-1", ZoneName: "corp.internal.", ZoneGeneration: 1,
			DesiredZoneHash: strings.Repeat("a", 64), ZoneEpoch: 1, RecoveryEpoch: 1,
			FencingToken: 1, DeliveryID: "delivery-old-1", UpdatedAt: "2026-07-16T00:00:00Z",
		},
		"zone-2": {
			ZoneID: "zone-2", ZoneName: "corp.internal.", ZoneGeneration: 1,
			DesiredZoneHash: strings.Repeat("a", 64), ZoneEpoch: 1, RecoveryEpoch: 1,
			FencingToken: 1, DeliveryID: "delivery-old-2", UpdatedAt: "2026-07-16T00:00:00Z",
		},
	}}
	if _, err := ReceiveDeliveryWithZoneFences(&duplicateHighWater, "after-duplicate-high-water", 1, "config-after-duplicate-high-water", deliveryPayloadHashForTest("after-duplicate-high-water"), "2026-07-16T01:00:01Z", []ZoneDeliveryFence{valid}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
		t.Fatalf("duplicate zone-name high-water error = %v, want ErrDeliveryInvalidZoneFence", err)
	}
	if len(duplicateHighWater.DeliveryInbox) != 0 || duplicateHighWater.HighestSeenGeneration != 0 {
		t.Fatalf("duplicate high-water receive changed node delivery state: %#v", duplicateHighWater)
	}

	noncanonicalHighWater := State{ZoneDeliveryFenceHighWater: map[string]ZoneDeliveryFenceHighWater{
		"zone-1": {
			ZoneID: "zone-1", ZoneName: "corp.internal.", ZoneGeneration: 1,
			DesiredZoneHash: strings.Repeat("a", 64), ZoneEpoch: 1, RecoveryEpoch: 1,
			FencingToken: 1, DeliveryID: "delivery-old", UpdatedAt: "2026-07-16T00:00:00+00:00",
		},
	}}
	if _, err := ReceiveDeliveryWithZoneFences(&noncanonicalHighWater, "after-noncanonical-high-water", 1, "config-after-noncanonical-high-water", deliveryPayloadHashForTest("after-noncanonical-high-water"), "2026-07-16T01:00:01Z", []ZoneDeliveryFence{valid}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
		t.Fatalf("noncanonical zone high-water timestamp error = %v, want ErrDeliveryInvalidZoneFence", err)
	}
	if len(noncanonicalHighWater.DeliveryInbox) != 0 || noncanonicalHighWater.HighestSeenGeneration != 0 {
		t.Fatalf("noncanonical high-water receive changed node delivery state: %#v", noncanonicalHighWater)
	}

	contradictoryHighWater := State{ZoneDeliveryFenceHighWater: map[string]ZoneDeliveryFenceHighWater{
		"zone-1": {
			ZoneID: "zone-1", ZoneName: "corp.internal.", ZoneGeneration: 1,
			DesiredZoneHash: strings.Repeat("a", 64), ZoneEpoch: 1, RecoveryEpoch: 1,
			FencingToken: 1, NotBefore: "2026-07-16T01:00:00Z", ExpiresAt: "2026-07-16T01:05:00Z",
			DeliveryID: "delivery-old", UpdatedAt: "2026-07-16T01:10:00Z",
		},
	}}
	advanced := valid
	advanced.ZoneGeneration = 2
	advanced.DesiredZoneHash = strings.Repeat("b", 64)
	advanced.FencingToken = 2
	advanced.NotBefore = "2026-07-16T01:10:00Z"
	advanced.ExpiresAt = "2026-07-16T01:15:00Z"
	if _, err := ReceiveDeliveryWithZoneFences(&contradictoryHighWater, "after-contradictory-high-water", 1, "config-after-contradictory-high-water", deliveryPayloadHashForTest("after-contradictory-high-water"), "2026-07-16T01:10:01Z", []ZoneDeliveryFence{advanced}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
		t.Fatalf("contradictory zone high-water window error = %v, want ErrDeliveryInvalidZoneFence", err)
	}
	if len(contradictoryHighWater.DeliveryInbox) != 0 || contradictoryHighWater.HighestSeenGeneration != 0 {
		t.Fatalf("contradictory high-water receive changed node delivery state: %#v", contradictoryHighWater)
	}

	mismatchedReceiptHighWater := State{
		HighestSeenGeneration: 1,
		DeliveryInbox: []DeliveryInboxEntry{{
			DeliveryID:    "delivery-old",
			Generation:    1,
			ConfigVersion: "config-old",
			PayloadHash:   deliveryPayloadHashForTest("old"),
			Status:        InboxStatusCompleted,
			ResultJSON:    `{"status":"succeeded"}`,
			ReceivedAt:    "2026-07-16T01:10:00Z",
			UpdatedAt:     "2026-07-16T01:10:01Z",
		}},
		ZoneDeliveryFenceHighWater: map[string]ZoneDeliveryFenceHighWater{
			"zone-1": {
				ZoneID: "zone-1", ZoneName: "corp.internal.", ZoneGeneration: 1,
				DesiredZoneHash: strings.Repeat("a", 64), ZoneEpoch: 1, RecoveryEpoch: 1,
				FencingToken: 1, NotBefore: "2026-07-16T01:00:00Z", ExpiresAt: "2026-07-16T01:05:00Z",
				DeliveryID: "delivery-old", UpdatedAt: "2026-07-16T01:00:01Z",
			},
		},
	}
	if _, err := ReceiveDeliveryWithZoneFences(&mismatchedReceiptHighWater, "after-mismatched-receipt-high-water", 2, "config-after-mismatched-receipt-high-water", deliveryPayloadHashForTest("after-mismatched-receipt-high-water"), "2026-07-16T01:10:01Z", []ZoneDeliveryFence{advanced}); !errors.Is(err, ErrDeliveryInvalidZoneFence) {
		t.Fatalf("mismatched retained receipt high-water error = %v, want ErrDeliveryInvalidZoneFence", err)
	}
	if len(mismatchedReceiptHighWater.DeliveryInbox) != 1 || mismatchedReceiptHighWater.HighestSeenGeneration != 1 {
		t.Fatalf("mismatched retained receipt high-water receive changed node delivery state: %#v", mismatchedReceiptHighWater)
	}
}
