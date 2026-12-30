package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/state"
)

func TestRotateAgentCredentialPersistsReplacementAndExpiry(t *testing.T) {
	dir := t.TempDir()
	if err := state.Save(dir, state.State{
		NodeID:              "node-1",
		NodeCredential:      "old-node-secret",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
		ActiveConfigVersion: "v1",
	}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	var requests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/credentials/rotate" {
			t.Errorf("rotation request = %s %s, want POST rotate", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer old-node-secret" {
			t.Errorf("authorization header = %q, want old credential", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read rotation body: %v", err)
		}
		if len(body) != 0 {
			t.Errorf("rotation body = %q, want empty", string(body))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":              "new-node-secret",
			"credentialPrefix":            "new-prefix",
			"credentialExpiresAt":         "2026-07-25T10:00:00Z",
			"previousCredentialExpiresAt": "2026-07-25T09:15:00Z",
		}})
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	rotated, err := rotateAgentCredential(context.Background(), cfg, false)
	if err != nil {
		t.Fatalf("rotateAgentCredential: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("rotation requests = %d, want 1", requests.Load())
	}
	if rotated.NodeCredential != "new-node-secret" || rotated.CredentialPrefix != "new-prefix" || rotated.CredentialExpiresAt != "2026-07-25T10:00:00Z" {
		t.Fatalf("unexpected rotated state: %#v", rotated)
	}
	persisted, err := state.Load(dir)
	if err != nil {
		t.Fatalf("load persisted rotated state: %v", err)
	}
	if persisted.NodeCredential != rotated.NodeCredential || persisted.CredentialPrefix != rotated.CredentialPrefix || persisted.CredentialExpiresAt != rotated.CredentialExpiresAt || persisted.ActiveConfigVersion != "v1" {
		t.Fatalf("persisted rotation mismatch: %#v", persisted)
	}
}

func TestRotateAgentCredentialRejectsMismatchedManagerNodeBeforePersistence(t *testing.T) {
	dir := t.TempDir()
	original := state.State{
		NodeID:              "node-1",
		NodeCredential:      "old-node-secret",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if err := state.Save(dir, original); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-2",
				"hostname": "node-2",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":              "new-node-secret",
			"credentialPrefix":            "new-prefix",
			"credentialExpiresAt":         "2026-07-25T10:00:00Z",
			"previousCredentialExpiresAt": "2026-07-25T09:15:00Z",
		}})
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	_, err := rotateAgentCredential(context.Background(), cfg, false)
	if err == nil || !strings.Contains(err.Error(), "node identity changed") {
		t.Fatalf("rotateAgentCredential error = %v, want node identity rejection", err)
	}
	persisted, loadErr := state.Load(dir)
	if loadErr != nil {
		t.Fatalf("load state after rejected rotation: %v", loadErr)
	}
	if persisted.NodeCredential != original.NodeCredential || persisted.CredentialPrefix != original.CredentialPrefix {
		t.Fatalf("rejected rotation changed state: %#v", persisted)
	}
}

func TestRotateAgentCredentialRejectsReusedReplacementBeforePersistence(t *testing.T) {
	dir := t.TempDir()
	original := state.State{
		NodeID:              "node-1",
		NodeCredential:      "old-node-secret",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if err := state.Save(dir, original); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":              "old-node-secret",
			"credentialPrefix":            "new-prefix",
			"credentialExpiresAt":         "2026-07-25T10:00:00Z",
			"previousCredentialExpiresAt": "2026-07-25T09:15:00Z",
		}})
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	_, err := rotateAgentCredential(context.Background(), cfg, false)
	if err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("rotateAgentCredential error = %v, want replacement credential rejection", err)
	}
	persisted, loadErr := state.Load(dir)
	if loadErr != nil {
		t.Fatalf("load state after rejected rotation: %v", loadErr)
	}
	if persisted.NodeCredential != original.NodeCredential || persisted.CredentialPrefix != original.CredentialPrefix {
		t.Fatalf("rejected rotation changed state: %#v", persisted)
	}
}

func TestRotateAgentCredentialRejectsReplacementExpiryBeforeOverlap(t *testing.T) {
	dir := t.TempDir()
	original := state.State{
		NodeID:              "node-1",
		NodeCredential:      "old-node-secret",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if err := state.Save(dir, original); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":              "new-node-secret",
			"credentialPrefix":            "new-prefix",
			"credentialExpiresAt":         "2026-07-25T09:15:00Z",
			"previousCredentialExpiresAt": "2026-07-25T10:00:00Z",
		}})
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	_, err := rotateAgentCredential(context.Background(), cfg, false)
	if err == nil || !strings.Contains(err.Error(), "outlive previous credential overlap") {
		t.Fatalf("rotateAgentCredential error = %v, want replacement expiry ordering rejection", err)
	}
	persisted, loadErr := state.Load(dir)
	if loadErr != nil {
		t.Fatalf("load state after rejected rotation: %v", loadErr)
	}
	if persisted.NodeCredential != original.NodeCredential || persisted.CredentialPrefix != original.CredentialPrefix {
		t.Fatalf("rejected rotation changed state: %#v", persisted)
	}
}

func TestRotateAgentCredentialSkipsWhenCredentialIsNotDue(t *testing.T) {
	dir := t.TempDir()
	if err := state.Save(dir, state.State{
		NodeID:              "node-1",
		NodeCredential:      "old-node-secret",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	var requests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	st, err := rotateAgentCredential(context.Background(), cfg, false)
	if err != nil {
		t.Fatalf("rotateAgentCredential: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("rotation requests = %d, want none", requests.Load())
	}
	if st.NodeCredential != "old-node-secret" {
		t.Fatalf("unexpected state after not-due rotation: %#v", st)
	}
}

func TestRotateAgentCredentialRejectsConfigCredentialOverride(t *testing.T) {
	dir := t.TempDir()
	if err := state.Save(dir, state.State{NodeID: "node-1", NodeCredential: "state-node-secret"}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	cfg := config.Default()
	cfg.StateDir = dir
	cfg.NodeCredential = "external-node-secret"
	_, err := rotateAgentCredential(context.Background(), cfg, true)
	if err == nil || !strings.Contains(err.Error(), "external to agent state") {
		t.Fatalf("rotateAgentCredential error = %v, want external credential rejection", err)
	}
}

func TestRotateAgentCredentialUpdatesExternalCredentialFile(t *testing.T) {
	dir := t.TempDir()
	credentialPath := filepath.Join(dir, "node-credential")
	if err := os.WriteFile(credentialPath, []byte("old-node-secret\n"), 0o600); err != nil {
		t.Fatalf("write node credential file: %v", err)
	}
	if err := state.Save(dir, state.State{
		NodeID:              "node-1",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
		ActiveConfigVersion: "v1",
	}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	var requests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer old-node-secret" {
			t.Errorf("authorization header = %q, want file credential", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":              "new-node-secret",
			"credentialPrefix":            "new-prefix",
			"credentialExpiresAt":         "2026-07-25T10:00:00Z",
			"previousCredentialExpiresAt": "2026-07-25T09:15:00Z",
		}})
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	cfg.NodeCredentialFile = credentialPath
	rotated, err := rotateAgentCredential(context.Background(), cfg, false)
	if err != nil {
		t.Fatalf("rotateAgentCredential: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("rotation requests = %d, want 1", requests.Load())
	}
	if rotated.NodeCredential != "" || rotated.CredentialPrefix != "new-prefix" || rotated.CredentialExpiresAt != "2026-07-25T10:00:00Z" {
		t.Fatalf("unexpected rotated file-custody state: %#v", rotated)
	}
	fileCredential, err := os.ReadFile(credentialPath)
	if err != nil {
		t.Fatalf("read rotated credential file: %v", err)
	}
	if string(fileCredential) != "new-node-secret" {
		t.Fatalf("credential file = %q, want rotated secret without newline", string(fileCredential))
	}
	info, err := os.Lstat(credentialPath)
	if err != nil {
		t.Fatalf("stat rotated credential file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credential file mode = %v, want 0600", info.Mode().Perm())
	}
	persisted, err := state.Load(dir)
	if err != nil {
		t.Fatalf("load persisted state: %v", err)
	}
	if persisted.NodeCredential != "" || persisted.CredentialPrefix != "new-prefix" || persisted.ActiveConfigVersion != "v1" {
		t.Fatalf("persisted state should retain metadata only: %#v", persisted)
	}
	loaded, err := loadStateWithConfigCredential(cfg)
	if err != nil {
		t.Fatalf("loadStateWithConfigCredential: %v", err)
	}
	if loaded.NodeCredential != "new-node-secret" {
		t.Fatalf("loaded credential = %q, want file credential", loaded.NodeCredential)
	}
}

func TestEnrollWritesExternalCredentialFileAndMetadataOnlyState(t *testing.T) {
	dir := t.TempDir()
	credentialPath := filepath.Join(dir, "node-credential")
	var requests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
			t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":      "new-node-secret",
			"credentialPrefix":    "new-prefix",
			"credentialExpiresAt": "2026-07-25T10:00:00Z",
		}})
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	cfg.AuthMode = "bearer"
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"
	cfg.Roles = []string{"resolver"}
	cfg.EnrollmentToken = "enroll-token"
	cfg.NodeCredentialFile = credentialPath
	if err := cmdEnroll(cfg); err != nil {
		t.Fatalf("cmdEnroll: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("enrollment requests = %d, want 1", requests.Load())
	}
	fileCredential, err := os.ReadFile(credentialPath)
	if err != nil {
		t.Fatalf("read enrolled credential file: %v", err)
	}
	if string(fileCredential) != "new-node-secret" {
		t.Fatalf("credential file = %q, want enrolled secret without newline", string(fileCredential))
	}
	info, err := os.Lstat(credentialPath)
	if err != nil {
		t.Fatalf("stat credential file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credential file mode = %v, want 0600", info.Mode().Perm())
	}
	persisted, err := state.Load(dir)
	if err != nil {
		t.Fatalf("load persisted state: %v", err)
	}
	if persisted.NodeCredential != "" || persisted.CredentialPrefix != "new-prefix" || persisted.CredentialExpiresAt != "2026-07-25T10:00:00Z" {
		t.Fatalf("persisted state should retain metadata only: %#v", persisted)
	}
	loaded, err := loadStateWithConfigCredential(cfg)
	if err != nil {
		t.Fatalf("loadStateWithConfigCredential: %v", err)
	}
	if loaded.NodeCredential != "new-node-secret" {
		t.Fatalf("loaded credential = %q, want file credential", loaded.NodeCredential)
	}
}

func TestEnrollRejectsWhitespaceOnlyCredentialFileBeforeRequest(t *testing.T) {
	dir := t.TempDir()
	var requests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	cfg.AuthMode = "bearer"
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"
	cfg.Roles = []string{"resolver"}
	cfg.EnrollmentToken = "enroll-token"
	cfg.NodeCredentialFile = " \t"
	err := cmdEnroll(cfg)
	if err == nil || !strings.Contains(err.Error(), "node credential file path must be exact") {
		t.Fatalf("cmdEnroll error = %v, want exact credential file path rejection", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("enrollment requests = %d, want none before malformed credential file path is accepted", requests.Load())
	}
}

func TestEnrollUsesManagerNodeCredentialExpiry(t *testing.T) {
	dir := t.TempDir()
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
			t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":                  "node-1",
				"hostname":            "node-1",
				"roles":               []string{"resolver"},
				"status":              "healthy",
				"credentialExpiresAt": "2026-07-25T10:00:00Z",
			},
			"nodeCredential":   "new-node-secret",
			"credentialPrefix": "new-prefix",
		}})
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	cfg.AuthMode = "bearer"
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"
	cfg.Roles = []string{"resolver"}
	cfg.EnrollmentToken = "enroll-token"
	if err := cmdEnroll(cfg); err != nil {
		t.Fatalf("cmdEnroll: %v", err)
	}
	persisted, err := state.Load(dir)
	if err != nil {
		t.Fatalf("load persisted state: %v", err)
	}
	if persisted.CredentialExpiresAt != "2026-07-25T10:00:00Z" {
		t.Fatalf("credential expiry = %q, want Manager node credential expiry", persisted.CredentialExpiresAt)
	}
}

func TestEnrollRejectsWritableCredentialDirectoryBeforeRequest(t *testing.T) {
	dir := t.TempDir()
	credentialDir := filepath.Join(dir, "credentials")
	if err := os.Mkdir(credentialDir, 0o700); err != nil {
		t.Fatalf("create credential directory: %v", err)
	}
	if err := os.Chmod(credentialDir, 0o770); err != nil {
		t.Fatalf("make credential directory group writable: %v", err)
	}
	defer os.Chmod(credentialDir, 0o700)
	var requests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	cfg.AuthMode = "bearer"
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"
	cfg.Roles = []string{"resolver"}
	cfg.EnrollmentToken = "enroll-token"
	cfg.NodeCredentialFile = filepath.Join(credentialDir, "node-credential")
	err := cmdEnroll(cfg)
	if err == nil || !strings.Contains(err.Error(), "parent must not be group/world writable") {
		t.Fatalf("cmdEnroll error = %v, want writable parent rejection", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("enrollment requests = %d, want none before unsafe directory is accepted", requests.Load())
	}
}

func TestRotateAgentCredentialRejectsUnsafeExternalCredentialFileBeforeRequest(t *testing.T) {
	dir := t.TempDir()
	credentialPath := filepath.Join(dir, "node-credential")
	if err := os.WriteFile(credentialPath, []byte("old-node-secret"), 0o644); err != nil {
		t.Fatalf("write unsafe node credential file: %v", err)
	}
	if err := state.Save(dir, state.State{
		NodeID:              "node-1",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	var requests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	cfg.NodeCredentialFile = credentialPath
	_, err := rotateAgentCredential(context.Background(), cfg, true)
	if err == nil || !strings.Contains(err.Error(), "group/world accessible") {
		t.Fatalf("rotateAgentCredential error = %v, want unsafe file rejection", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("rotation requests = %d, want none before unsafe file is accepted", requests.Load())
	}
}

func TestLoadStateWithConfigCredentialRejectsSymlinkedCredentialFileBeforeRead(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "node-credential-target")
	if err := os.WriteFile(targetPath, []byte("old-node-secret"), 0o600); err != nil {
		t.Fatalf("write target credential file: %v", err)
	}
	credentialPath := filepath.Join(dir, "node-credential-link")
	if err := os.Symlink(targetPath, credentialPath); err != nil {
		t.Fatalf("create symlinked credential file: %v", err)
	}
	if err := state.Save(dir, state.State{
		NodeID:              "node-1",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.NodeCredentialFile = credentialPath
	_, err := loadStateWithConfigCredential(cfg)
	if err == nil || !strings.Contains(err.Error(), "regular non-symlink") {
		t.Fatalf("loadStateWithConfigCredential error = %v, want symlink rejection", err)
	}
}

func TestReadNodeCredentialFileRejectsBareCarriageReturnLineEnding(t *testing.T) {
	dir := t.TempDir()
	for _, test := range []struct {
		name    string
		content string
		want    string
	}{
		{name: "no newline", content: "old-node-secret", want: "old-node-secret"},
		{name: "lf", content: "old-node-secret\n", want: "old-node-secret"},
		{name: "crlf", content: "old-node-secret\r\n", want: "old-node-secret"},
		{name: "bare cr", content: "old-node-secret\r"},
	} {
		t.Run(test.name, func(t *testing.T) {
			credentialPath := filepath.Join(dir, strings.ReplaceAll(test.name, " ", "-"))
			if err := os.WriteFile(credentialPath, []byte(test.content), 0o600); err != nil {
				t.Fatalf("write credential file: %v", err)
			}
			got, err := readNodeCredentialFile(credentialPath)
			if test.want == "" {
				if err == nil || !strings.Contains(err.Error(), "line ending") {
					t.Fatalf("readNodeCredentialFile error = %v, want line-ending rejection", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("readNodeCredentialFile: %v", err)
			}
			if got != test.want {
				t.Fatalf("credential = %q, want %q", got, test.want)
			}
		})
	}
}

func TestLoadStateWithConfigCredentialRejectsMalformedCredentialCustody(t *testing.T) {
	dir := t.TempDir()
	if err := state.Save(dir, state.State{NodeID: "node-1", NodeCredential: "state-node-secret"}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}

	tests := []struct {
		name               string
		nodeCredential     string
		nodeCredentialFile string
		want               string
	}{
		{
			name:           "whitespace-only literal credential",
			nodeCredential: " \t",
			want:           "node credential must be an exact credential value",
		},
		{
			name:               "whitespace-only credential file",
			nodeCredentialFile: " \t",
			want:               "node credential file path must be exact",
		},
		{
			name:               "relative credential file",
			nodeCredentialFile: "node-credential",
			want:               "node credential file path must be exact",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.StateDir = dir
			cfg.NodeCredential = test.nodeCredential
			cfg.NodeCredentialFile = test.nodeCredentialFile
			_, err := loadStateWithConfigCredential(cfg)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("loadStateWithConfigCredential error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestRotateAgentCredentialRejectsWritableCredentialDirectoryBeforeRequest(t *testing.T) {
	dir := t.TempDir()
	credentialDir := filepath.Join(dir, "credentials")
	if err := os.Mkdir(credentialDir, 0o700); err != nil {
		t.Fatalf("create credential directory: %v", err)
	}
	credentialPath := filepath.Join(credentialDir, "node-credential")
	if err := os.WriteFile(credentialPath, []byte("old-node-secret"), 0o600); err != nil {
		t.Fatalf("write node credential file: %v", err)
	}
	if err := os.Chmod(credentialDir, 0o770); err != nil {
		t.Fatalf("make credential directory group writable: %v", err)
	}
	defer os.Chmod(credentialDir, 0o700)
	if err := state.Save(dir, state.State{
		NodeID:              "node-1",
		CredentialPrefix:    "old-prefix",
		CredentialExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	var requests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	cfg.NodeCredentialFile = credentialPath
	_, err := rotateAgentCredential(context.Background(), cfg, true)
	if err == nil || !strings.Contains(err.Error(), "parent must not be group/world writable") {
		t.Fatalf("rotateAgentCredential error = %v, want writable parent rejection", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("rotation requests = %d, want none before unsafe directory is accepted", requests.Load())
	}
}

func TestCredentialRotationRunnerRetriesAfterFailure(t *testing.T) {
	var attempts atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := credentialRotationRunner{
		interval: 10 * time.Millisecond,
		due:      func() (bool, error) { return true, nil },
		rotate: func(context.Context) error {
			if attempts.Add(1) == 2 {
				cancel()
			}
			return errors.New("manager unavailable")
		},
	}
	runner.run(ctx)
	if got := attempts.Load(); got != 2 {
		t.Fatalf("rotation attempts = %d, want immediate attempt plus one retry", got)
	}
}
