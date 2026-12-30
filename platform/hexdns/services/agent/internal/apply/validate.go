package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"hexdns.local/agent/internal/renderer"
)

type ValidationResult struct {
	Status  string            `json:"status"`
	Message string            `json:"message,omitempty"`
	Checks  []ValidationCheck `json:"checks"`
	Files   map[string]string `json:"files,omitempty"`
}

type ValidationCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

func ValidateStaged(root string, version string, roles []string, enabled bool) ValidationResult {
	if !enabled {
		return ValidationResult{
			Status:  "skipped",
			Message: "config validation disabled",
			Checks:  []ValidationCheck{{Name: "config_validation_enabled", Status: "skipped", Message: "disabled by config"}},
		}
	}
	stageDir := filepath.Join(root, "staged", version)
	result := ValidationResult{Status: "passed", Files: map[string]string{}}
	manifest, err := readManifest(stageDir)
	if err != nil {
		return failValidation("manifest_exists", err.Error())
	}
	result.Checks = append(result.Checks, ValidationCheck{Name: "manifest_exists", Status: "passed"})
	for _, file := range manifest.Files {
		clean := filepath.Clean(file.Path)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			result.Checks = append(result.Checks, ValidationCheck{Name: "manifest_path_safe", Status: "failed", Message: "unsafe path " + file.Path})
			result.Status = "failed"
			continue
		}
		path := filepath.Join(stageDir, clean)
		data, err := os.ReadFile(path)
		if err != nil {
			result.Checks = append(result.Checks, ValidationCheck{Name: "file_exists:" + file.Path, Status: "failed", Message: err.Error()})
			result.Status = "failed"
			continue
		}
		if len(data) == 0 {
			result.Checks = append(result.Checks, ValidationCheck{Name: "file_non_empty:" + file.Path, Status: "failed", Message: "file is empty"})
			result.Status = "failed"
			continue
		}
		sum := sha256.Sum256(data)
		checksum := hex.EncodeToString(sum[:])
		result.Files[file.Path] = checksum
		if checksum != file.Checksum {
			result.Checks = append(result.Checks, ValidationCheck{Name: "checksum:" + file.Path, Status: "failed", Message: "checksum mismatch"})
			result.Status = "failed"
			continue
		}
		result.Checks = append(result.Checks, ValidationCheck{Name: "checksum:" + file.Path, Status: "passed"})
	}
	for _, expected := range expectedFiles(roles) {
		if !manifestHasFile(manifest, expected) {
			result.Checks = append(result.Checks, ValidationCheck{Name: "role_file:" + expected, Status: "failed", Message: "required role config file is missing"})
			result.Status = "failed"
		} else {
			result.Checks = append(result.Checks, ValidationCheck{Name: "role_file:" + expected, Status: "passed"})
		}
	}
	sort.Slice(result.Checks, func(i, j int) bool { return result.Checks[i].Name < result.Checks[j].Name })
	if result.Status == "passed" {
		result.Message = "staged config validation passed"
	} else {
		result.Message = "staged config validation failed"
	}
	return result
}

func failValidation(name string, message string) ValidationResult {
	return ValidationResult{
		Status:  "failed",
		Message: message,
		Checks:  []ValidationCheck{{Name: name, Status: "failed", Message: message}},
	}
}

func expectedFiles(roles []string) []string {
	out := map[string]struct{}{}
	for _, role := range roles {
		switch role {
		case "auth-primary", "auth-secondary":
			out["powerdns/pdns.conf"] = struct{}{}
		case "resolver":
			out["unbound/unbound.conf"] = struct{}{}
		case "edge":
			out["dnsdist/dnsdist.conf"] = struct{}{}
		}
	}
	if len(out) == 0 {
		out["unbound/unbound.conf"] = struct{}{}
	}
	files := make([]string, 0, len(out))
	for file := range out {
		files = append(files, file)
	}
	sort.Strings(files)
	return files
}

func manifestHasFile(manifest renderer.Manifest, path string) bool {
	for _, file := range manifest.Files {
		if filepath.Clean(file.Path) == filepath.Clean(path) {
			return true
		}
	}
	return false
}

func (r ValidationResult) Err() error {
	if r.Status == "failed" {
		return errors.New(r.Message)
	}
	return nil
}
