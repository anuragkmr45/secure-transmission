package apply

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hexdns.local/agent/internal/renderer"
)

type Result struct {
	ConfigVersion string            `json:"configVersion"`
	Status        string            `json:"status"`
	Message       string            `json:"message"`
	DryRun        bool              `json:"dryRun"`
	StartedAt     string            `json:"startedAt"`
	FinishedAt    string            `json:"finishedAt"`
	Manifest      renderer.Manifest `json:"manifest"`
}

func Promote(root string, version string, allowApply bool) (Result, error) {
	result, err := PromoteStaged(root, version, allowApply)
	if err == nil && result.Status == "succeeded" {
		if markErr := MarkLastKnownGood(root, version); markErr != nil {
			return fail(result, markErr)
		}
	}
	return result, err
}

func PromoteStaged(root string, version string, allowApply bool) (Result, error) {
	start := time.Now().UTC()
	result := Result{
		ConfigVersion: version,
		DryRun:        !allowApply,
		StartedAt:     start.Format(time.RFC3339Nano),
	}
	if err := renderer.ValidateConfigVersion(version); err != nil {
		return fail(result, err)
	}
	if err := prepareRoot(root); err != nil {
		return fail(result, err)
	}
	stageDir := filepath.Join(root, "staged", version)
	manifest, err := readManifest(stageDir)
	if err != nil {
		result.Status = "failed"
		result.Message = err.Error()
		result.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result, err
	}
	result.Manifest = manifest
	if !allowApply {
		result.Status = "dry_run"
		result.Message = "apply disabled; staged config was not promoted"
		result.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result, nil
	}
	activeDir := filepath.Join(root, "active")
	previousDir := filepath.Join(root, "previous")
	temporaryDir := filepath.Join(root, ".activation-"+version)
	if err := validateManagedDirectory(temporaryDir); err != nil {
		return fail(result, err)
	}
	if err := os.RemoveAll(temporaryDir); err != nil {
		return fail(result, err)
	}
	if err := copyDir(stageDir, temporaryDir); err != nil {
		_ = os.RemoveAll(temporaryDir)
		return fail(result, err)
	}
	if err := syncManagedTree(temporaryDir); err != nil {
		_ = os.RemoveAll(temporaryDir)
		return fail(result, fmt.Errorf("sync temporary activation generation: %w", err))
	}
	defer os.RemoveAll(temporaryDir)
	if err := validateManagedDirectory(previousDir); err != nil {
		return fail(result, err)
	}
	if err := validateManagedDirectory(activeDir); err != nil {
		return fail(result, err)
	}
	if err := os.RemoveAll(previousDir); err != nil {
		return fail(result, err)
	}
	if exists(activeDir) {
		if err := os.Rename(activeDir, previousDir); err != nil {
			return fail(result, err)
		}
	}
	if err := os.Rename(temporaryDir, activeDir); err != nil {
		if exists(previousDir) {
			if restoreErr := os.Rename(previousDir, activeDir); restoreErr != nil {
				return fail(result, errors.Join(err, fmt.Errorf("restore previous active configuration: %w", restoreErr)))
			}
			if syncErr := syncDirectory(root); syncErr != nil {
				return fail(result, errors.Join(err, fmt.Errorf("sync restored active configuration: %w", syncErr)))
			}
		}
		return fail(result, err)
	}
	if err := syncDirectory(root); err != nil {
		return fail(result, fmt.Errorf("sync activated configuration boundary: %w", err))
	}
	result.Status = "succeeded"
	result.Message = "staged config promoted to active"
	result.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return result, nil
}

func MarkLastKnownGood(root string, version string) error {
	if err := renderer.ValidateConfigVersion(version); err != nil {
		return err
	}
	if err := prepareRoot(root); err != nil {
		return err
	}
	return writeMarker(filepath.Join(root, "last-known-good"), version+"\n")
}

func ActiveConfigVersion(root string) (string, error) {
	if err := validateDirectoryAncestors(root); err != nil {
		return "", err
	}
	manifest, err := readManifest(filepath.Join(root, "active"))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(manifest.ConfigVersion), nil
}

func LastKnownGoodVersion(root string) (string, error) {
	if err := validateDirectoryAncestors(root); err != nil {
		return "", err
	}
	marker := filepath.Join(root, "last-known-good")
	if info, err := os.Lstat(marker); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fmt.Errorf("last-known-good marker must be a regular non-symlink file")
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	data, err := os.ReadFile(marker)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func Rollback(root string) (Result, error) {
	start := time.Now().UTC()
	result := Result{
		StartedAt: start.Format(time.RFC3339Nano),
	}
	if err := prepareRoot(root); err != nil {
		return fail(result, err)
	}
	previousDir := filepath.Join(root, "previous")
	if err := validateManagedDirectory(previousDir); err != nil {
		return fail(result, err)
	}
	if !exists(previousDir) {
		err := fmt.Errorf("previous config is not available")
		return fail(result, err)
	}
	manifest, err := readManifest(previousDir)
	if err != nil {
		return fail(result, err)
	}
	result.ConfigVersion = manifest.ConfigVersion
	result.Manifest = manifest
	activeDir := filepath.Join(root, "active")
	if err := validateManagedDirectory(activeDir); err != nil {
		return fail(result, err)
	}
	failedDir := filepath.Join(root, "failed-"+time.Now().UTC().Format("20060102150405"))
	if exists(activeDir) {
		if err := os.Rename(activeDir, failedDir); err != nil {
			return fail(result, err)
		}
	}
	if err := os.Rename(previousDir, activeDir); err != nil {
		return fail(result, err)
	}
	if err := writeMarker(filepath.Join(root, "last-known-good"), manifest.ConfigVersion+"\n"); err != nil {
		return fail(result, err)
	}
	if err := syncDirectory(root); err != nil {
		return fail(result, fmt.Errorf("sync rolled-back configuration boundary: %w", err))
	}
	result.Status = "succeeded"
	result.Message = "previous config restored as active"
	result.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return result, nil
}

func readManifest(dir string) (renderer.Manifest, error) {
	if err := validateManagedDirectory(dir); err != nil {
		return renderer.Manifest{}, err
	}
	path := filepath.Join(dir, "manifest.json")
	info, err := os.Lstat(path)
	if err != nil {
		return renderer.Manifest{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return renderer.Manifest{}, fmt.Errorf("manifest must be a regular non-symlink file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return renderer.Manifest{}, err
	}
	if err := rejectDuplicateManifestFields(data); err != nil {
		return renderer.Manifest{}, err
	}
	var manifest renderer.Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return renderer.Manifest{}, err
	}
	return manifest, nil
}

func rejectDuplicateManifestFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := rejectDuplicateManifestValue(decoder); err != nil {
		return fmt.Errorf("manifest contains duplicate or invalid JSON fields: %w", err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("manifest contains trailing data")
		}
		return err
	}
	return nil
}

func rejectDuplicateManifestValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("manifest object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return fmt.Errorf("manifest contains duplicate field %q", key)
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicateManifestValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("manifest object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicateManifestValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("manifest array is invalid")
		}
	default:
		return fmt.Errorf("manifest JSON is invalid")
	}
	return nil
}

func fail(result Result, err error) (Result, error) {
	result.Status = "failed"
	result.Message = err.Error()
	result.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return result, err
}

func exists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0
}

func copyDir(src string, dst string) error {
	if err := validateManagedDirectory(src); err != nil {
		return err
	}
	if err := validateDirectoryAncestors(filepath.Dir(dst)); err != nil {
		return err
	}
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration tree contains symlink %q", path)
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			return validateDirectoryAncestors(target)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("configuration tree contains non-regular file %q", path)
		}
		if info, err := os.Lstat(target); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("configuration target %q is not a regular non-symlink file", target)
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}

// syncManagedTree makes the staged generation durable before it can become
// active. Directory syncs after the rename make the active/previous swap
// durable as one metadata boundary on filesystems that honor fsync for
// directories.
func syncManagedTree(root string) error {
	var directories []string
	if err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration tree contains symlink %q", path)
		}
		if d.IsDir() {
			directories = append(directories, path)
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("configuration tree contains non-regular file %q", path)
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		syncErr := file.Sync()
		closeErr := file.Close()
		if syncErr != nil {
			return syncErr
		}
		return closeErr
	}); err != nil {
		return err
	}
	for index := len(directories) - 1; index >= 0; index-- {
		if err := syncDirectory(directories[index]); err != nil {
			return err
		}
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func prepareRoot(root string) error {
	if err := validateDirectoryAncestors(root); err != nil {
		return fmt.Errorf("validate apply root: %w", err)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	return validateDirectoryAncestors(root)
}

func validateManagedDirectory(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("managed configuration path %q must be a regular non-symlink directory", path)
	}
	return validateDirectoryAncestors(filepath.Dir(path))
}

func writeMarker(path string, data string) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("marker %q must be a regular non-symlink file", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func validateDirectoryAncestors(path string) error {
	clean := filepath.Clean(path)
	for current := clean; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("path component %q is a symlink", current)
			}
			if !info.IsDir() {
				return fmt.Errorf("path component %q is not a directory", current)
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	return nil
}
