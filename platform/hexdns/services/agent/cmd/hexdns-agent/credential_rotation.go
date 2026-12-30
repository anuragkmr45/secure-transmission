package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/enrollment"
	"hexdns.local/agent/internal/state"
)

const maxNodeCredentialFileBytes = 1024

type credentialRotationRunner struct {
	interval time.Duration
	due      func() (bool, error)
	rotate   func(context.Context) error
	logger   *slog.Logger
}

func (r credentialRotationRunner) run(ctx context.Context) {
	if r.logger == nil {
		r.logger = slog.Default()
	}
	select {
	case <-ctx.Done():
		return
	default:
	}
	check := func() {
		due, err := r.due()
		if err != nil {
			r.logger.Warn("agent node credential rotation check failed", "reason", err)
			return
		}
		if !due {
			return
		}
		if err := r.rotate(ctx); err != nil {
			r.logger.Error("agent node credential rotation failed; existing credential remains in local state", "reason", err)
			return
		}
		r.logger.Info("agent node credential rotated")
	}

	check()
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}

func startCredentialRotationLoop(ctx context.Context, cfg config.Config, logger *slog.Logger) {
	if !cfg.NodeCredentialRotationEnabled {
		return
	}
	runner := credentialRotationRunner{
		interval: time.Duration(cfg.NodeCredentialRotationIntervalSeconds) * time.Second,
		logger:   logger,
		due: func() (bool, error) {
			return agentCredentialRotationDue(cfg, time.Now().UTC())
		},
		rotate: func(rotateCtx context.Context) error {
			_, err := rotateAgentCredential(rotateCtx, cfg, false)
			return err
		},
	}
	go runner.run(ctx)
}

func agentCredentialRotationDue(cfg config.Config, now time.Time) (bool, error) {
	if !cfg.NodeCredentialRotationEnabled {
		return false, nil
	}
	if _, configured, err := configuredNodeCredential(cfg.NodeCredential); err != nil {
		return false, err
	} else if configured {
		return false, nil
	}
	agentStateMu.Lock()
	defer agentStateMu.Unlock()
	st, err := loadStateWithConfigCredential(cfg)
	if err != nil {
		return false, err
	}
	return credentialRotationDueState(cfg, st, now)
}

func credentialRotationDueState(cfg config.Config, st state.State, now time.Time) (bool, error) {
	if st.NodeCredential == "" || st.CredentialExpiresAt == "" {
		return false, nil
	}
	expiresAt, err := parseCredentialRotationTimestamp(st.CredentialExpiresAt)
	if err != nil {
		return false, err
	}
	window := time.Duration(cfg.NodeCredentialRotationWindowSeconds) * time.Second
	return !expiresAt.After(now.UTC().Add(window)), nil
}

func rotateAgentCredential(ctx context.Context, cfg config.Config, force bool) (state.State, error) {
	agentStateMu.Lock()
	defer agentStateMu.Unlock()
	if _, configured, err := configuredNodeCredential(cfg.NodeCredential); err != nil {
		return state.State{}, err
	} else if configured {
		return state.State{}, errors.New("configured node credential is external to agent state and cannot be rotated automatically")
	}
	st, err := loadStateWithConfigCredential(cfg)
	if err != nil {
		return state.State{}, err
	}
	if st.NodeCredential == "" {
		return state.State{}, errors.New("node credential is not available; enroll first")
	}
	if !force {
		due, err := credentialRotationDueState(cfg, st, time.Now().UTC())
		if err != nil {
			return state.State{}, err
		}
		if !due {
			return st, nil
		}
	}
	client, err := operationalClientForConfig(cfg)
	if err != nil {
		return state.State{}, fmt.Errorf("configure Manager client: %w", err)
	}
	result, err := client.RotateCredential(ctx, st.NodeCredential)
	if err != nil {
		return state.State{}, err
	}
	if err := validateCredentialRotationResult(st, result); err != nil {
		return state.State{}, err
	}
	next := state.Clone(st)
	next.NodeID = result.Node.ID
	credentialFile, hasCredentialFile, err := configuredNodeCredentialFile(cfg.NodeCredentialFile)
	if err != nil {
		return state.State{}, err
	}
	if hasCredentialFile {
		if err := replaceNodeCredentialFile(credentialFile, result.NodeCredential); err != nil {
			return state.State{}, fmt.Errorf("persist rotated node credential file: %w", err)
		}
		next.NodeCredential = ""
	} else {
		next.NodeCredential = result.NodeCredential
	}
	next.CredentialPrefix = result.CredentialPrefix
	next.CredentialExpiresAt = result.CredentialExpiresAt
	if err := state.Save(cfg.StateDir, next); err != nil {
		return state.State{}, fmt.Errorf("persist rotated node credential: %w", err)
	}
	return next, nil
}

func configuredNodeCredential(value string) (string, bool, error) {
	if value == "" {
		return "", false, nil
	}
	if !enrollment.ValidNodeCredential(value) {
		return "", false, errors.New("node credential must be an exact credential value")
	}
	return value, true, nil
}

func configuredNodeCredentialFile(path string) (string, bool, error) {
	if path == "" {
		return "", false, nil
	}
	trimmed := strings.TrimSpace(path)
	cleaned := filepath.Clean(trimmed)
	if path != trimmed || trimmed == "" || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(trimmed) || cleaned != trimmed || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return "", false, errors.New("node credential file path must be exact")
	}
	return path, true, nil
}

func readNodeCredentialFile(path string) (string, error) {
	if err := validateNodeCredentialFilePath(path); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if err := validateNodeCredentialFileInfo(info); err != nil {
		return "", err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	file := os.NewFile(uintptr(fd), "node-credential")
	if file == nil {
		_ = syscall.Close(fd)
		return "", errors.New("node credential file is unavailable")
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return "", err
	}
	if err := validateNodeCredentialFileInfo(info); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxNodeCredentialFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) == 0 || len(data) > maxNodeCredentialFileBytes {
		return "", errors.New("node credential file exceeds size limit")
	}
	value := string(data)
	switch {
	case strings.HasSuffix(value, "\r\n"):
		value = strings.TrimSuffix(value, "\r\n")
	case strings.HasSuffix(value, "\n"):
		value = strings.TrimSuffix(value, "\n")
	case strings.HasSuffix(value, "\r"):
		return "", errors.New("node credential file contains an invalid line ending")
	}
	if !enrollment.ValidNodeCredential(value) {
		return "", errors.New("node credential file contains an invalid credential")
	}
	return value, nil
}

func replaceNodeCredentialFile(path string, credential string) error {
	return persistNodeCredentialFile(path, credential, true)
}

func writeNodeCredentialFile(path string, credential string) error {
	return persistNodeCredentialFile(path, credential, false)
}

func persistNodeCredentialFile(path string, credential string, requireExisting bool) error {
	if !enrollment.ValidNodeCredential(credential) {
		return errors.New("replacement node credential is invalid")
	}
	if err := validateNodeCredentialFileForWrite(path, requireExisting); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	directory, err := openNodeCredentialDirectory(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	temp, err := os.CreateTemp(dir, ".node-credential-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.WriteString(credential); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	return directory.Sync()
}

func validateNodeCredentialFileForWrite(path string, requireExisting bool) error {
	if err := validateNodeCredentialFilePath(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if !requireExisting && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return validateNodeCredentialFileInfo(info)
}

func validateNodeCredentialFilePath(path string) error {
	current := filepath.Dir(filepath.Clean(path))
	target := current
	for {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("node credential file directory must be an existing real directory")
		}
		if current == target {
			if err := validateNodeCredentialDirectoryInfo(info); err != nil {
				return err
			}
		} else if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return errors.New("node credential file ancestor must not be group/world writable unless sticky")
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

func openNodeCredentialDirectory(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("node credential file directory must be an existing real directory")
	}
	if err := validateNodeCredentialDirectoryInfo(info); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("node credential file directory must be an existing real directory")
	}
	directory := os.NewFile(uintptr(fd), path)
	if directory == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("node credential file directory must be an existing real directory")
	}
	info, err = directory.Stat()
	if err != nil {
		_ = directory.Close()
		return nil, errors.New("node credential file directory must be an existing real directory")
	}
	if err := validateNodeCredentialDirectoryInfo(info); err != nil {
		_ = directory.Close()
		return nil, err
	}
	return directory, nil
}

func validateNodeCredentialDirectoryInfo(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("node credential file directory must be an existing real directory")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("node credential file parent must not be group/world writable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("node credential file parent ownership is unavailable")
	}
	if int(stat.Uid) != os.Geteuid() {
		return errors.New("node credential file parent must be owned by the agent user")
	}
	return nil
}

func validateNodeCredentialFileInfo(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("node credential file must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("node credential file must not be group/world accessible")
	}
	if info.Size() > maxNodeCredentialFileBytes {
		return errors.New("node credential file exceeds size limit")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("node credential file ownership is unavailable")
	}
	if int(stat.Uid) != os.Geteuid() {
		return errors.New("node credential file must be owned by the agent user")
	}
	return nil
}

func validateCredentialRotationResult(st state.State, result enrollment.CredentialRotateResult) error {
	if !enrollment.ValidNodeIdentity(result.Node.ID) {
		return errors.New("credential rotation node identity is invalid")
	}
	if st.NodeID != "" && result.Node.ID != st.NodeID {
		return errors.New("credential rotation node identity changed")
	}
	if result.NodeCredential == st.NodeCredential {
		return errors.New("credential rotation replacement credential must differ from the active credential")
	}
	if !enrollment.ValidCredentialPrefix(result.CredentialPrefix) {
		return errors.New("credential rotation credential prefix is invalid")
	}
	nextExpiresAt, err := parseCredentialRotationTimestamp(result.CredentialExpiresAt)
	if err != nil {
		return errors.New("credential rotation expiry is invalid")
	}
	previousExpiresAt, err := parseCredentialRotationTimestamp(result.PreviousCredentialExpiresAt)
	if err != nil {
		return errors.New("previous credential rotation expiry is invalid")
	}
	if !nextExpiresAt.After(previousExpiresAt) {
		return errors.New("credential rotation replacement expiry must outlive previous credential overlap")
	}
	return nil
}

func parseCredentialRotationTimestamp(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, errors.New("credential rotation timestamp is not canonical UTC")
	}
	return parsed.UTC(), nil
}
