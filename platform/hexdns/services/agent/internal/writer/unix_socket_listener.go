package writer

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
)

var createdUnixSockets sync.Map

type unixSocketIdentity struct {
	info      os.FileInfo
	modTimeNS int64
}

// ListenUnixSocket creates a protected local endpoint for the privileged
// gateway. It never removes an existing path: stale-socket cleanup must be an
// explicit operator action so startup cannot unlink a live listener.
func ListenUnixSocket(path string) (net.Listener, error) {
	if err := validateUnixSocketPath(path); err != nil {
		return nil, err
	}
	if err := validateUnixSocketParentPath(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, errors.New("zone-writer socket path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("zone-writer socket path cannot be inspected")
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, errors.New("zone-writer Unix socket could not be opened")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		_ = os.Remove(path)
		return nil, errors.New("zone-writer Unix socket permissions could not be applied")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		_ = listener.Close()
		_ = os.Remove(path)
		return nil, errors.New("zone-writer Unix socket could not be verified")
	}
	createdUnixSockets.Store(path, unixSocketIdentityFor(info))
	return &protectedUnixListener{Listener: listener, path: path}, nil
}

type protectedUnixListener struct {
	net.Listener
	path     string
	closeMu  sync.Mutex
	closed   bool
	closeErr error
}

func (l *protectedUnixListener) Close() error {
	l.closeMu.Lock()
	defer l.closeMu.Unlock()
	if l.closed {
		return l.closeErr
	}
	l.closed = true
	removeErr := removeTrackedUnixSocket(l.path)
	closeErr := l.Listener.Close()
	l.closeErr = errors.Join(removeErr, closeErr)
	return l.closeErr
}

func validateUnixSocketParentInfo(info os.FileInfo) error {
	if info == nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("zone-writer socket parent must be an existing real directory")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("zone-writer socket parent must not be group/world writable")
	}
	if !ownedByCurrentUser(info) {
		return errors.New("zone-writer socket parent must be owned by the writer user")
	}
	return nil
}

func validateUnixSocketParentPath(path string) error {
	current := filepath.Clean(path)
	target := current
	for {
		info, err := os.Lstat(current)
		if err != nil {
			return errors.New("zone-writer socket parent must be an existing real directory")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("zone-writer socket parent must be an existing real directory")
		}
		if current == target {
			if err := validateUnixSocketParentInfo(info); err != nil {
				return err
			}
		} else if err := validateProtectedPathAncestorInfo(info); err != nil {
			return err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

func validateProtectedPathAncestorInfo(info os.FileInfo) error {
	if info == nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("zone-writer path ancestor must be an existing real directory")
	}
	if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
		return errors.New("zone-writer path ancestor must not be group/world writable unless sticky")
	}
	return nil
}

// RemoveUnixSocket removes only the exact socket created by the gateway after
// its listener has stopped. A replacement path or symlink is left untouched.
func RemoveUnixSocket(path string) error {
	return removeTrackedUnixSocket(path)
}

func removeTrackedUnixSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		createdUnixSockets.Delete(path)
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return errors.New("zone-writer cleanup refused a non-socket path")
	}
	created, ok := createdUnixSockets.Load(path)
	if !ok {
		return errors.New("zone-writer cleanup refused an untracked socket path")
	}
	if !sameUnixSocketIdentity(created.(unixSocketIdentity), info) {
		createdUnixSockets.Delete(path)
		return errors.New("zone-writer cleanup refused a replaced socket path")
	}
	createdUnixSockets.Delete(path)
	return os.Remove(path)
}

func unixSocketIdentityFor(info os.FileInfo) unixSocketIdentity {
	return unixSocketIdentity{
		info:      info,
		modTimeNS: info.ModTime().UnixNano(),
	}
}

func sameUnixSocketIdentity(expected unixSocketIdentity, actual os.FileInfo) bool {
	return expected.info != nil &&
		os.SameFile(expected.info, actual) &&
		expected.modTimeNS == actual.ModTime().UnixNano()
}
