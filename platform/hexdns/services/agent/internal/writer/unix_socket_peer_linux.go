//go:build linux

package writer

import (
	"errors"
	"net"
	"os"
	"syscall"
)

func validateUnixPeer(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("zone-writer connection is not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return errors.New("zone-writer peer credentials are unavailable")
	}
	var peer *syscall.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || peerErr != nil || peer == nil {
		return errors.New("zone-writer peer credentials are unavailable")
	}
	if peer.Uid != uint32(os.Geteuid()) {
		return errors.New("zone-writer peer uid is not authorized")
	}
	return nil
}
