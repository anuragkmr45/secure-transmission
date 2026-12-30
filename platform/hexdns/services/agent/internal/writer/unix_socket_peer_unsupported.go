//go:build !linux

package writer

import "net"

func validateUnixPeer(net.Conn) error {
	return nil
}
