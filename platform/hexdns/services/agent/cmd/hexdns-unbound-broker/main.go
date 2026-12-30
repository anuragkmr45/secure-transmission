package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hexdns.local/agent/internal/resolvercache"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if err := healthcheck(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: hexdns-unbound-broker [healthcheck]")
		os.Exit(2)
	}
	config, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := resolvercache.Serve(ctx, config); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func loadConfig() (resolvercache.ServerConfig, error) {
	port, err := strconv.Atoi(envOrDefault("HEXDNS_UNBOUND_RESOLVER_PORT", "53"))
	if err != nil {
		return resolvercache.ServerConfig{}, errors.New("HEXDNS_UNBOUND_RESOLVER_PORT must be a valid port")
	}
	return resolvercache.ServerConfig{
		SocketPath:           envOrDefault("HEXDNS_UNBOUND_BROKER_SOCKET_PATH", "/run/hexdns-unbound-broker/broker.sock"),
		ControlSocketPath:    envOrDefault("HEXDNS_UNBOUND_CONTROL_SOCKET_PATH", "/run/hexdns-unbound/control.sock"),
		UnboundControlBinary: envOrDefault("HEXDNS_UNBOUND_CONTROL_BINARY", "/usr/sbin/unbound-control"),
		ResolverAddress:      envOrDefault("HEXDNS_UNBOUND_RESOLVER_ADDRESS", "127.0.0.1"),
		ResolverPort:         port,
		ResolverProtocol:     envOrDefault("HEXDNS_UNBOUND_RESOLVER_PROTOCOL", "udp"),
		OperationTimeout:     2 * time.Second,
		SocketMode:           0660,
	}, nil
}

func healthcheck() error {
	path := envOrDefault("HEXDNS_UNBOUND_BROKER_SOCKET_PATH", "/run/hexdns-unbound-broker/broker.sock")
	if !filepath.IsAbs(path) || len(path) > 104 {
		return errors.New("broker socket path is invalid")
	}
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return errors.New("broker socket is unavailable")
	}
	return connection.Close()
}

func envOrDefault(name string, fallback string) string {
	value, present := os.LookupEnv(name)
	if !present {
		return fallback
	}
	if value == "" || value != strings.TrimSpace(value) || strings.ContainsAny(value, "\x00\r\n") {
		return ""
	}
	return value
}
