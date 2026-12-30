package renderer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hexdns.local/agent/internal/enrollment"
)

func TestRenderAllDeterministic(t *testing.T) {
	desired := enrollment.DesiredState{
		NodeID:        "node-1",
		ConfigVersion: "v1",
		Roles:         []string{"resolver", "edge"},
		InternalZones: []string{"corp.internal.", "dev.corp.internal."},
		TrustedCIDRs:  []string{"10.0.0.0/8"},
		AuthServers:   []string{"127.0.0.1@5300"},
		ResolverPool:  []string{"127.0.0.1@5301"},
		ServicePorts:  map[string]int{"unbound": 5301, "dnsdist": 5302},
		StrictAirgap:  true,
	}
	filesA, manifestA, err := RenderAll(InputFromDesired(desired))
	if err != nil {
		t.Fatalf("RenderAll returned error: %v", err)
	}
	filesB, manifestB, err := RenderAll(InputFromDesired(desired))
	if err != nil {
		t.Fatalf("RenderAll returned error: %v", err)
	}
	if manifestA.Checksum != manifestB.Checksum {
		t.Fatalf("expected deterministic manifest checksums: %s != %s", manifestA.Checksum, manifestB.Checksum)
	}
	if filesA["unbound/unbound.conf"] != filesB["unbound/unbound.conf"] {
		t.Fatalf("expected deterministic unbound config")
	}
	if filesA["dnsdist/dnsdist.conf"] == "" {
		t.Fatalf("expected dnsdist config")
	}
}

func TestWriteStagedWritesManifestAndConfigs(t *testing.T) {
	dir := t.TempDir()
	input := RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         []string{"auth-primary"},
		ServicePorts:  map[string]int{"powerdns": 5300},
	}
	manifest, err := WriteStaged(dir, input)
	if err != nil {
		t.Fatalf("WriteStaged returned error: %v", err)
	}
	if manifest.Checksum == "" {
		t.Fatalf("expected manifest checksum")
	}
	if _, err := os.Stat(filepath.Join(dir, "staged", "v2", "powerdns", "pdns.conf")); err != nil {
		t.Fatalf("expected staged PowerDNS config: %v", err)
	}
}

func TestWriteStagedRejectsUnsafeConfigVersion(t *testing.T) {
	dir := t.TempDir()
	for _, version := range []string{"", ".", "..", "../outside", "nested/version", " version", "version ", "bad\fversion", "replacement\ufffdversion", string([]byte{'b', 'a', 'd', 0xff}), strings.Repeat("v", 129)} {
		if _, err := WriteStaged(dir, RenderInput{NodeID: "node-1", ConfigVersion: version, Roles: []string{"resolver"}}); err == nil {
			t.Fatalf("WriteStaged accepted unsafe config version %q", version)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "outside")); !os.IsNotExist(err) {
		t.Fatalf("unsafe config version created an outside path: %v", err)
	}
}

func TestWriteStagedRejectsSymlinkedStagedAncestor(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "staged")); err != nil {
		t.Fatalf("create staged symlink: %v", err)
	}
	if _, err := WriteStaged(root, RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err == nil {
		t.Fatal("WriteStaged followed a symlinked staged ancestor")
	}
	if _, err := os.Stat(filepath.Join(outside, "v1")); !os.IsNotExist(err) {
		t.Fatalf("WriteStaged wrote through staged symlink: %v", err)
	}
}

func TestWriteStagedReplacesOnlyRegularManifestAndConfigFiles(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "staged", "v1")
	if err := os.MkdirAll(filepath.Join(stage, "unbound"), 0o700); err != nil {
		t.Fatalf("create staged directory: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside-config")
	if err := os.WriteFile(outside, []byte("must-not-change"), 0o600); err != nil {
		t.Fatalf("write outside config: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(stage, "unbound", "unbound.conf")); err != nil {
		t.Fatalf("create config symlink: %v", err)
	}
	if _, err := WriteStaged(dir, RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged should safely replace an existing staged generation: %v", err)
	}
	data, err := os.ReadFile(outside)
	if err != nil {
		t.Fatalf("read outside config: %v", err)
	}
	if string(data) != "must-not-change" {
		t.Fatalf("WriteStaged followed config symlink: %q", data)
	}
}

func TestRenderSecondaryAuthoritativeConfig(t *testing.T) {
	input := RenderInput{
		NodeID:        "node-secondary",
		ConfigVersion: "topology-v1",
		Roles:         []string{"auth-secondary"},
		AuthServers:   []string{"10.20.0.11:53"},
		ServicePorts:  map[string]int{"powerdns": 1255},
	}
	content, err := RenderPowerDNS(input)
	if err != nil {
		t.Fatalf("RenderPowerDNS returned error: %v", err)
	}
	if !strings.Contains(content, "secondary=yes") {
		t.Fatalf("expected secondary config, got:\n%s", content)
	}
	if strings.Contains(strings.ToLower(content), "secret") {
		t.Fatalf("PowerDNS config should not render TSIG secret material: %s", content)
	}
}

func TestRenderPowerDNSTransferMetadataWithoutTSIGSecret(t *testing.T) {
	input := RenderInput{
		NodeID:        "node-primary",
		ConfigVersion: "topology-v2",
		Roles:         []string{"auth-primary"},
		TransferACLs:  []string{"172.28.53.51"},
		NotifyTargets: []string{"172.28.53.51:53"},
		TSIGKeyNames:  []string{"hexdns-lab-transfer"},
		ServicePorts:  map[string]int{"powerdns": 1155},
	}
	content, err := RenderPowerDNS(input)
	if err != nil {
		t.Fatalf("RenderPowerDNS returned error: %v", err)
	}
	for _, expected := range []string{"primary=yes", "allow-axfr-ips=172.28.53.51", "TSIG-ALLOW-AXFR key=hexdns-lab-transfer", "ALSO-NOTIFY target=172.28.53.51"} {
		if !strings.Contains(content, expected) {
			t.Fatalf("expected %q in config:\n%s", expected, content)
		}
	}
	if strings.Contains(content, "raw-tsig-secret-value") {
		t.Fatalf("PowerDNS config rendered raw TSIG secret: %s", content)
	}
}

func TestRenderPowerDNSManagementBoundaryIsLoopbackOnly(t *testing.T) {
	content, err := RenderPowerDNS(RenderInput{
		NodeID:        "node-primary",
		ConfigVersion: "management-boundary-v1",
		Roles:         []string{"auth-primary"},
	})
	if err != nil {
		t.Fatalf("RenderPowerDNS returned error: %v", err)
	}
	for _, expected := range []string{
		"api=yes",
		"webserver=yes",
		"webserver-address=127.0.0.1",
		"webserver-allow-from=127.0.0.1/32",
	} {
		if !strings.Contains(content, expected) {
			t.Fatalf("expected %q in PowerDNS management boundary:\n%s", expected, content)
		}
	}
	if strings.Contains(content, "webserver-allow-from=0.0.0.0") || strings.Contains(content, "webserver-address=0.0.0.0") {
		t.Fatalf("PowerDNS management endpoint is not loopback-only:\n%s", content)
	}
}

func TestRenderTopologyAddresses(t *testing.T) {
	input := RenderInput{
		NodeID:        "node-edge",
		ConfigVersion: "topology-v1",
		Roles:         []string{"resolver", "edge"},
		InternalZones: []string{"corp.internal."},
		TrustedCIDRs:  []string{"10.20.0.0/16"},
		AuthServers:   []string{"10.20.0.11:1155"},
		ResolverPool:  []string{"10.20.0.20:1154"},
		StrictAirgap:  true,
	}
	unbound, err := RenderUnbound(input)
	if err != nil {
		t.Fatalf("RenderUnbound returned error: %v", err)
	}
	if !strings.Contains(unbound, "stub-addr: 10.20.0.11@1155") {
		t.Fatalf("expected unbound addr conversion, got:\n%s", unbound)
	}
	if !strings.Contains(unbound, "control-enable: yes") ||
		!strings.Contains(unbound, "control-interface: /run/hexdns-unbound/control.sock") ||
		strings.Contains(unbound, "8953") {
		t.Fatalf("expected protected Unix-only Unbound remote control, got:\n%s", unbound)
	}
	dnsdist, err := RenderDNSDist(input)
	if err != nil {
		t.Fatalf("RenderDNSDist returned error: %v", err)
	}
	if !strings.Contains(dnsdist, "10.20.0.20:1154") {
		t.Fatalf("expected dnsdist backend, got:\n%s", dnsdist)
	}
}

func TestRenderUnboundTrustAnchors(t *testing.T) {
	input := RenderInput{
		NodeID:        "node-resolver",
		ConfigVersion: "dnssec-v1",
		Roles:         []string{"resolver"},
		InternalZones: []string{"corp.internal."},
		AuthServers:   []string{"10.20.0.11:53"},
		TrustAnchors: []TrustAnchor{{
			ZoneName: "corp.internal.",
			Name:     "corp.internal.",
			Type:     "DS",
			DS:       "12345 13 2 0123456789ABCDEF",
			Status:   "published",
		}},
		ServicePorts: map[string]int{"unbound": 5301},
		StrictAirgap: true,
	}

	files, _, err := RenderAll(input)
	if err != nil {
		t.Fatalf("RenderAll returned error: %v", err)
	}
	unbound := files["unbound/unbound.conf"]
	anchors := files["unbound/hexdns-trust-anchors.conf"]
	if !strings.Contains(unbound, `include: "hexdns-trust-anchors.conf"`) {
		t.Fatalf("expected trust anchor include in unbound config:\n%s", unbound)
	}
	if !strings.Contains(anchors, `trust-anchor: "corp.internal. DS 12345 13 2 0123456789ABCDEF"`) {
		t.Fatalf("expected DS trust anchor, got:\n%s", anchors)
	}
	if strings.Contains(strings.ToLower(anchors), "private") && strings.Contains(anchors, "BEGIN") {
		t.Fatalf("trust anchor render appears to include private material:\n%s", anchors)
	}
}

func TestRenderDNSDistSecureDNSListeners(t *testing.T) {
	input := RenderInput{
		NodeID:        "node-edge",
		ConfigVersion: "secure-dns-v1",
		Roles:         []string{"edge"},
		ResolverPool:  []string{"10.20.0.20:1154"},
		SecureDNSListeners: []SecureDNSListener{
			{
				Name:      "dot-edge",
				Service:   "dnsdist",
				Protocol:  "dot",
				Address:   "0.0.0.0",
				Port:      1853,
				CertFile:  "/etc/hexdns/certs/dnsdist.pem",
				KeyFile:   "/etc/hexdns/private/dnsdist.key",
				Enabled:   true,
				Supported: true,
			},
			{
				Name:      "doh-edge",
				Service:   "dnsdist",
				Protocol:  "doh",
				Address:   "0.0.0.0",
				Port:      18443,
				CertFile:  "/etc/hexdns/certs/dnsdist.pem",
				KeyFile:   "/etc/hexdns/private/dnsdist.key",
				Path:      "/dns-query",
				Enabled:   true,
				Supported: true,
			},
			{
				Name:      "doq-edge",
				Service:   "dnsdist",
				Protocol:  "doq",
				Enabled:   true,
				Supported: false,
			},
		},
	}
	content, err := RenderDNSDist(input)
	if err != nil {
		t.Fatalf("RenderDNSDist returned error: %v", err)
	}
	for _, expected := range []string{
		"addTLSLocal('0.0.0.0:1853'",
		"addDOHLocal('0.0.0.0:18443'",
		"unsupported by this dnsdist foundation",
	} {
		if !strings.Contains(content, expected) {
			t.Fatalf("expected %q in dnsdist config:\n%s", expected, content)
		}
	}
	if strings.Contains(content, "BEGIN PRIVATE KEY") || strings.Contains(content, "private_key") {
		t.Fatalf("dnsdist secure DNS render leaked private key material:\n%s", content)
	}
}
