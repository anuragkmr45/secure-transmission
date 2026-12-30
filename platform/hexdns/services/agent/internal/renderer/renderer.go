package renderer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"hexdns.local/agent/internal/enrollment"
)

type NodeRole string

const (
	NodeRoleAuthPrimary   NodeRole = "auth-primary"
	NodeRoleAuthSecondary NodeRole = "auth-secondary"
	NodeRoleUnbound       NodeRole = "resolver"
	NodeRoleDNSDist       NodeRole = "edge"
)

type RenderInput struct {
	NodeID             string
	ConfigVersion      string
	Site               string
	Roles              []string
	InternalZones      []string
	TrustedCIDRs       []string
	AuthServers        []string
	ResolverPool       []string
	TrustAnchors       []TrustAnchor
	SecureDNSListeners []SecureDNSListener
	TransferACLs       []string
	NotifyTargets      []string
	TSIGKeyNames       []string
	ServicePorts       map[string]int
	StrictAirgap       bool
}

type TrustAnchor struct {
	ZoneName string
	Name     string
	Type     string
	DNSKEY   string
	DS       string
	Status   string
}

type SecureDNSListener struct {
	Name      string
	Service   string
	Protocol  string
	Address   string
	Port      int
	CertFile  string
	KeyFile   string
	CAFile    string
	Path      string
	Enabled   bool
	Supported bool
	Status    string
	Warnings  []string
}

type File struct {
	Path     string `json:"path"`
	Content  string `json:"-"`
	Checksum string `json:"checksum"`
}

type Manifest struct {
	NodeID        string `json:"nodeId"`
	ConfigVersion string `json:"configVersion"`
	Files         []File `json:"files"`
	Checksum      string `json:"checksum"`
}

func InputFromDesired(desired enrollment.DesiredState) RenderInput {
	return RenderInput{
		NodeID:             desired.NodeID,
		ConfigVersion:      desired.ConfigVersion,
		Site:               desired.Site,
		Roles:              append([]string(nil), desired.Roles...),
		InternalZones:      append([]string(nil), desired.InternalZones...),
		TrustedCIDRs:       append([]string(nil), desired.TrustedCIDRs...),
		AuthServers:        append([]string(nil), desired.AuthServers...),
		ResolverPool:       append([]string(nil), desired.ResolverPool...),
		TrustAnchors:       trustAnchorsFromDesired(desired.TrustAnchors),
		SecureDNSListeners: secureDNSListenersFromDesired(desired.SecureDNSListeners),
		ServicePorts:       clonePorts(desired.ServicePorts),
		StrictAirgap:       desired.StrictAirgap,
	}
}

func RenderAll(input RenderInput) (map[string]string, Manifest, error) {
	files := map[string]string{}
	if hasRole(input.Roles, string(NodeRoleAuthPrimary)) || hasRole(input.Roles, string(NodeRoleAuthSecondary)) {
		content, err := RenderPowerDNS(input)
		if err != nil {
			return nil, Manifest{}, err
		}
		files["powerdns/pdns.conf"] = content
	}
	if hasRole(input.Roles, string(NodeRoleUnbound)) {
		content, err := RenderUnbound(input)
		if err != nil {
			return nil, Manifest{}, err
		}
		files["unbound/unbound.conf"] = content
		if len(input.TrustAnchors) > 0 {
			anchorContent, err := RenderUnboundTrustAnchors(input)
			if err != nil {
				return nil, Manifest{}, err
			}
			files["unbound/hexdns-trust-anchors.conf"] = anchorContent
		}
	}
	if hasRole(input.Roles, string(NodeRoleDNSDist)) {
		content, err := RenderDNSDist(input)
		if err != nil {
			return nil, Manifest{}, err
		}
		files["dnsdist/dnsdist.conf"] = content
	}
	if len(files) == 0 {
		content, err := RenderUnbound(input)
		if err != nil {
			return nil, Manifest{}, err
		}
		files["unbound/unbound.conf"] = content
	}
	manifest := buildManifest(input, files)
	return files, manifest, nil
}

func WriteStaged(root string, input RenderInput) (Manifest, error) {
	if err := validateDirectoryAncestors(root); err != nil {
		return Manifest{}, fmt.Errorf("validate staged configuration root: %w", err)
	}
	if err := ValidateConfigVersion(input.ConfigVersion); err != nil {
		return Manifest{}, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return Manifest{}, err
	}
	if err := validateDirectoryAncestors(root); err != nil {
		return Manifest{}, fmt.Errorf("revalidate staged configuration root: %w", err)
	}
	files, manifest, err := RenderAll(input)
	if err != nil {
		return Manifest{}, err
	}
	stageDir := filepath.Join(root, "staged", input.ConfigVersion)
	if err := validateDirectoryAncestors(filepath.Dir(stageDir)); err != nil {
		return Manifest{}, fmt.Errorf("validate staged configuration directory: %w", err)
	}
	if info, err := os.Lstat(stageDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return Manifest{}, errors.New("staged configuration version must be a regular non-symlink directory")
		}
	} else if !os.IsNotExist(err) {
		return Manifest{}, err
	}
	if err := os.RemoveAll(stageDir); err != nil {
		return Manifest{}, err
	}
	for path, content := range files {
		relative, err := safeRelativePath(path)
		if err != nil {
			return Manifest{}, err
		}
		full := filepath.Join(stageDir, relative)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return Manifest{}, err
		}
		if err := validateDirectoryAncestors(filepath.Dir(full)); err != nil {
			return Manifest{}, fmt.Errorf("validate rendered file directory: %w", err)
		}
		if info, err := os.Lstat(full); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return Manifest{}, fmt.Errorf("rendered file %q must be a regular non-symlink file", relative)
			}
		} else if !os.IsNotExist(err) {
			return Manifest{}, err
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			return Manifest{}, err
		}
	}
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	manifestPath := filepath.Join(stageDir, "manifest.json")
	if info, err := os.Lstat(manifestPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return Manifest{}, errors.New("staged manifest must be a regular non-symlink file")
		}
	} else if !os.IsNotExist(err) {
		return Manifest{}, err
	}
	if err := os.WriteFile(manifestPath, manifestData, 0o600); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// ValidateConfigVersion rejects values that could escape the Agent's managed
// staged-configuration directory when used as a generation path.
func ValidateConfigVersion(version string) error {
	if strings.TrimSpace(version) == "" {
		return errors.New("config version is required")
	}
	if version != strings.TrimSpace(version) {
		return errors.New("config version must not contain leading or trailing whitespace")
	}
	if len(version) > 128 || version == "." || version == ".." || !utf8.ValidString(version) || strings.ContainsRune(version, utf8.RuneError) || strings.ContainsFunc(version, unicode.IsControl) || strings.ContainsAny(version, "/\\") {
		return errors.New("config version must be a bounded path-safe identifier")
	}
	if filepath.Base(version) != version {
		return errors.New("config version must be a single path component")
	}
	return nil
}

func safeRelativePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" || filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
		return "", fmt.Errorf("rendered path %q is not a relative path", path)
	}
	clean := filepath.Clean(path)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("rendered path %q escapes the staged directory", path)
	}
	return clean, nil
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

func RenderPowerDNS(input RenderInput) (string, error) {
	port := portFor(input.ServicePorts, "powerdns", 5300)
	lines := []string{
		"# HexDNS generated PowerDNS Authoritative config",
		"# node_id=" + input.NodeID,
		"# config_version=" + input.ConfigVersion,
		"launch=gpgsql",
		"local-address=0.0.0.0",
		fmt.Sprintf("local-port=%d", port),
		"api=yes",
		"webserver=yes",
		"webserver-address=127.0.0.1",
		"webserver-allow-from=127.0.0.1/32",
	}
	if hasRole(input.Roles, string(NodeRoleAuthPrimary)) {
		transferTargets := append([]string(nil), input.TransferACLs...)
		if len(transferTargets) == 0 {
			transferTargets = append(transferTargets, input.ResolverPool...)
		}
		sort.Strings(transferTargets)
		notifyTargets := append([]string(nil), input.NotifyTargets...)
		sort.Strings(notifyTargets)
		tsigNames := append([]string(nil), input.TSIGKeyNames...)
		sort.Strings(tsigNames)
		lines = append(lines,
			"# topology_role=hidden-primary",
			"primary=yes",
			"secondary=no",
			"# AXFR/IXFR targets are topology controlled; TSIG secret material is never rendered into logs",
		)
		for _, keyName := range tsigNames {
			lines = append(lines, "# TSIG-ALLOW-AXFR key="+keyName)
		}
		for _, target := range notifyTargets {
			lines = append(lines, "# ALSO-NOTIFY target="+hostOnly(target))
		}
		if len(transferTargets) > 0 {
			lines = append(lines, "allow-axfr-ips="+strings.Join(transferTargets, ","))
		}
	}
	if hasRole(input.Roles, string(NodeRoleAuthSecondary)) {
		primaries := append([]string(nil), input.AuthServers...)
		sort.Strings(primaries)
		tsigNames := append([]string(nil), input.TSIGKeyNames...)
		sort.Strings(tsigNames)
		lines = append(lines,
			"# topology_role=authoritative-secondary",
			"primary=no",
			"secondary=yes",
			"autosecondary=yes",
		)
		for _, keyName := range tsigNames {
			lines = append(lines, "# AXFR-MASTER-TSIG key="+keyName)
		}
		for _, primary := range primaries {
			lines = append(lines, "allow-notify-from="+hostOnly(primary))
		}
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func RenderUnbound(input RenderInput) (string, error) {
	port := portFor(input.ServicePorts, "unbound", 5301)
	zones := append([]string(nil), input.InternalZones...)
	sort.Strings(zones)
	authServers := append([]string(nil), input.AuthServers...)
	sort.Strings(authServers)
	cidrs := append([]string(nil), input.TrustedCIDRs...)
	sort.Strings(cidrs)
	lines := []string{
		"# HexDNS generated Unbound config",
		"# node_id=" + input.NodeID,
		"# config_version=" + input.ConfigVersion,
	}
	if len(input.TrustAnchors) > 0 {
		lines = append(lines, `include: "hexdns-trust-anchors.conf"`)
	}
	lines = append(lines,
		"server:",
		"  interface: 0.0.0.0",
		fmt.Sprintf("  port: %d", port),
		"  do-daemonize: no",
		"  access-control: 0.0.0.0/0 refuse",
		"  access-control: ::/0 refuse",
	)
	for _, cidr := range cidrs {
		lines = append(lines, "  access-control: "+cidr+" allow")
	}
	if input.StrictAirgap {
		lines = append(lines, `  local-zone: "." refuse`)
	}
	for _, zone := range zones {
		lines = append(lines, "stub-zone:")
		lines = append(lines, "  name: "+quote(ensureDot(zone)))
		for _, server := range authServers {
			lines = append(lines, "  stub-addr: "+unboundAddr(server))
		}
	}
	lines = append(lines,
		"remote-control:",
		"  control-enable: yes",
		"  control-interface: /run/hexdns-unbound/control.sock",
		"  control-use-cert: no",
	)
	return strings.Join(lines, "\n") + "\n", nil
}

func RenderUnboundTrustAnchors(input RenderInput) (string, error) {
	anchors := append([]TrustAnchor(nil), input.TrustAnchors...)
	sort.Slice(anchors, func(i, j int) bool {
		if anchors[i].ZoneName == anchors[j].ZoneName {
			return anchors[i].Name < anchors[j].Name
		}
		return anchors[i].ZoneName < anchors[j].ZoneName
	})
	lines := []string{
		"# HexDNS generated Unbound DNSSEC trust anchors",
		"# node_id=" + input.NodeID,
		"# config_version=" + input.ConfigVersion,
		"# public DNSKEY/DS material only; private DNSSEC keys are never rendered here",
		"server:",
	}
	for _, anchor := range anchors {
		if strings.EqualFold(anchor.Status, "retired") || strings.EqualFold(anchor.Status, "unsupported") {
			continue
		}
		name := ensureDot(firstNonEmptyRenderer(anchor.Name, anchor.ZoneName))
		switch strings.ToUpper(anchor.Type) {
		case "DNSKEY":
			if strings.TrimSpace(anchor.DNSKEY) != "" {
				lines = append(lines, "  trust-anchor: "+quote(name+" "+strings.TrimSpace(anchor.DNSKEY)))
			}
		default:
			if strings.TrimSpace(anchor.DS) != "" {
				lines = append(lines, "  trust-anchor: "+quote(name+" DS "+strings.TrimSpace(anchor.DS)))
			}
		}
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func RenderDNSDist(input RenderInput) (string, error) {
	port := portFor(input.ServicePorts, "dnsdist", 5302)
	resolvers := append([]string(nil), input.ResolverPool...)
	sort.Strings(resolvers)
	cidrs := append([]string(nil), input.TrustedCIDRs...)
	sort.Strings(cidrs)
	lines := []string{
		"-- HexDNS generated dnsdist config",
		"-- node_id=" + input.NodeID,
		"-- config_version=" + input.ConfigVersion,
		fmt.Sprintf("setLocal('0.0.0.0:%d')", port),
		"setACL({'127.0.0.0/8'})",
	}
	for _, cidr := range cidrs {
		lines = append(lines, fmt.Sprintf("addACL('%s')", cidr))
	}
	for _, listener := range dnsdistSecureListeners(input.SecureDNSListeners) {
		lines = append(lines, renderDNSDistSecureListener(listener)...)
	}
	for _, resolver := range resolvers {
		lines = append(lines, fmt.Sprintf("newServer({address='%s', checkInterval=2})", dnsdistAddr(resolver)))
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func dnsdistSecureListeners(input []SecureDNSListener) []SecureDNSListener {
	listeners := make([]SecureDNSListener, 0, len(input))
	for _, listener := range input {
		if listener.Service != "" && !strings.EqualFold(listener.Service, "dnsdist") {
			continue
		}
		listeners = append(listeners, listener)
	}
	sort.Slice(listeners, func(i, j int) bool {
		if strings.EqualFold(listeners[i].Protocol, listeners[j].Protocol) {
			return listeners[i].Name < listeners[j].Name
		}
		return listeners[i].Protocol < listeners[j].Protocol
	})
	return listeners
}

func renderDNSDistSecureListener(listener SecureDNSListener) []string {
	protocol := strings.ToLower(strings.TrimSpace(listener.Protocol))
	name := strings.TrimSpace(listener.Name)
	if name == "" {
		name = protocol + "-listener"
	}
	if !listener.Enabled {
		return []string{fmt.Sprintf("-- secure DNS listener %s (%s) disabled", name, protocol)}
	}
	if !listener.Supported || protocol == "doq" {
		return []string{fmt.Sprintf("-- secure DNS listener %s (%s) unsupported by this dnsdist foundation", name, protocol)}
	}
	address := strings.TrimSpace(listener.Address)
	if address == "" {
		address = "0.0.0.0"
	}
	port := listener.Port
	if port <= 0 {
		if protocol == "doh" {
			port = 443
		} else {
			port = 853
		}
	}
	certFile := strings.TrimSpace(listener.CertFile)
	keyFile := strings.TrimSpace(listener.KeyFile)
	if certFile == "" || keyFile == "" {
		return []string{fmt.Sprintf("-- secure DNS listener %s (%s) missing cert/key file paths", name, protocol)}
	}
	switch protocol {
	case "dot":
		return []string{fmt.Sprintf("addTLSLocal('%s:%d', %s, %s)", address, port, luaQuote(certFile), luaQuote(keyFile))}
	case "doh":
		path := strings.TrimSpace(listener.Path)
		if path == "" {
			path = "/dns-query"
		}
		return []string{fmt.Sprintf("addDOHLocal('%s:%d', %s, %s, %s)", address, port, luaQuote(certFile), luaQuote(keyFile), luaQuote(path))}
	default:
		return []string{fmt.Sprintf("-- secure DNS listener %s (%s) unknown protocol", name, protocol)}
	}
}

func buildManifest(input RenderInput, files map[string]string) Manifest {
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	manifest := Manifest{
		NodeID:        input.NodeID,
		ConfigVersion: input.ConfigVersion,
		Files:         []File{},
	}
	h := sha256.New()
	for _, path := range paths {
		content := files[path]
		sum := sha256.Sum256([]byte(content))
		checksum := hex.EncodeToString(sum[:])
		manifest.Files = append(manifest.Files, File{Path: path, Content: content, Checksum: checksum})
		_, _ = h.Write([]byte(path))
		_, _ = h.Write([]byte(checksum))
	}
	manifest.Checksum = hex.EncodeToString(h.Sum(nil))
	return manifest
}

func hasRole(roles []string, role string) bool {
	for _, candidate := range roles {
		if candidate == role {
			return true
		}
	}
	return false
}

func portFor(ports map[string]int, key string, fallback int) int {
	if ports != nil && ports[key] > 0 {
		return ports[key]
	}
	return fallback
}

func ensureDot(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasSuffix(value, ".") {
		return value
	}
	return value + "."
}

func quote(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `\"`) + `"`
}

func luaQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `\'`) + "'"
}

func hostOnly(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "@") {
		parts := strings.SplitN(value, "@", 2)
		value = parts[0]
	}
	if strings.Contains(value, ":") {
		parts := strings.Split(value, ":")
		if len(parts) > 1 {
			return strings.Join(parts[:len(parts)-1], ":")
		}
	}
	return value
}

func unboundAddr(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "@") {
		return value
	}
	if strings.Contains(value, ":") {
		parts := strings.Split(value, ":")
		if len(parts) > 1 {
			return strings.Join(parts[:len(parts)-1], ":") + "@" + parts[len(parts)-1]
		}
	}
	return value
}

func dnsdistAddr(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "@") {
		parts := strings.SplitN(value, "@", 2)
		return parts[0] + ":" + parts[1]
	}
	return value
}

func clonePorts(input map[string]int) map[string]int {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]int, len(input))
	for k, v := range input {
		out[k] = v
	}
	return out
}

func trustAnchorsFromDesired(input []enrollment.TrustAnchor) []TrustAnchor {
	if len(input) == 0 {
		return nil
	}
	out := make([]TrustAnchor, 0, len(input))
	for _, anchor := range input {
		out = append(out, TrustAnchor{
			ZoneName: anchor.ZoneName,
			Name:     anchor.Name,
			Type:     anchor.Type,
			DNSKEY:   anchor.DNSKEY,
			DS:       anchor.DS,
			Status:   anchor.Status,
		})
	}
	return out
}

func secureDNSListenersFromDesired(input []enrollment.SecureDNSListener) []SecureDNSListener {
	if len(input) == 0 {
		return nil
	}
	out := make([]SecureDNSListener, 0, len(input))
	for _, listener := range input {
		out = append(out, SecureDNSListener{
			Name:      listener.Name,
			Service:   listener.Service,
			Protocol:  listener.Protocol,
			Address:   listener.Address,
			Port:      listener.Port,
			CertFile:  listener.CertFile,
			KeyFile:   listener.KeyFile,
			CAFile:    listener.CAFile,
			Path:      listener.Path,
			Enabled:   listener.Enabled,
			Supported: listener.Supported,
			Status:    listener.Status,
			Warnings:  append([]string(nil), listener.Warnings...),
		})
	}
	return out
}

func firstNonEmptyRenderer(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
