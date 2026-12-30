package models

type SecureDNSPolicy struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Enabled           bool     `json:"enabled"`
	Mode              string   `json:"mode"`
	Site              string   `json:"site,omitempty"`
	Protocols         []string `json:"protocols"`
	CAMode            string   `json:"caMode"`
	MinTLSVersion     string   `json:"minTlsVersion"`
	RequireClientAuth bool     `json:"requireClientAuth"`
	Status            string   `json:"status"`
	Warnings          []string `json:"warnings,omitempty"`
	CreatedAt         string   `json:"createdAt"`
	UpdatedAt         string   `json:"updatedAt"`
}

type SecureDNSListener struct {
	ID        string   `json:"id"`
	PolicyID  string   `json:"policyId,omitempty"`
	Name      string   `json:"name"`
	NodeID    string   `json:"nodeId,omitempty"`
	Site      string   `json:"site,omitempty"`
	Service   string   `json:"service"`
	Protocol  string   `json:"protocol"`
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	CertID    string   `json:"certId,omitempty"`
	CertFile  string   `json:"certFile,omitempty"`
	KeyFile   string   `json:"keyFile,omitempty"`
	CAFile    string   `json:"caFile,omitempty"`
	Path      string   `json:"path,omitempty"`
	Enabled   bool     `json:"enabled"`
	Supported bool     `json:"supported"`
	Status    string   `json:"status"`
	Warnings  []string `json:"warnings,omitempty"`
	CreatedAt string   `json:"createdAt"`
	UpdatedAt string   `json:"updatedAt"`
}

type SecureDNSCertificate struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	CommonName  string   `json:"commonName"`
	SANs        []string `json:"sans,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	CAMode      string   `json:"caMode"`
	CertFile    string   `json:"certFile,omitempty"`
	KeyFile     string   `json:"keyFile,omitempty"`
	CAFile      string   `json:"caFile,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	NotAfter    string   `json:"notAfter,omitempty"`
	Status      string   `json:"status"`
	CreatedAt   string   `json:"createdAt"`
	UpdatedAt   string   `json:"updatedAt"`
}

type SecureDNSProbeResult struct {
	ID         string `json:"id"`
	ListenerID string `json:"listenerId"`
	Protocol   string `json:"protocol"`
	Status     string `json:"status"`
	Supported  bool   `json:"supported"`
	Message    string `json:"message,omitempty"`
	LatencyMs  int    `json:"latencyMs,omitempty"`
	CheckedAt  string `json:"checkedAt"`
}

type SecureDNSStatus struct {
	Enabled              bool                          `json:"enabled"`
	Policies             []SecureDNSPolicy             `json:"policies"`
	Listeners            []SecureDNSListener           `json:"listeners"`
	Certificates         []SecureDNSCertificate        `json:"certificates,omitempty"`
	CertificateLifecycle SecureDNSCertificateLifecycle `json:"certificateLifecycle"`
	RecentProbeResults   []SecureDNSProbeResult        `json:"recentProbeResults,omitempty"`
	SupportedProtocols   []string                      `json:"supportedProtocols"`
	UnsupportedProtocols []string                      `json:"unsupportedProtocols"`
	Warnings             []string                      `json:"warnings,omitempty"`
}

// SecureDNSCertificateLifecycle describes the ownership boundary for listener
// certificates. HexDNS stores metadata and file references, but does not own
// issuance, installation, renewal, or revocation of workload certificates.
type SecureDNSCertificateLifecycle struct {
	Owner              string `json:"owner"`
	HexDNSRole         string `json:"hexDnsRole"`
	SupportsIssue      bool   `json:"supportsIssue"`
	SupportsRenewal    bool   `json:"supportsRenewal"`
	SupportsRevocation bool   `json:"supportsRevocation"`
	ACMEDNS01TXTOnly   bool   `json:"acmeDns01TxtOnly"`
}
