package models

type DNSSECPolicy struct {
	ID             string   `json:"id"`
	ZoneID         string   `json:"zoneId"`
	ZoneName       string   `json:"zoneName"`
	Enabled        bool     `json:"enabled"`
	Mode           string   `json:"mode"`
	Algorithm      string   `json:"algorithm"`
	KSKAlgorithm   string   `json:"kskAlgorithm,omitempty"`
	ZSKAlgorithm   string   `json:"zskAlgorithm,omitempty"`
	NSECMode       string   `json:"nsecMode"`
	Status         string   `json:"status"`
	ProviderStatus string   `json:"providerStatus,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
	CreatedAt      string   `json:"createdAt"`
	UpdatedAt      string   `json:"updatedAt"`
}

type DNSSECKey struct {
	ID          string `json:"id"`
	ZoneID      string `json:"zoneId"`
	KeyType     string `json:"keyType"`
	Algorithm   string `json:"algorithm"`
	KeyTag      int    `json:"keyTag,omitempty"`
	DNSKEY      string `json:"dnskey,omitempty"`
	DS          string `json:"ds,omitempty"`
	Status      string `json:"status"`
	Active      bool   `json:"active"`
	CreatedAt   string `json:"createdAt"`
	ActivatedAt string `json:"activatedAt,omitempty"`
	RetiredAt   string `json:"retiredAt,omitempty"`
}

type DNSSECZoneStatus struct {
	ZoneID               string   `json:"zoneId"`
	ZoneName             string   `json:"zoneName"`
	Enabled              bool     `json:"enabled"`
	Signed               bool     `json:"signed"`
	ProviderSupported    bool     `json:"providerSupported"`
	ProviderStatus       string   `json:"providerStatus"`
	TrustAnchorPublished bool     `json:"trustAnchorPublished"`
	KeyCount             int      `json:"keyCount"`
	ValidationStatus     string   `json:"validationStatus"`
	LastValidatedAt      string   `json:"lastValidatedAt,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
	UpdatedAt            string   `json:"updatedAt"`
}

type TrustAnchor struct {
	ID        string `json:"id,omitempty"`
	ZoneID    string `json:"zoneId"`
	ZoneName  string `json:"zoneName"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	DNSKEY    string `json:"dnskey,omitempty"`
	DS        string `json:"ds,omitempty"`
	Status    string `json:"status"`
	CreatedAt string `json:"createdAt,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

type DNSSECRolloverPlan struct {
	ID        string   `json:"id,omitempty"`
	ZoneID    string   `json:"zoneId"`
	ZoneName  string   `json:"zoneName"`
	Status    string   `json:"status"`
	Risk      Risk     `json:"risk"`
	Steps     []string `json:"steps"`
	CreatedAt string   `json:"createdAt,omitempty"`
	UpdatedAt string   `json:"updatedAt,omitempty"`
}

type DNSSECValidationResult struct {
	Status      string       `json:"status"`
	Provider    string       `json:"provider"`
	Supported   bool         `json:"supported"`
	Enabled     bool         `json:"enabled"`
	Signed      bool         `json:"signed"`
	Warnings    []string     `json:"warnings,omitempty"`
	Errors      []string     `json:"errors,omitempty"`
	ValidatedAt string       `json:"validatedAt"`
	TrustAnchor *TrustAnchor `json:"trustAnchor,omitempty"`
}

type DNSSECPlan struct {
	ZoneID        string                 `json:"zoneId"`
	ZoneName      string                 `json:"zoneName"`
	Action        string                 `json:"action"`
	ConfigEnabled bool                   `json:"configEnabled"`
	Risk          Risk                   `json:"risk"`
	Policy        DNSSECPolicy           `json:"policy"`
	RolloverPlan  DNSSECRolloverPlan     `json:"rolloverPlan"`
	Validation    DNSSECValidationResult `json:"validation"`
	Steps         []string               `json:"steps"`
	Warnings      []string               `json:"warnings,omitempty"`
}
