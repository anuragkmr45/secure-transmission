package dns

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
)

var ErrNotImplemented = errors.New("dns provider operation is not implemented")

// ErrCatalogZoneMutation is returned when a zone is managed by PowerDNS
// catalog synchronization. Catalog membership and producer/consumer state
// are owned by the catalog workflow, so the V1 record/zone mutation lane must
// fail closed before issuing a remote write.
var ErrCatalogZoneMutation = errors.New("catalog-managed zone mutation is disabled")

// ErrMultiRRSetAtomicityUnproven is returned before a PowerDNS multi-RRset
// serving write when the supported profile has no all-or-none failure
// injection proof. Forward recovery can compensate after drift, but cannot
// turn a partial serving write into an atomic publication guarantee.
var ErrMultiRRSetAtomicityUnproven = errors.New("multi-RRset serving atomicity is unproven")

// ErrProviderZoneNotPublished is returned before an RRset provider mutation
// when the parent zone is not visible in the configured DNS provider.
var ErrProviderZoneNotPublished = errors.New("zone is not published in DNS provider")

type CatalogZoneMutationError struct {
	ZoneName     string
	Catalog      string
	ProviderType string
}

type MultiRRSetAtomicityError struct {
	ZoneName   string
	RRSetCount int
}

type ProviderZoneNotPublishedError struct {
	ZoneName string
}

func (e ProviderZoneNotPublishedError) Error() string {
	zone := CanonicalZoneName(e.ZoneName)
	if zone == "" {
		zone = "requested zone"
	}
	return fmt.Sprintf("zone %s is not published in DNS provider; publish the zone before publishing records", zone)
}

func (e ProviderZoneNotPublishedError) Is(target error) bool {
	return target == ErrProviderZoneNotPublished
}

func (e MultiRRSetAtomicityError) Error() string {
	zone := CanonicalZoneName(e.ZoneName)
	if zone == "" {
		zone = "requested zone"
	}
	return fmt.Sprintf("multi-RRset serving atomicity is unproven for %s (%d RRsets)", zone, e.RRSetCount)
}

func (e MultiRRSetAtomicityError) Is(target error) bool {
	return target == ErrMultiRRSetAtomicityUnproven
}

func (e CatalogZoneMutationError) Error() string {
	zone := CanonicalZoneName(e.ZoneName)
	if zone == "" {
		zone = "requested zone"
	}
	return fmt.Sprintf("catalog-managed zone mutation is disabled for %s", zone)
}

func (e CatalogZoneMutationError) Is(target error) bool {
	return target == ErrCatalogZoneMutation
}

func IsCatalogManagedZone(zone Zone) bool {
	return strings.TrimSpace(zone.Catalog) != "" ||
		strings.EqualFold(strings.TrimSpace(zone.ProviderType), "producer") ||
		strings.EqualFold(strings.TrimSpace(zone.ProviderType), "consumer")
}

// MutationOutcomeUnknownError means a remote mutation may have been accepted,
// but the provider result could not be observed reliably. Callers must
// reconcile provider state and must not blindly retry the mutation.
type MutationOutcomeUnknownError struct {
	Cause error
}

func (e MutationOutcomeUnknownError) Error() string {
	if e.Cause == nil {
		return "DNS provider mutation outcome is unknown"
	}
	return e.Cause.Error()
}

func (e MutationOutcomeUnknownError) Unwrap() error {
	return e.Cause
}

func IsMutationOutcomeUnknown(err error) bool {
	var target MutationOutcomeUnknownError
	return errors.As(err, &target)
}

type Provider interface {
	Name() string
	CreateZone(ctx context.Context, zone Zone, opts ApplyOptions) (ApplyResult, error)
	UpdateZone(ctx context.Context, zone Zone, opts ApplyOptions) (ApplyResult, error)
	DeleteZone(ctx context.Context, zoneName string, opts ApplyOptions) (ApplyResult, error)
	ListZones(ctx context.Context) ([]Zone, error)
	// ReadZone returns structured provider serving state. TXT Values are
	// logical unquoted strings rather than provider presentation syntax.
	ReadZone(ctx context.Context, zoneName string) (Zone, error)
	UpsertRecordSet(ctx context.Context, zoneName string, recordSet RecordSet, opts ApplyOptions) (ApplyResult, error)
	DeleteRecordSet(ctx context.Context, zoneName string, name string, recordType models.RecordType, opts ApplyOptions) (ApplyResult, error)
	ExportZone(ctx context.Context, zoneName string) (ZoneExport, error)
	DNSSECStatus(ctx context.Context, zoneName string) (DNSSECProviderStatus, error)
	EnableDNSSEC(ctx context.Context, zoneName string, opts ApplyOptions) (DNSSECProviderActionResult, error)
	DisableDNSSEC(ctx context.Context, zoneName string, opts ApplyOptions) (DNSSECProviderActionResult, error)
	ExportTrustAnchor(ctx context.Context, zoneName string) (DNSSECTrustAnchor, error)
	HealthCheck(ctx context.Context) HealthResult
}

type ApplyOptions struct {
	DryRun               bool
	CorrelationID        string
	IdempotencyKey       string
	Reason               string
	ProviderMutationLane string
}

type Zone struct {
	Name         string          `json:"name"`
	Kind         models.ZoneType `json:"kind"`
	DefaultTTL   int             `json:"defaultTtl"`
	Serial       int64           `json:"serial"`
	Catalog      string          `json:"catalog,omitempty"`
	ProviderType string          `json:"providerType,omitempty"`
	Records      []RecordSet     `json:"records,omitempty"`
}

type RecordSet struct {
	Name   string            `json:"name"`
	Type   models.RecordType `json:"type"`
	TTL    int               `json:"ttl"`
	Values []string          `json:"values"`
}

type Diff struct {
	Provider  string       `json:"provider"`
	Operation Operation    `json:"operation"`
	ZoneName  string       `json:"zoneName"`
	Changes   []DiffChange `json:"changes"`
}

type DiffChange struct {
	Action string `json:"action"`
	Path   string `json:"path"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

type ApplyResult struct {
	Provider      string                           `json:"provider"`
	Operation     Operation                        `json:"operation"`
	ZoneName      string                           `json:"zoneName"`
	DryRun        bool                             `json:"dryRun"`
	Applied       bool                             `json:"applied"`
	Status        string                           `json:"status"`
	Message       string                           `json:"message"`
	Diff          Diff                             `json:"diff"`
	ExternalID    string                           `json:"externalId,omitempty"`
	At            string                           `json:"at"`
	Readback      *models.ProviderReadbackEvidence `json:"readback,omitempty"`
	ResolverCache *models.ResolverCacheConvergence `json:"resolverCache,omitempty"`
}

type ZoneExport struct {
	Provider string `json:"provider"`
	ZoneName string `json:"zoneName"`
	Format   string `json:"format"`
	Content  string `json:"content"`
	At       string `json:"at"`
}

type DNSSECProviderStatus struct {
	Provider              string              `json:"provider"`
	ZoneName              string              `json:"zoneName"`
	Supported             bool                `json:"supported"`
	Enabled               bool                `json:"enabled"`
	Signed                bool                `json:"signed"`
	Status                string              `json:"status"`
	Message               string              `json:"message,omitempty"`
	Keys                  []DNSSECProviderKey `json:"keys,omitempty"`
	TrustAnchor           *DNSSECTrustAnchor  `json:"trustAnchor,omitempty"`
	PrivateKeysAccessible bool                `json:"privateKeysAccessible"`
	At                    string              `json:"at"`
}

type DNSSECProviderKey struct {
	KeyType   string `json:"keyType"`
	Algorithm string `json:"algorithm"`
	KeyTag    int    `json:"keyTag,omitempty"`
	DNSKEY    string `json:"dnskey,omitempty"`
	DS        string `json:"ds,omitempty"`
	Status    string `json:"status"`
	Active    bool   `json:"active"`
}

type DNSSECTrustAnchor struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	DNSKEY string `json:"dnskey,omitempty"`
	DS     string `json:"ds,omitempty"`
	Status string `json:"status"`
}

type DNSSECProviderActionResult struct {
	Provider    string             `json:"provider"`
	ZoneName    string             `json:"zoneName"`
	Operation   string             `json:"operation"`
	DryRun      bool               `json:"dryRun"`
	Applied     bool               `json:"applied"`
	Supported   bool               `json:"supported"`
	Status      string             `json:"status"`
	Message     string             `json:"message,omitempty"`
	TrustAnchor *DNSSECTrustAnchor `json:"trustAnchor,omitempty"`
	At          string             `json:"at"`
}

type HealthResult struct {
	Provider string `json:"provider"`
	Status   string `json:"status"`
	Message  string `json:"message"`
	At       string `json:"at"`
}

type Operation string

const (
	OperationCreateZone      Operation = "create_zone"
	OperationUpdateZone      Operation = "update_zone"
	OperationDeleteZone      Operation = "delete_zone"
	OperationUpsertRecordSet Operation = "upsert_record_set"
	OperationDeleteRecordSet Operation = "delete_record_set"
	OperationExportZone      Operation = "export_zone"
	OperationEnableDNSSEC    Operation = "enable_dnssec"
	OperationDisableDNSSEC   Operation = "disable_dnssec"
)

func CanonicalZoneName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return ""
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

func RelativeRecordName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "." {
		return "@"
	}
	return strings.TrimSuffix(name, ".")
}

func NewDiff(provider string, operation Operation, zoneName string, changes ...DiffChange) Diff {
	return Diff{
		Provider:  provider,
		Operation: operation,
		ZoneName:  CanonicalZoneName(zoneName),
		Changes:   changes,
	}
}

func Result(provider string, operation Operation, zoneName string, opts ApplyOptions, status string, message string, diff Diff) ApplyResult {
	return ApplyResult{
		Provider:  provider,
		Operation: operation,
		ZoneName:  CanonicalZoneName(zoneName),
		DryRun:    opts.DryRun,
		Applied:   !opts.DryRun && status == "applied",
		Status:    status,
		Message:   message,
		Diff:      diff,
		At:        time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func CloneZone(zone Zone) Zone {
	out := zone
	out.Name = CanonicalZoneName(out.Name)
	out.Records = make([]RecordSet, len(zone.Records))
	for i, recordSet := range zone.Records {
		out.Records[i] = CloneRecordSet(recordSet)
	}
	return out
}

func CloneRecordSet(recordSet RecordSet) RecordSet {
	out := recordSet
	out.Name = RelativeRecordName(out.Name)
	out.Values = append([]string(nil), recordSet.Values...)
	sort.Strings(out.Values)
	return out
}

func RecordSetKey(name string, recordType models.RecordType) string {
	return RelativeRecordName(name) + "|" + string(recordType)
}

func UpsertDiff(provider string, zoneName string, existing *RecordSet, desired RecordSet) Diff {
	desired = CloneRecordSet(desired)
	if existing == nil {
		return NewDiff(provider, OperationUpsertRecordSet, zoneName, DiffChange{
			Action: "add",
			Path:   fmt.Sprintf("records[%s %s]", desired.Name, desired.Type),
			After:  desired,
		})
	}
	before := CloneRecordSet(*existing)
	return NewDiff(provider, OperationUpsertRecordSet, zoneName, DiffChange{
		Action: "replace",
		Path:   fmt.Sprintf("records[%s %s]", desired.Name, desired.Type),
		Before: before,
		After:  desired,
	})
}
