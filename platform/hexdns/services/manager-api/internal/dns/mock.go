package dns

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"hexdns.local/manager-api/internal/models"
)

type MockProvider struct {
	mu    sync.RWMutex
	zones map[string]Zone
}

func NewMockProvider(seed []Zone) *MockProvider {
	p := &MockProvider{zones: map[string]Zone{}}
	for _, zone := range seed {
		z := CloneZone(zone)
		ensureMockZoneSerial(&z)
		p.zones[z.Name] = z
	}
	return p
}

func (p *MockProvider) Name() string {
	return "mock"
}

func (p *MockProvider) CreateZone(ctx context.Context, zone Zone, opts ApplyOptions) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	zone = CloneZone(zone)
	diff := NewDiff(p.Name(), OperationCreateZone, zone.Name, DiffChange{
		Action: "add",
		Path:   "zone",
		After:  zone,
	})
	if opts.DryRun {
		return Result(p.Name(), OperationCreateZone, zone.Name, opts, "planned", "zone create planned", diff), nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.zones[zone.Name]; exists {
		diff = NewDiff(p.Name(), OperationCreateZone, zone.Name)
		return Result(p.Name(), OperationCreateZone, zone.Name, opts, "failed", "zone already exists", diff), fmt.Errorf("zone %s already exists", zone.Name)
	}
	ensureMockZoneSerial(&zone)
	p.zones[zone.Name] = zone
	return Result(p.Name(), OperationCreateZone, zone.Name, opts, "applied", "zone created in mock provider", diff), nil
}

func (p *MockProvider) UpdateZone(ctx context.Context, zone Zone, opts ApplyOptions) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	zone = CloneZone(zone)

	p.mu.RLock()
	before, exists := p.zones[zone.Name]
	p.mu.RUnlock()

	var changes []DiffChange
	if exists {
		changes = append(changes, DiffChange{Action: "replace", Path: "zone", Before: before, After: zone})
	} else {
		changes = append(changes, DiffChange{Action: "add", Path: "zone", After: zone})
	}
	diff := NewDiff(p.Name(), OperationUpdateZone, zone.Name, changes...)
	if opts.DryRun {
		return Result(p.Name(), OperationUpdateZone, zone.Name, opts, "planned", "zone update planned", diff), nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	ensureMockZoneSerial(&zone)
	p.zones[zone.Name] = zone
	return Result(p.Name(), OperationUpdateZone, zone.Name, opts, "applied", "zone updated in mock provider", diff), nil
}

func (p *MockProvider) DeleteZone(ctx context.Context, zoneName string, opts ApplyOptions) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	zoneName = CanonicalZoneName(zoneName)

	p.mu.RLock()
	before, exists := p.zones[zoneName]
	p.mu.RUnlock()

	diff := NewDiff(p.Name(), OperationDeleteZone, zoneName, DiffChange{
		Action: "delete",
		Path:   "zone",
		Before: before,
	})
	if opts.DryRun {
		return Result(p.Name(), OperationDeleteZone, zoneName, opts, "planned", "zone delete planned", diff), nil
	}
	if !exists {
		return Result(p.Name(), OperationDeleteZone, zoneName, opts, "failed", "zone does not exist", diff), fmt.Errorf("zone %s does not exist", zoneName)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.zones, zoneName)
	return Result(p.Name(), OperationDeleteZone, zoneName, opts, "applied", "zone deleted in mock provider", diff), nil
}

func (p *MockProvider) ListZones(ctx context.Context) ([]Zone, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	zones := make([]Zone, 0, len(p.zones))
	for _, zone := range p.zones {
		zones = append(zones, CloneZone(zone))
	}
	sort.Slice(zones, func(i, j int) bool {
		return zones[i].Name < zones[j].Name
	})
	return zones, nil
}

func (p *MockProvider) ReadZone(ctx context.Context, zoneName string) (Zone, error) {
	if err := ctx.Err(); err != nil {
		return Zone{}, err
	}
	zoneName = CanonicalZoneName(zoneName)

	p.mu.RLock()
	zone, exists := p.zones[zoneName]
	p.mu.RUnlock()
	if !exists {
		return Zone{}, ProviderZoneNotPublishedError{ZoneName: zoneName}
	}
	zone = CloneZone(zone)
	for index := range zone.Records {
		canonical, err := CanonicalizeReadbackRecordSet(zone.Records[index])
		if err != nil {
			return Zone{}, err
		}
		zone.Records[index] = canonical
	}
	sort.Slice(zone.Records, func(i, j int) bool {
		return RecordSetKey(zone.Records[i].Name, zone.Records[i].Type) < RecordSetKey(zone.Records[j].Name, zone.Records[j].Type)
	})
	return zone, nil
}

func (p *MockProvider) UpsertRecordSet(ctx context.Context, zoneName string, recordSet RecordSet, opts ApplyOptions) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	zoneName = CanonicalZoneName(zoneName)
	recordSet = CloneRecordSet(recordSet)

	p.mu.RLock()
	zone, exists := p.zones[zoneName]
	var existing *RecordSet
	if exists {
		for _, candidate := range zone.Records {
			if RecordSetKey(candidate.Name, candidate.Type) == RecordSetKey(recordSet.Name, recordSet.Type) {
				copy := CloneRecordSet(candidate)
				existing = &copy
				break
			}
		}
	}
	p.mu.RUnlock()

	diff := UpsertDiff(p.Name(), zoneName, existing, recordSet)
	if opts.DryRun {
		return Result(p.Name(), OperationUpsertRecordSet, zoneName, opts, "planned", "record set upsert planned", diff), nil
	}
	if !exists {
		return Result(p.Name(), OperationUpsertRecordSet, zoneName, opts, "failed", "zone does not exist", diff), fmt.Errorf("zone %s does not exist", zoneName)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	zone = p.zones[zoneName]
	ensureMockZoneSerial(&zone)
	replaced := false
	for i, candidate := range zone.Records {
		if RecordSetKey(candidate.Name, candidate.Type) == RecordSetKey(recordSet.Name, recordSet.Type) {
			zone.Records[i] = recordSet
			replaced = true
			break
		}
	}
	if !replaced {
		zone.Records = append(zone.Records, recordSet)
	}
	p.zones[zoneName] = zone
	return Result(p.Name(), OperationUpsertRecordSet, zoneName, opts, "applied", "record set upserted in mock provider", diff), nil
}

func (p *MockProvider) DeleteRecordSet(ctx context.Context, zoneName string, name string, recordType models.RecordType, opts ApplyOptions) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	zoneName = CanonicalZoneName(zoneName)
	key := RecordSetKey(name, recordType)

	p.mu.RLock()
	zone, exists := p.zones[zoneName]
	var before *RecordSet
	if exists {
		for _, candidate := range zone.Records {
			if RecordSetKey(candidate.Name, candidate.Type) == key {
				copy := CloneRecordSet(candidate)
				before = &copy
				break
			}
		}
	}
	p.mu.RUnlock()

	diff := NewDiff(p.Name(), OperationDeleteRecordSet, zoneName, DiffChange{
		Action: "delete",
		Path:   fmt.Sprintf("records[%s %s]", RelativeRecordName(name), recordType),
		Before: before,
	})
	if opts.DryRun {
		return Result(p.Name(), OperationDeleteRecordSet, zoneName, opts, "planned", "record set delete planned", diff), nil
	}
	if !exists || before == nil {
		return Result(p.Name(), OperationDeleteRecordSet, zoneName, opts, "failed", "record set does not exist", diff), fmt.Errorf("record set %s does not exist", key)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	zone = p.zones[zoneName]
	ensureMockZoneSerial(&zone)
	filtered := zone.Records[:0]
	for _, candidate := range zone.Records {
		if RecordSetKey(candidate.Name, candidate.Type) != key {
			filtered = append(filtered, candidate)
		}
	}
	zone.Records = filtered
	p.zones[zoneName] = zone
	return Result(p.Name(), OperationDeleteRecordSet, zoneName, opts, "applied", "record set deleted in mock provider", diff), nil
}

func ensureMockZoneSerial(zone *Zone) {
	if zone != nil && zone.Serial <= 0 {
		zone.Serial = 1
	}
}

func (p *MockProvider) ExportZone(ctx context.Context, zoneName string) (ZoneExport, error) {
	if err := ctx.Err(); err != nil {
		return ZoneExport{}, err
	}
	zoneName = CanonicalZoneName(zoneName)

	p.mu.RLock()
	zone, exists := p.zones[zoneName]
	p.mu.RUnlock()
	if !exists {
		return ZoneExport{}, fmt.Errorf("zone %s does not exist", zoneName)
	}

	var builder strings.Builder
	builder.WriteString("$ORIGIN " + zone.Name + "\n")
	if zone.DefaultTTL > 0 {
		builder.WriteString(fmt.Sprintf("$TTL %d\n", zone.DefaultTTL))
	}
	for _, recordSet := range zone.Records {
		for _, value := range recordSet.Values {
			builder.WriteString(fmt.Sprintf("%s %d IN %s %s\n", recordSet.Name, recordSet.TTL, recordSet.Type, value))
		}
	}

	return ZoneExport{
		Provider: p.Name(),
		ZoneName: zone.Name,
		Format:   "bind-zone",
		Content:  builder.String(),
		At:       now(),
	}, nil
}

func (p *MockProvider) DNSSECStatus(ctx context.Context, zoneName string) (DNSSECProviderStatus, error) {
	if err := ctx.Err(); err != nil {
		return DNSSECProviderStatus{}, err
	}
	zoneName = CanonicalZoneName(zoneName)
	return DNSSECProviderStatus{
		Provider:              p.Name(),
		ZoneName:              zoneName,
		Supported:             false,
		Enabled:               false,
		Signed:                false,
		Status:                "unsupported",
		Message:               "mock provider does not implement DNSSEC signing",
		PrivateKeysAccessible: false,
		At:                    now(),
	}, nil
}

func (p *MockProvider) EnableDNSSEC(ctx context.Context, zoneName string, opts ApplyOptions) (DNSSECProviderActionResult, error) {
	if err := ctx.Err(); err != nil {
		return DNSSECProviderActionResult{}, err
	}
	zoneName = CanonicalZoneName(zoneName)
	return DNSSECProviderActionResult{
		Provider:  p.Name(),
		ZoneName:  zoneName,
		Operation: string(OperationEnableDNSSEC),
		DryRun:    opts.DryRun,
		Applied:   false,
		Supported: false,
		Status:    "unsupported",
		Message:   "mock provider does not implement DNSSEC signing",
		At:        now(),
	}, ErrNotImplemented
}

func (p *MockProvider) DisableDNSSEC(ctx context.Context, zoneName string, opts ApplyOptions) (DNSSECProviderActionResult, error) {
	if err := ctx.Err(); err != nil {
		return DNSSECProviderActionResult{}, err
	}
	zoneName = CanonicalZoneName(zoneName)
	return DNSSECProviderActionResult{
		Provider:  p.Name(),
		ZoneName:  zoneName,
		Operation: string(OperationDisableDNSSEC),
		DryRun:    opts.DryRun,
		Applied:   false,
		Supported: false,
		Status:    "unsupported",
		Message:   "mock provider does not implement DNSSEC signing",
		At:        now(),
	}, ErrNotImplemented
}

func (p *MockProvider) ExportTrustAnchor(ctx context.Context, zoneName string) (DNSSECTrustAnchor, error) {
	if err := ctx.Err(); err != nil {
		return DNSSECTrustAnchor{}, err
	}
	return DNSSECTrustAnchor{}, ErrNotImplemented
}

func (p *MockProvider) HealthCheck(ctx context.Context) HealthResult {
	if err := ctx.Err(); err != nil {
		return HealthResult{Provider: p.Name(), Status: "down", Message: err.Error(), At: now()}
	}
	return HealthResult{Provider: p.Name(), Status: "healthy", Message: "mock provider ready", At: now()}
}

func now() string {
	return timeNowUTC().Format(time.RFC3339Nano)
}
