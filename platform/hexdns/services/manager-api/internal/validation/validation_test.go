package validation

import (
	"testing"

	"hexdns.local/manager-api/internal/models"
)

func TestNormalizeZoneNameLowercasesAndAddsTrailingDot(t *testing.T) {
	result, err := NormalizeZoneName(" Corp.Internal ")
	if err != nil {
		t.Fatalf("NormalizeZoneName returned error: %v", err)
	}

	if result.Name != "corp.internal." {
		t.Fatalf("unexpected normalized name: %q", result.Name)
	}
}

func TestNormalizeZoneNameWarnsForLocal(t *testing.T) {
	result, err := NormalizeZoneName("example.local")
	if err != nil {
		t.Fatalf("NormalizeZoneName returned error: %v", err)
	}

	if len(result.Warnings) != 1 || result.Warnings[0].Code != "ZONE_LOCAL_TLD" {
		t.Fatalf("expected .local warning, got %#v", result.Warnings)
	}
}

func TestInternalZoneAllowed(t *testing.T) {
	if !IsInternalZoneAllowed("corp.internal") {
		t.Fatal(".internal zone should be allowed")
	}
}

func TestNormalizeZoneNameRejectsInvalidLabel(t *testing.T) {
	if _, err := NormalizeZoneName("-bad.corp.internal"); err == nil {
		t.Fatal("expected invalid label error")
	}
}

func TestNormalizeRecordName(t *testing.T) {
	tests := []struct {
		name string
		zone string
		want string
	}{
		{name: "@", zone: "corp.internal", want: "@"},
		{name: "repo", zone: "corp.internal", want: "repo"},
		{name: "Repo.Corp.Internal.", zone: "corp.internal", want: "repo"},
		{name: "_ldap._tcp", zone: "corp.internal", want: "_ldap._tcp"},
	}

	for _, tt := range tests {
		got, err := NormalizeRecordName(tt.name, tt.zone)
		if err != nil {
			t.Fatalf("NormalizeRecordName(%q) returned error: %v", tt.name, err)
		}
		if got != tt.want {
			t.Fatalf("NormalizeRecordName(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestNormalizeRecordNameRejectsOutOfZoneAbsoluteName(t *testing.T) {
	if _, err := NormalizeRecordName("repo.other.internal.", "corp.internal"); err == nil {
		t.Fatal("expected out-of-zone absolute record name to fail")
	}
}

func TestValidateIPv4(t *testing.T) {
	if err := ValidateIPv4("10.20.4.11"); err != nil {
		t.Fatalf("expected valid IPv4: %v", err)
	}
	if err := ValidateIPv4("fd00:c0:4::11"); err == nil {
		t.Fatal("expected IPv6 value to fail IPv4 validation")
	}
}

func TestValidateIPv6(t *testing.T) {
	if err := ValidateIPv6("fd00:c0:4::11"); err != nil {
		t.Fatalf("expected valid IPv6: %v", err)
	}
	if err := ValidateIPv6("10.20.4.11"); err == nil {
		t.Fatal("expected IPv4 value to fail IPv6 validation")
	}
}

func TestTTLRangeValidation(t *testing.T) {
	if err := ValidateTTLRange(300, 30, 3600); err != nil {
		t.Fatalf("expected TTL to pass: %v", err)
	}
	if err := ValidateTTLRange(29, 30, 3600); err == nil {
		t.Fatal("expected low TTL to fail")
	}
	if err := ValidateTTLRange(3601, 30, 3600); err == nil {
		t.Fatal("expected high TTL to fail")
	}
}

func TestCNAMEExclusivity(t *testing.T) {
	if !CNAMEExclusivityConflict(models.RecordTypeCNAME, []models.RecordType{models.RecordTypeA}) {
		t.Fatal("CNAME should conflict with existing A")
	}
	if !CNAMEExclusivityConflict(models.RecordTypeA, []models.RecordType{models.RecordTypeCNAME}) {
		t.Fatal("A should conflict with existing CNAME")
	}
	if CNAMEExclusivityConflict(models.RecordTypeA, []models.RecordType{models.RecordTypeAAAA}) {
		t.Fatal("A should not conflict with existing AAAA")
	}
}

func TestValidateRecordValueBasics(t *testing.T) {
	tests := []struct {
		recordType models.RecordType
		value      string
	}{
		{models.RecordTypeA, "10.20.4.11"},
		{models.RecordTypeAAAA, "fd00:c0:4::11"},
		{models.RecordTypeCNAME, "repo.corp.internal"},
		{models.RecordTypeTXT, "managed-by=terraform"},
		{models.RecordTypeMX, "10 mail.corp.internal"},
		{models.RecordTypeSRV, "0 100 443 git.corp.internal"},
		{models.RecordTypePTR, "repo.corp.internal"},
		{models.RecordTypeCAA, "0 issue \"internal-ca.corp.internal\""},
		{models.RecordTypeSOA, "ns1.corp.internal hostmaster.corp.internal 2026060701 7200 3600 1209600 3600"},
	}

	for _, tt := range tests {
		if err := ValidateRecordValue(tt.recordType, tt.value); err != nil {
			t.Fatalf("ValidateRecordValue(%s, %q) returned error: %v", tt.recordType, tt.value, err)
		}
	}
}

func TestValidateRecordValueRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		recordType models.RecordType
		value      string
	}{
		{models.RecordTypeA, "999.20.4.11"},
		{models.RecordTypeAAAA, "10.20.4.11"},
		{models.RecordTypeMX, "mail.corp.internal"},
		{models.RecordTypeSRV, "0 100 bad git.corp.internal"},
		{models.RecordTypeCAA, "999 issue ca"},
	}

	for _, tt := range tests {
		if err := ValidateRecordValue(tt.recordType, tt.value); err == nil {
			t.Fatalf("ValidateRecordValue(%s, %q) expected error", tt.recordType, tt.value)
		}
	}
}
