package dns

import (
	"testing"

	"hexdns.local/manager-api/internal/models"
)

func TestCanonicalRecordSetHashIsStableForEquivalentInput(t *testing.T) {
	left := RecordSet{
		Name: " API. ",
		Type: models.RecordType("aaaa"),
		TTL:  300,
		Values: []string{
			"2001:0db8:0:0:0:0:0:1",
			"2001:db8::1",
		},
	}
	right := RecordSet{
		Name:   "api",
		Type:   models.RecordTypeAAAA,
		TTL:    300,
		Values: []string{"2001:db8::1"},
	}

	canonical, err := CanonicalizeRecordSet(left)
	if err != nil {
		t.Fatalf("CanonicalizeRecordSet returned error: %v", err)
	}
	if canonical.Name != "api" || canonical.Type != models.RecordTypeAAAA || canonical.TTL != 300 {
		t.Fatalf("unexpected canonical identity: %#v", canonical)
	}
	if len(canonical.Values) != 1 || canonical.Values[0] != "2001:db8::1" {
		t.Fatalf("unexpected canonical values: %#v", canonical.Values)
	}

	leftHash, err := CanonicalRecordSetHash(left)
	if err != nil {
		t.Fatalf("CanonicalRecordSetHash(left) returned error: %v", err)
	}
	rightHash, err := CanonicalRecordSetHash(right)
	if err != nil {
		t.Fatalf("CanonicalRecordSetHash(right) returned error: %v", err)
	}
	if leftHash != rightHash {
		t.Fatalf("equivalent RRsets produced different hashes: %s != %s", leftHash, rightHash)
	}
	const expected = "38f7b8858a2d70cf1af987686d4ad5d97065a4275f522b2dd1559b9b3f08f721"
	if leftHash != expected {
		t.Fatalf("canonical RRset hash = %s, want %s", leftHash, expected)
	}
}

func TestCanonicalRecordValueNormalizesSupportedTypes(t *testing.T) {
	tests := []struct {
		name       string
		recordType models.RecordType
		input      string
		want       string
	}{
		{name: "A", recordType: models.RecordTypeA, input: " 192.0.2.10 ", want: "192.0.2.10"},
		{name: "AAAA", recordType: models.RecordTypeAAAA, input: "2001:0db8:0:0:0:0:0:10", want: "2001:db8::10"},
		{name: "CNAME", recordType: models.RecordTypeCNAME, input: " API.Example.INTERNAL ", want: "api.example.internal."},
		{name: "NS", recordType: models.RecordTypeNS, input: "NS1.Example.INTERNAL.", want: "ns1.example.internal."},
		{name: "PTR", recordType: models.RecordTypePTR, input: "Host.Example.INTERNAL", want: "host.example.internal."},
		{name: "TXT", recordType: models.RecordTypeTXT, input: "  exact  internal spacing  ", want: "exact  internal spacing"},
		{name: "MX", recordType: models.RecordTypeMX, input: "010 Mail.Example.INTERNAL", want: "10 mail.example.internal."},
		{name: "SRV", recordType: models.RecordTypeSRV, input: "001 002 0443 Service.Example.INTERNAL.", want: "1 2 443 service.example.internal."},
		{name: "CAA", recordType: models.RecordTypeCAA, input: "000 ISSUE \"CA.Example\"", want: "0 issue \"CA.Example\""},
		{name: "SOA", recordType: models.RecordTypeSOA, input: "NS1.Example.INTERNAL. Hostmaster.Example.INTERNAL. 0001 03600 0600 086400 0300", want: "ns1.example.internal. hostmaster.example.internal. 1 3600 600 86400 300"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := CanonicalRecordValue(test.recordType, test.input)
			if err != nil {
				t.Fatalf("CanonicalRecordValue returned error: %v", err)
			}
			if got != test.want {
				t.Fatalf("CanonicalRecordValue = %q, want %q", got, test.want)
			}
		})
	}
}

func TestCanonicalZoneHashIsStableAndSensitiveToContent(t *testing.T) {
	left := Zone{
		Name: "Example.INTERNAL",
		Records: []RecordSet{{
			Name:   "API.",
			Type:   models.RecordTypeAAAA,
			TTL:    300,
			Values: []string{"2001:0db8::1", "2001:db8::1"},
		}},
	}
	right := Zone{
		Name: "example.internal.",
		Records: []RecordSet{{
			Name:   "api",
			Type:   models.RecordTypeAAAA,
			TTL:    300,
			Values: []string{"2001:db8::1"},
		}},
	}

	leftHash, err := CanonicalZoneHash(left)
	if err != nil {
		t.Fatalf("CanonicalZoneHash(left) returned error: %v", err)
	}
	rightHash, err := CanonicalZoneHash(right)
	if err != nil {
		t.Fatalf("CanonicalZoneHash(right) returned error: %v", err)
	}
	if leftHash != rightHash {
		t.Fatalf("equivalent zones produced different hashes: %s != %s", leftHash, rightHash)
	}
	const expected = "2ac17717423aea6efc5ca76d8b77eef63b2d47fe831eed5dbe747959d17db114"
	if leftHash != expected {
		t.Fatalf("canonical zone hash = %s, want %s", leftHash, expected)
	}

	changed := right
	changed.Records = []RecordSet{{
		Name:   "api",
		Type:   models.RecordTypeAAAA,
		TTL:    301,
		Values: []string{"2001:db8::1"},
	}}
	changedHash, err := CanonicalZoneHash(changed)
	if err != nil {
		t.Fatalf("CanonicalZoneHash(changed) returned error: %v", err)
	}
	if changedHash == rightHash {
		t.Fatal("TTL change did not change canonical zone hash")
	}
}

func TestCanonicalZoneHashIgnoresRRsetAndValueOrder(t *testing.T) {
	left := Zone{Name: "example.internal.", Records: []RecordSet{
		{Name: "mail", Type: models.RecordTypeMX, TTL: 600, Values: []string{"20 mx2.example.internal", "10 mx1.example.internal."}},
		{Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.20", "192.0.2.10"}},
	}}
	right := Zone{Name: "EXAMPLE.INTERNAL", Records: []RecordSet{
		{Name: "API.", Type: models.RecordType("a"), TTL: 300, Values: []string{"192.0.2.10", "192.0.2.20", "192.0.2.10"}},
		{Name: "MAIL", Type: models.RecordTypeMX, TTL: 600, Values: []string{"010 MX1.Example.Internal", "020 mx2.example.internal."}},
	}}

	leftHash, err := CanonicalZoneHash(left)
	if err != nil {
		t.Fatalf("CanonicalZoneHash(left) returned error: %v", err)
	}
	rightHash, err := CanonicalZoneHash(right)
	if err != nil {
		t.Fatalf("CanonicalZoneHash(right) returned error: %v", err)
	}
	if leftHash != rightHash {
		t.Fatalf("ordering or equivalent formatting changed zone hash: %s != %s", leftHash, rightHash)
	}
}

func TestCanonicalRecordSetHashRepresentsExplicitEmptyDeleteTarget(t *testing.T) {
	hash, err := CanonicalRecordSetHash(RecordSet{
		Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{},
	})
	if err != nil {
		t.Fatalf("CanonicalRecordSetHash returned error: %v", err)
	}
	if len(hash) != 64 {
		t.Fatalf("delete-target hash length = %d, want 64", len(hash))
	}
}

func TestCanonicalRecordSetStateHashBindsPresenceAndZone(t *testing.T) {
	recordSet := RecordSet{
		Name: "API.", Type: models.RecordType("a"), TTL: 300,
		Values: []string{"192.0.2.10", "192.0.2.10"},
	}
	present, err := CanonicalRecordSetStateHash("Example.Internal", "api", models.RecordTypeA, &recordSet)
	if err != nil {
		t.Fatalf("CanonicalRecordSetStateHash(present) returned error: %v", err)
	}
	equivalent := RecordSet{Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.10"}}
	equivalentHash, err := CanonicalRecordSetStateHash("example.internal.", "API.", models.RecordType("a"), &equivalent)
	if err != nil || equivalentHash != present {
		t.Fatalf("equivalent read-back state hash differs: hash=%s err=%v want=%s", equivalentHash, err, present)
	}
	absent, err := CanonicalRecordSetStateHash("example.internal.", "api", models.RecordTypeA, nil)
	if err != nil {
		t.Fatalf("CanonicalRecordSetStateHash(absent) returned error: %v", err)
	}
	otherZone, err := CanonicalRecordSetStateHash("other.internal.", "api", models.RecordTypeA, &equivalent)
	if err != nil {
		t.Fatalf("CanonicalRecordSetStateHash(other zone) returned error: %v", err)
	}
	if present == absent || present == otherZone {
		t.Fatalf("presence or zone was not bound: present=%s absent=%s otherZone=%s", present, absent, otherZone)
	}
	quotedTXT := RecordSet{Name: "_acme-challenge", Type: models.RecordTypeTXT, TTL: 60, Values: []string{`"token-value"`}}
	unquotedTXT := RecordSet{Name: "_acme-challenge", Type: models.RecordTypeTXT, TTL: 60, Values: []string{"token-value"}}
	canonicalQuoted, err := CanonicalizeReadbackRecordSet(quotedTXT)
	if err != nil {
		t.Fatalf("CanonicalizeReadbackRecordSet(quoted TXT) returned error: %v", err)
	}
	canonicalUnquoted, err := CanonicalizeReadbackRecordSet(unquotedTXT)
	if err != nil || len(canonicalQuoted.Values) != 1 || len(canonicalUnquoted.Values) != 1 || canonicalQuoted.Values[0] != canonicalUnquoted.Values[0] {
		t.Fatalf("equivalent TXT presentations differ: quoted=%#v unquoted=%#v err=%v", canonicalQuoted, canonicalUnquoted, err)
	}
}

func TestCanonicalResolverCacheRecordSetStateHashBrokerVector(t *testing.T) {
	recordSet := RecordSet{Name: "www", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.2", "192.0.2.1"}}
	got, err := CanonicalResolverCacheRecordSetStateHash("corp.internal.", "www", models.RecordTypeA, &recordSet)
	if err != nil {
		t.Fatalf("CanonicalResolverCacheRecordSetStateHash: %v", err)
	}
	const brokerV1Hash = "d8583ee9f87b1ab5cbdcc2c52feec66186a5d98749b8f72b464ca8491c0bcf2c"
	if got != brokerV1Hash {
		t.Fatalf("Manager resolver cache hash = %s, want broker resolver-cache-v1 hash %s", got, brokerV1Hash)
	}
	aged := recordSet
	aged.TTL = 299
	agedHash, err := CanonicalResolverCacheRecordSetStateHash("corp.internal.", "www", models.RecordTypeA, &aged)
	if err != nil || agedHash != got {
		t.Fatalf("decreasing resolver TTL changed cache proof: got=%s aged=%s err=%v", got, agedHash, err)
	}
}

func TestCanonicalResolverCacheProofVectors(t *testing.T) {
	cases := []struct {
		name       string
		owner      string
		recordType models.RecordType
		values     []string
		present    bool
		want       string
	}{
		{name: "AAAA", owner: "www", recordType: models.RecordTypeAAAA, values: []string{"2001:db8::1"}, present: true, want: "baa8e0d1ee5441a317b13c2ce8d7b65710afe2c9128d356f8eac31b8c3b9c1a9"},
		{name: "CNAME", owner: "www", recordType: models.RecordTypeCNAME, values: []string{"target.corp.internal."}, present: true, want: "42bf773f64bca2f2a2d2f0629c6c8167c98eca366297ce06fc4e2264b1c6c0bd"},
		{name: "TXT", owner: "www", recordType: models.RecordTypeTXT, values: []string{`"challenge-token"`}, present: true, want: "94cfe81f4e6e49e1f0aa9f582f66b60443be5969c56cce6214e9a2f3d6a750b4"},
		{name: "MX", owner: "www", recordType: models.RecordTypeMX, values: []string{"10 mail.corp.internal."}, present: true, want: "e435b00f1768d262704590efef2f727c7603c9cca3206f5db632916d1a3e2ef1"},
		{name: "SRV", owner: "www", recordType: models.RecordTypeSRV, values: []string{"10 20 443 svc.corp.internal."}, present: true, want: "90f1638179812894cf1668ff51266694dea52b45703737d5be7686df9ea0463a"},
		{name: "PTR", owner: "www", recordType: models.RecordTypePTR, values: []string{"host.corp.internal."}, present: true, want: "63fdc35303e8061eb168185d3c73dbd29e87770632cf4c80703947417f9c1bb1"},
		{name: "CAA", owner: "www", recordType: models.RecordTypeCAA, values: []string{`0 issue "letsencrypt.org"`}, present: true, want: "9d9abd57f24eb5b440fc1c5966f70c7ed200646db7233f053bd7a3bce2520f16"},
		{name: "NS", owner: "@", recordType: models.RecordTypeNS, values: []string{"ns1.corp.internal."}, present: true, want: "db5ea3668cf9c0df6dce9ecb95e19d400ce2fac3786e04d6b82783425e15bde7"},
		{name: "SOA", owner: "@", recordType: models.RecordTypeSOA, values: []string{"ns1.corp.internal. hostmaster.corp.internal. 42 3600 600 86400 300"}, present: true, want: "5933924ad3fae075fc11ae2a6701f1e0f64db3401ddf34669cc7dfa19827fa88"},
		{name: "absent A", owner: "www", recordType: models.RecordTypeA, want: "db6705da0bbc3af1c33c3ed8f408298fb3a17e7e94094c861117fafa570ee164"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var recordSet *RecordSet
			if testCase.present {
				recordSet = &RecordSet{Name: testCase.owner, Type: testCase.recordType, TTL: 300, Values: testCase.values}
			}
			got, err := CanonicalResolverCacheRecordSetStateHash("corp.internal.", testCase.owner, testCase.recordType, recordSet)
			if err != nil || got != testCase.want {
				t.Fatalf("resolver cache proof = %s, error %v, want %s", got, err, testCase.want)
			}
		})
	}
	zoneAbsence, err := CanonicalResolverCacheZoneAbsenceHash("corp.internal.")
	if err != nil || zoneAbsence != "c58d38246a14503429b55b04864a4ab7c74abad7ab1a9d663387def940fbf363" {
		t.Fatalf("zone absence proof = %s, error %v", zoneAbsence, err)
	}
}

func TestCanonicalRecordSetConflictHashBindsDuplicateReadback(t *testing.T) {
	recordSets := []RecordSet{
		{Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.10"}},
		{Name: "API.", Type: models.RecordType("a"), TTL: 60, Values: []string{"192.0.2.200", "192.0.2.200"}},
	}
	hash, err := CanonicalRecordSetConflictHash("Example.Internal", "api", models.RecordTypeA, recordSets)
	if err != nil {
		t.Fatalf("CanonicalRecordSetConflictHash returned error: %v", err)
	}
	equivalentHash, err := CanonicalRecordSetConflictHash("example.internal.", "API.", models.RecordType("a"), []RecordSet{recordSets[1], recordSets[0]})
	if err != nil || equivalentHash != hash {
		t.Fatalf("equivalent conflict hash differs: hash=%s err=%v want=%s", equivalentHash, err, hash)
	}
	stateHash, err := CanonicalRecordSetStateHash("example.internal.", "api", models.RecordTypeA, &recordSets[0])
	if err != nil {
		t.Fatalf("CanonicalRecordSetStateHash returned error: %v", err)
	}
	if hash == stateHash {
		t.Fatalf("conflict hash matched normal RRset state hash: %s", hash)
	}
	if _, err := CanonicalRecordSetConflictHash("example.internal.", "api", models.RecordTypeA, nil); err == nil {
		t.Fatalf("empty conflict input was accepted")
	}
	if _, err := CanonicalRecordSetConflictHash("example.internal.", "api", models.RecordTypeA, []RecordSet{{Name: "www", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.10"}}}); err == nil {
		t.Fatalf("wrong-identity conflict input was accepted")
	}
}

func TestCanonicalRecordSetMetadataMismatchHashBindsObservedZoneMetadata(t *testing.T) {
	recordSet := RecordSet{Name: "API.", Type: models.RecordType("a"), TTL: 300, Values: []string{"192.0.2.10", "192.0.2.10"}}
	stateHash, err := CanonicalRecordSetStateHash("example.internal.", "api", models.RecordTypeA, &recordSet)
	if err != nil {
		t.Fatalf("CanonicalRecordSetStateHash returned error: %v", err)
	}
	aliasHash, err := CanonicalRecordSetMetadataMismatchHash("example.internal.", "api", models.RecordTypeA, Zone{Name: "Example.Internal.", Kind: models.ZoneTypePrimary}, &recordSet)
	if err != nil {
		t.Fatalf("CanonicalRecordSetMetadataMismatchHash(alias) returned error: %v", err)
	}
	equivalentRecordSet := RecordSet{Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.10"}}
	equivalentHash, err := CanonicalRecordSetMetadataMismatchHash("Example.Internal", "API.", models.RecordType("a"), Zone{Name: "Example.Internal.", Kind: models.ZoneTypePrimary}, &equivalentRecordSet)
	if err != nil || equivalentHash != aliasHash {
		t.Fatalf("equivalent metadata mismatch hash differs: hash=%s err=%v want=%s", equivalentHash, err, aliasHash)
	}
	if aliasHash == stateHash {
		t.Fatalf("metadata mismatch hash matched normal RRset state hash: %s", aliasHash)
	}
	differentObservedZoneHash, err := CanonicalRecordSetMetadataMismatchHash("example.internal.", "api", models.RecordTypeA, Zone{Name: "other.internal.", Kind: models.ZoneTypePrimary}, &recordSet)
	if err != nil {
		t.Fatalf("CanonicalRecordSetMetadataMismatchHash(other zone) returned error: %v", err)
	}
	if differentObservedZoneHash == aliasHash {
		t.Fatalf("observed zone metadata was not bound: %s", aliasHash)
	}
}

func TestCanonicalZoneAbsenceHashIsDeterministicAndZoneBound(t *testing.T) {
	first, err := CanonicalZoneAbsenceHash("Example.Internal")
	if err != nil {
		t.Fatalf("CanonicalZoneAbsenceHash returned error: %v", err)
	}
	equivalent, err := CanonicalZoneAbsenceHash("example.internal.")
	if err != nil || equivalent != first {
		t.Fatalf("equivalent absence hash=%s err=%v, want %s", equivalent, err, first)
	}
	other, err := CanonicalZoneAbsenceHash("other.internal.")
	if err != nil || other == first || len(first) != 64 {
		t.Fatalf("zone absence hash is not bound: first=%s other=%s err=%v", first, other, err)
	}
}

func TestCanonicalRecordSetHashUsesUnescapedUTF8JSONContent(t *testing.T) {
	hash, err := CanonicalRecordSetHash(RecordSet{
		Name: "_acme-challenge", Type: models.RecordTypeTXT, TTL: 60, Values: []string{"token<&>"},
	})
	if err != nil {
		t.Fatalf("CanonicalRecordSetHash returned error: %v", err)
	}
	const expected = "f18970e372fe17e0a6f8fbb29d7410f674cca6cf6c8ea21d83e771d9d64f8bff"
	if hash != expected {
		t.Fatalf("canonical TXT RRset hash = %s, want %s", hash, expected)
	}
}

func TestCanonicalizationFailsClosedForAmbiguousOrInvalidState(t *testing.T) {
	tests := []struct {
		name string
		zone Zone
	}{
		{
			name: "duplicate RRset identity",
			zone: Zone{Name: "example.internal.", Records: []RecordSet{
				{Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.1"}},
				{Name: "API.", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.2"}},
			}},
		},
		{
			name: "empty RRset in zone snapshot",
			zone: Zone{Name: "example.internal.", Records: []RecordSet{
				{Name: "api", Type: models.RecordTypeA, TTL: 300},
			}},
		},
		{
			name: "invalid record value",
			zone: Zone{Name: "example.internal.", Records: []RecordSet{
				{Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"not-an-address"}},
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := CanonicalZoneHash(test.zone); err == nil {
				t.Fatal("CanonicalZoneHash unexpectedly accepted invalid state")
			}
		})
	}

	if _, err := CanonicalRecordSetHash(RecordSet{
		Name:   "api",
		Type:   models.RecordType("BOGUS"),
		TTL:    300,
		Values: []string{"value"},
	}); err == nil {
		t.Fatal("CanonicalRecordSetHash unexpectedly accepted unsupported record type")
	}
	if _, err := CanonicalRecordSetHash(RecordSet{
		Name:   "api",
		Type:   models.RecordTypeA,
		TTL:    0,
		Values: []string{"192.0.2.1"},
	}); err == nil {
		t.Fatal("CanonicalRecordSetHash unexpectedly accepted non-positive TTL")
	}
	if _, err := CanonicalRecordSetHash(RecordSet{
		Name:   "api/escape",
		Type:   models.RecordTypeA,
		TTL:    300,
		Values: []string{"192.0.2.1"},
	}); err == nil {
		t.Fatal("CanonicalRecordSetHash unexpectedly accepted invalid owner name")
	}
}

func TestCanonicalDNSSECStateHashIsStableAndBoundToZoneAndState(t *testing.T) {
	enabled, err := CanonicalDNSSECStateHash(" Example.INTERNAL ", true, true)
	if err != nil {
		t.Fatalf("CanonicalDNSSECStateHash(enabled) returned error: %v", err)
	}
	const expectedEnabled = "c9e75e2ac3b4aa93e269bafd7ad6d52100093f368bcc697d0593c835b6d1f311"
	if enabled != expectedEnabled {
		t.Fatalf("canonical enabled DNSSEC state hash=%s, want %s", enabled, expectedEnabled)
	}
	equivalent, err := CanonicalDNSSECStateHash("example.internal.", true, true)
	if err != nil || equivalent != enabled {
		t.Fatalf("equivalent DNSSEC state hash=%s err=%v, want %s", equivalent, err, enabled)
	}
	disabled, err := CanonicalDNSSECStateHash("example.internal.", false, false)
	if err != nil || disabled == enabled {
		t.Fatalf("disabled DNSSEC state hash=%s err=%v, enabled=%s", disabled, err, enabled)
	}
	otherZone, err := CanonicalDNSSECStateHash("other.internal.", true, true)
	if err != nil || otherZone == enabled || len(enabled) != 64 {
		t.Fatalf("DNSSEC state hash is not zone-bound: enabled=%s other=%s err=%v", enabled, otherZone, err)
	}
	if _, err := CanonicalDNSSECStateHash("example.internal.", false, true); err == nil {
		t.Fatal("CanonicalDNSSECStateHash accepted signed=true while enabled=false")
	}
}
