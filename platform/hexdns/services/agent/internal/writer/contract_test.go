package writer

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func validRequest() Request {
	return Request{
		Protocol:             ProtocolVersion,
		CanonicalizerVersion: CanonicalizerVersion,
		DeliveryID:           "delivery-1",
		IdempotencyKey:       "delivery-1-attempt-1",
		ZoneID:               "zone-1",
		ZoneName:             "example.com.",
		ZoneGeneration:       4,
		ZoneEpoch:            2,
		RecoveryEpoch:        1,
		FencingToken:         8,
		NotBefore:            "2026-07-21T00:00:00Z",
		ExpiresAt:            "2026-07-21T00:05:00Z",
		RecordSets: []RecordSet{
			{Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.40", "10.20.30.41"}},
			{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
		},
	}
}

func requestWithSOASerial(request Request, serial int) Request {
	for index := range request.RecordSets {
		if request.RecordSets[index].Name == request.ZoneName && strings.EqualFold(request.RecordSets[index].Type, "SOA") {
			request.RecordSets[index].Values = []string{fmt.Sprintf("ns1.%s hostmaster.%s %d 3600 600 86400 300", request.ZoneName, request.ZoneName, serial)}
			return request
		}
	}
	return request
}

func TestCanonicalizeSortsCompleteRRsetsDeterministically(t *testing.T) {
	request := validRequest()
	request.RecordSets[0].Values = []string{"10.20.30.41", "10.20.30.40"}
	request.RecordSets = []RecordSet{request.RecordSets[0], request.RecordSets[1]}
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("Canonicalize returned error: %v", err)
	}
	if canonical.RecordSets[0].Name != "example.com." || canonical.RecordSets[1].Name != "www.example.com." {
		t.Fatalf("record sets were not sorted: %#v", canonical.RecordSets)
	}
	if got := canonical.RecordSets[1].Values; got[0] != "10.20.30.40" || got[1] != "10.20.30.41" {
		t.Fatalf("values were not sorted: %#v", got)
	}
	hashA, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash returned error: %v", err)
	}
	reordered := request
	reordered.RecordSets[0].Values = []string{"10.20.30.40", "10.20.30.41"}
	reordered.RecordSets = []RecordSet{reordered.RecordSets[1], reordered.RecordSets[0]}
	hashB, err := CanonicalRecordSetsHash(reordered.ZoneName, reordered.RecordSets)
	if err != nil {
		t.Fatalf("reordered hash returned error: %v", err)
	}
	if hashA != hashB {
		t.Fatalf("canonical hash changed after reordering: %q != %q", hashA, hashB)
	}
}

func TestCanonicalizeNormalizesEquivalentTXTPresentation(t *testing.T) {
	request := validRequest()
	request.RecordSets = []RecordSet{
		{Name: "_acme-challenge.example.com.", Type: "TXT", TTL: 60, Values: []string{`"token-value"`}},
		{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
	}
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("Canonicalize returned error: %v", err)
	}
	var sawTXT bool
	for _, recordSet := range canonical.RecordSets {
		if recordSet.Type == "TXT" {
			sawTXT = len(recordSet.Values) == 1 && recordSet.Values[0] == "token-value"
		}
	}
	if !sawTXT {
		t.Fatalf("canonical TXT values = %#v, want unquoted token-value", canonical.RecordSets)
	}

	duplicate := request
	duplicate.RecordSets[0].Values = []string{`"token-value"`, "token-value"}
	if err := duplicate.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("duplicate TXT presentation error = %v, want ErrInvalidRequest", err)
	}

	malformed := request
	malformed.RecordSets[0].Values = []string{`"token\qvalue"`}
	if err := malformed.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("malformed quoted TXT presentation error = %v, want ErrInvalidRequest", err)
	}

	split := request
	split.RecordSets[0].Values = []string{`"token-" "value"`}
	canonical, err = split.Canonicalize()
	if err != nil {
		t.Fatalf("split quoted TXT presentation returned error: %v", err)
	}
	if canonical.RecordSets[0].Values[0] != "token-value" {
		t.Fatalf("split quoted TXT value = %#v, want token-value", canonical.RecordSets[0].Values)
	}

	trailing := request
	trailing.RecordSets[0].Values = []string{`"token-value" extra`}
	if err := trailing.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("trailing quoted TXT presentation error = %v, want ErrInvalidRequest", err)
	}
}

func TestCanonicalRecordSetHashIsStable(t *testing.T) {
	hash, err := CanonicalRecordSetHash("example.internal.", RecordSet{
		Name: "api.example.internal.", Type: "AAAA", TTL: 300,
		Values: []string{"2001:0db8:0:0:0:0:0:1"},
	})
	if err != nil {
		t.Fatalf("CanonicalRecordSetHash returned error: %v", err)
	}
	const expected = "38f7b8858a2d70cf1af987686d4ad5d97065a4275f522b2dd1559b9b3f08f721"
	if hash != expected {
		t.Fatalf("canonical RRset hash = %s, want %s", hash, expected)
	}
}

func TestCanonicalRecordSetsHashMatchesManagerZoneHashVector(t *testing.T) {
	hash, err := CanonicalRecordSetsHash("Example.INTERNAL", []RecordSet{{
		Name:   "API.",
		Type:   "AAAA",
		TTL:    300,
		Values: []string{"2001:0db8::1", "2001:db8::1"},
	}})
	if err != nil {
		t.Fatalf("CanonicalRecordSetsHash returned error: %v", err)
	}
	const expected = "2ac17717423aea6efc5ca76d8b77eef63b2d47fe831eed5dbe747959d17db114"
	if hash != expected {
		t.Fatalf("canonical zone hash = %s, want Manager hash %s", hash, expected)
	}
}

func TestCanonicalWriterRecordSetRejectsDuplicateCanonicalValues(t *testing.T) {
	if _, err := CanonicalWriterRecordSet("example.com.", RecordSet{
		Name:   "www.example.com.",
		Type:   "AAAA",
		TTL:    300,
		Values: []string{"2001:0db8::1", "2001:db8::1"},
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CanonicalWriterRecordSet duplicate canonical value error = %v, want ErrInvalidRequest", err)
	}
	if _, err := CanonicalRecordSetHash("example.com.", RecordSet{
		Name:   "api.example.com.",
		Type:   "AAAA",
		TTL:    300,
		Values: []string{"2001:0db8::1", "2001:db8::1"},
	}); err != nil {
		t.Fatalf("CanonicalRecordSetHash should retain Manager hash compatibility for duplicate presentations: %v", err)
	}
}

func TestVerifyReadbackNormalizesCommonDNSValuePresentation(t *testing.T) {
	request := validRequest()
	request.RecordSets = []RecordSet{
		{Name: "v6.example.com.", Type: "AAAA", TTL: 300, Values: []string{"2001:0db8:0:0:0:0:0:10"}},
		{Name: "alias.example.com.", Type: "CNAME", TTL: 300, Values: []string{"API.Example.COM"}},
		{Name: "example.com.", Type: "NS", TTL: 300, Values: []string{"NS1.Example.COM"}},
		{Name: "mail.example.com.", Type: "MX", TTL: 300, Values: []string{"010 Mail.Example.COM"}},
		{Name: "_service._tcp.example.com.", Type: "SRV", TTL: 300, Values: []string{"001 002 0443 Service.Example.COM"}},
		{Name: "example.com.", Type: "CAA", TTL: 300, Values: []string{`000 ISSUE "CA.Example"`}},
		{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"NS1.Example.COM Hostmaster.Example.COM 0001 03600 0600 086400 0300"}},
	}
	readback := Readback{
		ZoneName: request.ZoneName,
		RecordSets: []RecordSet{
			{Name: "v6.example.com.", Type: "AAAA", TTL: 300, Values: []string{"2001:db8::10"}},
			{Name: "alias.example.com.", Type: "CNAME", TTL: 300, Values: []string{"api.example.com."}},
			{Name: "example.com.", Type: "NS", TTL: 300, Values: []string{"ns1.example.com."}},
			{Name: "mail.example.com.", Type: "MX", TTL: 300, Values: []string{"10 mail.example.com."}},
			{Name: "_service._tcp.example.com.", Type: "SRV", TTL: 300, Values: []string{"1 2 443 service.example.com."}},
			{Name: "example.com.", Type: "CAA", TTL: 300, Values: []string{`0 issue "CA.Example"`}},
			{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 1 3600 600 86400 300"}},
		},
	}
	if err := VerifyReadback(request, readback); err != nil {
		t.Fatalf("VerifyReadback rejected semantically equivalent DNS values: %v", err)
	}

	invalid := request
	invalid.RecordSets = []RecordSet{{Name: "v4.example.com.", Type: "A", TTL: 300, Values: []string{"not-an-address"}}}
	if err := invalid.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid A value error = %v, want ErrInvalidRequest", err)
	}
}

func TestValidateRejectsDuplicateAndOutOfZoneRRsets(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Request)
	}{
		{name: "duplicate owner type", edit: func(request *Request) { request.RecordSets = append(request.RecordSets, request.RecordSets[0]) }},
		{name: "duplicate value", edit: func(request *Request) {
			request.RecordSets[0].Values = append(request.RecordSets[0].Values, request.RecordSets[0].Values[0])
		}},
		{name: "out of zone owner", edit: func(request *Request) { request.RecordSets[0].Name = "www.other.example." }},
		{name: "control value", edit: func(request *Request) { request.RecordSets[0].Values[0] = "10.20.30.40\n" }},
		{name: "invalid utf8 value", edit: func(request *Request) { request.RecordSets[0].Values[0] = "10.20.30." + string([]byte{0xff}) }},
		{name: "replacement rune value", edit: func(request *Request) { request.RecordSets[0].Values[0] = "10.20.30.\ufffd" }},
		{name: "multiple CNAME targets", edit: func(request *Request) {
			request.RecordSets[0] = RecordSet{Name: "alias.example.com.", Type: "CNAME", TTL: 300, Values: []string{"api.example.com.", "www.example.com."}}
		}},
		{name: "CNAME sibling data", edit: func(request *Request) {
			request.RecordSets[0] = RecordSet{Name: "alias.example.com.", Type: "CNAME", TTL: 300, Values: []string{"api.example.com."}}
			request.RecordSets = append(request.RecordSets, RecordSet{Name: "alias.example.com.", Type: "TXT", TTL: 300, Values: []string{"sibling"}})
		}},
		{name: "invalid CAA tag", edit: func(request *Request) {
			request.RecordSets[0] = RecordSet{Name: "example.com.", Type: "CAA", TTL: 300, Values: []string{`0 1ssue "ca.example"`}}
		}},
		{name: "oversized SOA timer", edit: func(request *Request) {
			request.RecordSets[1].Values = []string{"ns1.example.com. hostmaster.example.com. 4 4294967296 600 86400 300"}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			test.edit(&request)
			if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Validate error = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

func TestValidateRejectsUnderscoreZoneIdentityButAllowsUnderscoreOwners(t *testing.T) {
	request := validRequest()
	request.RecordSets = []RecordSet{
		{Name: "_sip._tcp.example.com.", Type: "SRV", TTL: 300, Values: []string{"0 5 5060 sip.example.com."}},
		{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
	}
	if err := request.Validate(); err != nil {
		t.Fatalf("Validate rejected underscore owner names in a canonical zone: %v", err)
	}

	invalidZone := request
	invalidZone.ZoneName = "bad_zone.example.com."
	invalidZone.RecordSets = []RecordSet{
		{Name: "_sip._tcp.bad_zone.example.com.", Type: "SRV", TTL: 300, Values: []string{"0 5 5060 sip.example.com."}},
		{Name: "bad_zone.example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
	}
	if err := invalidZone.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Validate underscore zone identity error = %v, want ErrInvalidRequest", err)
	}
	if _, err := ReadbackSOASerial("bad_zone.example.com.", Readback{ZoneName: "bad_zone.example.com.", RecordSets: invalidZone.RecordSets}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("ReadbackSOASerial underscore zone identity error = %v, want ErrInvalidRequest", err)
	}
}

func TestValidateRejectsDotOnlyWriterIdentities(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*Request)
	}{
		{name: "delivery dot", edit: func(request *Request) { request.DeliveryID = "." }},
		{name: "delivery dotdot", edit: func(request *Request) { request.DeliveryID = ".." }},
		{name: "idempotency dot", edit: func(request *Request) { request.IdempotencyKey = "." }},
		{name: "idempotency dotdot", edit: func(request *Request) { request.IdempotencyKey = ".." }},
		{name: "zone dot", edit: func(request *Request) { request.ZoneID = "." }},
		{name: "zone dotdot", edit: func(request *Request) { request.ZoneID = ".." }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			test.edit(&request)
			if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Validate error = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

func TestValidateAtRejectsExpiredOrNotYetValidRequest(t *testing.T) {
	request := validRequest()
	if err := request.ValidateAt(time.Date(2026, 7, 21, 0, 1, 0, 0, time.UTC)); err != nil {
		t.Fatalf("ValidateAt rejected active request: %v", err)
	}
	for _, now := range []time.Time{
		time.Date(2026, 7, 20, 23, 59, 59, 0, time.UTC),
		time.Date(2026, 7, 21, 0, 5, 0, 0, time.UTC),
	} {
		if err := request.ValidateAt(now); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("ValidateAt(%s) error = %v, want ErrInvalidRequest", now, err)
		}
	}
}

func TestValidateRejectsNonCanonicalWriterWindow(t *testing.T) {
	tests := []struct {
		name      string
		notBefore string
		expiresAt string
	}{
		{
			name:      "offset timestamp",
			notBefore: "2026-07-21T05:30:00+05:30",
			expiresAt: "2026-07-21T05:35:00+05:30",
		},
		{
			name:      "padded fractional timestamp",
			notBefore: "2026-07-21T00:00:00.000Z",
			expiresAt: "2026-07-21T00:05:00.000Z",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			request.NotBefore = test.notBefore
			request.ExpiresAt = test.expiresAt
			if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Validate error = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

func TestValidateRejectsOverlongWriterWindow(t *testing.T) {
	request := validRequest()
	request.NotBefore = "2026-07-21T00:00:00Z"
	request.ExpiresAt = "2026-07-22T00:00:01Z"
	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Validate error = %v, want ErrInvalidRequest", err)
	}

	request.ExpiresAt = "2026-07-22T00:00:00Z"
	if err := request.Validate(); err != nil {
		t.Fatalf("Validate rejected max-duration writer window: %v", err)
	}
}

func TestVerifyReadbackRequiresExactCompleteState(t *testing.T) {
	request := validRequest()
	readback := Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}
	if err := VerifyReadback(request, readback); err != nil {
		t.Fatalf("VerifyReadback rejected exact state: %v", err)
	}
	readback.SOASerial = 99
	if err := VerifyReadback(request, readback); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("VerifyReadback mismatched SOA serial error = %v, want ErrInvalidReadback", err)
	}
	readback.SOASerial = 0
	readback.RecordSets[0].Values = append(readback.RecordSets[0].Values, "10.20.30.42")
	if err := VerifyReadback(request, readback); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("VerifyReadback error = %v, want ErrReadbackMismatch", err)
	}
}

func TestVerifyReadbackRejectsNonCanonicalReadbackValues(t *testing.T) {
	request := validRequest()
	request.RecordSets = []RecordSet{
		{Name: "alias.example.com.", Type: "CNAME", TTL: 300, Values: []string{"api.example.com."}},
		{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
	}
	readback := Readback{
		ZoneName: request.ZoneName,
		RecordSets: []RecordSet{
			{Name: "alias.example.com.", Type: "CNAME", TTL: 300, Values: []string{"API.EXAMPLE.COM."}},
			{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
		},
	}
	if err := VerifyReadback(request, readback); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("VerifyReadback non-canonical readback value error = %v, want ErrInvalidReadback", err)
	}
}

func TestValidateReadbackRejectsMalformedGatewayObservation(t *testing.T) {
	request := validRequest()
	tests := []struct {
		name     string
		readback Readback
	}{
		{
			name: "out of zone owner",
			readback: Readback{
				ZoneName: request.ZoneName,
				RecordSets: []RecordSet{{
					Name: "www.other.example.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"},
				}},
			},
		},
		{
			name: "zero ttl",
			readback: Readback{
				ZoneName: request.ZoneName,
				RecordSets: []RecordSet{{
					Name: "example.com.", Type: "SOA", TTL: 0, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"},
				}},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateReadbackForZone(request.ZoneName, test.readback); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("validateReadbackForZone error = %v, want ErrInvalidReadback", err)
			}
		})
	}
}

func TestValidateRejectsMissingFenceAndUnknownRecordType(t *testing.T) {
	request := validRequest()
	request.FencingToken = 0
	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Validate error = %v, want ErrInvalidRequest", err)
	}
	request = validRequest()
	request.RecordSets[0].Type = "HACK"
	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Validate error = %v, want ErrInvalidRequest", err)
	}
}

func TestValidateRejectsUnsupportedCanonicalizerVersion(t *testing.T) {
	for _, version := range []string{"", "hexdns-dns-v0"} {
		request := validRequest()
		request.CanonicalizerVersion = version
		if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("Validate canonicalizerVersion %q error = %v, want ErrInvalidRequest", version, err)
		}
	}
}

func TestValidateRejectsUnicodeControlRecordValues(t *testing.T) {
	request := validRequest()
	request.RecordSets[0].Values = []string{"10.20.30.40\u0085"}
	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Validate C1-control A value error = %v, want ErrInvalidRequest", err)
	}

	request = validRequest()
	request.RecordSets[0] = RecordSet{
		Name:   "txt.example.com.",
		Type:   "TXT",
		TTL:    300,
		Values: []string{"token\u0085value"},
	}
	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Validate C1-control TXT value error = %v, want ErrInvalidRequest", err)
	}
}

func TestValidateRequiresExactlyOnePositiveSerialApexSOA(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*Request)
	}{
		{name: "missing apex SOA", edit: func(request *Request) {
			request.RecordSets = request.RecordSets[:1]
		}},
		{name: "duplicate apex SOA", edit: func(request *Request) {
			request.RecordSets = append(request.RecordSets, request.RecordSets[1])
		}},
		{name: "zero SOA serial", edit: func(request *Request) {
			request.RecordSets[1].Values = []string{"ns1.example.com. hostmaster.example.com. 0 3600 600 86400 300"}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			test.edit(&request)
			if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Validate error = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

func TestReadbackSOASerialRequiresExactPositiveApexSOA(t *testing.T) {
	request := validRequest()
	readback := Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}
	serial, err := ReadbackSOASerial(request.ZoneName, readback)
	if err != nil || serial != 4 {
		t.Fatalf("ReadbackSOASerial result/error = %d/%v, want 4/nil", serial, err)
	}
	readback.SOASerial = 5
	if _, err := ReadbackSOASerial(request.ZoneName, readback); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("ReadbackSOASerial mismatched field error = %v, want ErrInvalidReadback", err)
	}
	readback = Readback{ZoneName: request.ZoneName, RecordSets: request.RecordSets[:1]}
	if _, err := ReadbackSOASerial(request.ZoneName, readback); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("ReadbackSOASerial missing SOA error = %v, want ErrInvalidReadback", err)
	}
}

func TestValidateRejectsEmptyCompleteRRsetPayload(t *testing.T) {
	request := validRequest()
	request.RecordSets = nil
	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Validate nil recordSets error = %v, want ErrInvalidRequest", err)
	}
	request.RecordSets = []RecordSet{}
	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Validate empty recordSets error = %v, want ErrInvalidRequest", err)
	}
}

// t.TempDir includes the full test name, which can exceed sun_path even
// under a short TMPDIR. Keep the real listener and its production bound.
func writerSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "w")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return filepath.Join(dir, "writer.sock")
}

func TestUnixSocketGatewayBindsLocalTransportAndRejectsSymlinkPath(t *testing.T) {
	socketPath := writerSocketPath(t)
	dir := filepath.Dir(socketPath)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		for range 2 {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErr <- acceptErr
				return
			}
			var request gatewayEnvelope
			if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
				_ = conn.Close()
				serverErr <- decodeErr
				return
			}
			var response gatewayEnvelope
			switch request.Operation {
			case "replace":
				desiredHash, hashErr := CanonicalRecordSetsHash(request.Request.ZoneName, request.Request.RecordSets)
				if hashErr != nil {
					_ = conn.Close()
					serverErr <- hashErr
					return
				}
				serial, serialErr := ReadbackSOASerial(request.Request.ZoneName, Readback{
					ZoneName:   request.Request.ZoneName,
					RecordSets: request.Request.RecordSets,
				})
				if serialErr != nil {
					_ = conn.Close()
					serverErr <- serialErr
					return
				}
				response.Result = &Result{
					Applied:           true,
					DesiredStateHash:  desiredHash,
					ObservedStateHash: desiredHash,
					ObservedSOASerial: serial,
				}
			case "read":
				response.Readback = &Readback{
					ZoneName:   request.ZoneName,
					RecordSets: append([]RecordSet(nil), validRequest().RecordSets...),
					SOASerial:  4,
				}
			default:
				response.Error = "unsupported"
			}
			if encodeErr := json.NewEncoder(conn).Encode(response); encodeErr != nil {
				_ = conn.Close()
				serverErr <- encodeErr
				return
			}
			_ = conn.Close()
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	result, err := gateway.Replace(context.Background(), request)
	if err != nil || !result.Applied {
		t.Fatalf("Replace result/error = %#v/%v", result, err)
	}
	readback, err := gateway.Read(context.Background(), request.ZoneName)
	if err != nil || readback.ZoneName != request.ZoneName {
		t.Fatalf("Read result/error = %#v/%v", readback, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("Unix socket server error: %v", err)
	}

	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("not a socket"), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	symlink := filepath.Join(dir, "writer-link.sock")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := NewUnixSocketGateway(symlink, time.Second); err == nil {
		t.Fatal("NewUnixSocketGateway accepted a symlink socket path")
	}
}

func TestUnixSocketGatewayRejectsNonCanonicalPath(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "socket")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatalf("create socket directory: %v", err)
	}
	uncleanPath := nested + string(filepath.Separator) + ".." + string(filepath.Separator) + "socket" + string(filepath.Separator) + "writer.sock"
	tests := []struct {
		name string
		path string
	}{
		{name: "unclean", path: uncleanPath},
		{name: "root-parent", path: "/writer.sock"},
		{name: "invalid-utf8", path: filepath.Join(dir, "writer"+string([]byte{0xff})+".sock")},
		{name: "replacement-rune", path: filepath.Join(dir, "writer\ufffd.sock")},
		{name: "control-character", path: filepath.Join(dir, "writer\f.sock")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewUnixSocketGateway(test.path, time.Second); err == nil {
				t.Fatalf("NewUnixSocketGateway accepted %s path %q", test.name, test.path)
			}
			if _, err := ListenUnixSocket(test.path); err == nil {
				t.Fatalf("ListenUnixSocket accepted %s path %q", test.name, test.path)
			}
		})
	}
}

func TestUnixSocketGatewayRejectsNonCanonicalReadRequest(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	requests := make(chan gatewayEnvelope, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		requests <- request
		response := gatewayEnvelope{Readback: &Readback{
			ZoneName:   "example.com.",
			RecordSets: append([]RecordSet(nil), validRequest().RecordSets...),
			SOASerial:  4,
		}}
		if encodeErr := json.NewEncoder(conn).Encode(response); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	if _, err := gateway.Read(context.Background(), "EXAMPLE.COM."); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("uppercase read request error = %v, want ErrInvalidRequest", err)
	}
	readback, err := gateway.Read(context.Background(), "example.com.")
	if err != nil {
		t.Fatalf("Read returned error: %v", err)
	}
	if readback.ZoneName != "example.com." {
		t.Fatalf("readback zone = %q", readback.ZoneName)
	}
	request := <-requests
	if request.Operation != gatewayOperationRead || request.ZoneName != "example.com." {
		t.Fatalf("gateway read request = %#v, want canonical zone read", request)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestUnixSocketGatewayRejectsSerialOnlyReadback(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		if encodeErr := json.NewEncoder(conn).Encode(gatewayEnvelope{Readback: &Readback{ZoneName: request.ZoneName, SOASerial: 4}}); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	if _, err := gateway.Read(context.Background(), "example.com."); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("Read error = %v, want ErrGatewayProtocol", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestUnixSocketGatewayReadReturnsDerivedSOASerialEvidence(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		response := gatewayEnvelope{Readback: &Readback{
			ZoneName:   request.ZoneName,
			RecordSets: append([]RecordSet(nil), validRequest().RecordSets...),
		}}
		if encodeErr := json.NewEncoder(conn).Encode(response); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	readback, err := gateway.Read(context.Background(), "example.com.")
	if err != nil {
		t.Fatalf("Read returned error: %v", err)
	}
	if readback.SOASerial != 4 {
		t.Fatalf("readback SOASerial = %d, want derived serial 4", readback.SOASerial)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestUnixSocketGatewayRejectsTrailingResponseEnvelope(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		desiredHash, hashErr := CanonicalRecordSetsHash(request.Request.ZoneName, request.Request.RecordSets)
		if hashErr != nil {
			serverErr <- hashErr
			return
		}
		if encodeErr := json.NewEncoder(conn).Encode(gatewayEnvelope{Result: &Result{
			Applied:           true,
			DesiredStateHash:  desiredHash,
			ObservedStateHash: desiredHash,
			ObservedSOASerial: 4,
		}}); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		if encodeErr := json.NewEncoder(conn).Encode(gatewayEnvelope{Error: "trailing"}); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := gateway.Replace(context.Background(), request); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("Replace error = %v, want ErrGatewayProtocol", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestUnixSocketGatewayRejectsUnknownResponseEnvelopeField(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		if _, writeErr := conn.Write([]byte(`{"result":{"applied":true},"unexpected":true}` + "\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := gateway.Replace(context.Background(), request); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("Replace error = %v, want ErrGatewayProtocol", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestUnixSocketGatewayRejectsDuplicateResponseEnvelopeFields(t *testing.T) {
	request := validRequest()
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash valid request: %v", err)
	}
	baseDir, err := os.MkdirTemp("", "w")
	if err != nil {
		t.Fatalf("create short socket directory: %v", err)
	}
	defer os.RemoveAll(baseDir)
	for _, test := range []struct {
		name string
		body string
	}{
		{
			name: "duplicate top-level result",
			body: fmt.Sprintf(`{"result":null,"result":{"applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":4}}`, desiredHash, desiredHash),
		},
		{
			name: "duplicate nested result field",
			body: fmt.Sprintf(`{"result":{"applied":false,"applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":4}}`, desiredHash, desiredHash),
		},
		{
			name: "case-variant nested result field",
			body: fmt.Sprintf(`{"result":{"Applied":false,"applied":true,"desiredStateHash":%q,"observedStateHash":%q,"observedSoaSerial":4}}`, desiredHash, desiredHash),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(baseDir, strings.ReplaceAll(test.name, " ", "-")+".sock")
			listener, err := ListenUnixSocket(socketPath)
			if err != nil {
				t.Fatalf("listen on writer socket: %v", err)
			}
			defer listener.Close()
			serverErr := make(chan error, 1)
			go func() {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					serverErr <- acceptErr
					return
				}
				defer conn.Close()
				var request gatewayEnvelope
				if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
					serverErr <- decodeErr
					return
				}
				if _, writeErr := conn.Write([]byte(test.body + "\n")); writeErr != nil {
					serverErr <- writeErr
					return
				}
				serverErr <- nil
			}()

			gateway, err := NewUnixSocketGateway(socketPath, time.Second)
			if err != nil {
				t.Fatalf("NewUnixSocketGateway returned error: %v", err)
			}
			request.NotBefore = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
			request.ExpiresAt = time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
			if _, err := gateway.Replace(context.Background(), request); !errors.Is(err, ErrGatewayProtocol) {
				t.Fatalf("Replace error = %v, want ErrGatewayProtocol", err)
			}
			if err := <-serverErr; err != nil {
				t.Fatalf("test socket server error: %v", err)
			}
		})
	}
}

func TestUnixSocketGatewayRejectsMixedResponseEnvelope(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		response := gatewayEnvelope{
			Result:   &Result{Applied: true},
			Readback: &Readback{ZoneName: request.ZoneName},
		}
		if encodeErr := json.NewEncoder(conn).Encode(response); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := gateway.Replace(context.Background(), request); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("Replace error = %v, want ErrGatewayProtocol", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestUnixSocketGatewayRejectsUnboundReplaceResponse(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		response := gatewayEnvelope{Result: &Result{
			Applied: true, DesiredStateHash: strings.Repeat("b", 64), ObservedStateHash: strings.Repeat("b", 64),
		}}
		if encodeErr := json.NewEncoder(conn).Encode(response); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := gateway.Replace(context.Background(), request); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("Replace error = %v, want ErrGatewayProtocol", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestUnixSocketGatewayRejectsInvalidReadbackResponse(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		response := gatewayEnvelope{Readback: &Readback{
			ZoneName: request.ZoneName,
			RecordSets: []RecordSet{{
				Name: "www.other.example.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"},
			}},
		}}
		if encodeErr := json.NewEncoder(conn).Encode(response); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	if _, err := gateway.Read(context.Background(), "example.com."); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("Read error = %v, want ErrGatewayProtocol", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestUnixSocketGatewayRejectsReadbackWithoutSerialEvidence(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		var request gatewayEnvelope
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		if encodeErr := json.NewEncoder(conn).Encode(gatewayEnvelope{Readback: &Readback{ZoneName: request.ZoneName}}); encodeErr != nil {
			serverErr <- encodeErr
			return
		}
		serverErr <- nil
	}()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	if _, err := gateway.Read(context.Background(), "example.com."); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("Read error = %v, want ErrGatewayProtocol", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("test socket server error: %v", err)
	}
}

func TestProbeUnixSocketDoesNotDispatchBackendWork(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	backend := &testGatewayBackend{}
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	if err := ProbeUnixSocket(ctx, socketPath, time.Second); err != nil {
		t.Fatalf("ProbeUnixSocket returned error: %v", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("probe dispatched backend replace/read = %d/%d", backend.calls, backend.readCalls)
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerSlowBackendCallDoesNotBlockProbe(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	request := validRequest()
	backend := &blockingReadBackend{
		zoneName: request.ZoneName,
		readback: Readback{
			ZoneName:   request.ZoneName,
			RecordSets: append([]RecordSet(nil), request.RecordSets...),
		},
		started:  make(chan struct{}),
		release:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	var releaseBackend sync.Once
	defer releaseBackend.Do(func() { close(backend.release) })
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	readErr := make(chan error, 1)
	go func() {
		_, err := gateway.Read(ctx, request.ZoneName)
		readErr <- err
	}()
	select {
	case <-backend.started:
	case <-time.After(time.Second):
		t.Fatal("blocked backend read did not start")
	}

	probeCtx, probeCancel := context.WithTimeout(ctx, 200*time.Millisecond)
	if err := ProbeUnixSocket(probeCtx, socketPath, 200*time.Millisecond); err != nil {
		probeCancel()
		t.Fatalf("ProbeUnixSocket was blocked behind an active backend call: %v", err)
	}
	probeCancel()
	releaseBackend.Do(func() { close(backend.release) })

	select {
	case err := <-readErr:
		if err != nil {
			t.Fatalf("blocked read returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked read did not complete after release")
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerCancelsSlowBackendAtRequestTimeout(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	request := validRequest()
	backend := &blockingReadBackend{
		zoneName: request.ZoneName,
		readback: Readback{
			ZoneName:   request.ZoneName,
			RecordSets: append([]RecordSet(nil), request.RecordSets...),
		},
		started:  make(chan struct{}),
		release:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	defer close(backend.release)
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: 50 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	readErr := make(chan error, 1)
	go func() {
		_, err := gateway.Read(ctx, request.ZoneName)
		readErr <- err
	}()
	select {
	case <-backend.started:
	case <-time.After(time.Second):
		t.Fatal("blocked backend read did not start")
	}
	select {
	case err := <-readErr:
		if !errors.Is(err, ErrGatewayRejected) && !errors.Is(err, ErrGatewayProtocol) {
			t.Fatalf("slow backend read error = %v, want gateway rejection or protocol timeout", err)
		}
	case <-time.After(time.Second):
		t.Fatal("slow backend read was not canceled by the server timeout")
	}
	select {
	case <-backend.canceled:
	case <-time.After(time.Second):
		t.Fatal("server timeout did not cancel the backend read context")
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestWriterGatewaysRejectOverlongTimeouts(t *testing.T) {
	timeout := maxGatewayTimeout + time.Nanosecond
	socketPath := writerSocketPath(t)
	if _, err := NewUnixSocketGateway(socketPath, timeout); err == nil {
		t.Fatal("NewUnixSocketGateway accepted an overlong timeout")
	}

	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	defer RemoveUnixSocket(socketPath)
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: &testGatewayBackend{}, Fence: fence, Timeout: timeout}
	if err := server.Serve(context.Background(), listener); err == nil {
		t.Fatal("UnixSocketServer accepted an overlong timeout")
	}

	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL: "http://127.0.0.1:8081", APIKey: "secret", AllowHTTP: true, Timeout: timeout,
	})
	if err == nil || backend != nil {
		t.Fatalf("NewPowerDNSBackend accepted an overlong timeout: backend=%#v err=%v", backend, err)
	}
}

func TestGatewayLimitReaderPersistsAcrossReads(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		_, _ = server.Write([]byte("abc"))
	}()

	reader := &ioLimitReader{Reader: client, N: 2}
	buf := make([]byte, 3)
	if n, err := reader.Read(buf); err != nil || n != 2 || string(buf[:n]) != "ab" {
		t.Fatalf("first read = %d/%q/%v, want 2/ab/nil", n, string(buf[:n]), err)
	}
	if n, err := reader.Read(buf); err == nil || n != 0 {
		t.Fatalf("second read = %d/%v, want limit error", n, err)
	}
}

func TestUnixSocketGatewayRejectsUnsafeSocketMetadata(t *testing.T) {
	dir := t.TempDir()
	writableSocket := filepath.Join(dir, "writable.sock")
	listener, err := net.Listen("unix", writableSocket)
	if err != nil {
		t.Fatalf("listen on writable socket: %v", err)
	}
	defer listener.Close()
	if err := os.Chmod(writableSocket, 0o666); err != nil {
		t.Fatalf("chmod writable socket: %v", err)
	}
	if _, err := NewUnixSocketGateway(writableSocket, time.Second); err == nil {
		t.Fatal("NewUnixSocketGateway accepted a group/world-accessible socket")
	}

	wrongOwnerSocket := filepath.Join(dir, "wrong-owner.sock")
	wrongOwnerListener, err := net.Listen("unix", wrongOwnerSocket)
	if err != nil {
		t.Fatalf("listen on wrong-owner socket: %v", err)
	}
	defer wrongOwnerListener.Close()
	if err := os.Chmod(wrongOwnerSocket, 0o600); err != nil {
		t.Fatalf("chmod wrong-owner socket: %v", err)
	}
	chownToDifferentUID(t, wrongOwnerSocket)
	if _, err := NewUnixSocketGateway(wrongOwnerSocket, time.Second); err == nil {
		t.Fatal("NewUnixSocketGateway accepted a socket owned by another uid")
	}
}

func TestUnixSocketGatewayRejectsUnsafeSocketParent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o722); err != nil {
		t.Fatalf("chmod socket parent: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
	})
	if _, err := NewUnixSocketGateway(filepath.Join(dir, "writer.sock"), time.Second); err == nil {
		t.Fatal("NewUnixSocketGateway accepted a group/world-writable socket parent")
	}

	wrongOwnerDir := t.TempDir()
	chownToDifferentUID(t, wrongOwnerDir)
	if _, err := NewUnixSocketGateway(filepath.Join(wrongOwnerDir, "writer.sock"), time.Second); err == nil {
		t.Fatal("NewUnixSocketGateway accepted a socket parent owned by another uid")
	}
}

func TestUnixSocketGatewayRejectsSymlinkedAncestor(t *testing.T) {
	root := t.TempDir()
	targetRoot := filepath.Join(root, "target")
	if err := os.Mkdir(targetRoot, 0o700); err != nil {
		t.Fatalf("create target root: %v", err)
	}
	linkRoot := filepath.Join(root, "link-root")
	if err := os.Symlink(targetRoot, linkRoot); err != nil {
		t.Fatalf("create symlinked ancestor: %v", err)
	}
	socketDir := filepath.Join(linkRoot, "writer")
	if err := os.Mkdir(socketDir, 0o700); err != nil {
		t.Fatalf("create socket dir through symlinked ancestor: %v", err)
	}
	if _, err := NewUnixSocketGateway(filepath.Join(socketDir, "writer.sock"), time.Second); err == nil {
		t.Fatal("NewUnixSocketGateway accepted a symlinked socket ancestor")
	}
}

func TestUnixSocketGatewayRejectsWritableAncestor(t *testing.T) {
	root := t.TempDir()
	writableRoot := filepath.Join(root, "writable-root")
	if err := os.Mkdir(writableRoot, 0o700); err != nil {
		t.Fatalf("create writable ancestor: %v", err)
	}
	socketDir := filepath.Join(writableRoot, "writer")
	if err := os.Mkdir(socketDir, 0o700); err != nil {
		t.Fatalf("create socket dir: %v", err)
	}
	if err := os.Chmod(writableRoot, 0o777); err != nil {
		t.Fatalf("chmod writable ancestor: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableRoot, 0o700)
	})
	if _, err := NewUnixSocketGateway(filepath.Join(socketDir, "writer.sock"), time.Second); err == nil {
		t.Fatal("NewUnixSocketGateway accepted a non-sticky group/world-writable socket ancestor")
	}
}

type testGatewayBackend struct {
	request   Request
	calls     int
	result    Result
	err       error
	readback  Readback
	readErr   error
	readCalls int
	readZone  string
}

type markerGatewayBackend struct {
	testGatewayBackend
	markerPresent             bool
	marker                    string
	markerReads               int
	markerAfterRead           string
	markerAfterReadPresent    bool
	markerAfterReadSet        bool
	markerAfterReplace        string
	markerAfterReplacePresent bool
	markerAfterReplaceSet     bool
	replaceAfterCalls         int
	lastExpectedMarker        string
	lastExpectedPresent       bool
}

type markerReaderOnlyBackend struct {
	testGatewayBackend
	markerPresent bool
	marker        string
	markerReads   int
}

type statefulGatewayBackend struct {
	readback  Readback
	calls     int
	readCalls int
}

type notifyingReplaceBackend struct {
	called   chan struct{}
	calls    int
	request  Request
	readback Readback
}

type blockingReadBackend struct {
	zoneName string
	readback Readback
	started  chan struct{}
	release  chan struct{}
	canceled chan struct{}
	once     sync.Once
	cancel   sync.Once
}

func (b *blockingReadBackend) Replace(_ context.Context, request Request) (Result, error) {
	hash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return Result{}, err
	}
	serial, err := ReadbackSOASerial(request.ZoneName, Readback{ZoneName: request.ZoneName, RecordSets: request.RecordSets})
	if err != nil {
		return Result{}, err
	}
	return Result{Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: serial}, nil
}

func (b *blockingReadBackend) Read(ctx context.Context, zoneName string) (Readback, error) {
	if zoneName != b.zoneName {
		return b.readback, nil
	}
	b.once.Do(func() { close(b.started) })
	select {
	case <-b.release:
		return b.readback, nil
	case <-ctx.Done():
		if b.canceled != nil {
			b.cancel.Do(func() { close(b.canceled) })
		}
		return Readback{}, ctx.Err()
	}
}

type blockingReplaceBackend struct {
	readback    Readback
	started     chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
	readCalls   int
}

func (b *blockingReplaceBackend) Replace(ctx context.Context, request Request) (Result, error) {
	close(b.started)
	select {
	case <-b.release:
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	hash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return Result{}, err
	}
	serial, err := ReadbackSOASerial(request.ZoneName, Readback{ZoneName: request.ZoneName, RecordSets: request.RecordSets})
	if err != nil {
		return Result{}, err
	}
	return Result{Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: serial}, nil
}

func (b *blockingReplaceBackend) Read(_ context.Context, _ string) (Readback, error) {
	b.readCalls++
	return b.readback, nil
}

func (b *testGatewayBackend) Replace(_ context.Context, request Request) (Result, error) {
	b.calls++
	b.request = request
	if b.err != nil {
		return b.result, b.err
	}
	if b.result.Applied || b.result.DesiredStateHash != "" || b.result.ObservedStateHash != "" {
		return b.result, nil
	}
	hash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return Result{}, err
	}
	serial, err := ReadbackSOASerial(request.ZoneName, Readback{ZoneName: request.ZoneName, RecordSets: request.RecordSets})
	if err != nil {
		return Result{}, err
	}
	return Result{Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: serial}, nil
}

func (b *statefulGatewayBackend) Replace(_ context.Context, request Request) (Result, error) {
	b.calls++
	hash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return Result{}, err
	}
	serial, err := ReadbackSOASerial(request.ZoneName, Readback{ZoneName: request.ZoneName, RecordSets: request.RecordSets})
	if err != nil {
		return Result{}, err
	}
	b.readback = Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}
	return Result{Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: serial}, nil
}

func (b *notifyingReplaceBackend) Replace(_ context.Context, request Request) (Result, error) {
	b.calls++
	b.request = request
	b.readback = Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}
	select {
	case b.called <- struct{}{}:
	default:
	}
	hash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return Result{}, err
	}
	serial, err := ReadbackSOASerial(request.ZoneName, Readback{ZoneName: request.ZoneName, RecordSets: request.RecordSets})
	if err != nil {
		return Result{}, err
	}
	return Result{Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: serial}, nil
}

func (b *notifyingReplaceBackend) Read(_ context.Context, zoneName string) (Readback, error) {
	if b.readback.ZoneName != "" {
		return b.readback, nil
	}
	return Readback{ZoneName: zoneName, RecordSets: b.request.RecordSets}, nil
}

func (b *testGatewayBackend) Read(_ context.Context, zoneName string) (Readback, error) {
	b.readCalls++
	b.readZone = zoneName
	if b.readErr != nil {
		return Readback{}, b.readErr
	}
	if b.readback.ZoneName != "" {
		return b.readback, nil
	}
	return Readback{ZoneName: zoneName, RecordSets: b.request.RecordSets}, nil
}

func (b *markerGatewayBackend) ReadAuthorityMarker(_ context.Context, _ string) (string, bool, error) {
	b.markerReads++
	marker, present := b.marker, b.markerPresent
	if b.markerAfterReadSet {
		b.marker = b.markerAfterRead
		b.markerPresent = b.markerAfterReadPresent
		b.markerAfterReadSet = false
	}
	return marker, present, nil
}

func (b *markerGatewayBackend) replaceAfterAuthorityMarker(ctx context.Context, request Request, expectedMarker string, expectedPresent bool) (Result, error) {
	b.replaceAfterCalls++
	b.lastExpectedMarker = expectedMarker
	b.lastExpectedPresent = expectedPresent
	if b.markerPresent != expectedPresent {
		return Result{}, ErrGatewayRejected
	}
	if expectedPresent && b.marker != expectedMarker {
		return Result{}, ErrGatewayRejected
	}
	if !expectedPresent && b.marker != "" {
		return Result{}, ErrGatewayRejected
	}
	result, err := b.Replace(ctx, request)
	if b.markerAfterReplaceSet {
		b.marker = b.markerAfterReplace
		b.markerPresent = b.markerAfterReplacePresent
	}
	return result, err
}

func (b *markerReaderOnlyBackend) ReadAuthorityMarker(_ context.Context, _ string) (string, bool, error) {
	b.markerReads++
	return b.marker, b.markerPresent, nil
}

func (b *statefulGatewayBackend) Read(_ context.Context, zoneName string) (Readback, error) {
	b.readCalls++
	if b.readback.ZoneName != "" {
		return b.readback, nil
	}
	return Readback{ZoneName: zoneName}, nil
}

type staticReplacementFence struct {
	result Result
	err    error
}

func (f staticReplacementFence) Replace(context.Context, Backend, Request) (Result, error) {
	return f.result, f.err
}

func (f staticReplacementFence) Read(ctx context.Context, backend Backend, zoneName string) (Readback, error) {
	return backend.Read(ctx, zoneName)
}

func TestUnixSocketServerValidatesAndDispatchesOnlyTheWriterContract(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	backend := &testGatewayBackend{}
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	result, err := gateway.Replace(ctx, request)
	if err != nil || !result.Applied {
		t.Fatalf("server Replace result/error = %#v/%v", result, err)
	}
	readback, err := gateway.Read(ctx, request.ZoneName)
	if err != nil {
		t.Fatalf("server Read error: %v", err)
	}
	if err := VerifyReadback(request, readback); err != nil {
		t.Fatalf("server read-back failed exact verification: %v", err)
	}
	if backend.request.ZoneID != request.ZoneID {
		t.Fatalf("backend received zone %q, want %q", backend.request.ZoneID, request.ZoneID)
	}

	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRecoversExpiredUnresolvedFenceByExactReadback(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			canonical.ZoneName: newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{}),
		},
	})
	if err != nil {
		t.Fatalf("encode unresolved fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write unresolved fence state: %v", err)
	}

	backend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	fence, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	result, err := gateway.Replace(ctx, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("expired recovery result/error = %#v/%v, want idempotent read-only success", result, err)
	}
	if backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("expired recovery backend replace/read calls = %d/%d, want 0/1", backend.calls, backend.readCalls)
	}

	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRecoversExpiredForwardFenceByObservation(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			canonical.ZoneName: newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{}),
		},
	})
	if err != nil {
		t.Fatalf("encode unresolved fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write unresolved fence state: %v", err)
	}

	forward := request
	forward.DeliveryID = "delivery-forward-expired"
	forward.IdempotencyKey = "delivery-forward-expired-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward.RecordSets = append([]RecordSet(nil), request.RecordSets...)
	forward = requestWithSOASerial(forward, 5)
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
	}
	fence, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	result, err := gateway.Replace(ctx, forward)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 5 {
		t.Fatalf("expired forward recovery result/error = %#v/%v, want idempotent read-only success", result, err)
	}
	if backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("expired forward recovery backend replace/read calls = %d/%d, want 0/1", backend.calls, backend.readCalls)
	}

	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestDurableFenceStoreRejectsUnresolvedRecoveryWithMismatchedAuthorityMarker(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			canonical.ZoneName: newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{}),
		},
	})
	if err != nil {
		t.Fatalf("encode unresolved fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write unresolved fence state: %v", err)
	}

	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	backend := &markerGatewayBackend{
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
		},
		markerPresent: true,
		marker:        AuthorityMarkerPrefix + strings.Repeat("0", sha256HexBytes),
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched-marker unresolved recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 || backend.markerReads != 1 {
		t.Fatalf("mismatched-marker unresolved recovery backend replace/read/marker = %d/%d/%d, want 0/0/1", backend.calls, backend.readCalls, backend.markerReads)
	}
}

func TestDurableFenceStoreRejectsUnresolvedRecoveryWithMissingAuthorityMarker(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			canonical.ZoneName: newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{}),
		},
	})
	if err != nil {
		t.Fatalf("encode unresolved fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write unresolved fence state: %v", err)
	}

	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	backend := &markerGatewayBackend{
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
		},
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("missing-marker unresolved recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 || backend.markerReads != 1 {
		t.Fatalf("missing-marker unresolved recovery backend replace/read/marker = %d/%d/%d, want 0/0/1", backend.calls, backend.readCalls, backend.markerReads)
	}
}

func TestDurableFenceStoreRejectsUnresolvedRecoveryWhenAuthorityMarkerChangesDuringReadback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	fence := newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{})
	marker, ok := fence.authorityMarker()
	if !ok {
		t.Fatal("unresolved test fence did not produce an authority marker")
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			canonical.ZoneName: fence,
		},
	})
	if err != nil {
		t.Fatalf("encode unresolved fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write unresolved fence state: %v", err)
	}

	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	backend := &markerGatewayBackend{
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
		},
		markerPresent:          true,
		marker:                 marker,
		markerAfterReadSet:     true,
		markerAfterReadPresent: true,
		markerAfterRead:        AuthorityMarkerPrefix + strings.Repeat("e", sha256HexBytes),
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("drifted-marker unresolved recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 1 || backend.markerReads != 2 {
		t.Fatalf("drifted-marker unresolved recovery backend replace/read/marker = %d/%d/%d, want 0/1/2", backend.calls, backend.readCalls, backend.markerReads)
	}
}

func TestDurableFenceStoreRejectsForwardRecoveryWithMismatchedAuthorityMarker(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			canonical.ZoneName: newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{}),
		},
	})
	if err != nil {
		t.Fatalf("encode unresolved fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write unresolved fence state: %v", err)
	}

	forward := request
	forward.DeliveryID = "delivery-forward-mismatched-marker"
	forward.IdempotencyKey = "delivery-forward-mismatched-marker-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward.RecordSets = append([]RecordSet(nil), request.RecordSets...)
	forward = requestWithSOASerial(forward, 5)
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	backend := &markerGatewayBackend{
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
		},
		markerPresent: true,
		marker:        AuthorityMarkerPrefix + strings.Repeat("1", sha256HexBytes),
	}
	if _, err := store.Replace(context.Background(), backend, forward); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched-marker forward recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 || backend.markerReads != 1 {
		t.Fatalf("mismatched-marker forward recovery backend replace/read/marker = %d/%d/%d, want 0/0/1", backend.calls, backend.readCalls, backend.markerReads)
	}
}

func TestUnixSocketServerRejectsActiveReplaceWithoutRequestMargin(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	backend := &testGatewayBackend{}
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: 100 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(200 * time.Millisecond).Format(time.RFC3339Nano)
	if _, err := gateway.Replace(ctx, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("near-expiry Replace error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("near-expiry request reached backend replace/read = %d/%d", backend.calls, backend.readCalls)
	}

	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestDurableFenceStoreRejectsActiveReplaceWithoutSkewMargin(t *testing.T) {
	store, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(writerWindowSkewMargin / 2).Format(time.RFC3339Nano)
	backend := &testGatewayBackend{}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("near-expiry direct Replace error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("near-expiry direct Replace reached backend replace/read = %d/%d", backend.calls, backend.readCalls)
	}
}

func TestUnixSocketServerRecoversUnresolvedFenceWithoutRequestMargin(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(200 * time.Millisecond).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize near-expiry request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash near-expiry request: %v", err)
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			canonical.ZoneName: newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{}),
		},
	})
	if err != nil {
		t.Fatalf("encode unresolved fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write unresolved fence state: %v", err)
	}

	backend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	fence, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: 100 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	result, err := gateway.Replace(ctx, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("near-expiry unresolved recovery result/error = %#v/%v, want idempotent read-only success", result, err)
	}
	if backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("near-expiry recovery backend replace/read calls = %d/%d, want 0/1", backend.calls, backend.readCalls)
	}

	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRejectsExpiredCommittedFenceWithoutBackendReadback(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			request.ZoneName: committedTestFence(t, request),
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode committed fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write committed fence state: %v", err)
	}

	backend := &testGatewayBackend{}
	fence, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: 100 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	if _, err := gateway.Replace(ctx, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("expired committed replay without backend readback error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("expired committed replay reached backend replace/read = %d/%d, want 0/1", backend.calls, backend.readCalls)
	}

	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRejectsInvalidBackendReadback(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	backend := &testGatewayBackend{
		readback: Readback{
			ZoneName: "example.com.",
			RecordSets: []RecordSet{{
				Name: "www.other.example.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"},
			}},
		},
	}
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	if _, err := gateway.Read(ctx, "example.com."); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("server Read error = %v, want ErrGatewayRejected", err)
	}
	if backend.readCalls != 1 {
		t.Fatalf("backend read calls = %d, want 1", backend.readCalls)
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerReadWaitsForActiveReplaceFence(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &blockingReplaceBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
		started:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	defer backend.releaseOnce.Do(func() { close(backend.release) })
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	gateway, err := NewUnixSocketGateway(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewUnixSocketGateway returned error: %v", err)
	}
	replaceErr := make(chan error, 1)
	go func() {
		_, err := gateway.Replace(ctx, request)
		replaceErr <- err
	}()
	select {
	case <-backend.started:
	case <-time.After(time.Second):
		t.Fatal("backend replace did not start")
	}
	readResult := make(chan error, 1)
	go func() {
		_, err := gateway.Read(ctx, request.ZoneName)
		readResult <- err
	}()
	select {
	case err := <-readResult:
		t.Fatalf("read completed while replace held the fence: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	backend.releaseOnce.Do(func() { close(backend.release) })
	if err := <-replaceErr; err != nil {
		t.Fatalf("replace after release returned error: %v", err)
	}
	select {
	case err := <-readResult:
		if err != nil {
			t.Fatalf("read after release returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("read did not complete after replace released the fence")
	}
	if backend.readCalls != 2 {
		t.Fatalf("backend read calls = %d, want 2", backend.readCalls)
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRejectsTrailingRequestEnvelope(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	backend := &testGatewayBackend{}
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial writer socket: %v", err)
	}
	trailing := []byte(`{"operation":"read","zoneName":"example.com."}` + "\n" + `{"operation":"read","zoneName":"example.com."}` + "\n")
	if _, err := conn.Write(trailing); err != nil {
		t.Fatalf("write trailing request: %v", err)
	}
	var response gatewayEnvelope
	if err := json.NewDecoder(conn).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	_ = conn.Close()
	if response.Error == "" {
		t.Fatalf("server accepted trailing request envelope: %#v", response)
	}
	if backend.readCalls != 0 || backend.calls != 0 {
		t.Fatalf("server dispatched trailing request: replace/read=%d/%d", backend.calls, backend.readCalls)
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRejectsDelayedTrailingRequestEnvelope(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	backend := &testGatewayBackend{}
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial writer socket: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set socket deadline: %v", err)
	}
	if _, err := conn.Write([]byte(`{"operation":"read","zoneName":"example.com."}` + "\n")); err != nil {
		t.Fatalf("write first request: %v", err)
	}
	time.Sleep(trailingResponseWait / 2)
	if _, err := conn.Write([]byte(`{"operation":"read","zoneName":"example.com."}` + "\n")); err != nil {
		t.Fatalf("write delayed trailing request: %v", err)
	}
	var response gatewayEnvelope
	if err := json.NewDecoder(conn).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	_ = conn.Close()
	if response.Error == "" {
		t.Fatalf("server accepted delayed trailing request envelope: %#v", response)
	}
	if backend.readCalls != 0 || backend.calls != 0 {
		t.Fatalf("server dispatched delayed trailing request: replace/read=%d/%d", backend.calls, backend.readCalls)
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRejectsUnknownRequestEnvelopeField(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	backend := &testGatewayBackend{}
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial writer socket: %v", err)
	}
	if _, err := conn.Write([]byte(`{"operation":"read","zoneName":"example.com.","unexpected":true}` + "\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	var response gatewayEnvelope
	if err := json.NewDecoder(conn).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	_ = conn.Close()
	if response.Error == "" {
		t.Fatalf("server accepted request with unknown field: %#v", response)
	}
	if backend.readCalls != 0 || backend.calls != 0 {
		t.Fatalf("server dispatched unknown-field request: replace/read=%d/%d", backend.calls, backend.readCalls)
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRejectsDuplicateRequestEnvelopeFields(t *testing.T) {
	baseDir, err := os.MkdirTemp("", "w")
	if err != nil {
		t.Fatalf("create short socket directory: %v", err)
	}
	defer os.RemoveAll(baseDir)
	for _, test := range []struct {
		name string
		body string
	}{
		{
			name: "duplicate top-level zone name",
			body: `{"operation":"read","zoneName":"example.com.","zoneName":"other.example."}`,
		},
		{
			name: "duplicate nested request field",
			body: `{"operation":"replace","request":{"protocol":"hexdns-zone-writer.v1","protocol":"ambiguous"}}`,
		},
		{
			name: "case-variant nested request field",
			body: `{"operation":"replace","request":{"Protocol":"hexdns-zone-writer.v1","protocol":"ambiguous"}}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(baseDir, strings.ReplaceAll(test.name, " ", "-")+".sock")
			listener, err := ListenUnixSocket(socketPath)
			if err != nil {
				t.Fatalf("listen on writer socket: %v", err)
			}
			backend := &testGatewayBackend{}
			fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
			if err != nil {
				t.Fatalf("NewDurableFenceStore returned error: %v", err)
			}
			server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			serveErr := make(chan error, 1)
			go func() { serveErr <- server.Serve(ctx, listener) }()

			conn, err := net.Dial("unix", socketPath)
			if err != nil {
				t.Fatalf("dial writer socket: %v", err)
			}
			if _, err := conn.Write([]byte(test.body + "\n")); err != nil {
				t.Fatalf("write request: %v", err)
			}
			var response gatewayEnvelope
			if err := json.NewDecoder(conn).Decode(&response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			_ = conn.Close()
			if response.Error == "" {
				t.Fatalf("server accepted duplicate-field request: %#v", response)
			}
			if backend.readCalls != 0 || backend.calls != 0 {
				t.Fatalf("server dispatched duplicate-field request: replace/read=%d/%d", backend.calls, backend.readCalls)
			}
			cancel()
			if err := <-serveErr; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown error = %v, want context cancellation", err)
			}
		})
	}
}

func TestUnixSocketServerRejectsMixedRequestEnvelope(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	backend := &testGatewayBackend{}
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: backend, Fence: fence, Timeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx, listener) }()

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial writer socket: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	envelope := gatewayEnvelope{Operation: gatewayOperationRead, ZoneName: request.ZoneName, Request: &request}
	if err := json.NewEncoder(conn).Encode(envelope); err != nil {
		t.Fatalf("encode request: %v", err)
	}
	var response gatewayEnvelope
	if err := json.NewDecoder(conn).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	_ = conn.Close()
	if response.Error == "" {
		t.Fatalf("server accepted mixed request envelope: %#v", response)
	}
	if backend.readCalls != 0 || backend.calls != 0 {
		t.Fatalf("server dispatched mixed request: replace/read=%d/%d", backend.calls, backend.readCalls)
	}
	cancel()
	if err := <-serveErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown error = %v, want context cancellation", err)
	}
}

func TestUnixSocketServerRequiresFence(t *testing.T) {
	socketPath := writerSocketPath(t)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	server := &UnixSocketServer{Backend: &testGatewayBackend{}, Timeout: time.Second}
	if err := server.Serve(context.Background(), listener); err == nil {
		t.Fatal("Serve accepted a nil replacement fence")
	}
}

func TestUnixSocketServerReplaceRequiresFence(t *testing.T) {
	backend := &testGatewayBackend{}
	server := &UnixSocketServer{Backend: backend, Timeout: time.Second}
	if _, err := server.replace(context.Background(), validRequest()); !errors.Is(err, ErrGatewayUnavailable) {
		t.Fatalf("replace error = %v, want ErrGatewayUnavailable", err)
	}
	if backend.calls != 0 {
		t.Fatalf("unfenced replace called backend %d time(s), want 0", backend.calls)
	}
}

func TestUnixSocketServerRejectsUnboundFenceResult(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	server := &UnixSocketServer{
		Backend: &testGatewayBackend{},
		Fence: staticReplacementFence{result: Result{
			Applied: true, DesiredStateHash: strings.Repeat("b", 64), ObservedStateHash: strings.Repeat("b", 64),
		}},
		Timeout: time.Second,
	}
	if _, err := server.replace(context.Background(), request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("unbound fence result error = %v, want ErrGatewayRejected", err)
	}
}

func TestUnixSocketServerRejectsMismatchedFenceResultSOASerial(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	server := &UnixSocketServer{
		Backend: &testGatewayBackend{},
		Fence: staticReplacementFence{result: Result{
			Applied: true, DesiredStateHash: desiredHash, ObservedStateHash: desiredHash, ObservedSOASerial: 99,
		}},
		Timeout: time.Second,
	}
	if _, err := server.replace(context.Background(), request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched fence SOA serial error = %v, want ErrGatewayRejected", err)
	}
}

func TestUnixSocketServerRejectsNetworkListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on TCP loopback: %v", err)
	}
	defer listener.Close()
	fence, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	server := &UnixSocketServer{Backend: &testGatewayBackend{}, Fence: fence, Timeout: time.Second}
	if err := server.Serve(context.Background(), listener); err == nil {
		t.Fatal("Serve accepted a network listener")
	}
}

func TestUnixPeerValidationAcceptsSameUID(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_PEERCRED peer validation is Linux-specific")
	}
	socketPath := writerSocketPath(t)
	listener, err := ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	client, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial writer socket: %v", err)
	}
	defer client.Close()
	var serverConn net.Conn
	select {
	case err := <-acceptErr:
		t.Fatalf("accept writer socket: %v", err)
	case serverConn = <-accepted:
	}
	defer serverConn.Close()
	if err := validateUnixPeer(serverConn); err != nil {
		t.Fatalf("validateUnixPeer rejected same-UID Unix client: %v", err)
	}
}

func TestUnixPeerValidationRejectsNonUnixConnection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_PEERCRED peer validation is Linux-specific")
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if err := validateUnixPeer(left); err == nil {
		t.Fatal("validateUnixPeer accepted a non-Unix connection")
	}
}

func TestDurableFenceStoreReplaysSuccessAndRejectsStaleAfterRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{result: Result{Applied: true, DesiredStateHash: desiredHash, ObservedStateHash: desiredHash, ObservedSOASerial: 4}}
	result, err := store.Replace(context.Background(), backend, request)
	if err != nil || !result.Applied || backend.calls != 1 {
		t.Fatalf("first Replace result/error/calls = %#v/%v/%d", result, err, backend.calls)
	}
	info, err := os.Lstat(statePath)
	if err != nil {
		t.Fatalf("stat persisted fence state: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("persisted fence state mode = %s, want regular 0600", info.Mode())
	}

	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected persisted state: %v", err)
	}
	replayBackend := &testGatewayBackend{readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}}
	replay, err := restarted.Replace(context.Background(), replayBackend, request)
	if err != nil || !replay.Idempotent || replayBackend.calls != 0 || replayBackend.readCalls != 1 || replay.ObservedSOASerial != 4 {
		t.Fatalf("replay result/error/replace/read = %#v/%v/%d/%d", replay, err, replayBackend.calls, replayBackend.readCalls)
	}

	alteredWindow := request
	alteredWindow.NotBefore = now.Add(-30 * time.Second).Format(time.RFC3339Nano)
	alteredWindow.ExpiresAt = now.Add(2 * time.Minute).Format(time.RFC3339Nano)
	if _, err := restarted.Replace(context.Background(), replayBackend, alteredWindow); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("altered-window replay error = %v, want ErrGatewayRejected", err)
	}
	if replayBackend.calls != 0 {
		t.Fatalf("altered-window replay reached backend replace %d times", replayBackend.calls)
	}

	stale := request
	stale.DeliveryID = "delivery-stale"
	stale.IdempotencyKey = "delivery-stale-attempt-1"
	stale.ZoneGeneration--
	stale.FencingToken--
	if _, err := restarted.Replace(context.Background(), replayBackend, stale); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("stale Replace error = %v, want ErrGatewayRejected", err)
	}
	if replayBackend.calls != 0 {
		t.Fatalf("stale request reached backend %d times", replayBackend.calls)
	}

	tokenOnly := request
	tokenOnly.DeliveryID = "delivery-token-only"
	tokenOnly.IdempotencyKey = "delivery-token-only-attempt-1"
	tokenOnly.FencingToken++
	if _, err := restarted.Replace(context.Background(), replayBackend, tokenOnly); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("token-only Replace error = %v, want ErrGatewayRejected", err)
	}
	if replayBackend.calls != 0 {
		t.Fatalf("token-only request reached backend %d times", replayBackend.calls)
	}

	recoveryOnly := request
	recoveryOnly.DeliveryID = "delivery-recovery-only"
	recoveryOnly.IdempotencyKey = "delivery-recovery-only-attempt-1"
	recoveryOnly.RecoveryEpoch++
	recoveryOnly.FencingToken++
	if _, err := restarted.Replace(context.Background(), replayBackend, recoveryOnly); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("recovery-only Replace error = %v, want ErrGatewayRejected", err)
	}
	if replayBackend.calls != 0 {
		t.Fatalf("recovery-only request reached backend %d times", replayBackend.calls)
	}

	epochOnly := request
	epochOnly.DeliveryID = "delivery-epoch-only"
	epochOnly.IdempotencyKey = "delivery-epoch-only-attempt-1"
	epochOnly.ZoneEpoch++
	epochOnly.FencingToken++
	if _, err := restarted.Replace(context.Background(), replayBackend, epochOnly); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("epoch-only Replace error = %v, want ErrGatewayRejected", err)
	}
	if replayBackend.calls != 0 {
		t.Fatalf("epoch-only request reached backend %d times", replayBackend.calls)
	}

	next := request
	next.DeliveryID = "delivery-next"
	next.IdempotencyKey = "delivery-next-attempt-1"
	next.ZoneGeneration++
	next.FencingToken++
	next.RecordSets = append([]RecordSet(nil), request.RecordSets...)
	next = requestWithSOASerial(next, 5)
	advanceBackend := &statefulGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	if _, err := restarted.Replace(context.Background(), advanceBackend, next); err != nil {
		t.Fatalf("newer Replace returned error: %v", err)
	}
	if advanceBackend.calls != 1 {
		t.Fatalf("newer request backend calls = %d, want 1", advanceBackend.calls)
	}
}

func TestDurableFenceStoreRejectsCommittedReplayWithMismatchedAuthorityMarker(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	})
	if err != nil {
		t.Fatalf("encode committed fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write committed fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	backend := &markerGatewayBackend{
		markerPresent: true,
		marker:        AuthorityMarkerPrefix + strings.Repeat("c", sha256HexBytes),
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched-marker committed replay error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 1 || backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("mismatched-marker replay reached marker/replace/read = %d/%d/%d, want 1/0/0", backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsCommittedReplayWithMissingAuthorityMarker(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	})
	if err != nil {
		t.Fatalf("encode committed fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write committed fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	backend := &markerGatewayBackend{}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("missing-marker committed replay error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 1 || backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("missing-marker replay reached marker/replace/read = %d/%d/%d, want 1/0/0", backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreAllowsCommittedReplayWithMatchingAuthorityMarker(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	marker, ok := fence.authorityMarker()
	if !ok {
		t.Fatal("committed test fence did not produce an authority marker")
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	})
	if err != nil {
		t.Fatalf("encode committed fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write committed fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	backend := &markerGatewayBackend{markerPresent: true, marker: marker}
	backend.readback = Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}
	replay, err := store.Replace(context.Background(), backend, request)
	if err != nil || !replay.Applied || !replay.Idempotent || replay.ObservedSOASerial != 4 {
		t.Fatalf("matching-marker committed replay result/error = %#v/%v, want idempotent replay", replay, err)
	}
	if backend.markerReads != 2 || backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("matching-marker replay reached marker/replace/read = %d/%d/%d, want 2/0/1", backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsCommittedReplayWhenAuthorityMarkerChangesDuringReadback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	marker, ok := fence.authorityMarker()
	if !ok {
		t.Fatal("committed test fence did not produce an authority marker")
	}
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	})
	if err != nil {
		t.Fatalf("encode committed fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write committed fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	backend := &markerGatewayBackend{
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
		},
		markerPresent:          true,
		marker:                 marker,
		markerAfterReadSet:     true,
		markerAfterReadPresent: true,
		markerAfterRead:        AuthorityMarkerPrefix + strings.Repeat("d", sha256HexBytes),
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("drifted-marker committed replay error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 2 || backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("drifted-marker replay reached marker/replace/read = %d/%d/%d, want 2/0/1", backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsRestoredOldGenerationBeforeMutation(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	now := time.Now().UTC()
	previous := validRequest()
	previous.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	previous.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &statefulGatewayBackend{}
	if _, err := store.Replace(context.Background(), backend, previous); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}
	restoredSnapshot, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read old fence snapshot: %v", err)
	}

	newer := previous
	newer.DeliveryID = "delivery-newer-before-restore"
	newer.IdempotencyKey = "delivery-newer-before-restore-attempt-1"
	newer.ZoneGeneration++
	newer.FencingToken++
	newer.RecordSets = append([]RecordSet(nil), previous.RecordSets...)
	newer = requestWithSOASerial(newer, 5)
	if _, err := store.Replace(context.Background(), backend, newer); err != nil {
		t.Fatalf("newer Replace returned error: %v", err)
	}
	if backend.calls != 2 {
		t.Fatalf("backend calls after newer commit = %d, want 2", backend.calls)
	}

	if err := os.WriteFile(statePath, restoredSnapshot, 0o600); err != nil {
		t.Fatalf("restore old fence snapshot: %v", err)
	}
	restored, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected restored old state: %v", err)
	}
	if _, err := restored.Replace(context.Background(), backend, previous); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("restored exact old replay error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 2 {
		t.Fatalf("restored old replay mutated backend %d times, want 2", backend.calls)
	}

	if _, err := restored.Replace(context.Background(), backend, newer); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("restored stale advance error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 2 {
		t.Fatalf("restored stale advance mutated backend %d times, want 2", backend.calls)
	}
}

func TestDurableFenceStoreSerializesIndependentStoresWithLock(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	firstStore, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("first NewDurableFenceStore returned error: %v", err)
	}
	secondStore, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("second NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(5 * time.Minute).Format(time.RFC3339Nano)
	firstBackend := &blockingReplaceBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
		started:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	firstDone := make(chan error, 1)
	go func() {
		_, err := firstStore.Replace(context.Background(), firstBackend, request)
		firstDone <- err
	}()
	select {
	case <-firstBackend.started:
	case <-time.After(time.Second):
		t.Fatal("first backend mutation did not start")
	}

	next := request
	next.DeliveryID = "delivery-2"
	next.IdempotencyKey = "delivery-2-attempt-1"
	next.ZoneGeneration++
	next.FencingToken++
	next.RecordSets = append([]RecordSet(nil), request.RecordSets...)
	next = requestWithSOASerial(next, 5)
	secondBackend := &notifyingReplaceBackend{
		called:   make(chan struct{}, 1),
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	secondDone := make(chan error, 1)
	go func() {
		_, err := secondStore.Replace(context.Background(), secondBackend, next)
		secondDone <- err
	}()
	select {
	case <-secondBackend.called:
		t.Fatal("second independent store reached backend before the first store released the durable lock")
	case <-time.After(50 * time.Millisecond):
	}

	close(firstBackend.release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first Replace returned error: %v", err)
	}
	select {
	case <-secondBackend.called:
	case <-time.After(time.Second):
		t.Fatal("second backend mutation did not start after durable lock release")
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second Replace returned error: %v", err)
	}
}

func TestDurableFenceStoreRejectsSOASerialRegressionOnAdvance(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{}, request); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}
	for _, test := range []struct {
		name   string
		serial int
	}{
		{name: "same serial", serial: 4},
		{name: "lower serial", serial: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := request
			candidate.DeliveryID = "delivery-serial-" + strings.ReplaceAll(test.name, " ", "-")
			candidate.IdempotencyKey = candidate.DeliveryID + "-attempt-1"
			candidate.ZoneGeneration++
			candidate.FencingToken++
			candidate = requestWithSOASerial(candidate, test.serial)
			backend := &testGatewayBackend{}
			if _, err := store.Replace(context.Background(), backend, candidate); !errors.Is(err, ErrGatewayRejected) {
				t.Fatalf("serial regression Replace error = %v, want ErrGatewayRejected", err)
			}
			if backend.calls != 0 || backend.readCalls != 0 {
				t.Fatalf("serial regression reached backend replace/read = %d/%d", backend.calls, backend.readCalls)
			}
		})
	}
}

func TestDurableFenceStoreRejectsEmptyFenceWhenBackendAuthorityMarkerExists(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &markerGatewayBackend{markerPresent: true, marker: AuthorityMarkerPrefix + strings.Repeat("a", 64)}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("empty-fence backend-marker Replace error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 1 || backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("empty-fence backend marker reached marker/replace/read = %d/%d/%d, want 1/0/0", backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsMarkerReaderWithoutCompareBeforeMutation(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &markerReaderOnlyBackend{}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("marker-reader-only Replace error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 1 || backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("marker-reader-only backend reached marker/replace/read = %d/%d/%d, want 1/0/0", backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsCommittedMutationWhenAuthorityMarkerDriftsAfterReplace(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(request, desiredHash)
	if err != nil {
		t.Fatalf("marker request: %v", err)
	}
	driftedMarker := AuthorityMarkerPrefix + strings.Repeat("e", sha256HexBytes)
	backend := &markerGatewayBackend{
		testGatewayBackend:        testGatewayBackend{readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}},
		markerAfterReplaceSet:     true,
		markerAfterReplacePresent: true,
		markerAfterReplace:        driftedMarker,
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("post-replace authority-marker drift error = %v, want ErrGatewayRejected", err)
	}
	if backend.replaceAfterCalls != 1 || backend.calls != 1 || backend.markerReads != 2 {
		t.Fatalf("post-replace drift replace/inner/marker reads = %d/%d/%d, want 1/1/2", backend.replaceAfterCalls, backend.calls, backend.markerReads)
	}
	if backend.lastExpectedPresent || backend.lastExpectedMarker != "" {
		t.Fatalf("empty-fence replace expected marker = %q/%t, want empty/false", backend.lastExpectedMarker, backend.lastExpectedPresent)
	}
	if backend.marker != driftedMarker || backend.marker == expectedMarker {
		t.Fatalf("test backend marker = %q, want drift distinct from %q", backend.marker, expectedMarker)
	}
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected post-replace drift state: %v", err)
	}
	state, err := restarted.load()
	if err != nil {
		t.Fatalf("load post-replace drift state: %v", err)
	}
	if zone := state.Zones[request.ZoneName]; zone.Status != fenceStatusUncertain || zone.Result != (Result{}) {
		t.Fatalf("post-replace drift persisted status/result = %q/%#v, want uncertain zero result", zone.Status, zone.Result)
	}
}

func TestDurableFenceStoreRejectsMismatchedBackendAuthorityMarkerBeforeAdvance(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{}, request); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}
	candidate := request
	candidate.DeliveryID = "delivery-marker-mismatch"
	candidate.IdempotencyKey = "delivery-marker-mismatch-attempt-1"
	candidate.ZoneGeneration++
	candidate.FencingToken++
	candidate = requestWithSOASerial(candidate, 5)
	backend := &markerGatewayBackend{markerPresent: true, marker: AuthorityMarkerPrefix + strings.Repeat("b", 64)}
	if _, err := store.Replace(context.Background(), backend, candidate); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched backend marker Replace error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 1 || backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("mismatched backend marker reached marker/replace/read = %d/%d/%d, want 1/0/0", backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsMissingBackendAuthorityMarkerBeforeAdvance(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{}, request); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}
	candidate := request
	candidate.DeliveryID = "delivery-marker-missing"
	candidate.IdempotencyKey = "delivery-marker-missing-attempt-1"
	candidate.ZoneGeneration++
	candidate.FencingToken++
	candidate = requestWithSOASerial(candidate, 5)
	backend := &markerGatewayBackend{}
	if _, err := store.Replace(context.Background(), backend, candidate); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("missing backend marker Replace error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 1 || backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("missing backend marker reached marker/replace/read = %d/%d/%d, want 1/0/0", backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsBackendAuthorityMarkerDriftBeforeReplace(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{}, request); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, ok := newZoneFence(fenceStatusCommitted, request, desiredHash, Result{}).authorityMarker()
	if !ok {
		t.Fatal("expected committed fence authority marker")
	}
	canonicalPrevious, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize previous request: %v", err)
	}
	candidate := request
	candidate.DeliveryID = "delivery-marker-drift"
	candidate.IdempotencyKey = "delivery-marker-drift-attempt-1"
	candidate.ZoneGeneration++
	candidate.FencingToken++
	candidate = requestWithSOASerial(candidate, 5)
	backend := &markerGatewayBackend{
		markerPresent:          true,
		marker:                 expectedMarker,
		markerAfterReadSet:     true,
		markerAfterReadPresent: true,
		markerAfterRead:        AuthorityMarkerPrefix + strings.Repeat("d", sha256HexBytes),
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: canonicalPrevious.ZoneName, RecordSets: canonicalPrevious.RecordSets},
		},
	}
	_, err = store.Replace(context.Background(), backend, candidate)
	if !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("drifted backend marker Replace error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 1 || backend.replaceAfterCalls != 1 || backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("drifted backend marker reached marker/compare/replace/read = %d/%d/%d/%d with error %v, want 1/1/0/1", backend.markerReads, backend.replaceAfterCalls, backend.calls, backend.readCalls, err)
	}
	if backend.lastExpectedMarker != expectedMarker || !backend.lastExpectedPresent {
		t.Fatalf("backend compare expectation = %q/%t, want %q/true", backend.lastExpectedMarker, backend.lastExpectedPresent, expectedMarker)
	}
}

func TestDurableFenceStoreRejectsUnsafePreexistingLock(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	if err := os.WriteFile(statePath+".lock", []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("write unsafe lock path: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error before lock use: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &testGatewayBackend{}
	if _, err := store.Replace(context.Background(), backend, request); err == nil {
		t.Fatal("Replace accepted an unsafe preexisting lock path")
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("unsafe lock reached backend replace/read = %d/%d, want 0/0", backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreOwnsFreshIdempotencyFlag(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{
		result: Result{
			Applied: true, Idempotent: true,
			DesiredStateHash: desiredHash, ObservedStateHash: desiredHash, ObservedSOASerial: 4,
		},
	}
	result, err := store.Replace(context.Background(), backend, request)
	if err != nil || !result.Applied || result.Idempotent {
		t.Fatalf("fresh Replace result/error = %#v/%v, want applied non-idempotent", result, err)
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read fence state: %v", err)
	}
	var persisted fenceState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode fence state: %v", err)
	}
	zone := persisted.Zones[request.ZoneName]
	if persisted.Version != fenceStoreVersion || zone.Protocol != ProtocolVersion || zone.CanonicalizerVersion != CanonicalizerVersion {
		t.Fatalf("persisted fence version binding = version %d protocol %q canonicalizer %q", persisted.Version, zone.Protocol, zone.CanonicalizerVersion)
	}
	if zone.DesiredSOASerial != 4 {
		t.Fatalf("persisted desired SOA serial = %d, want 4", zone.DesiredSOASerial)
	}
	if zone.Result.Idempotent {
		t.Fatalf("persisted fresh result retained backend idempotent claim: %#v", zone.Result)
	}
	replayBackend := &testGatewayBackend{readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}}
	replay, err := store.Replace(context.Background(), replayBackend, request)
	if err != nil || !replay.Idempotent {
		t.Fatalf("replay result/error = %#v/%v, want idempotent replay", replay, err)
	}
}

func TestDurableFenceStoreMigratesLegacyV1FenceVersionBinding(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Protocol = ""
	fence.CanonicalizerVersion = ""
	persisted := fenceState{
		Version: fenceStoreLegacyV1,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode legacy fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write legacy fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected legacy v1 fence state: %v", err)
	}
	backend := &testGatewayBackend{readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}}
	replay, err := store.Replace(context.Background(), backend, request)
	if err != nil || !replay.Idempotent {
		t.Fatalf("legacy replay result/error = %#v/%v, want idempotent replay", replay, err)
	}
}

func TestDurableFenceStoreMigratesLegacyV2DesiredSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.DesiredSOASerial = 0
	persisted := fenceState{
		Version: fenceStoreLegacyV2,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode legacy v2 fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write legacy v2 fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected legacy v2 fence state: %v", err)
	}
	backend := &testGatewayBackend{readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}}
	replay, err := store.Replace(context.Background(), backend, request)
	if err != nil || !replay.Idempotent || replay.ObservedSOASerial != 4 {
		t.Fatalf("legacy v2 replay result/error = %#v/%v, want migrated idempotent serial 4", replay, err)
	}
}

func TestDurableFenceStoreRejectsPersistedCommittedIdempotentResult(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Result.Idempotent = true
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a committed state with persisted idempotent result")
	}
}

func TestDurableFenceStoreRejectsFutureDatedFenceState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.UpdatedAt = time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano)
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a future-dated fence state")
	}
}

func TestDurableFenceStoreRejectsBackdatedFenceState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	notBefore, err := time.Parse(time.RFC3339Nano, fence.NotBefore)
	if err != nil {
		t.Fatalf("parse notBefore: %v", err)
	}
	fence.UpdatedAt = notBefore.Add(-time.Second).Format(time.RFC3339Nano)
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a backdated fence state")
	}
}

func TestDurableFenceStoreRejectsZoneIDReuseAcrossZoneNames(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{result: Result{Applied: true, DesiredStateHash: desiredHash, ObservedStateHash: desiredHash, ObservedSOASerial: 4}}
	if _, err := store.Replace(context.Background(), backend, request); err != nil {
		t.Fatalf("first Replace returned error: %v", err)
	}

	conflict := request
	conflict.DeliveryID = "delivery-zone-id-reuse"
	conflict.IdempotencyKey = "delivery-zone-id-reuse-attempt-1"
	conflict.ZoneName = "other.example."
	conflict.ZoneGeneration++
	conflict.FencingToken++
	conflict.RecordSets = []RecordSet{
		{Name: "www.other.example.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"}},
		{Name: "other.example.", Type: "SOA", TTL: 300, Values: []string{"ns1.other.example. hostmaster.other.example. 5 3600 600 86400 300"}},
	}
	reuseBackend := &testGatewayBackend{}
	if _, err := store.Replace(context.Background(), reuseBackend, conflict); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("zone ID reuse across names error = %v, want ErrGatewayRejected", err)
	}
	if reuseBackend.calls != 0 || reuseBackend.readCalls != 0 {
		t.Fatalf("zone ID reuse reached backend replace/read = %d/%d", reuseBackend.calls, reuseBackend.readCalls)
	}
}

func TestDurableFenceStoreRejectsMixedFenceRegressions(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	request.RecoveryEpoch = 2
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{}, request); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}

	tests := []struct {
		name string
		edit func(*Request)
	}{
		{
			name: "newer generation with stale token",
			edit: func(candidate *Request) {
				candidate.ZoneGeneration++
				candidate.FencingToken--
			},
		},
		{
			name: "newer zone epoch with stale recovery epoch",
			edit: func(candidate *Request) {
				candidate.ZoneEpoch++
				candidate.RecoveryEpoch--
				candidate.ZoneGeneration++
				candidate.FencingToken++
			},
		},
		{
			name: "newer recovery epoch with stale zone epoch",
			edit: func(candidate *Request) {
				candidate.ZoneEpoch--
				candidate.RecoveryEpoch++
				candidate.ZoneGeneration++
				candidate.FencingToken++
			},
		},
		{
			name: "newer zone epoch with stale generation",
			edit: func(candidate *Request) {
				candidate.ZoneEpoch++
				candidate.ZoneGeneration--
				candidate.FencingToken++
			},
		},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := request
			candidate.DeliveryID = fmt.Sprintf("delivery-mixed-regression-%d", index)
			candidate.IdempotencyKey = fmt.Sprintf("delivery-mixed-regression-%d-attempt-1", index)
			test.edit(&candidate)
			backend := &testGatewayBackend{}
			if _, err := store.Replace(context.Background(), backend, candidate); !errors.Is(err, ErrGatewayRejected) {
				t.Fatalf("Replace error = %v, want ErrGatewayRejected", err)
			}
			if backend.calls != 0 || backend.readCalls != 0 {
				t.Fatalf("mixed fence regression reached backend replace/read = %d/%d", backend.calls, backend.readCalls)
			}
		})
	}
}

func TestDurableFenceStoreRejectsOverlappingEpochTransition(t *testing.T) {
	store, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(5 * time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{}, request); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}

	for _, test := range []struct {
		name string
		edit func(*Request)
	}{
		{
			name: "zone epoch",
			edit: func(candidate *Request) {
				candidate.ZoneEpoch++
			},
		},
		{
			name: "recovery epoch",
			edit: func(candidate *Request) {
				candidate.RecoveryEpoch++
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := request
			candidate.DeliveryID = "delivery-overlap-" + strings.ReplaceAll(test.name, " ", "-")
			candidate.IdempotencyKey = candidate.DeliveryID + "-attempt-1"
			candidate.ZoneGeneration++
			candidate.FencingToken++
			candidate = requestWithSOASerial(candidate, 5)
			test.edit(&candidate)
			backend := &testGatewayBackend{}
			if _, err := store.Replace(context.Background(), backend, candidate); !errors.Is(err, ErrGatewayRejected) {
				t.Fatalf("overlapping %s transition error = %v, want ErrGatewayRejected", test.name, err)
			}
			if backend.calls != 0 || backend.readCalls != 0 {
				t.Fatalf("overlapping %s transition reached backend replace/read = %d/%d", test.name, backend.calls, backend.readCalls)
			}
		})
	}
}

func TestDurableFenceStoreAllowsEpochTransitionAfterPriorWindowExpires(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			request.ZoneName: committedTestFence(t, request),
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode committed fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write committed fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}

	next := validRequest()
	next.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	next.ExpiresAt = now.Add(5 * time.Minute).Format(time.RFC3339Nano)
	next.DeliveryID = "delivery-epoch-after-expiry"
	next.IdempotencyKey = "delivery-epoch-after-expiry-attempt-1"
	next.ZoneGeneration++
	next.ZoneEpoch++
	next.FencingToken++
	next.RecordSets = append([]RecordSet(nil), request.RecordSets...)
	next = requestWithSOASerial(next, 5)
	backend := &statefulGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	if _, err := store.Replace(context.Background(), backend, next); err != nil {
		t.Fatalf("post-expiry epoch transition returned error: %v", err)
	}
	if backend.calls != 1 || backend.readCalls != 2 {
		t.Fatalf("post-expiry epoch transition backend replace/read = %d/%d, want 1/2", backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStorePreflightHelpersFailClosedWhenFilesystemLockHeld(t *testing.T) {
	t.Run("committed replay", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "writer-fence.json")
		store, err := NewDurableFenceStore(statePath)
		if err != nil {
			t.Fatalf("NewDurableFenceStore returned error: %v", err)
		}
		request := validRequest()
		now := time.Now().UTC()
		request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
		request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
		if _, err := store.Replace(context.Background(), &testGatewayBackend{}, request); err != nil {
			t.Fatalf("initial Replace returned error: %v", err)
		}
		holdFenceStoreLock(t, statePath)

		canReplay, err := store.CanReplayCommitted(request)
		if err == nil || canReplay {
			t.Fatalf("CanReplayCommitted under filesystem lock = %t/%v, want fail-closed error", canReplay, err)
		}
	})

	t.Run("same request recovery", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "writer-fence.json")
		store, err := NewDurableFenceStore(statePath)
		if err != nil {
			t.Fatalf("NewDurableFenceStore returned error: %v", err)
		}
		request := validRequest()
		now := time.Now().UTC()
		request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
		request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
		if _, err := store.Replace(context.Background(), &testGatewayBackend{err: ErrGatewayUnavailable}, request); err == nil {
			t.Fatal("initial Replace unexpectedly succeeded")
		}
		holdFenceStoreLock(t, statePath)

		canRecover, err := store.CanRecoverUnresolved(request, now)
		if err == nil || canRecover {
			t.Fatalf("CanRecoverUnresolved under filesystem lock = %t/%v, want fail-closed error", canRecover, err)
		}
	})

	t.Run("forward recovery", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "writer-fence.json")
		store, err := NewDurableFenceStore(statePath)
		if err != nil {
			t.Fatalf("NewDurableFenceStore returned error: %v", err)
		}
		request := validRequest()
		now := time.Now().UTC()
		request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
		request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
		if _, err := store.Replace(context.Background(), &testGatewayBackend{err: ErrGatewayUnavailable}, request); err == nil {
			t.Fatal("initial Replace unexpectedly succeeded")
		}
		forward := request
		forward.DeliveryID = "delivery-forward-locked-preflight"
		forward.IdempotencyKey = "delivery-forward-locked-preflight-attempt-1"
		forward.ZoneGeneration++
		forward.RecoveryEpoch++
		forward.FencingToken++
		forward = requestWithSOASerial(forward, 5)
		holdFenceStoreLock(t, statePath)

		canRecover, err := store.CanRecoverForward(forward, now)
		if err == nil || canRecover {
			t.Fatalf("CanRecoverForward under filesystem lock = %t/%v, want fail-closed error", canRecover, err)
		}
	})
}

func holdFenceStoreLock(t *testing.T, statePath string) {
	t.Helper()
	lockPath := statePath + ".lock"
	if err := os.Mkdir(lockPath, 0o700); err != nil {
		t.Fatalf("hold fence store lock: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("release fence store lock: %v", err)
		}
	})
}

func TestDurableFenceStoreRejectsParentCustodyChangeAfterStartup(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatalf("create state dir: %v", err)
	}
	statePath := filepath.Join(stateDir, "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	targetDir := filepath.Join(root, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatalf("create symlink target dir: %v", err)
	}
	if err := os.Remove(stateDir); err != nil {
		t.Fatalf("remove state dir: %v", err)
	}
	if err := os.Symlink(targetDir, stateDir); err != nil {
		t.Fatalf("replace state dir with symlink: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &testGatewayBackend{}
	if _, err := store.Replace(context.Background(), backend, request); err == nil {
		t.Fatal("Replace accepted a symlinked fence state parent")
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("unsafe parent reached backend replace/read = %d/%d", backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsSymlinkedAncestor(t *testing.T) {
	root := t.TempDir()
	targetRoot := filepath.Join(root, "target")
	if err := os.Mkdir(targetRoot, 0o700); err != nil {
		t.Fatalf("create target root: %v", err)
	}
	linkRoot := filepath.Join(root, "link-root")
	if err := os.Symlink(targetRoot, linkRoot); err != nil {
		t.Fatalf("create symlinked ancestor: %v", err)
	}
	stateDir := filepath.Join(linkRoot, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatalf("create state dir through symlinked ancestor: %v", err)
	}
	statePath := filepath.Join(stateDir, "writer-fence.json")
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a symlinked state ancestor")
	}
}

func TestDurableFenceStoreRejectsWritableAncestor(t *testing.T) {
	root := t.TempDir()
	writableRoot := filepath.Join(root, "writable-root")
	if err := os.Mkdir(writableRoot, 0o700); err != nil {
		t.Fatalf("create writable ancestor: %v", err)
	}
	stateDir := filepath.Join(writableRoot, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatalf("create state dir: %v", err)
	}
	if err := os.Chmod(writableRoot, 0o777); err != nil {
		t.Fatalf("chmod writable ancestor: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableRoot, 0o700)
	})
	if _, err := NewDurableFenceStore(filepath.Join(stateDir, "writer-fence.json")); err == nil {
		t.Fatal("NewDurableFenceStore accepted a non-sticky group/world-writable state ancestor")
	}
}

func TestDurableFenceStoreRejectsNonCanonicalPath(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatalf("create state dir: %v", err)
	}
	uncleanPath := stateDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "state" + string(filepath.Separator) + "writer-fence.json"
	tests := []struct {
		name string
		path string
	}{
		{name: "spaced", path: filepath.Join(stateDir, "writer-fence.json") + " "},
		{name: "unclean", path: uncleanPath},
		{name: "root-parent", path: "/writer-fence.json"},
		{name: "directory", path: filepath.Join(stateDir, ".")},
		{name: "invalid-utf8", path: filepath.Join(stateDir, "writer"+string([]byte{0xff})+"-fence.json")},
		{name: "replacement-rune", path: filepath.Join(stateDir, "writer\ufffd-fence.json")},
		{name: "control-character", path: filepath.Join(stateDir, "writer\f-fence.json")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewDurableFenceStore(test.path); err == nil {
				t.Fatalf("NewDurableFenceStore accepted %s path %q", test.name, test.path)
			}
		})
	}
}

func TestDurableFenceStoreRejectsSymlinkStateFile(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target.json")
	if err := os.WriteFile(targetPath, []byte(`{"version":1,"zones":{}}`), 0o600); err != nil {
		t.Fatalf("write target state file: %v", err)
	}
	statePath := filepath.Join(dir, "writer-fence.json")
	if err := os.Symlink(targetPath, statePath); err != nil {
		t.Fatalf("create state symlink: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a symlinked state file")
	}
}

func TestDurableFenceStoreRejectsTrailingStateDocument(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	if err := os.WriteFile(statePath, []byte(`{"version":1,"zones":{}}`+"\n"+`{"version":1,"zones":{}}`), 0o600); err != nil {
		t.Fatalf("write trailing state file: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a trailing state document")
	}
}

func TestDurableFenceStoreRejectsInvalidUpdatedAt(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{result: Result{Applied: true, DesiredStateHash: desiredHash, ObservedStateHash: desiredHash, ObservedSOASerial: 4}}
	if _, err := store.Replace(context.Background(), backend, request); err != nil {
		t.Fatalf("Replace returned error: %v", err)
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read fence state: %v", err)
	}
	var persisted fenceState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode fence state: %v", err)
	}
	for key, zone := range persisted.Zones {
		zone.UpdatedAt = "2026-07-21 00:00:00"
		persisted.Zones[key] = zone
	}
	data, err = json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write corrupted fence state: %v", err)
	}

	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a fence with invalid updatedAt")
	}
}

func TestDurableFenceStoreRejectsStateWithoutStatus(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Status = ""
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a fence without a status")
	}
}

func TestDurableFenceStoreRejectsTamperedVersionBinding(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*zoneFence)
	}{
		{name: "protocol", edit: func(fence *zoneFence) { fence.Protocol = "hexdns.agent.zone-writer/v0" }},
		{name: "canonicalizer", edit: func(fence *zoneFence) { fence.CanonicalizerVersion = "hexdns-dns-v0" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "writer-fence.json")
			request := validRequest()
			fence := committedTestFence(t, request)
			test.edit(&fence)
			persisted := fenceState{
				Version: fenceStoreVersion,
				Zones: map[string]zoneFence{
					fence.ZoneName: fence,
				},
			}
			data, err := json.Marshal(persisted)
			if err != nil {
				t.Fatalf("encode fence state: %v", err)
			}
			if err := os.WriteFile(statePath, data, 0o600); err != nil {
				t.Fatalf("write fence state: %v", err)
			}
			if _, err := NewDurableFenceStore(statePath); err == nil {
				t.Fatal("NewDurableFenceStore accepted a tampered version binding")
			}
		})
	}
}

func TestDurableFenceStoreRejectsNonCanonicalHashState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	hash := strings.ToUpper(strings.Repeat("a", 64))
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			"example.com.": {
				Status: fenceStatusCommitted, Protocol: ProtocolVersion, CanonicalizerVersion: CanonicalizerVersion, DeliveryID: "delivery-1",
				ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 1,
				ZoneEpoch: 1, RecoveryEpoch: 1, FencingToken: 1,
				DesiredStateHash: hash, IdempotencyKey: "delivery-1.zone-1",
				Result:    Result{Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: 1},
				UpdatedAt: "2026-07-21T00:00:00Z",
			},
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted uppercase persisted hashes")
	}
}

func TestDurableFenceStoreRejectsReplayWithMismatchedPersistedSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Result.ObservedSOASerial = 99
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a committed state with mismatched desired/observed SOA serial")
	}
}

func TestDurableFenceStoreRejectsCommittedStateWithoutPersistedWindow(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.NotBefore = ""
	fence.ExpiresAt = ""
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted committed state without a signed window")
	}
}

func TestDurableFenceStoreRejectsCommittedStateWithoutPersistedDeliveryID(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.DeliveryID = ""
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted committed state without a delivery ID")
	}
}

func TestDurableFenceStoreRejectsUnresolvedStateWithoutPersistedDeliveryID(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Status = fenceStatusUncertain
	fence.Result = Result{}
	fence.DeliveryID = ""
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted unresolved state without a delivery ID")
	}
}

func TestDurableFenceStoreRejectsUnresolvedStateWithoutDesiredSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Status = fenceStatusUncertain
	fence.Result = Result{}
	fence.DesiredSOASerial = 0
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted unresolved state without desired SOA serial evidence")
	}
}

func TestDurableFenceStoreRejectsCurrentUnresolvedStateWithLegacyUnknownDesiredSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Status = fenceStatusUncertain
	fence.Result = Result{}
	fence.DesiredSOASerial = legacyUnknownDesiredSOASerial
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted current unresolved state with legacy unknown desired SOA serial")
	}
}

func TestDurableFenceStoreRejectsUnresolvedRetryWithMismatchedDesiredSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	fence := committedTestFence(t, request)
	fence.Status = fenceStatusUncertain
	fence.Result = Result{}
	fence.DesiredSOASerial = 3
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected retained unresolved state before retry validation: %v", err)
	}
	if canRecover, err := store.CanRecoverUnresolved(request, now); err != nil || canRecover {
		t.Fatalf("CanRecoverUnresolved with mismatched desired SOA serial = %t/%v, want false/nil", canRecover, err)
	}
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("unresolved retry with mismatched desired SOA serial error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("mismatched desired SOA serial reached backend replace/read = %d/%d", backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsCommittedStateWithLegacyUnknownDesiredSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.DesiredSOASerial = legacyUnknownDesiredSOASerial
	fence.Result.ObservedSOASerial = legacyUnknownDesiredSOASerial
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted committed state with legacy unknown desired SOA serial")
	}
}

func TestDurableFenceStoreRejectsDuplicateZoneIDState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	left := validRequest()
	right := validRequest()
	right.DeliveryID = "delivery-2"
	right.IdempotencyKey = "delivery-2-attempt-1"
	right.ZoneName = "other.example."
	right.RecordSets = []RecordSet{
		{Name: "www.other.example.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"}},
		{Name: "other.example.", Type: "SOA", TTL: 300, Values: []string{"ns1.other.example. hostmaster.other.example. 5 3600 600 86400 300"}},
	}
	leftFence := committedTestFence(t, left)
	rightFence := committedTestFence(t, right)
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			leftFence.ZoneName:  leftFence,
			rightFence.ZoneName: rightFence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted duplicate zone IDs")
	}
}

func TestDurableFenceStoreRejectsPersistedInvalidZoneIdentity(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.ZoneName = "bad_zone.example."
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted persisted invalid zone identity")
	}
}

func TestDurableFenceStoreRejectsDuplicatePersistedStateFields(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(string) string
	}{
		{
			name: "top-level version",
			edit: func(data string) string {
				return strings.Replace(data, `"version":3`, `"version":0,"version":3`, 1)
			},
		},
		{
			name: "zone fencing token",
			edit: func(data string) string {
				return strings.Replace(data, `"fencingToken":8`, `"fencingToken":0,"fencingToken":8`, 1)
			},
		},
		{
			name: "committed result observed hash",
			edit: func(data string) string {
				return strings.Replace(data, `"observedStateHash":"`, `"observedStateHash":"bad","observedStateHash":"`, 1)
			},
		},
		{
			name: "case-variant committed result observed hash",
			edit: func(data string) string {
				return strings.Replace(data, `"observedStateHash":"`, `"ObservedStateHash":"bad","observedStateHash":"`, 1)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "writer-fence.json")
			request := validRequest()
			fence := committedTestFence(t, request)
			persisted := fenceState{
				Version: fenceStoreVersion,
				Zones: map[string]zoneFence{
					fence.ZoneName: fence,
				},
			}
			data, err := json.Marshal(persisted)
			if err != nil {
				t.Fatalf("encode fence state: %v", err)
			}
			tampered := test.edit(string(data))
			if tampered == string(data) {
				t.Fatalf("test did not tamper fence state: %s", test.name)
			}
			if err := os.WriteFile(statePath, []byte(tampered), 0o600); err != nil {
				t.Fatalf("write fence state: %v", err)
			}
			if _, err := NewDurableFenceStore(statePath); err == nil {
				t.Fatal("NewDurableFenceStore accepted duplicate persisted state fields")
			}
		})
	}
}

func committedTestFence(t *testing.T, request Request) zoneFence {
	t.Helper()
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize request: %v", err)
	}
	hash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	serial, err := ReadbackSOASerial(canonical.ZoneName, Readback{ZoneName: canonical.ZoneName, RecordSets: canonical.RecordSets})
	if err != nil {
		t.Fatalf("extract request SOA serial: %v", err)
	}
	return newZoneFence(fenceStatusCommitted, canonical, hash, Result{
		Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: serial,
	})
}

func TestDurableFenceStoreRejectsWrongOwnerParent(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatalf("create state dir: %v", err)
	}
	chownToDifferentUID(t, stateDir)
	if _, err := NewDurableFenceStore(filepath.Join(stateDir, "writer-fence.json")); err == nil {
		t.Fatal("NewDurableFenceStore accepted a parent owned by another uid")
	}
}

func TestDurableFenceStoreRejectsWrongOwnerStateFile(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "writer-fence.json")
	if err := os.WriteFile(statePath, []byte(`{"version":1,"zones":{}}`), 0o600); err != nil {
		t.Fatalf("write state file: %v", err)
	}
	chownToDifferentUID(t, statePath)
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted a state file owned by another uid")
	}
}

func writeTestClientCert(t *testing.T) (string, string) {
	return writeTestClientCertWithTemplate(t, nil)
}

func writeTestCAFile(t *testing.T) string {
	return writeTestCAFileWithTemplate(t, nil)
}

func writeTestCAFileWithTemplate(t *testing.T, mutate func(*x509.Certificate)) string {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hexdns-zone-writer-ca-test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	if mutate != nil {
		mutate(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatalf("write CA cert: %v", err)
	}
	return caFile
}

func writeTestClientCertWithTemplate(t *testing.T, mutate func(*x509.Certificate)) (string, string) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hexdns-zone-writer-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if mutate != nil {
		mutate(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		t.Fatalf("write client cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}
	return certFile, keyFile
}

func chownToDifferentUID(t *testing.T, path string) {
	t.Helper()
	currentUID := os.Geteuid()
	if currentUID != 0 {
		t.Skip("requires root to validate wrong-owner rejection")
	}
	differentUID := 65534
	if currentUID == differentUID {
		differentUID = 65533
	}
	if err := os.Chown(path, differentUID, differentUID); err != nil {
		t.Fatalf("chown %s to uid %d: %v", path, differentUID, err)
	}
}

func TestSyncDirectoryRejectsSymlinkDirectory(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatalf("create target directory: %v", err)
	}
	symlinkPath := filepath.Join(dir, "state-link")
	if err := os.Symlink(targetDir, symlinkPath); err != nil {
		t.Fatalf("create state directory symlink: %v", err)
	}
	if err := syncDirectory(symlinkPath); err == nil {
		t.Fatal("syncDirectory accepted a symlinked directory")
	}
}

func TestDurableFenceStoreRejectsSameFenceWithDifferentPayload(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &testGatewayBackend{}
	if _, err := store.Replace(context.Background(), backend, request); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}
	conflict := request
	conflict.RecordSets[0].Values = []string{"10.20.30.99"}
	if _, err := store.Replace(context.Background(), backend, conflict); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("conflicting replay error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 1 {
		t.Fatalf("conflicting replay reached backend; calls = %d", backend.calls)
	}
}

func TestDurableFenceStoreRejectsIdempotencyReuseWithDifferentFence(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &testGatewayBackend{}
	if _, err := store.Replace(context.Background(), backend, request); err != nil {
		t.Fatalf("initial Replace returned error: %v", err)
	}

	tests := []struct {
		name string
		edit func(*Request)
	}{
		{name: "delivery", edit: func(candidate *Request) { candidate.DeliveryID = "delivery-reused-key" }},
		{name: "zone generation", edit: func(candidate *Request) { candidate.ZoneGeneration++ }},
		{name: "zone epoch", edit: func(candidate *Request) { candidate.ZoneEpoch++ }},
		{name: "recovery epoch", edit: func(candidate *Request) { candidate.RecoveryEpoch++ }},
		{name: "fencing token", edit: func(candidate *Request) { candidate.FencingToken++ }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := request
			test.edit(&candidate)
			replayBackend := &testGatewayBackend{}
			if _, err := store.Replace(context.Background(), replayBackend, candidate); !errors.Is(err, ErrGatewayRejected) {
				t.Fatalf("Replace error = %v, want ErrGatewayRejected", err)
			}
			if replayBackend.calls != 0 || replayBackend.readCalls != 0 {
				t.Fatalf("reused idempotency reached backend replace/read = %d/%d", replayBackend.calls, replayBackend.readCalls)
			}
		})
	}
	if backend.calls != 1 {
		t.Fatalf("initial backend calls = %d, want 1", backend.calls)
	}
}

func TestDurableFenceStoreRecoversUnresolvedFenceWithExactReadback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	failingBackend := &testGatewayBackend{err: ErrGatewayUnavailable}
	if _, err := store.Replace(context.Background(), failingBackend, request); err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}
	if failingBackend.calls != 1 {
		t.Fatalf("initial backend calls = %d, want 1", failingBackend.calls)
	}

	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	recoveryBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	result, err := restarted.Replace(context.Background(), recoveryBackend, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("recovered result/error = %#v/%v", result, err)
	}
	if recoveryBackend.calls != 0 || recoveryBackend.readCalls != 1 {
		t.Fatalf("recovery backend replace/read calls = %d/%d, want 0/1", recoveryBackend.calls, recoveryBackend.readCalls)
	}

	replayBackend := &testGatewayBackend{readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}}
	replay, err := restarted.Replace(context.Background(), replayBackend, request)
	if err != nil || !replay.Idempotent || replayBackend.calls != 0 || replayBackend.readCalls != 1 {
		t.Fatalf("committed replay result/error/replace/read = %#v/%v/%d/%d", replay, err, replayBackend.calls, replayBackend.readCalls)
	}
}

func TestDurableFenceStoreRejectsUnresolvedRecoveryWithAlteredWindow(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	failingBackend := &testGatewayBackend{err: ErrGatewayUnavailable}
	if _, err := store.Replace(context.Background(), failingBackend, request); err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}

	expiredRetry := request
	expiredRetry.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	expiredRetry.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	recoveryBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	if _, err := restarted.Replace(context.Background(), recoveryBackend, expiredRetry); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("altered-window unresolved recovery error = %v, want ErrGatewayRejected", err)
	}
	if recoveryBackend.calls != 0 || recoveryBackend.readCalls != 0 {
		t.Fatalf("altered-window recovery reached backend replace/read = %d/%d", recoveryBackend.calls, recoveryBackend.readCalls)
	}
}

func TestDurableFenceStoreRecoversExpiredUnresolvedFenceByExactReadback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	fence := newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{})
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write expired unresolved fence state: %v", err)
	}

	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected expired unresolved state before recovery: %v", err)
	}
	recoveryBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	result, err := restarted.Replace(context.Background(), recoveryBackend, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("expired unresolved recovery result/error = %#v/%v, want idempotent exact recovery", result, err)
	}
	if recoveryBackend.calls != 0 || recoveryBackend.readCalls != 1 {
		t.Fatalf("expired unresolved recovery backend replace/read = %d/%d, want 0/1", recoveryBackend.calls, recoveryBackend.readCalls)
	}
}

func TestDurableFenceStoreReplaysExpiredCommittedFence(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			request.ZoneName: committedTestFence(t, request),
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode committed fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write committed fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	replayBackend := &testGatewayBackend{readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)}}
	result, err := store.Replace(context.Background(), replayBackend, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("expired committed replay result/error = %#v/%v, want idempotent stored result", result, err)
	}
	if replayBackend.calls != 0 || replayBackend.readCalls != 1 {
		t.Fatalf("expired committed replay reached backend replace/read = %d/%d, want 0/1", replayBackend.calls, replayBackend.readCalls)
	}
}

func TestDurableFenceStoreRejectsUnresolvedRecoveryWithMismatchedSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{err: ErrGatewayUnavailable}, request); err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	recoveryBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...), SOASerial: 51},
	}
	if _, err := restarted.Replace(context.Background(), recoveryBackend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched SOA serial recovery error = %v, want ErrGatewayRejected", err)
	}
	if recoveryBackend.calls != 0 || recoveryBackend.readCalls != 1 {
		t.Fatalf("recovery backend replace/read calls = %d/%d, want 0/1", recoveryBackend.calls, recoveryBackend.readCalls)
	}
}

func TestDurableFenceStoreRejectsReadDuringUnresolvedFence(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{err: ErrGatewayUnavailable}, request); err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}
	readBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	if _, err := store.Read(context.Background(), readBackend, request.ZoneName); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("read during unresolved fence error = %v, want ErrGatewayRejected", err)
	}
	if readBackend.readCalls != 0 {
		t.Fatalf("unresolved read reached backend %d time(s), want 0", readBackend.readCalls)
	}
}

func TestDurableFenceStoreRejectsNonCanonicalReadZoneBeforeBackend(t *testing.T) {
	store, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	if _, err := store.Read(context.Background(), backend, "EXAMPLE.COM."); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("uppercase read request error = %v, want ErrInvalidRequest", err)
	}
	if backend.readCalls != 0 {
		t.Fatalf("uppercase read reached backend %d time(s), want 0", backend.readCalls)
	}
	readback, err := store.Read(context.Background(), backend, request.ZoneName)
	if err != nil {
		t.Fatalf("Read returned error: %v", err)
	}
	if backend.readZone != request.ZoneName {
		t.Fatalf("backend read zone = %q, want canonical %q", backend.readZone, request.ZoneName)
	}
	if readback.ZoneName != request.ZoneName {
		t.Fatalf("readback zone = %q, want %q", readback.ZoneName, request.ZoneName)
	}
}

func TestDurableFenceStoreRejectsInvalidBackendReadback(t *testing.T) {
	store, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	backend := &testGatewayBackend{
		readback: Readback{
			ZoneName: "other.example.",
			RecordSets: []RecordSet{{
				Name: "other.example.", Type: "SOA", TTL: 300,
				Values: []string{"ns1.other.example. hostmaster.other.example. 1 3600 600 86400 300"},
			}},
		},
	}
	if _, err := store.Read(context.Background(), backend, request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("invalid backend readback error = %v, want ErrInvalidReadback", err)
	}
	if backend.readCalls != 1 {
		t.Fatalf("backend read calls = %d, want 1", backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsCaseVariantBackendReadbackRRsetIdentity(t *testing.T) {
	tests := []struct {
		name    string
		readset RecordSet
	}{
		{
			name: "uppercase owner",
			readset: RecordSet{
				Name: "WWW.EXAMPLE.COM.", Type: "A", TTL: 300,
				Values: []string{"10.20.30.40"},
			},
		},
		{
			name: "lowercase type",
			readset: RecordSet{
				Name: "www.example.com.", Type: "a", TTL: 300,
				Values: []string{"10.20.30.40"},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
			if err != nil {
				t.Fatalf("NewDurableFenceStore returned error: %v", err)
			}
			request := validRequest()
			backend := &testGatewayBackend{
				readback: Readback{
					ZoneName: request.ZoneName,
					RecordSets: []RecordSet{
						test.readset,
						{
							Name: "example.com.", Type: "SOA", TTL: 300,
							Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"},
						},
					},
				},
			}
			if _, err := store.Read(context.Background(), backend, request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("case-variant backend readback error = %v, want ErrInvalidReadback", err)
			}
			if backend.readCalls != 1 {
				t.Fatalf("backend read calls = %d, want 1", backend.readCalls)
			}
		})
	}
}

func TestDurableFenceStoreRejectsCaseVariantBackendReadbackZoneName(t *testing.T) {
	store, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	backend := &testGatewayBackend{
		readback: Readback{
			ZoneName:   "EXAMPLE.COM.",
			RecordSets: append([]RecordSet(nil), request.RecordSets...),
		},
	}
	if _, err := store.Read(context.Background(), backend, request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("case-variant readback zone error = %v, want ErrInvalidReadback", err)
	}
	if backend.readCalls != 1 {
		t.Fatalf("backend read calls = %d, want 1", backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsReadbackWithoutSerialEvidence(t *testing.T) {
	store, err := NewDurableFenceStore(filepath.Join(t.TempDir(), "writer-fence.json"))
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName},
	}
	if _, err := store.Read(context.Background(), backend, request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("missing-serial backend readback error = %v, want ErrInvalidReadback", err)
	}
	if backend.readCalls != 1 {
		t.Fatalf("backend read calls = %d, want 1", backend.readCalls)
	}
}

func TestDurableFenceStoreQuarantinesUnresolvedFenceWithoutBlindReplay(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{err: ErrGatewayUnavailable}, request); err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}

	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	mismatchBackend := &testGatewayBackend{
		readback: Readback{
			ZoneName: request.ZoneName,
			RecordSets: []RecordSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.99"}},
				request.RecordSets[1],
			},
		},
	}
	if _, err := restarted.Replace(context.Background(), mismatchBackend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("unresolved exact retry error = %v, want ErrGatewayRejected", err)
	}
	if mismatchBackend.calls != 0 || mismatchBackend.readCalls != 1 {
		t.Fatalf("mismatch backend replace/read calls = %d/%d, want 0/1", mismatchBackend.calls, mismatchBackend.readCalls)
	}

	newer := request
	newer.DeliveryID = "delivery-newer"
	newer.IdempotencyKey = "delivery-newer-attempt-1"
	newer.ZoneGeneration++
	newer.FencingToken++
	newerBackend := &testGatewayBackend{}
	if _, err := restarted.Replace(context.Background(), newerBackend, newer); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("newer retry over unresolved fence error = %v, want ErrGatewayRejected", err)
	}
	if newerBackend.calls != 0 || newerBackend.readCalls != 0 {
		t.Fatalf("newer request reached backend replace/read = %d/%d", newerBackend.calls, newerBackend.readCalls)
	}

	forward := request
	forward.DeliveryID = "delivery-forward-recovery"
	forward.IdempotencyKey = "delivery-forward-recovery-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward.RecordSets = append([]RecordSet(nil), request.RecordSets...)
	forward = requestWithSOASerial(forward, 5)
	forwardBackend := &testGatewayBackend{
		readback: Readback{
			ZoneName: request.ZoneName,
			RecordSets: []RecordSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.99"}},
				forward.RecordSets[1],
			},
		},
	}
	if _, err := restarted.Replace(context.Background(), forwardBackend, forward); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched forward recovery error = %v, want ErrGatewayRejected", err)
	}
	if forwardBackend.calls != 0 || forwardBackend.readCalls != 0 {
		t.Fatalf("active-window forward recovery backend replace/read = %d/%d, want 0/0", forwardBackend.calls, forwardBackend.readCalls)
	}
}

func TestDurableFenceStoreCommitsObservedForwardRecoveryWithoutMutation(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	fence := newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{})
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode expired unresolved fence: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write expired unresolved fence: %v", err)
	}
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	forward := request
	forward.DeliveryID = "delivery-forward-recovery"
	forward.IdempotencyKey = "delivery-forward-recovery-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward = requestWithSOASerial(forward, 5)
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
	}
	result, err := restarted.Replace(context.Background(), backend, forward)
	if err != nil {
		t.Fatalf("forward recovery result/error = %#v/%v", result, err)
	}
	if backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("forward recovery backend replace/read = %d/%d, want 0/1", backend.calls, backend.readCalls)
	}
	if !result.Applied || !result.Idempotent || result.ObservedSOASerial != 5 {
		t.Fatalf("forward recovery result = %#v, want idempotent observed serial 5", result)
	}

	persistedData, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read fence state: %v", err)
	}
	var recovered fenceState
	if err := json.Unmarshal(persistedData, &recovered); err != nil {
		t.Fatalf("decode fence state: %v", err)
	}
	zone := recovered.Zones[forward.ZoneName]
	if zone.Status != fenceStatusCommitted || zone.DeliveryID != forward.DeliveryID || zone.RecoveryEpoch != forward.RecoveryEpoch {
		t.Fatalf("persisted forward recovery fence = %#v", zone)
	}
	if !zone.Result.Applied || zone.Result.Idempotent || zone.Result.ObservedSOASerial != 5 {
		t.Fatalf("persisted forward recovery result = %#v, want committed non-replay serial 5", zone.Result)
	}
}

func TestDurableFenceStoreRejectsForwardRecoveryWithoutBackendAuthorityMarker(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	fence := newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{})
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode expired unresolved fence: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write expired unresolved fence: %v", err)
	}
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	forward := request
	forward.DeliveryID = "delivery-forward-missing-marker"
	forward.IdempotencyKey = "delivery-forward-missing-marker-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward = requestWithSOASerial(forward, 5)
	backend := &markerGatewayBackend{
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
		},
	}
	if _, err := restarted.Replace(context.Background(), backend, forward); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("marker-aware forward recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 1 || backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("marker-aware forward recovery marker/replace/read calls = %d/%d/%d, want 1/0/0",
			backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreCommitsForwardRecoveryWithBackendAuthorityMarker(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	fence := newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{})
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode expired unresolved fence: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write expired unresolved fence: %v", err)
	}
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	forward := request
	forward.DeliveryID = "delivery-forward-marker-observed"
	forward.IdempotencyKey = "delivery-forward-marker-observed-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward = requestWithSOASerial(forward, 5)
	forwardHash, err := CanonicalRecordSetsHash(forward.ZoneName, forward.RecordSets)
	if err != nil {
		t.Fatalf("hash forward request: %v", err)
	}
	expectedMarker, ok := newZoneFence(fenceStatusPending, forward, forwardHash, Result{}).authorityMarker()
	if !ok {
		t.Fatal("forward recovery candidate did not produce an authority marker")
	}
	backend := &markerGatewayBackend{
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
		},
		markerPresent: true,
		marker:        expectedMarker,
	}
	result, err := restarted.Replace(context.Background(), backend, forward)
	if err != nil {
		t.Fatalf("marker-aware forward recovery result/error = %#v/%v", result, err)
	}
	if backend.markerReads != 2 || backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("marker-aware forward recovery marker/replace/read calls = %d/%d/%d, want 2/0/1",
			backend.markerReads, backend.calls, backend.readCalls)
	}
	if !result.Applied || !result.Idempotent || result.ObservedSOASerial != 5 {
		t.Fatalf("marker-aware forward recovery result = %#v, want idempotent observed serial 5", result)
	}
}

func TestDurableFenceStoreRejectsForwardRecoveryWhenAuthorityMarkerChangesDuringReadback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize expired request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash expired request: %v", err)
	}
	fence := newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{})
	data, err := json.Marshal(fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	})
	if err != nil {
		t.Fatalf("encode expired unresolved fence: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write expired unresolved fence: %v", err)
	}
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	forward := request
	forward.DeliveryID = "delivery-forward-marker-drift"
	forward.IdempotencyKey = "delivery-forward-marker-drift-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward = requestWithSOASerial(forward, 5)
	forwardHash, err := CanonicalRecordSetsHash(forward.ZoneName, forward.RecordSets)
	if err != nil {
		t.Fatalf("hash forward request: %v", err)
	}
	expectedMarker, ok := newZoneFence(fenceStatusPending, forward, forwardHash, Result{}).authorityMarker()
	if !ok {
		t.Fatal("forward recovery candidate did not produce an authority marker")
	}
	backend := &markerGatewayBackend{
		testGatewayBackend: testGatewayBackend{
			readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
		},
		markerPresent:          true,
		marker:                 expectedMarker,
		markerAfterReadSet:     true,
		markerAfterReadPresent: true,
		markerAfterRead:        AuthorityMarkerPrefix + strings.Repeat("f", sha256HexBytes),
	}
	if _, err := restarted.Replace(context.Background(), backend, forward); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("drifted-marker forward recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.markerReads != 2 || backend.calls != 0 || backend.readCalls != 1 {
		t.Fatalf("drifted-marker forward recovery marker/replace/read calls = %d/%d/%d, want 2/0/1",
			backend.markerReads, backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsForwardRecoveryBeforeUnresolvedWindowExpires(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{err: ErrGatewayUnavailable}, request); err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}

	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	forward := request
	forward.DeliveryID = "delivery-forward-active-window"
	forward.IdempotencyKey = "delivery-forward-active-window-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward = requestWithSOASerial(forward, 5)
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
	}
	if _, err := restarted.Replace(context.Background(), backend, forward); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("active-window forward recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("active-window forward recovery backend replace/read = %d/%d, want 0/0", backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsForwardRecoveryWithoutSOASerialAdvance(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{err: ErrGatewayUnavailable}, request); err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}

	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	forward := request
	forward.DeliveryID = "delivery-forward-same-serial"
	forward.IdempotencyKey = "delivery-forward-same-serial-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
	}
	if _, err := restarted.Replace(context.Background(), backend, forward); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("same-SOA forward recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("same-SOA forward recovery backend replace/read = %d/%d, want 0/0", backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreRejectsLegacyUnresolvedForwardRecoveryWithoutDesiredSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	canonical, err := request.Canonicalize()
	if err != nil {
		t.Fatalf("canonicalize request: %v", err)
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	fence := newZoneFence(fenceStatusUncertain, canonical, desiredHash, Result{})
	fence.DesiredSOASerial = 0
	persisted := fenceState{
		Version: fenceStoreLegacyV2,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode legacy unresolved fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write legacy unresolved fence state: %v", err)
	}
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore rejected legacy unresolved state: %v", err)
	}

	forward := request
	forward.DeliveryID = "delivery-forward-legacy-no-serial"
	forward.IdempotencyKey = "delivery-forward-legacy-no-serial-attempt-1"
	forward.ZoneGeneration++
	forward.RecoveryEpoch++
	forward.FencingToken++
	forward.RecordSets = append([]RecordSet(nil), request.RecordSets...)
	forward = requestWithSOASerial(forward, 5)
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: forward.ZoneName, RecordSets: append([]RecordSet(nil), forward.RecordSets...)},
	}
	if _, err := store.Replace(context.Background(), backend, forward); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("legacy unresolved forward recovery error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("legacy unresolved forward recovery backend replace/read = %d/%d, want 0/0", backend.calls, backend.readCalls)
	}

	recoveryBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	result, err := store.Replace(context.Background(), recoveryBackend, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("legacy unresolved exact recovery result/error = %#v/%v, want exact read-only success", result, err)
	}
	if recoveryBackend.calls != 0 || recoveryBackend.readCalls != 1 {
		t.Fatalf("legacy unresolved exact recovery backend replace/read = %d/%d, want 0/1", recoveryBackend.calls, recoveryBackend.readCalls)
	}
}

func TestDurableFenceStoreScrubsUncommittedBackendResult(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &testGatewayBackend{
		result: Result{
			Applied:           true,
			DesiredStateHash:  strings.Repeat("a", 64),
			ObservedStateHash: strings.Repeat("b", 64),
			ObservedSOASerial: 99,
		},
		err: ErrGatewayUnavailable,
	}
	result, err := store.Replace(context.Background(), backend, request)
	if err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}
	if result != (Result{}) {
		t.Fatalf("uncommitted backend result = %#v, want no returned applied evidence", result)
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read fence state: %v", err)
	}
	var persisted fenceState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode fence state: %v", err)
	}
	zone := persisted.Zones["example.com."]
	if zone.Status != fenceStatusUncertain || zone.Result != (Result{}) {
		t.Fatalf("persisted unresolved fence status/result = %q/%#v, want uncertain zero result", zone.Status, zone.Result)
	}
}

func TestDurableFenceStoreRejectsUnresolvedStateWithResult(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Status = fenceStatusUncertain
	fence.Result = Result{Applied: true, DesiredStateHash: fence.DesiredStateHash, ObservedStateHash: fence.DesiredStateHash}
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted unresolved state with a result")
	}
}

func TestDurableFenceStoreRejectsUnresolvedStateWithoutPersistedWindow(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	request := validRequest()
	fence := committedTestFence(t, request)
	fence.Status = fenceStatusUncertain
	fence.Result = Result{}
	fence.NotBefore = ""
	fence.ExpiresAt = ""
	persisted := fenceState{
		Version: fenceStoreVersion,
		Zones: map[string]zoneFence{
			fence.ZoneName: fence,
		},
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("encode fence state: %v", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("write fence state: %v", err)
	}
	if _, err := NewDurableFenceStore(statePath); err == nil {
		t.Fatal("NewDurableFenceStore accepted unresolved state without a signed window")
	}
}

func TestDurableFenceStoreRejectsUnresolvedIdempotencyReuseWithDifferentFence(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	if _, err := store.Replace(context.Background(), &testGatewayBackend{err: ErrGatewayUnavailable}, request); err == nil {
		t.Fatal("Replace unexpectedly succeeded after backend response loss")
	}

	candidate := request
	candidate.FencingToken++
	backend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...), SOASerial: 51},
	}
	if _, err := store.Replace(context.Background(), backend, candidate); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("unresolved reused idempotency error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 0 || backend.readCalls != 0 {
		t.Fatalf("unresolved reused idempotency reached backend replace/read = %d/%d", backend.calls, backend.readCalls)
	}
}

func TestDurableFenceStoreQuarantinesUppercaseBackendHashes(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{
		result: Result{Applied: true, DesiredStateHash: strings.ToUpper(desiredHash), ObservedStateHash: strings.ToUpper(desiredHash)},
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("uppercase backend hash error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 1 {
		t.Fatalf("backend calls = %d, want 1", backend.calls)
	}
}

func TestDurableFenceStoreQuarantinesBackendResultWithoutSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{
		result: Result{Applied: true, DesiredStateHash: desiredHash, ObservedStateHash: desiredHash},
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("zero SOA serial backend result error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 1 {
		t.Fatalf("backend calls = %d, want 1", backend.calls)
	}
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	recoveryBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	result, err := restarted.Replace(context.Background(), recoveryBackend, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("recovered zero-serial result/error = %#v/%v", result, err)
	}
	if recoveryBackend.calls != 0 || recoveryBackend.readCalls != 1 {
		t.Fatalf("recovery backend replace/read calls = %d/%d, want 0/1", recoveryBackend.calls, recoveryBackend.readCalls)
	}
}

func TestDurableFenceStoreQuarantinesBackendResultWithoutIndependentReadback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{
		result: Result{Applied: true, DesiredStateHash: desiredHash, ObservedStateHash: desiredHash, ObservedSOASerial: 4},
		readback: Readback{
			ZoneName: request.ZoneName,
			RecordSets: []RecordSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.99"}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
			},
		},
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched independent readback error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 1 || backend.readCalls != 1 {
		t.Fatalf("backend replace/read calls = %d/%d, want 1/1", backend.calls, backend.readCalls)
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read fence state: %v", err)
	}
	var persisted fenceState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode fence state: %v", err)
	}
	zone := persisted.Zones[request.ZoneName]
	if zone.Status != fenceStatusUncertain || zone.Result != (Result{}) {
		t.Fatalf("persisted fence status/result = %q/%#v, want uncertain zero result", zone.Status, zone.Result)
	}
}

func TestDurableFenceStoreCommitsAppliedReadbackMismatchAfterExactIndependentReadback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{
		result: Result{
			Applied:           true,
			DesiredStateHash:  desiredHash,
			ObservedStateHash: strings.Repeat("b", 64),
			ObservedSOASerial: 4,
		},
		err:      ErrReadbackMismatch,
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}

	result, err := store.Replace(context.Background(), backend, request)
	if err != nil {
		t.Fatalf("Replace returned error after exact independent readback: %#v/%v", result, err)
	}
	if backend.calls != 1 || backend.readCalls != 1 {
		t.Fatalf("backend replace/read calls = %d/%d, want 1/1", backend.calls, backend.readCalls)
	}
	if !result.Applied || result.Idempotent || result.DesiredStateHash != desiredHash || result.ObservedStateHash != desiredHash || result.ObservedSOASerial != 4 {
		t.Fatalf("verified result = %#v, want non-idempotent exact readback binding", result)
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read fence state: %v", err)
	}
	var persisted fenceState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode fence state: %v", err)
	}
	zone := persisted.Zones[request.ZoneName]
	if zone.Status != fenceStatusCommitted || zone.Result != result {
		t.Fatalf("persisted fence status/result = %q/%#v, want committed verified result %#v", zone.Status, zone.Result, result)
	}
}

func TestDurableFenceStoreQuarantinesReadbackMismatchWithMismatchedSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{
		result: Result{
			Applied:           true,
			DesiredStateHash:  desiredHash,
			ObservedStateHash: strings.Repeat("b", 64),
			ObservedSOASerial: 99,
		},
		err:      ErrReadbackMismatch,
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}

	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("mismatched-SOA repair result error = %v, want ErrReadbackMismatch", err)
	}
	if backend.calls != 1 || backend.readCalls != 0 {
		t.Fatalf("backend replace/read calls = %d/%d, want 1/0", backend.calls, backend.readCalls)
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read fence state: %v", err)
	}
	var persisted fenceState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode fence state: %v", err)
	}
	zone := persisted.Zones[request.ZoneName]
	if zone.Status != fenceStatusUncertain || zone.Result != (Result{}) {
		t.Fatalf("persisted fence status/result = %q/%#v, want uncertain zero result", zone.Status, zone.Result)
	}
}

func TestDurableFenceStoreQuarantinesBackendResultWithMismatchedSOASerial(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{
		result: Result{Applied: true, DesiredStateHash: desiredHash, ObservedStateHash: desiredHash, ObservedSOASerial: 99},
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("mismatched SOA serial backend result error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 1 {
		t.Fatalf("backend calls = %d, want 1", backend.calls)
	}
	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	recoveryBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	result, err := restarted.Replace(context.Background(), recoveryBackend, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("recovered mismatched-serial result/error = %#v/%v", result, err)
	}
	if recoveryBackend.calls != 0 || recoveryBackend.readCalls != 1 {
		t.Fatalf("recovery backend replace/read calls = %d/%d, want 0/1", recoveryBackend.calls, recoveryBackend.readCalls)
	}
}

func TestDurableFenceStoreQuarantinesUnboundBackendSuccess(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	backend := &testGatewayBackend{
		result: Result{Applied: true, DesiredStateHash: "not-a-hash", ObservedStateHash: "also-not-a-hash"},
	}
	if _, err := store.Replace(context.Background(), backend, request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("unbound backend success error = %v, want ErrGatewayRejected", err)
	}
	if backend.calls != 1 {
		t.Fatalf("backend calls = %d, want 1", backend.calls)
	}

	restarted, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("restarted fence store rejected unresolved state: %v", err)
	}
	recoveryBackend := &testGatewayBackend{
		readback: Readback{ZoneName: request.ZoneName, RecordSets: append([]RecordSet(nil), request.RecordSets...)},
	}
	result, err := restarted.Replace(context.Background(), recoveryBackend, request)
	if err != nil || !result.Applied || !result.Idempotent || result.ObservedSOASerial != 4 {
		t.Fatalf("recovered result/error = %#v/%v", result, err)
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read recovered fence state: %v", err)
	}
	var persisted fenceState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode recovered fence state: %v", err)
	}
	if persisted.Zones[request.ZoneName].Result.Idempotent {
		t.Fatalf("persisted recovered result retained replay flag: %#v", persisted.Zones[request.ZoneName].Result)
	}
	if recoveryBackend.calls != 0 || recoveryBackend.readCalls != 1 {
		t.Fatalf("recovery backend replace/read calls = %d/%d, want 0/1", recoveryBackend.calls, recoveryBackend.readCalls)
	}
}

func TestDurableFenceStoreScrubsRepairableMismatchWhenIndependentReadbackFails(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "writer-fence.json")
	store, err := NewDurableFenceStore(statePath)
	if err != nil {
		t.Fatalf("NewDurableFenceStore returned error: %v", err)
	}
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	backend := &testGatewayBackend{
		result: Result{
			Applied:           true,
			DesiredStateHash:  desiredHash,
			ObservedStateHash: strings.Repeat("b", 64),
			ObservedSOASerial: 4,
		},
		err: ErrReadbackMismatch,
		readback: Readback{
			ZoneName: request.ZoneName,
			RecordSets: []RecordSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.99"}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
			},
		},
	}

	result, err := store.Replace(context.Background(), backend, request)
	if !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("repairable mismatch with failed readback error = %v, want ErrReadbackMismatch", err)
	}
	if result != (Result{}) {
		t.Fatalf("repairable mismatch result = %#v, want no returned applied evidence", result)
	}
	if backend.calls != 1 || backend.readCalls != 1 {
		t.Fatalf("backend replace/read calls = %d/%d, want 1/1", backend.calls, backend.readCalls)
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read fence state: %v", err)
	}
	var persisted fenceState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode fence state: %v", err)
	}
	zone := persisted.Zones[request.ZoneName]
	if zone.Status != fenceStatusUncertain || zone.Result != (Result{}) {
		t.Fatalf("persisted fence status/result = %q/%#v, want uncertain zero result", zone.Status, zone.Result)
	}
}

func TestPowerDNSBackendReplacesAndVerifiesCompleteRRsets(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var sawPatch bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "secret" {
			t.Errorf("PowerDNS API key header = %q, want secret", r.Header.Get("X-API-Key"))
		}
		if r.Method == http.MethodPatch {
			var payload powerDNSPatch
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PowerDNS patch: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(payload.RRSets) != 2 || payload.RRSets[0].ChangeType != "REPLACE" {
				t.Errorf("PowerDNS patch payload = %#v", payload)
			}
			sawPatch = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet {
			serial := uint32(4)
			soa := "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"
			rrsets := []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: soa}}},
			}
			if !sawPatch {
				serial = 3
				rrsets = []powerDNSRRSet{{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}}}
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: serial,
				RRSets: rrsets,
			})
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if err != nil {
		t.Fatalf("PowerDNS Replace returned error: %v", err)
	}
	if !sawPatch || !result.Applied || result.ObservedSOASerial != 4 || result.DesiredStateHash == "" || result.ObservedStateHash == "" {
		t.Fatalf("PowerDNS Replace result = %#v, sawPatch=%v", result, sawPatch)
	}
}

func TestPowerDNSBackendWritesAuthorityMarkerCommentAndMetadataWhenEnabled(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(request, desiredHash)
	if err != nil {
		t.Fatalf("marker request: %v", err)
	}
	var sawPatch bool
	var storedComments []powerDNSComment
	var storedMetadata []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "secret" {
			t.Errorf("PowerDNS API key header = %q, want secret", r.Header.Get("X-API-Key"))
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			serial := uint32(4)
			soa := "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"
			if !sawPatch {
				serial = 3
				soa = "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: serial,
				RRSets: []powerDNSRRSet{
					{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: soa}}, Comments: storedComments},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			var payload powerDNSPatch
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode patch payload: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sawPatch = true
			for _, rrset := range payload.RRSets {
				if rrset.Name == "example.com." && rrset.Type == "SOA" && rrset.ChangeType == "REPLACE" {
					storedComments = append([]powerDNSComment(nil), rrset.Comments...)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			if len(storedMetadata) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writePowerDNSMetadataResponse(w, powerDNSMetadata{Kind: powerDNSAuthorityMarkerKind, Metadata: storedMetadata})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			var payload powerDNSMetadata
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode metadata payload: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if payload.Kind != powerDNSAuthorityMarkerKind || len(payload.Metadata) != 1 || payload.Metadata[0] != expectedMarker {
				t.Errorf("metadata payload = %#v, want marker %q", payload, expectedMarker)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			storedMetadata = append([]string(nil), payload.Metadata...)
			writePowerDNSMetadataResponse(w, powerDNSMetadata{Kind: powerDNSAuthorityMarkerKind, Metadata: storedMetadata})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if err != nil {
		t.Fatalf("PowerDNS Replace returned error: %v", err)
	}
	if !sawPatch || !result.Applied || result.DesiredStateHash != desiredHash || len(storedComments) != 1 || storedComments[0].Content != expectedMarker || storedComments[0].Account != powerDNSAuthorityMarkerAccount || len(storedMetadata) != 1 || storedMetadata[0] != expectedMarker {
		t.Fatalf("authority marker replace result=%#v sawPatch=%v comments=%#v metadata=%#v want marker %q", result, sawPatch, storedComments, storedMetadata, expectedMarker)
	}
	marker, present, err := backend.ReadAuthorityMarker(context.Background(), request.ZoneName)
	if err != nil || !present || marker != expectedMarker {
		t.Fatalf("ReadAuthorityMarker marker/present/error = %q/%t/%v, want %q/true/nil", marker, present, err, expectedMarker)
	}
}

func TestPowerDNSBackendComparesAuthorityMarkerBeforePatch(t *testing.T) {
	previous := validRequest()
	now := time.Now().UTC()
	previous.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	previous.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	previousHash, err := CanonicalRecordSetsHash(previous.ZoneName, previous.RecordSets)
	if err != nil {
		t.Fatalf("hash previous request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(previous, previousHash)
	if err != nil {
		t.Fatalf("marker previous request: %v", err)
	}
	request := previous
	request.DeliveryID = "delivery-powerdns-marker-compare"
	request.IdempotencyKey = "delivery-powerdns-marker-compare-attempt-1"
	request.ZoneGeneration++
	request.FencingToken++
	request = requestWithSOASerial(request, 5)
	wrongMarker := AuthorityMarkerPrefix + strings.Repeat("9", sha256HexBytes)
	var patchCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{{
					Name: "example.com.", Type: "SOA", TTL: 300,
					Records:  []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
					Comments: []powerDNSComment{{Content: wrongMarker, Account: powerDNSAuthorityMarkerAccount}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.replaceAfterAuthorityMarker(context.Background(), request, expectedMarker, true); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("PowerDNS Replace after marker compare error = %v, want ErrGatewayRejected", err)
	}
	if patchCalls != 0 {
		t.Fatalf("marker compare drift reached PowerDNS PATCH %d time(s)", patchCalls)
	}
}

func TestPowerDNSBackendRejectsSpoofedAuthorityMarkerCommentBeforePatch(t *testing.T) {
	previous := validRequest()
	now := time.Now().UTC()
	previous.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	previous.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	previousHash, err := CanonicalRecordSetsHash(previous.ZoneName, previous.RecordSets)
	if err != nil {
		t.Fatalf("hash previous request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(previous, previousHash)
	if err != nil {
		t.Fatalf("marker previous request: %v", err)
	}
	request := previous
	request.DeliveryID = "delivery-powerdns-marker-spoof"
	request.IdempotencyKey = "delivery-powerdns-marker-spoof-attempt-1"
	request.ZoneGeneration++
	request.FencingToken++
	request = requestWithSOASerial(request, 5)
	var patchCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{{
					Name: "example.com.", Type: "SOA", TTL: 300,
					Records:  []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
					Comments: []powerDNSComment{{Content: expectedMarker, Account: "external-writer"}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.replaceAfterAuthorityMarker(context.Background(), request, expectedMarker, true); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("PowerDNS Replace after spoofed marker comment error = %v, want ErrGatewayRejected", err)
	}
	if patchCalls != 0 {
		t.Fatalf("spoofed marker comment reached PowerDNS PATCH %d time(s)", patchCalls)
	}
}

func TestPowerDNSBackendRejectsMismatchedAuthorityMarkerMetadata(t *testing.T) {
	request := validRequest()
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(request, desiredHash)
	if err != nil {
		t.Fatalf("marker request: %v", err)
	}
	wrongMarker := AuthorityMarkerPrefix + strings.Repeat("f", sha256HexBytes)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{{
					Name: "example.com.", Type: "SOA", TTL: 300,
					Records:  []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
					Comments: []powerDNSComment{{Content: expectedMarker, Account: powerDNSAuthorityMarkerAccount}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			writePowerDNSMetadataResponse(w, powerDNSMetadata{Kind: powerDNSAuthorityMarkerKind, Metadata: []string{wrongMarker}})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	marker, present, err := backend.ReadAuthorityMarker(context.Background(), request.ZoneName)
	if err == nil || present || marker != "" {
		t.Fatalf("ReadAuthorityMarker marker/present/error = %q/%t/%v, want mismatch error", marker, present, err)
	}
}

func TestPowerDNSBackendRejectsUntypedAuthorityMarkerMetadata(t *testing.T) {
	request := validRequest()
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(request, desiredHash)
	if err != nil {
		t.Fatalf("marker request: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{{
					Name: "example.com.", Type: "SOA", TTL: 300,
					Records:  []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
					Comments: []powerDNSComment{{Content: expectedMarker, Account: powerDNSAuthorityMarkerAccount}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			writePowerDNSMetadataResponse(w, powerDNSMetadata{Metadata: []string{expectedMarker}})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	marker, present, err := backend.ReadAuthorityMarker(context.Background(), request.ZoneName)
	if err == nil || present || marker != "" {
		t.Fatalf("ReadAuthorityMarker untyped metadata marker/present/error = %q/%t/%v, want metadata-kind error", marker, present, err)
	}
}

func TestPowerDNSBackendRejectsMalformedAuthorityMarkerMetadataEnvelope(t *testing.T) {
	request := validRequest()
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(request, desiredHash)
	if err != nil {
		t.Fatalf("marker request: %v", err)
	}
	tests := []struct {
		name         string
		metadataJSON string
	}{
		{
			name:         "null-metadata",
			metadataJSON: `{"kind":"HEXDNS-WRITER-FENCE","metadata":null}`,
		},
		{
			name:         "missing-metadata",
			metadataJSON: `{"kind":"HEXDNS-WRITER-FENCE"}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
					writePowerDNSJSONResponse(w, powerDNSZoneResponse{
						Name:   request.ZoneName,
						Serial: 4,
						RRSets: []powerDNSRRSet{{
							Name: "example.com.", Type: "SOA", TTL: 300,
							Records:  []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
							Comments: []powerDNSComment{{Content: expectedMarker, Account: powerDNSAuthorityMarkerAccount}},
						}},
					})
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, test.metadataJSON)
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			marker, present, err := backend.ReadAuthorityMarker(context.Background(), request.ZoneName)
			if !errors.Is(err, ErrGatewayProtocol) || present || marker != "" {
				t.Fatalf("ReadAuthorityMarker malformed metadata marker/present/error = %q/%t/%v, want protocol error without SOA fallback", marker, present, err)
			}
		})
	}
}

func TestPowerDNSBackendTreatsMissingAuthorityMarkerMetadataAsAbsent(t *testing.T) {
	request := validRequest()
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(request, desiredHash)
	if err != nil {
		t.Fatalf("marker request: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{{
					Name: "example.com.", Type: "SOA", TTL: 300,
					Records:  []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
					Comments: []powerDNSComment{{Content: expectedMarker, Account: powerDNSAuthorityMarkerAccount}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			http.Error(w, "metadata kind does not exist", http.StatusUnprocessableEntity)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	marker, present, err := backend.ReadAuthorityMarker(context.Background(), request.ZoneName)
	if err != nil || !present || marker != expectedMarker {
		t.Fatalf("ReadAuthorityMarker marker/present/error = %q/%t/%v, want comment marker when metadata is absent", marker, present, err)
	}
}

func TestPowerDNSBackendFallsBackWhenAuthorityMarkerMetadataIsUnsupported(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(request, desiredHash)
	if err != nil {
		t.Fatalf("marker request: %v", err)
	}
	var sawPatch bool
	var storedComments []powerDNSComment
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			serial := uint32(4)
			soa := "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"
			if !sawPatch {
				serial = 3
				soa = "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: serial,
				RRSets: []powerDNSRRSet{
					{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: soa}}, Comments: storedComments},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			var payload powerDNSPatch
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode patch payload: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sawPatch = true
			for _, rrset := range payload.RRSets {
				if rrset.Name == "example.com." && rrset.Type == "SOA" && rrset.ChangeType == "REPLACE" {
					storedComments = append([]powerDNSComment(nil), rrset.Comments...)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			http.Error(w, "metadata kind does not exist", http.StatusUnprocessableEntity)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			http.Error(w, "metadata kind does not exist", http.StatusUnprocessableEntity)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if err != nil || !sawPatch || !result.Applied || result.DesiredStateHash != desiredHash || len(storedComments) != 1 || storedComments[0].Content != expectedMarker {
		t.Fatalf("PowerDNS Replace result/error/sawPatch/comments = %#v/%v/%t/%#v, want comment-marker fallback", result, err, sawPatch, storedComments)
	}
}

func TestPowerDNSBackendRequiresAuthorityMarkerMetadataBeforePatch(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var sawPatch bool
	var storedComments []powerDNSComment
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			serial := uint32(4)
			soa := "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"
			if !sawPatch {
				serial = 3
				soa = "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: serial,
				RRSets: []powerDNSRRSet{
					{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: soa}}, Comments: storedComments},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			var payload powerDNSPatch
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode patch payload: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sawPatch = true
			for _, rrset := range payload.RRSets {
				if rrset.Name == "example.com." && rrset.Type == "SOA" && rrset.ChangeType == "REPLACE" {
					storedComments = append([]powerDNSComment(nil), rrset.Comments...)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			http.Error(w, "metadata kind does not exist", http.StatusUnprocessableEntity)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			http.Error(w, "metadata kind does not exist", http.StatusUnprocessableEntity)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true, RequireAuthorityMetadata: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if !errors.Is(err, ErrGatewayRejected) || sawPatch || result != (Result{}) || len(storedComments) != 0 {
		t.Fatalf("PowerDNS strict metadata replace result/error/sawPatch/comments = %#v/%v/%t/%#v, want pre-patch metadata rejection", result, err, sawPatch, storedComments)
	}
}

func TestPowerDNSBackendRequiresAuthorityMarkerMetadataWriteBeforePatch(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var sawPatch bool
	var sawMetadataPreflight bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 3,
				RRSets: []powerDNSRRSet{{
					Name:    "example.com.",
					Type:    "SOA",
					TTL:     300,
					Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			writePowerDNSMetadataResponse(w, powerDNSMetadata{Kind: powerDNSAuthorityMarkerKind, Metadata: []string{}})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read metadata preflight payload: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if strings.Contains(string(body), `"metadata":null`) || !strings.Contains(string(body), `"metadata":[]`) {
				t.Errorf("metadata preflight raw payload = %s, want empty JSON array", body)
			}
			var payload powerDNSMetadata
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Errorf("decode metadata preflight payload: %v", err)
			}
			if payload.Kind != powerDNSAuthorityMarkerKind || len(payload.Metadata) != 0 {
				t.Errorf("metadata preflight payload = %#v, want empty no-op metadata write", payload)
			}
			sawMetadataPreflight = true
			http.Error(w, "metadata write forbidden", http.StatusForbidden)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			sawPatch = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true, RequireAuthorityMetadata: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if !errors.Is(err, ErrGatewayRejected) || !sawMetadataPreflight || sawPatch || result != (Result{}) {
		t.Fatalf("PowerDNS strict metadata write preflight result/error/preflight/patch = %#v/%v/%t/%t, want rejected pre-patch", result, err, sawMetadataPreflight, sawPatch)
	}
}

func TestPowerDNSBackendRequiresAuthorityMarkerMetadataWriteReadbackBeforePatch(t *testing.T) {
	previous := validRequest()
	now := time.Now().UTC()
	previous.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	previous.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	previousHash, err := CanonicalRecordSetsHash(previous.ZoneName, previous.RecordSets)
	if err != nil {
		t.Fatalf("hash previous request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(previous, previousHash)
	if err != nil {
		t.Fatalf("marker previous request: %v", err)
	}
	request := previous
	request.DeliveryID = "delivery-powerdns-marker-preflight-readback"
	request.IdempotencyKey = "delivery-powerdns-marker-preflight-readback-attempt-1"
	request.ZoneGeneration++
	request.FencingToken++
	request = requestWithSOASerial(request, 5)
	var sawPatch bool
	var metadataGets int
	var sawMetadataPreflight bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{{
					Name: "example.com.", Type: "SOA", TTL: 300,
					Records:  []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
					Comments: []powerDNSComment{{Content: expectedMarker, Account: powerDNSAuthorityMarkerAccount}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			metadataGets++
			if metadataGets == 1 {
				writePowerDNSMetadataResponse(w, powerDNSMetadata{Kind: powerDNSAuthorityMarkerKind, Metadata: []string{expectedMarker}})
				return
			}
			writePowerDNSMetadataResponse(w, powerDNSMetadata{Kind: powerDNSAuthorityMarkerKind, Metadata: []string{}})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			var payload powerDNSMetadata
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode metadata preflight payload: %v", err)
			}
			if payload.Kind != powerDNSAuthorityMarkerKind || len(payload.Metadata) != 1 || payload.Metadata[0] != expectedMarker {
				t.Errorf("metadata preflight payload = %#v, want existing marker rewrite", payload)
			}
			sawMetadataPreflight = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			sawPatch = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true, RequireAuthorityMetadata: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.replaceAfterAuthorityMarker(context.Background(), request, expectedMarker, true)
	if !errors.Is(err, ErrGatewayRejected) || !sawMetadataPreflight || sawPatch || result != (Result{}) {
		t.Fatalf("PowerDNS strict metadata write-readback preflight result/error/preflight/patch = %#v/%v/%t/%t, want rejected pre-patch", result, err, sawMetadataPreflight, sawPatch)
	}
}

func TestPowerDNSBackendRejectsRequiredAuthorityMetadataWithoutMarker(t *testing.T) {
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:                   "https://powerdns.example.internal",
		APIKey:                   "secret",
		ServerID:                 "localhost",
		Timeout:                  time.Second,
		AuthorityMarker:          false,
		RequireAuthorityMetadata: true,
	}); err == nil {
		t.Fatal("NewPowerDNSBackend accepted required authority metadata with authority marker disabled")
	}
}

func TestPowerDNSBackendRequiresAuthorityMarkerMetadataOnRead(t *testing.T) {
	request := validRequest()
	desiredHash, err := CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	expectedMarker, err := authorityMarkerForRequest(request, desiredHash)
	if err != nil {
		t.Fatalf("marker request: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{{
					Name: "example.com.", Type: "SOA", TTL: 300,
					Records:  []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
					Comments: []powerDNSComment{{Content: expectedMarker, Account: powerDNSAuthorityMarkerAccount}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			http.Error(w, "metadata kind does not exist", http.StatusUnprocessableEntity)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true, RequireAuthorityMetadata: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	marker, present, err := backend.ReadAuthorityMarker(context.Background(), request.ZoneName)
	if err == nil || present || marker != "" {
		t.Fatalf("ReadAuthorityMarker strict metadata marker/present/error = %q/%t/%v, want metadata-required error", marker, present, err)
	}
}

func writePowerDNSJSONResponse(w http.ResponseWriter, response powerDNSZoneResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func writePowerDNSMetadataResponse(w http.ResponseWriter, response powerDNSMetadata) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func TestPowerDNSBackendRejectsSuccessfulPatchWithMismatchedReadback(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var getCalls int
	var sawPatch bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			rrsets := []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
			}
			serial := uint32(4)
			if getCalls == 1 {
				serial = 3
				rrsets = []powerDNSRRSet{{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}}}
			}
			if getCalls == 2 {
				rrsets[0].Records = []powerDNSRecord{{Content: "10.20.30.99"}}
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{Name: request.ZoneName, Serial: serial, RRSets: rrsets})
		case http.MethodPatch:
			sawPatch = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("PowerDNS Replace error = %v, want ErrReadbackMismatch", err)
	}
	if !sawPatch || getCalls != 2 || !result.Applied || result.ObservedStateHash == "" || result.ObservedStateHash == result.DesiredStateHash {
		t.Fatalf("mismatched readback patch/get/result = %t/%d/%#v", sawPatch, getCalls, result)
	}
}

func TestPowerDNSBackendRejectsSuccessfulPatchWithInvalidReadbackWithoutAppliedEvidence(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var getCalls int
	var sawPatch bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			rrsets := []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
			}
			serial := uint32(4)
			if getCalls == 1 {
				serial = 3
				rrsets = []powerDNSRRSet{{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}}}
			}
			if getCalls == 2 {
				rrsets = rrsets[:1]
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{Name: request.ZoneName, Serial: serial, RRSets: rrsets})
		case http.MethodPatch:
			sawPatch = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS Replace error = %v, want ErrInvalidReadback", err)
	}
	if !sawPatch || getCalls != 2 {
		t.Fatalf("patch/readback calls = %t/%d, want patch plus two reads", sawPatch, getCalls)
	}
	if result != (Result{}) {
		t.Fatalf("invalid readback result = %#v, want no applied evidence", result)
	}
}

func TestPowerDNSBackendRejectsSuccessfulPatchWithDuplicateDisabledReadbackWithoutAppliedEvidence(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var getCalls int
	var sawPatch bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			rrsets := []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
			}
			serial := uint32(4)
			if getCalls == 1 {
				serial = 3
				rrsets = []powerDNSRRSet{{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}}}
			}
			if getCalls == 2 {
				rrsets = append(rrsets, powerDNSRRSet{
					Name: "www.example.com.", Type: "A", TTL: 300,
					Records: []powerDNSRecord{{Content: "10.20.30.99", Disabled: true}},
				})
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{Name: request.ZoneName, Serial: serial, RRSets: rrsets})
		case http.MethodPatch:
			sawPatch = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS duplicate disabled readback error = %v, want ErrInvalidReadback", err)
	}
	if !sawPatch || getCalls != 2 {
		t.Fatalf("patch/readback calls = %t/%d, want patch plus two reads", sawPatch, getCalls)
	}
	if result != (Result{}) {
		t.Fatalf("duplicate disabled readback result = %#v, want no applied evidence", result)
	}
}

func TestPowerDNSBackendRejectsSuccessfulPatchWithDisabledRecordReadbackWithoutAppliedEvidence(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var getCalls int
	var sawPatch bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			rrsets := []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
			}
			serial := uint32(4)
			if getCalls == 1 {
				serial = 3
				rrsets = []powerDNSRRSet{{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}}}
			}
			if getCalls == 2 {
				rrsets[0].Records = append(rrsets[0].Records, powerDNSRecord{Content: "10.20.30.99", Disabled: true})
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{Name: request.ZoneName, Serial: serial, RRSets: rrsets})
		case http.MethodPatch:
			sawPatch = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS disabled-record readback error = %v, want ErrInvalidReadback", err)
	}
	if !sawPatch || getCalls != 2 {
		t.Fatalf("patch/readback calls = %t/%d, want patch plus two reads", sawPatch, getCalls)
	}
	if result != (Result{}) {
		t.Fatalf("disabled-record readback result = %#v, want no applied evidence", result)
	}
}

func TestPowerDNSBackendRejectsInvalidReadbackRRset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{
			Name: "example.com.",
			RRSets: []powerDNSRRSet{{
				Name: "www.other.example.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}},
			}},
		})
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS Read error = %v, want ErrInvalidReadback", err)
	}
}

func TestPowerDNSBackendRejectsMismatchedZoneAndSOASerial(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{
			Name:   "example.com.",
			Serial: 91,
			RRSets: []powerDNSRRSet{{
				Name: "example.com.", Type: "SOA", TTL: 300,
				Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
			}},
		})
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS Read error = %v, want ErrInvalidReadback", err)
	}
}

func TestPowerDNSBackendRejectsMissingZoneSerialEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{
			Name: "example.com.",
			RRSets: []powerDNSRRSet{{
				Name: "example.com.", Type: "SOA", TTL: 300,
				Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
			}},
		})
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS missing serial Read error = %v, want ErrInvalidReadback", err)
	}
}

func TestPowerDNSBackendRejectsNonCanonicalReadbackIdentity(t *testing.T) {
	request := validRequest()
	tests := []struct {
		name     string
		response powerDNSZoneResponse
	}{
		{
			name: "uppercase zone name",
			response: powerDNSZoneResponse{
				Name:   "EXAMPLE.COM.",
				Serial: 4,
				RRSets: []powerDNSRRSet{
					{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}}},
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
				},
			},
		},
		{
			name: "uppercase RRset owner",
			response: powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{
					{Name: "WWW.EXAMPLE.COM.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}}},
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
				},
			},
		},
		{
			name: "lowercase RRset type",
			response: powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{
					{Name: "www.example.com.", Type: "a", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}}},
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
				},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				writePowerDNSJSONResponse(w, test.response)
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("PowerDNS Read error = %v, want ErrInvalidReadback", err)
			}
		})
	}
}

func TestPowerDNSBackendRejectsPaddedReadbackZoneName(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{
			Name: " example.com. ",
			RRSets: []powerDNSRRSet{{
				Name: "example.com.", Type: "SOA", TTL: 300,
				Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
			}},
		})
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS padded-zone Read error = %v, want ErrInvalidReadback", err)
	}
}

func TestPowerDNSBackendRejectsMissingReadbackZoneName(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{
			Serial: 4,
			RRSets: []powerDNSRRSet{{
				Name: "example.com.", Type: "SOA", TTL: 300,
				Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
			}},
		})
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS missing-zone Read error = %v, want ErrInvalidReadback", err)
	}
}

func TestPowerDNSBackendRejectsInvalidSOAReadback(t *testing.T) {
	tests := []struct {
		name    string
		records []powerDNSRecord
	}{
		{
			name: "invalid serial",
			records: []powerDNSRecord{{
				Content: "ns1.example.com. hostmaster.example.com. not-a-serial 3600 600 86400 300",
			}},
		},
		{
			name: "multiple active values",
			records: []powerDNSRecord{
				{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"},
				{Content: "ns2.example.com. hostmaster.example.com. 5 3600 600 86400 300"},
			},
		},
		{
			name: "disabled only",
			records: []powerDNSRecord{{
				Content:  "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300",
				Disabled: true,
			}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writePowerDNSJSONResponse(w, powerDNSZoneResponse{
					Name: "example.com.",
					RRSets: []powerDNSRRSet{{
						Name: "example.com.", Type: "SOA", TTL: 300, Records: test.records,
					}},
				})
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("PowerDNS Read error = %v, want ErrInvalidReadback", err)
			}
		})
	}
}

func TestPowerDNSBackendRejectsNonApexSOAReadback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{
			Name: "example.com.",
			RRSets: []powerDNSRRSet{{
				Name: "child.example.com.", Type: "SOA", TTL: 300,
				Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}},
			}},
		})
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS Read error = %v, want ErrInvalidReadback", err)
	}
}

func TestPowerDNSBackendDeletesStaleRRsetsDuringCompleteReplacement(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var getCalls int
	var sawDelete bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			rrsets := []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
			}
			serial := uint32(4)
			if getCalls == 1 {
				serial = 3
				rrsets[1].Records = []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}
				rrsets = append(rrsets, powerDNSRRSet{
					Name: "_old.example.com.", Type: "TXT", TTL: 60, Records: []powerDNSRecord{{Content: `"stale"`}},
				})
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{Name: request.ZoneName, Serial: serial, RRSets: rrsets})
		case http.MethodPatch:
			var payload powerDNSPatch
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PowerDNS patch: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(payload.RRSets) != 3 {
				t.Errorf("PowerDNS complete patch rrsets = %#v, want stale delete plus two replacements", payload.RRSets)
			}
			for _, rrset := range payload.RRSets {
				if rrset.Name == "_old.example.com." && rrset.Type == "TXT" && rrset.ChangeType == "DELETE" && len(rrset.Records) == 0 {
					sawDelete = true
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if err != nil {
		t.Fatalf("PowerDNS Replace returned error: %v", err)
	}
	if !sawDelete || getCalls != 2 || !result.Applied || result.ObservedSOASerial != 4 {
		t.Fatalf("complete replacement delete/get/result = %t/%d/%#v", sawDelete, getCalls, result)
	}
}

func TestPowerDNSBackendDeletesDisabledStaleRRsetsDuringCompleteReplacement(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var getCalls int
	var sawDisabledDelete bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			rrsets := []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
			}
			serial := uint32(4)
			if getCalls == 1 {
				serial = 3
				rrsets[1].Records = []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}
				rrsets = append(rrsets, powerDNSRRSet{
					Name: "_hidden.example.com.", Type: "TXT", TTL: 60,
					Records: []powerDNSRecord{{Content: `"stale-disabled"`, Disabled: true}},
				})
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{Name: request.ZoneName, Serial: serial, RRSets: rrsets})
		case http.MethodPatch:
			var payload powerDNSPatch
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PowerDNS patch: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for _, rrset := range payload.RRSets {
				if rrset.Name == "_hidden.example.com." && rrset.Type == "TXT" && rrset.ChangeType == "DELETE" && len(rrset.Records) == 0 {
					sawDisabledDelete = true
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if err != nil {
		t.Fatalf("PowerDNS Replace returned error: %v", err)
	}
	if !sawDisabledDelete || getCalls != 2 || !result.Applied || result.ObservedSOASerial != 4 {
		t.Fatalf("disabled stale delete/get/result = %t/%d/%#v", sawDisabledDelete, getCalls, result)
	}
}

func TestPowerDNSBackendDeletesEmptyStaleRRsetsDuringCompleteReplacement(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var getCalls int
	var sawEmptyDelete bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			rrsets := []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
			}
			serial := uint32(4)
			if getCalls == 1 {
				serial = 3
				rrsets[1].Records = []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}
				rrsets = append(rrsets, powerDNSRRSet{Name: "_empty.example.com.", Type: "TXT", TTL: 60})
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{Name: request.ZoneName, Serial: serial, RRSets: rrsets})
		case http.MethodPatch:
			var payload powerDNSPatch
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PowerDNS patch: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for _, rrset := range payload.RRSets {
				if rrset.Name == "_empty.example.com." && rrset.Type == "TXT" && rrset.ChangeType == "DELETE" && len(rrset.Records) == 0 {
					sawEmptyDelete = true
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if err != nil {
		t.Fatalf("PowerDNS Replace returned error: %v", err)
	}
	if !sawEmptyDelete || getCalls != 2 || !result.Applied || result.ObservedSOASerial != 4 {
		t.Fatalf("empty stale delete/get/result = %t/%d/%#v", sawEmptyDelete, getCalls, result)
	}
}

func TestPowerDNSBackendRejectsIncompleteReplacementBeforeProviderCall(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	request.RecordSets = []RecordSet{{
		Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"},
	}}
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Replace(context.Background(), request); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("PowerDNS Replace without apex SOA error = %v, want ErrInvalidRequest", err)
	}
	if calls != 0 {
		t.Fatalf("unsafe replacement reached PowerDNS %d time(s)", calls)
	}
}

func TestPowerDNSBackendRejectsMalformedCurrentSOABeforePatch(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var patchCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name: request.ZoneName,
				RRSets: []powerDNSRRSet{{
					Name: "example.com.", Type: "SOA", TTL: 300,
					Records: []powerDNSRecord{
						{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"},
						{Content: "ns2.example.com. hostmaster.example.com. 5 3600 600 86400 300"},
					},
				}},
			})
		case http.MethodPatch:
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Replace(context.Background(), request); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS Replace with malformed current SOA error = %v, want ErrInvalidReadback", err)
	}
	if patchCalls != 0 {
		t.Fatalf("malformed current state reached PowerDNS PATCH %d time(s)", patchCalls)
	}
}

func TestPowerDNSBackendRejectsLowerSOASerialBeforePatch(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	request = requestWithSOASerial(request, 3)
	var getCalls int
	var patchCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
					{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}}},
				},
			})
		case http.MethodPatch:
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Replace(context.Background(), request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("PowerDNS Replace lower SOA serial error = %v, want ErrGatewayRejected", err)
	}
	if getCalls != 1 || patchCalls != 0 {
		t.Fatalf("lower SOA serial PowerDNS calls get/patch = %d/%d, want 1/0", getCalls, patchCalls)
	}
}

func TestPowerDNSBackendRejectsEqualSOASerialDriftBeforePatch(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var getCalls int
	var patchCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
					{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.99"}}},
				},
			})
		case http.MethodPatch:
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Replace(context.Background(), request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("PowerDNS Replace equal SOA drift error = %v, want ErrGatewayRejected", err)
	}
	if getCalls != 1 || patchCalls != 0 {
		t.Fatalf("equal SOA drift PowerDNS calls get/patch = %d/%d, want 1/0", getCalls, patchCalls)
	}
}

func TestPowerDNSBackendRejectsEqualSOAWithoutAuthorityMarkerBeforePatch(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var patchCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: 4,
				RRSets: []powerDNSRRSet{
					{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./metadata/HEXDNS-WRITER-FENCE":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPatch:
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second, AuthorityMarker: true})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Replace(context.Background(), request); !errors.Is(err, ErrGatewayRejected) {
		t.Fatalf("PowerDNS Replace equal SOA without marker error = %v, want ErrGatewayRejected", err)
	}
	if patchCalls != 0 {
		t.Fatalf("equal SOA missing marker reached PowerDNS PATCH %d time(s)", patchCalls)
	}
}

func TestPowerDNSBackendRejectsPaddedCurrentRRSetIdentityBeforePatch(t *testing.T) {
	tests := []struct {
		name  string
		rrset powerDNSRRSet
	}{
		{
			name:  "padded name",
			rrset: powerDNSRRSet{Name: " _old.example.com. ", Type: "TXT", TTL: 60, Records: []powerDNSRecord{{Content: `"stale"`}}},
		},
		{
			name:  "padded type",
			rrset: powerDNSRRSet{Name: "_old.example.com.", Type: " TXT ", TTL: 60, Records: []powerDNSRecord{{Content: `"stale"`}}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			now := time.Now().UTC()
			request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
			request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
			var patchCalls int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					writePowerDNSJSONResponse(w, powerDNSZoneResponse{
						Name: request.ZoneName,
						RRSets: []powerDNSRRSet{
							{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
							{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
							test.rrset,
						},
					})
				case http.MethodPatch:
					patchCalls++
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Replace(context.Background(), request); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("PowerDNS Replace with padded current RRset identity error = %v, want ErrInvalidReadback", err)
			}
			if patchCalls != 0 {
				t.Fatalf("padded current RRset identity reached PowerDNS PATCH %d time(s)", patchCalls)
			}
		})
	}
}

func TestPowerDNSBackendRejectsDuplicateCurrentRRSetIdentityBeforePatch(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	var patchCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name: request.ZoneName,
				RRSets: []powerDNSRRSet{
					{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}}},
					{Name: "www.example.com.", Type: "a", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.41"}}},
					{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
				},
			})
		case http.MethodPatch:
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Replace(context.Background(), request); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS Replace with duplicate current RRset identity error = %v, want ErrInvalidReadback", err)
	}
	if patchCalls != 0 {
		t.Fatalf("duplicate current RRset identity reached PowerDNS PATCH %d time(s)", patchCalls)
	}
}

func TestPowerDNSBackendRejectsInvalidEmptyCurrentRRSetIdentityBeforePatch(t *testing.T) {
	tests := []struct {
		name  string
		rrset powerDNSRRSet
	}{
		{
			name:  "out of zone",
			rrset: powerDNSRRSet{Name: "_empty.other.example.", Type: "TXT", TTL: 60},
		},
		{
			name:  "unsupported type",
			rrset: powerDNSRRSet{Name: "_empty.example.com.", Type: "UNSUPPORTED", TTL: 60},
		},
		{
			name:  "padded name",
			rrset: powerDNSRRSet{Name: " _empty.example.com. ", Type: "TXT", TTL: 60},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			now := time.Now().UTC()
			request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
			request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
			var patchCalls int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					writePowerDNSJSONResponse(w, powerDNSZoneResponse{
						Name: request.ZoneName,
						RRSets: []powerDNSRRSet{
							{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
							{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
							test.rrset,
						},
					})
				case http.MethodPatch:
					patchCalls++
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Replace(context.Background(), request); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("PowerDNS Replace with invalid empty current RRset identity error = %v, want ErrInvalidReadback", err)
			}
			if patchCalls != 0 {
				t.Fatalf("invalid empty current RRset identity reached PowerDNS PATCH %d time(s)", patchCalls)
			}
		})
	}
}

func TestPowerDNSBackendQuotesAndUnquotesTXTValues(t *testing.T) {
	request := validRequest()
	now := time.Now().UTC()
	request.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
	request.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	request.RecordSets = []RecordSet{
		{
			Name:   "_acme-challenge.example.com.",
			Type:   "TXT",
			TTL:    60,
			Values: []string{`already-quoted`, `split-token`, `token"value`},
		},
		request.RecordSets[1],
	}
	var sawPatch bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			var payload powerDNSPatch
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PowerDNS patch: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var txtRecords []powerDNSRecord
			for _, rrset := range payload.RRSets {
				if rrset.Name == "_acme-challenge.example.com." && rrset.Type == "TXT" && rrset.ChangeType == "REPLACE" {
					txtRecords = rrset.Records
				}
			}
			if len(payload.RRSets) != 2 || len(txtRecords) != 3 {
				t.Errorf("PowerDNS TXT patch payload = %#v", payload)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			got := []string{txtRecords[0].Content, txtRecords[1].Content, txtRecords[2].Content}
			want := []string{`"already-quoted"`, `"split-token"`, `"token\"value"`}
			if got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
				t.Errorf("PowerDNS TXT contents = %#v, want %#v", got, want)
			}
			sawPatch = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet {
			serial := uint32(4)
			soa := "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"
			rrsets := []powerDNSRRSet{
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: soa}}},
				{
					Name: "_acme-challenge.example.com.", Type: "TXT", TTL: 60,
					Records: []powerDNSRecord{{Content: `"already-quoted"`}, {Content: `"split-" "token"`}, {Content: `"token\"value"`}},
				},
			}
			if !sawPatch {
				serial = 3
				rrsets = []powerDNSRRSet{{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 3 3600 600 86400 300"}}}}
			}
			writePowerDNSJSONResponse(w, powerDNSZoneResponse{
				Name:   request.ZoneName,
				Serial: serial,
				RRSets: rrsets,
			})
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	result, err := backend.Replace(context.Background(), request)
	if err != nil {
		t.Fatalf("PowerDNS TXT Replace returned error: %v", err)
	}
	if !sawPatch || !result.Applied {
		t.Fatalf("PowerDNS TXT Replace result = %#v, sawPatch=%v", result, sawPatch)
	}
}

func TestPowerDNSBackendRejectsMalformedTXTReadback(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "trailing token", content: `"token-value" trailing`},
		{name: "leading space", content: ` "token-value"`},
		{name: "trailing space", content: `"token-value" `},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				writePowerDNSJSONResponse(w, powerDNSZoneResponse{
					Name:   request.ZoneName,
					Serial: 4,
					RRSets: []powerDNSRRSet{
						{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
						{
							Name: "_acme-challenge.example.com.", Type: "TXT", TTL: 60,
							Records: []powerDNSRecord{{Content: test.content}},
						},
					},
				})
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("PowerDNS malformed TXT readback error = %v, want ErrInvalidReadback", err)
			}
		})
	}
}

func TestPowerDNSBackendRejectsPaddedDisabledReadbackRRSetIdentity(t *testing.T) {
	tests := []struct {
		name  string
		rrset powerDNSRRSet
	}{
		{
			name:  "padded name",
			rrset: powerDNSRRSet{Name: " _hidden.example.com. ", Type: "TXT", TTL: 60, Records: []powerDNSRecord{{Content: `"stale"`, Disabled: true}}},
		},
		{
			name:  "padded type",
			rrset: powerDNSRRSet{Name: "_hidden.example.com.", Type: " TXT ", TTL: 60, Records: []powerDNSRecord{{Content: `"stale"`, Disabled: true}}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				writePowerDNSJSONResponse(w, powerDNSZoneResponse{
					Name:   request.ZoneName,
					Serial: 4,
					RRSets: []powerDNSRRSet{
						test.rrset,
					},
				})
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("PowerDNS padded disabled readback error = %v, want ErrInvalidReadback", err)
			}
		})
	}
}

func TestPowerDNSBackendRejectsInvalidDisabledReadbackRRSetIdentity(t *testing.T) {
	tests := []struct {
		name  string
		rrset powerDNSRRSet
	}{
		{
			name:  "out of zone",
			rrset: powerDNSRRSet{Name: "_hidden.other.example.", Type: "TXT", TTL: 60, Records: []powerDNSRecord{{Content: `"stale"`, Disabled: true}}},
		},
		{
			name:  "unsupported type",
			rrset: powerDNSRRSet{Name: "_hidden.example.com.", Type: "UNSUPPORTED", TTL: 60, Records: []powerDNSRecord{{Content: `"stale"`, Disabled: true}}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				writePowerDNSJSONResponse(w, powerDNSZoneResponse{
					Name:   request.ZoneName,
					Serial: 4,
					RRSets: []powerDNSRRSet{
						test.rrset,
					},
				})
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
				t.Fatalf("PowerDNS invalid disabled readback error = %v, want ErrInvalidReadback", err)
			}
		})
	}
}

func TestPowerDNSBackendRejectsEmptyReadbackBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("PowerDNS empty readback error = %v, want ErrGatewayProtocol", err)
	}
}

func TestPowerDNSBackendRejectsTrailingReadbackDocument(t *testing.T) {
	request := validRequest()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		encoder := json.NewEncoder(w)
		_ = encoder.Encode(powerDNSZoneResponse{Name: request.ZoneName})
		_ = encoder.Encode(powerDNSZoneResponse{Name: request.ZoneName})
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("PowerDNS trailing readback error = %v, want ErrGatewayProtocol", err)
	}
}

func TestPowerDNSBackendAcceptsReadbackExtensionFields(t *testing.T) {
	request := validRequest()
	body := `{"id":"example.com.","name":"example.com.","url":"/api/v1/servers/localhost/zones/example.com.","serial":4,"edited_serial":4,"rrsets":[{"name":"example.com.","type":"SOA","ttl":300,"comments":[{"content":"operator note"}],"records":[{"content":"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300","disabled":false,"set-ptr":false}]}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	readback, err := backend.Read(context.Background(), request.ZoneName)
	if err != nil {
		t.Fatalf("PowerDNS extension readback returned error: %v", err)
	}
	if readback.ZoneName != request.ZoneName || readback.SOASerial != 4 {
		t.Fatalf("PowerDNS extension readback = %#v, want canonical zone and SOA serial", readback)
	}
}

func TestPowerDNSBackendRejectsNonJSONReadbackContentType(t *testing.T) {
	request := validRequest()
	body := `{"name":"example.com.","serial":4,"rrsets":[{"name":"example.com.","type":"SOA","ttl":300,"records":[{"content":"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}]}]}`
	tests := []struct {
		name        string
		contentType string
	}{
		{name: "missing"},
		{name: "text plain", contentType: "text/plain"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if test.contentType != "" {
					w.Header().Set("Content-Type", test.contentType)
				}
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrGatewayProtocol) {
				t.Fatalf("PowerDNS non-JSON readback content type error = %v, want ErrGatewayProtocol", err)
			}
		})
	}
}

func TestPowerDNSBackendRejectsDuplicateReadbackJSONFields(t *testing.T) {
	request := validRequest()
	for _, test := range []struct {
		name string
		body string
	}{
		{
			name: "duplicate top-level field",
			body: `{"name":"invalid.example.com.","name":"example.com.","serial":4,"rrsets":[{"name":"example.com.","type":"SOA","ttl":300,"records":[{"content":"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}]}]}`,
		},
		{
			name: "case-variant top-level field",
			body: `{"name":"invalid.example.com.","Name":"example.com.","serial":4,"rrsets":[{"name":"example.com.","type":"SOA","ttl":300,"records":[{"content":"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}]}]}`,
		},
		{
			name: "duplicate nested field",
			body: `{"name":"example.com.","serial":4,"rrsets":[{"name":"example.com.","type":"SOA","ttl":300,"records":[{"content":"invalid","content":"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}]}]}`,
		},
		{
			name: "case-variant nested field",
			body: `{"name":"example.com.","serial":4,"rrsets":[{"name":"example.com.","type":"SOA","ttl":300,"records":[{"content":"invalid","Content":"ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}]}]}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
			if err != nil {
				t.Fatalf("NewPowerDNSBackend returned error: %v", err)
			}
			if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrGatewayProtocol) {
				t.Fatalf("PowerDNS duplicate readback error = %v, want ErrGatewayProtocol", err)
			}
		})
	}
}

func TestPowerDNSBackendRejectsOversizedReadbackBody(t *testing.T) {
	request := validRequest()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{Name: request.ZoneName})
		_, _ = w.Write([]byte(strings.Repeat(" ", maxGatewayMessage+1)))
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrGatewayProtocol) {
		t.Fatalf("PowerDNS oversized readback error = %v, want ErrGatewayProtocol", err)
	}
}

func TestPowerDNSBackendRejectsReadbackWithoutApexSOA(t *testing.T) {
	request := validRequest()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{
			Name:   request.ZoneName,
			Serial: 91,
			RRSets: []powerDNSRRSet{
				{Name: "www.example.com.", Type: "A", TTL: 300, Records: []powerDNSRecord{{Content: "10.20.30.40"}, {Content: "10.20.30.41"}}},
			},
		})
	}))
	defer server.Close()

	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), request.ZoneName); !errors.Is(err, ErrInvalidReadback) {
		t.Fatalf("PowerDNS missing SOA readback error = %v, want ErrInvalidReadback", err)
	}
}

func TestPowerDNSBackendRejectsTLSSettingsOnHTTP(t *testing.T) {
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: "http://127.0.0.1:8081", APIKey: "secret", AllowHTTP: true, CAFile: "/tmp/ca.pem"}); err == nil {
		t.Fatal("PowerDNS backend accepted TLS settings with an HTTP API URL")
	}
}

func TestPowerDNSBackendRejectsHTTPWithoutExplicitLabOverride(t *testing.T) {
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: "http://127.0.0.1:8081", APIKey: "secret"}); err == nil {
		t.Fatal("PowerDNS backend accepted HTTP without explicit lab override")
	}
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: "http://127.0.0.1:8081", APIKey: "secret", AllowHTTP: true}); err != nil {
		t.Fatalf("PowerDNS backend rejected HTTP with explicit lab override: %v", err)
	}
}

func TestPowerDNSBackendNormalizesTLSServerName(t *testing.T) {
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:        "https://powerdns.example.test:8443",
		APIKey:        "secret",
		TLSServerName: "PowerDNS.EXAMPLE.TEST",
	})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected TLS server name: %v", err)
	}
	transport, ok := backend.client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatalf("PowerDNS transport TLS config is unavailable: %#v", backend.client.Transport)
	}
	if transport.TLSClientConfig.ServerName != "powerdns.example.test" {
		t.Fatalf("TLS ServerName = %q, want powerdns.example.test", transport.TLSClientConfig.ServerName)
	}

	backend, err = NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:        "https://[2001:db8::1]:8443",
		APIKey:        "secret",
		TLSServerName: "2001:0db8::1",
	})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected TLS IP server name: %v", err)
	}
	transport = backend.client.Transport.(*http.Transport)
	if transport.TLSClientConfig.ServerName != "2001:db8::1" {
		t.Fatalf("TLS IP ServerName = %q, want 2001:db8::1", transport.TLSClientConfig.ServerName)
	}
}

func TestPowerDNSBackendRejectsUnsafeTLSServerName(t *testing.T) {
	for _, serverName := range []string{
		" powerdns.example.test",
		"powerdns.example.test ",
		"powerdns.example.test:8443",
		"powerdns_example.test",
		"-powerdns.example.test",
		"powerdns.example.test.",
		strings.Repeat("a", 64) + ".example.test",
		"0.0.0.0",
		"::",
		"::ffff:0.0.0.0",
		"224.0.0.1",
		"ff02::1",
		"::ffff:224.0.0.1",
	} {
		t.Run(strings.ReplaceAll(serverName, " ", "_"), func(t *testing.T) {
			if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
				APIURL:        "https://powerdns.example.test:8443",
				APIKey:        "secret",
				TLSServerName: serverName,
			}); err == nil {
				t.Fatalf("NewPowerDNSBackend accepted unsafe TLS server name %q", serverName)
			}
		})
	}
}

func TestPowerDNSBackendLoadsBoundedTLSClientMaterial(t *testing.T) {
	certFile, keyFile := writeTestClientCert(t)
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:         "https://powerdns.example.test:8443",
		APIKey:         "secret",
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
	}); err != nil {
		t.Fatalf("NewPowerDNSBackend rejected private TLS client material: %v", err)
	}
}

func TestPowerDNSBackendLoadsValidatedPowerDNSCABundle(t *testing.T) {
	caFile := writeTestCAFile(t)
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL: "https://powerdns.example.test:8443",
		APIKey: "secret",
		CAFile: caFile,
	})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected valid PowerDNS CA material: %v", err)
	}
	transport, ok := backend.client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.RootCAs == nil {
		t.Fatalf("PowerDNS transport RootCAs unavailable: %#v", backend.client.Transport)
	}
}

func TestPowerDNSBackendRejectsUnsafePowerDNSCA(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*x509.Certificate)
	}{
		{
			name: "non CA",
			mutate: func(template *x509.Certificate) {
				template.IsCA = false
				template.BasicConstraintsValid = true
				template.KeyUsage = x509.KeyUsageDigitalSignature
			},
		},
		{
			name: "missing basic constraints",
			mutate: func(template *x509.Certificate) {
				template.BasicConstraintsValid = false
			},
		},
		{
			name: "missing cert sign usage",
			mutate: func(template *x509.Certificate) {
				template.KeyUsage = x509.KeyUsageCRLSign
			},
		},
		{
			name: "expired",
			mutate: func(template *x509.Certificate) {
				template.NotBefore = time.Now().Add(-2 * time.Hour)
				template.NotAfter = time.Now().Add(-time.Hour)
			},
		},
		{
			name: "not yet valid",
			mutate: func(template *x509.Certificate) {
				template.NotBefore = time.Now().Add(time.Hour)
				template.NotAfter = time.Now().Add(2 * time.Hour)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			caFile := writeTestCAFileWithTemplate(t, test.mutate)
			if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
				APIURL: "https://powerdns.example.test:8443",
				APIKey: "secret",
				CAFile: caFile,
			}); err == nil {
				t.Fatal("NewPowerDNSBackend accepted an unsafe PowerDNS CA")
			}
		})
	}
}

func TestPowerDNSBackendRejectsUnsafeClientCertificatePurpose(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*x509.Certificate)
	}{
		{
			name: "ca marked leaf",
			mutate: func(template *x509.Certificate) {
				template.IsCA = true
				template.BasicConstraintsValid = true
				template.KeyUsage |= x509.KeyUsageCertSign
			},
		},
		{
			name: "server auth only",
			mutate: func(template *x509.Certificate) {
				template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			},
		},
		{
			name: "client auth without signing key usage",
			mutate: func(template *x509.Certificate) {
				template.KeyUsage = x509.KeyUsageKeyEncipherment
			},
		},
		{
			name: "missing explicit eku",
			mutate: func(template *x509.Certificate) {
				template.ExtKeyUsage = nil
			},
		},
		{
			name: "expired",
			mutate: func(template *x509.Certificate) {
				template.NotBefore = time.Now().Add(-2 * time.Hour)
				template.NotAfter = time.Now().Add(-time.Hour)
			},
		},
		{
			name: "not yet valid",
			mutate: func(template *x509.Certificate) {
				template.NotBefore = time.Now().Add(time.Hour)
				template.NotAfter = time.Now().Add(2 * time.Hour)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			certFile, keyFile := writeTestClientCertWithTemplate(t, test.mutate)
			if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
				APIURL:         "https://powerdns.example.test:8443",
				APIKey:         "secret",
				ClientCertFile: certFile,
				ClientKeyFile:  keyFile,
			}); err == nil {
				t.Fatal("NewPowerDNSBackend accepted an unsafe PowerDNS client certificate")
			}
		})
	}
}

func TestPowerDNSTLSMaterialRequiresAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	previousDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get cwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir to temp dir: %v", err)
	}
	defer func() {
		if err := os.Chdir(previousDir); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	}()
	if err := os.WriteFile("ca.pem", []byte("not-empty"), 0o600); err != nil {
		t.Fatalf("write relative TLS material: %v", err)
	}
	if _, err := readPowerDNSTLSMaterial("ca.pem", false); err == nil {
		t.Fatal("readPowerDNSTLSMaterial accepted an existing relative path")
	}
	if _, err := readPowerDNSTLSMaterial(" "+filepath.Join(dir, "ca.pem"), false); err == nil {
		t.Fatal("readPowerDNSTLSMaterial accepted a whitespace-mutated absolute path")
	}
	nested := filepath.Join(dir, "tls")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatalf("create TLS material directory: %v", err)
	}
	canonical := filepath.Join(nested, "ca.pem")
	if err := os.WriteFile(canonical, []byte("not-empty"), 0o600); err != nil {
		t.Fatalf("write canonical TLS material: %v", err)
	}
	unclean := nested + string(filepath.Separator) + ".." + string(filepath.Separator) + "tls" + string(filepath.Separator) + "ca.pem"
	if _, err := readPowerDNSTLSMaterial(unclean, false); err == nil {
		t.Fatal("readPowerDNSTLSMaterial accepted an unclean absolute path")
	}
	if _, err := readPowerDNSTLSMaterial("/ca.pem", false); err == nil {
		t.Fatal("readPowerDNSTLSMaterial accepted a root-parent absolute path")
	}
	malformedPaths := []struct {
		name string
		path string
	}{
		{name: "invalid-utf8", path: filepath.Join(nested, "ca"+string([]byte{0xff})+".pem")},
		{name: "replacement-rune", path: filepath.Join(nested, "ca\ufffd.pem")},
		{name: "control-character", path: filepath.Join(nested, "ca\f.pem")},
	}
	for _, test := range malformedPaths {
		t.Run(test.name, func(t *testing.T) {
			// APFS can reject invalid UTF-8 at creation time. Require the
			// explicit input validation error, never a missing-file error.
			if err := os.WriteFile(test.path, []byte("not-empty"), 0o600); err != nil &&
				!(runtime.GOOS == "darwin" && test.name == "invalid-utf8" && errors.Is(err, syscall.EILSEQ)) {
				t.Fatalf("write malformed-path TLS material: %v", err)
			}
			if _, err := readPowerDNSTLSMaterial(test.path, false); err == nil || err.Error() != "PowerDNS TLS material path must be absolute" {
				t.Fatalf("expected path validation for %s, got %v", test.name, err)
			}
		})
	}
}

func TestPowerDNSBackendRejectsUnsafeTLSPrivateKeyFile(t *testing.T) {
	certFile, keyFile := writeTestClientCert(t)
	if err := os.Chmod(keyFile, 0o640); err != nil {
		t.Fatalf("chmod key file: %v", err)
	}
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:         "https://powerdns.example.test:8443",
		APIKey:         "secret",
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
	}); err == nil {
		t.Fatal("NewPowerDNSBackend accepted a group-readable TLS private key")
	}

	certFile, keyFile = writeTestClientCert(t)
	symlinkKey := filepath.Join(t.TempDir(), "client-key-link.pem")
	if err := os.Symlink(keyFile, symlinkKey); err != nil {
		t.Fatalf("create key symlink: %v", err)
	}
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:         "https://powerdns.example.test:8443",
		APIKey:         "secret",
		ClientCertFile: certFile,
		ClientKeyFile:  symlinkKey,
	}); err == nil {
		t.Fatal("NewPowerDNSBackend accepted a symlinked TLS private key")
	}

	certFile, keyFile = writeTestClientCert(t)
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read generated client cert: %v", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatalf("read generated client key: %v", err)
	}
	root := t.TempDir()
	targetRoot := filepath.Join(root, "target")
	if err := os.Mkdir(targetRoot, 0o700); err != nil {
		t.Fatalf("create TLS target root: %v", err)
	}
	linkRoot := filepath.Join(root, "link-root")
	if err := os.Symlink(targetRoot, linkRoot); err != nil {
		t.Fatalf("create symlinked TLS ancestor: %v", err)
	}
	tlsDir := filepath.Join(linkRoot, "tls")
	if err := os.Mkdir(tlsDir, 0o700); err != nil {
		t.Fatalf("create TLS dir through symlinked ancestor: %v", err)
	}
	certViaSymlink := filepath.Join(tlsDir, "client.crt")
	keyViaSymlink := filepath.Join(tlsDir, "client.key")
	if err := os.WriteFile(certViaSymlink, certPEM, 0o644); err != nil {
		t.Fatalf("write client cert through symlinked ancestor: %v", err)
	}
	if err := os.WriteFile(keyViaSymlink, keyPEM, 0o600); err != nil {
		t.Fatalf("write client key through symlinked ancestor: %v", err)
	}
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:         "https://powerdns.example.test:8443",
		APIKey:         "secret",
		ClientCertFile: certViaSymlink,
		ClientKeyFile:  keyViaSymlink,
	}); err == nil {
		t.Fatal("NewPowerDNSBackend accepted TLS material below a symlinked ancestor")
	}

	writableTLSDir := filepath.Join(root, "writable-tls")
	if err := os.Mkdir(writableTLSDir, 0o700); err != nil {
		t.Fatalf("create writable TLS dir: %v", err)
	}
	if err := os.Chmod(writableTLSDir, 0o722); err != nil {
		t.Fatalf("chmod writable TLS dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableTLSDir, 0o700)
	})
	certInWritableDir := filepath.Join(writableTLSDir, "client.crt")
	keyInWritableDir := filepath.Join(writableTLSDir, "client.key")
	if err := os.WriteFile(certInWritableDir, certPEM, 0o644); err != nil {
		t.Fatalf("write client cert in writable dir: %v", err)
	}
	if err := os.WriteFile(keyInWritableDir, keyPEM, 0o600); err != nil {
		t.Fatalf("write client key in writable dir: %v", err)
	}
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:         "https://powerdns.example.test:8443",
		APIKey:         "secret",
		ClientCertFile: certInWritableDir,
		ClientKeyFile:  keyInWritableDir,
	}); err == nil {
		t.Fatal("NewPowerDNSBackend accepted TLS material in a group/world-writable directory")
	}

	writableAncestor := filepath.Join(root, "writable-ancestor")
	protectedTLSDir := filepath.Join(writableAncestor, "tls")
	if err := os.MkdirAll(protectedTLSDir, 0o700); err != nil {
		t.Fatalf("create protected TLS dir below writable ancestor: %v", err)
	}
	if err := os.Chmod(writableAncestor, 0o777); err != nil {
		t.Fatalf("chmod writable TLS ancestor: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableAncestor, 0o700)
	})
	certBelowWritableAncestor := filepath.Join(protectedTLSDir, "client.crt")
	keyBelowWritableAncestor := filepath.Join(protectedTLSDir, "client.key")
	if err := os.WriteFile(certBelowWritableAncestor, certPEM, 0o644); err != nil {
		t.Fatalf("write client cert below writable ancestor: %v", err)
	}
	if err := os.WriteFile(keyBelowWritableAncestor, keyPEM, 0o600); err != nil {
		t.Fatalf("write client key below writable ancestor: %v", err)
	}
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:         "https://powerdns.example.test:8443",
		APIKey:         "secret",
		ClientCertFile: certBelowWritableAncestor,
		ClientKeyFile:  keyBelowWritableAncestor,
	}); err == nil {
		t.Fatal("NewPowerDNSBackend accepted TLS material below a non-sticky group/world-writable ancestor")
	}

	certFile, keyFile = writeTestClientCert(t)
	chownToDifferentUID(t, keyFile)
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:         "https://powerdns.example.test:8443",
		APIKey:         "secret",
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
	}); err == nil {
		t.Fatal("NewPowerDNSBackend accepted a TLS private key owned by another uid")
	}
}

func TestPowerDNSBackendRejectsRedirectBeforeReplayingAPIKey(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		writePowerDNSJSONResponse(w, powerDNSZoneResponse{
			Name:   "example.com.",
			Serial: 4,
			RRSets: []powerDNSRRSet{
				{Name: "example.com.", Type: "SOA", TTL: 300, Records: []powerDNSRecord{{Content: "ns1.example.com. hostmaster.example.com. 4 3600 600 86400 300"}}},
			},
		})
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/capture", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: server.URL, APIKey: "secret", AllowHTTP: true, ServerID: "localhost", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend returned error: %v", err)
	}
	if _, err := backend.Read(context.Background(), "example.com."); !errors.Is(err, ErrGatewayUnavailable) {
		t.Fatalf("PowerDNS Read redirect error = %v, want ErrGatewayUnavailable", err)
	}
	if redirected {
		t.Fatal("PowerDNS backend followed redirect away from the configured API URL")
	}
}

func TestPowerDNSBackendRejectsWhitespaceMutatedAPIKey(t *testing.T) {
	if backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:    "http://127.0.0.1:8081",
		APIKey:    " secret\n",
		AllowHTTP: true,
	}); err == nil {
		t.Fatalf("NewPowerDNSBackend accepted whitespace-mutated API key: %#v", backend)
	}
}

func TestPowerDNSBackendRejectsMalformedAPIKey(t *testing.T) {
	for _, apiKey := range []string{"secret\nnext", "secret\rnext", "secret\x00next", "secret\tnext", "secret" + string([]byte{0xff}), "secret\ufffdnext"} {
		if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: "http://127.0.0.1:8081", APIKey: apiKey, AllowHTTP: true}); err == nil {
			t.Fatalf("NewPowerDNSBackend accepted malformed API key: %q", apiKey)
		}
	}
}

func TestPowerDNSBackendRejectsOversizedAPIKey(t *testing.T) {
	if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:    "http://127.0.0.1:8081",
		APIKey:    strings.Repeat("a", maxPowerDNSAPIKeyBytes+1),
		AllowHTTP: true,
	}); err == nil {
		t.Fatal("NewPowerDNSBackend accepted an oversized API key")
	}
}

func TestPowerDNSBackendRejectsAmbiguousAPIURLComponents(t *testing.T) {
	for _, apiURL := range []string{
		" https://powerdns.example.test:8443",
		"https://powerdns.example.test:8443 ",
		"https://user:pass@powerdns.example.test:8443",
		"https://powerdns.example.test:8443?token=secret",
		"https://powerdns.example.test:8443?",
		"https://powerdns.example.test:8443#fragment",
		"https://powerdns.example.test:8443/" + string([]byte{0xff}),
		"https://powerdns.example.test:8443/\ufffd",
	} {
		if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: apiURL, APIKey: "secret"}); err == nil {
			t.Fatalf("NewPowerDNSBackend accepted ambiguous API URL: %q", apiURL)
		}
	}
}

func TestPowerDNSBackendRejectsUnsafeAPIURLHosts(t *testing.T) {
	for _, apiURL := range []string{
		"https://0.0.0.0:8443",
		"https://[::]:8443",
		"https://[::ffff:0.0.0.0]:8443",
		"https://224.0.0.1:8443",
		"https://[ff02::1]:8443",
		"https://[::ffff:224.0.0.1]:8443",
	} {
		t.Run(apiURL, func(t *testing.T) {
			if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: apiURL, APIKey: "secret"}); err == nil {
				t.Fatalf("NewPowerDNSBackend accepted unsafe API URL host: %q", apiURL)
			}
		})
	}
}

func TestPowerDNSBackendAcceptsPathPrefixedAPIURL(t *testing.T) {
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: "https://powerdns.example.test/pdns/", APIKey: "secret"})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected path-prefixed API URL: %v", err)
	}
	if backend.apiURL != "https://powerdns.example.test/pdns" {
		t.Fatalf("apiURL = %q, want trimmed path prefix", backend.apiURL)
	}
}

func TestPowerDNSBackendNormalizesServerID(t *testing.T) {
	backend, err := NewPowerDNSBackend(PowerDNSBackendConfig{APIURL: "https://powerdns.example.test", APIKey: "secret"})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected default server ID: %v", err)
	}
	if backend.serverID != "localhost" {
		t.Fatalf("default serverID = %q, want localhost", backend.serverID)
	}

	backend, err = NewPowerDNSBackend(PowerDNSBackendConfig{
		APIURL:   "https://powerdns.example.test",
		APIKey:   "secret",
		ServerID: "site-a_01.powerdns",
	})
	if err != nil {
		t.Fatalf("NewPowerDNSBackend rejected explicit server ID: %v", err)
	}
	if backend.serverID != "site-a_01.powerdns" {
		t.Fatalf("explicit serverID = %q", backend.serverID)
	}
}

func TestPowerDNSBackendRejectsUnsafeServerID(t *testing.T) {
	for _, serverID := range []string{
		" ",
		" localhost",
		"localhost ",
		"localhost/api",
		"localhost:8081",
		"localhost?token=secret",
		"localhost\nnext",
		".",
		"..",
		strings.Repeat("a", MaxZoneIDBytes+1),
	} {
		t.Run(strings.ReplaceAll(serverID, " ", "_"), func(t *testing.T) {
			if _, err := NewPowerDNSBackend(PowerDNSBackendConfig{
				APIURL:   "https://powerdns.example.test",
				APIKey:   "secret",
				ServerID: serverID,
			}); err == nil {
				t.Fatalf("NewPowerDNSBackend accepted unsafe server ID %q", serverID)
			}
		})
	}
}

func TestListenUnixSocketIsNoClobberAndModeBounded(t *testing.T) {
	path := writerSocketPath(t)
	listener, err := ListenUnixSocket(path)
	if err != nil {
		t.Fatalf("ListenUnixSocket returned error: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat writer socket: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("writer socket mode = %o, want 600", info.Mode().Perm())
	}
	if _, err := ListenUnixSocket(path); err == nil {
		t.Fatal("ListenUnixSocket clobbered an existing listener path")
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close writer socket: %v", err)
	}
	if err := RemoveUnixSocket(path); err != nil {
		t.Fatalf("RemoveUnixSocket returned error: %v", err)
	}
}

func TestRemoveUnixSocketRefusesReplacementPath(t *testing.T) {
	path := writerSocketPath(t)
	listener, err := ListenUnixSocket(path)
	if err != nil {
		t.Fatalf("ListenUnixSocket returned error: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close writer socket: %v", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove original socket: %v", err)
	}
	replacement, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("create replacement socket: %v", err)
	}
	defer replacement.Close()
	defer os.Remove(path)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod replacement socket: %v", err)
	}

	if err := RemoveUnixSocket(path); err == nil {
		t.Fatal("RemoveUnixSocket removed a replacement socket")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("replacement socket was removed or changed: info=%#v err=%v", info, err)
	}
}

func TestListenUnixSocketRejectsWritableParent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o722); err != nil {
		t.Fatalf("chmod socket parent: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
	})
	if _, err := ListenUnixSocket(filepath.Join(dir, "writer.sock")); err == nil {
		t.Fatal("ListenUnixSocket accepted a group/world-writable parent")
	}
}

func TestListenUnixSocketRejectsWrongOwnerParent(t *testing.T) {
	dir := t.TempDir()
	chownToDifferentUID(t, dir)
	if _, err := ListenUnixSocket(filepath.Join(dir, "writer.sock")); err == nil {
		t.Fatal("ListenUnixSocket accepted a parent owned by another uid")
	}
}

func TestListenUnixSocketRejectsSymlinkedAncestor(t *testing.T) {
	root := t.TempDir()
	targetRoot := filepath.Join(root, "target")
	if err := os.Mkdir(targetRoot, 0o700); err != nil {
		t.Fatalf("create target root: %v", err)
	}
	linkRoot := filepath.Join(root, "link-root")
	if err := os.Symlink(targetRoot, linkRoot); err != nil {
		t.Fatalf("create symlinked ancestor: %v", err)
	}
	socketDir := filepath.Join(linkRoot, "writer")
	if err := os.Mkdir(socketDir, 0o700); err != nil {
		t.Fatalf("create socket dir through symlinked ancestor: %v", err)
	}
	if _, err := ListenUnixSocket(filepath.Join(socketDir, "writer.sock")); err == nil {
		t.Fatal("ListenUnixSocket accepted a symlinked socket ancestor")
	}
}

func TestListenUnixSocketRejectsWritableAncestor(t *testing.T) {
	root := t.TempDir()
	writableRoot := filepath.Join(root, "writable-root")
	if err := os.Mkdir(writableRoot, 0o700); err != nil {
		t.Fatalf("create writable ancestor: %v", err)
	}
	socketDir := filepath.Join(writableRoot, "writer")
	if err := os.Mkdir(socketDir, 0o700); err != nil {
		t.Fatalf("create socket dir: %v", err)
	}
	if err := os.Chmod(writableRoot, 0o777); err != nil {
		t.Fatalf("chmod writable ancestor: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableRoot, 0o700)
	})
	if _, err := ListenUnixSocket(filepath.Join(socketDir, "writer.sock")); err == nil {
		t.Fatal("ListenUnixSocket accepted a non-sticky group/world-writable socket ancestor")
	}
}
