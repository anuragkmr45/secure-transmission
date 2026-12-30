package writer

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	fenceStoreLegacyV1             = 1
	fenceStoreLegacyV2             = 2
	fenceStoreVersion              = 3
	fenceStatusPending             = "pending"
	fenceStatusCommitted           = "committed"
	fenceStatusUncertain           = "uncertain"
	maxFenceStoreSize              = 1 << 20
	fenceStoreLockPoll             = 10 * time.Millisecond
	fenceStorePreflightLockTimeout = 50 * time.Millisecond
	legacyUnknownDesiredSOASerial  = ^uint32(0)
	errWriterFenceRejected         = "stale, conflicting, or unresolved writer fence"
)

// ReplacementFence gates complete-RRset replacement and observation requests
// before the privileged backend touches provider state.
type ReplacementFence interface {
	Replace(context.Context, Backend, Request) (Result, error)
	Read(context.Context, Backend, string) (Readback, error)
}

type unresolvedRecoveryFence interface {
	CanRecoverUnresolved(Request, time.Time) (bool, error)
}

type forwardRecoveryFence interface {
	CanRecoverForward(Request, time.Time) (bool, error)
}

type committedReplayFence interface {
	CanReplayCommitted(Request) (bool, error)
}

type backendAuthorityMarkerReader interface {
	ReadAuthorityMarker(context.Context, string) (string, bool, error)
}

type authorityMarkerCompareBackend interface {
	replaceAfterAuthorityMarker(context.Context, Request, string, bool) (Result, error)
}

// DurableFenceStore persists the latest successful writer request per zone so
// stale requests cannot be replayed after the writer process restarts.
type DurableFenceStore struct {
	path string
	mu   sync.Mutex
}

type fenceState struct {
	Version int                  `json:"version"`
	Zones   map[string]zoneFence `json:"zones"`
}

type zoneFence struct {
	Status               string `json:"status"`
	Protocol             string `json:"protocol"`
	CanonicalizerVersion string `json:"canonicalizerVersion"`
	DeliveryID           string `json:"deliveryId"`
	ZoneID               string `json:"zoneId"`
	ZoneName             string `json:"zoneName"`
	ZoneGeneration       int64  `json:"zoneGeneration"`
	ZoneEpoch            int64  `json:"zoneEpoch"`
	RecoveryEpoch        int64  `json:"recoveryEpoch"`
	FencingToken         int64  `json:"fencingToken"`
	DesiredStateHash     string `json:"desiredStateHash"`
	DesiredSOASerial     uint32 `json:"desiredSOASerial,omitempty"`
	IdempotencyKey       string `json:"idempotencyKey"`
	NotBefore            string `json:"notBefore,omitempty"`
	ExpiresAt            string `json:"expiresAt,omitempty"`
	Result               Result `json:"result"`
	UpdatedAt            string `json:"updatedAt"`

	legacyUnknownDesiredSOASerial bool
}

func NewDurableFenceStore(path string) (*DurableFenceStore, error) {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !utf8.ValidString(path) || hasReplacementRune(path) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) {
		return nil, errors.New("zone-writer fence state path must be absolute")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return nil, errors.New("zone-writer fence state path must be canonical")
	}
	if err := validateFenceStoreParent(filepath.Dir(cleaned)); err != nil {
		return nil, err
	}
	store := &DurableFenceStore{path: cleaned}
	if _, err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *DurableFenceStore) Replace(ctx context.Context, backend Backend, request Request) (Result, error) {
	if s == nil || backend == nil {
		return Result{}, ErrGatewayUnavailable
	}
	if err := request.Validate(); err != nil {
		return Result{}, err
	}
	canonical, err := request.Canonicalize()
	if err != nil {
		return Result{}, err
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		return Result{}, err
	}

	releaseLock, err := s.acquireLock(ctx)
	if err != nil {
		return Result{}, err
	}
	defer releaseLock()

	s.mu.Lock()
	defer s.mu.Unlock()

	state, err := s.load()
	if err != nil {
		return Result{}, err
	}
	key := fenceKey(canonical)
	if state.conflictsZoneIdentity(canonical) {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	now := time.Now().UTC()
	if existing, ok := state.Zones[key]; ok {
		if existing.unresolved() {
			if existing.sameRequest(canonical, desiredHash) {
				return s.recoverUnresolved(ctx, backend, state, key, existing, canonical, desiredHash)
			}
			if existing.canRecoverForward(canonical) {
				return s.recoverForwardByObservation(ctx, backend, state, key, existing, canonical, desiredHash)
			}
			return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
		}
		replay, replayed := existing.replay(canonical, desiredHash)
		if replayed {
			if err := verifyBackendAuthorityMarker(ctx, backend, existing); err != nil {
				return Result{}, err
			}
			if err := verifyCommittedReplayServingState(ctx, backend, canonical, desiredHash, replay); err != nil {
				return Result{}, err
			}
			if err := verifyBackendAuthorityMarker(ctx, backend, existing); err != nil {
				return Result{}, err
			}
			return replay, nil
		}
		if err := validateActiveWriterWindow(canonical, now); err != nil {
			return Result{}, err
		}
		if existing.reusesIdentity(canonical) {
			return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
		}
		if !existing.canAdvance(canonical, now) {
			return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
		}
		if err := verifyBackendAuthorityMarker(ctx, backend, existing); err != nil {
			return Result{}, err
		}
		if err := verifyBackendSerialAdvance(ctx, backend, canonical); err != nil {
			return Result{}, err
		}
	} else if err := rejectUnexpectedBackendAuthorityMarker(ctx, backend, canonical.ZoneName); err != nil {
		return Result{}, err
	}
	if err := validateActiveWriterWindow(canonical, now); err != nil {
		return Result{}, err
	}

	expectedMarker, expectedMarkerPresent := expectedBackendAuthorityMarker(state, key)
	pending := newZoneFence(fenceStatusPending, canonical, desiredHash, Result{})
	state.Zones[key] = pending
	if err := s.save(state); err != nil {
		return Result{}, err
	}
	quarantinePending := func() {
		pending.Status = fenceStatusUncertain
		pending.Result = Result{}
		pending.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		state.Zones[key] = pending
		_ = s.save(state)
	}
	result, err := replaceAfterBackendAuthorityMarker(ctx, backend, canonical, expectedMarker, expectedMarkerPresent)
	if err != nil {
		if result.Applied && errors.Is(err, ErrReadbackMismatch) {
			if validateRepairableReadbackMismatchResult(result, canonical, desiredHash) == nil {
				if markerErr := verifyBackendAuthorityMarker(ctx, backend, pending); markerErr != nil {
					quarantinePending()
					return Result{}, markerErr
				}
				verified, verifyErr := verifiedReadbackResult(ctx, backend, canonical, desiredHash)
				if verifyErr == nil {
					if markerErr := verifyBackendAuthorityMarker(ctx, backend, pending); markerErr != nil {
						quarantinePending()
						return Result{}, markerErr
					}
				}
				if verifyErr == nil {
					state.Zones[key] = newZoneFence(fenceStatusCommitted, canonical, desiredHash, verified)
					if saveErr := s.save(state); saveErr != nil {
						return Result{}, saveErr
					}
					return verified, nil
				}
			}
		}
		quarantinePending()
		return Result{}, err
	}
	if err := validateCommittedResultForRequest(result, canonical, desiredHash); err != nil {
		quarantinePending()
		return Result{}, err
	}
	if err := verifyBackendAuthorityMarker(ctx, backend, pending); err != nil {
		quarantinePending()
		return Result{}, err
	}
	verified, err := verifiedReadbackResult(ctx, backend, canonical, desiredHash)
	if err != nil {
		quarantinePending()
		return Result{}, err
	}
	if err := verifyBackendAuthorityMarker(ctx, backend, pending); err != nil {
		quarantinePending()
		return Result{}, err
	}
	if verified.ObservedSOASerial != result.ObservedSOASerial {
		quarantinePending()
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	state.Zones[key] = newZoneFence(fenceStatusCommitted, canonical, desiredHash, verified)
	if err := s.save(state); err != nil {
		return Result{}, err
	}
	return verified, nil
}

func (s *DurableFenceStore) Read(ctx context.Context, backend Backend, zoneName string) (Readback, error) {
	if s == nil || backend == nil {
		return Readback{}, ErrGatewayUnavailable
	}
	if err := validateReadZoneName(zoneName); err != nil {
		return Readback{}, err
	}
	canonicalZoneName := strings.ToLower(zoneName)
	releaseLock, err := s.acquireLock(ctx)
	if err != nil {
		return Readback{}, err
	}
	defer releaseLock()

	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return Readback{}, err
	}
	if existing, ok := state.Zones[canonicalZoneName]; ok && existing.unresolved() {
		return Readback{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	readback, err := backend.Read(ctx, canonicalZoneName)
	if err != nil {
		return Readback{}, err
	}
	readback, err = readbackWithSerialEvidence(canonicalZoneName, readback)
	if err != nil {
		return Readback{}, err
	}
	return readback, nil
}

func replaceAfterBackendAuthorityMarker(ctx context.Context, backend Backend, request Request, expectedMarker string, expectedPresent bool) (Result, error) {
	if comparer, ok := backend.(authorityMarkerCompareBackend); ok {
		return comparer.replaceAfterAuthorityMarker(ctx, request, expectedMarker, expectedPresent)
	}
	if _, ok := backend.(backendAuthorityMarkerReader); ok {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	return backend.Replace(ctx, request)
}

func expectedBackendAuthorityMarker(state fenceState, key string) (string, bool) {
	existing, ok := state.Zones[key]
	if !ok {
		return "", false
	}
	marker, present := existing.authorityMarker()
	if !present {
		return "", false
	}
	return marker, true
}

func (s *DurableFenceStore) CanRecoverUnresolved(request Request, now time.Time) (bool, error) {
	if s == nil {
		return false, ErrGatewayUnavailable
	}
	if err := request.Validate(); err != nil {
		return false, err
	}
	canonical, err := request.Canonicalize()
	if err != nil {
		return false, err
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		return false, err
	}
	if !readOnlyRecoveryWindowReached(canonical, now) {
		return false, nil
	}

	state, err := s.loadForPreflight()
	if err != nil {
		return false, err
	}
	existing, ok := state.Zones[fenceKey(canonical)]
	return ok && existing.unresolved() && existing.sameRequest(canonical, desiredHash), nil
}

func (s *DurableFenceStore) CanRecoverForward(request Request, now time.Time) (bool, error) {
	if s == nil {
		return false, ErrGatewayUnavailable
	}
	if err := request.Validate(); err != nil {
		return false, err
	}
	canonical, err := request.Canonicalize()
	if err != nil {
		return false, err
	}
	if !readOnlyRecoveryWindowReached(canonical, now) {
		return false, nil
	}

	state, err := s.loadForPreflight()
	if err != nil {
		return false, err
	}
	existing, ok := state.Zones[fenceKey(canonical)]
	return ok && existing.unresolved() && unresolvedFenceWindowExpired(existing, now) && existing.canRecoverForward(canonical), nil
}

func (s *DurableFenceStore) CanReplayCommitted(request Request) (bool, error) {
	if s == nil {
		return false, ErrGatewayUnavailable
	}
	if err := request.Validate(); err != nil {
		return false, err
	}
	canonical, err := request.Canonicalize()
	if err != nil {
		return false, err
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		return false, err
	}

	state, err := s.loadForPreflight()
	if err != nil {
		return false, err
	}
	existing, ok := state.Zones[fenceKey(canonical)]
	if !ok {
		return false, nil
	}
	_, replayed := existing.replay(canonical, desiredHash)
	return replayed, nil
}

func (state fenceState) conflictsZoneIdentity(request Request) bool {
	key := fenceKey(request)
	for existingKey, zone := range state.Zones {
		if existingKey != key && zone.ZoneID == request.ZoneID {
			return true
		}
	}
	return false
}

func (z zoneFence) replay(request Request, desiredHash string) (Result, bool) {
	if z.Status != fenceStatusCommitted || !z.matchesCommittedRequest(request, desiredHash) {
		return Result{}, false
	}
	if err := validateCommittedResultForRequest(z.Result, request, desiredHash); err != nil {
		return Result{}, false
	}
	result := z.Result
	result.Idempotent = true
	return result, true
}

func (z zoneFence) unresolved() bool {
	return z.Status == fenceStatusPending || z.Status == fenceStatusUncertain
}

func (z zoneFence) sameRequest(request Request, desiredHash string) bool {
	if !z.matchesCommittedRequest(request, desiredHash) {
		return false
	}
	desiredSOASerial, err := requestSOASerial(request)
	if err != nil {
		return false
	}
	if z.DesiredSOASerial == legacyUnknownDesiredSOASerial && z.legacyUnknownDesiredSOASerial {
		return true
	}
	return z.DesiredSOASerial == desiredSOASerial
}

func (z zoneFence) reusesIdentity(request Request) bool {
	return z.IdempotencyKey == request.IdempotencyKey || (z.DeliveryID != "" && z.DeliveryID == request.DeliveryID)
}

func (z zoneFence) matchesFencePayload(request Request, desiredHash string) bool {
	if z.DeliveryID != request.DeliveryID {
		return false
	}
	return z.ZoneID == request.ZoneID &&
		z.Protocol == request.Protocol &&
		z.CanonicalizerVersion == request.CanonicalizerVersion &&
		z.ZoneName == strings.ToLower(request.ZoneName) &&
		z.ZoneGeneration == request.ZoneGeneration &&
		z.ZoneEpoch == request.ZoneEpoch &&
		z.RecoveryEpoch == request.RecoveryEpoch &&
		z.FencingToken == request.FencingToken &&
		z.IdempotencyKey == request.IdempotencyKey &&
		z.DesiredStateHash == desiredHash
}

func (z zoneFence) matchesCommittedRequest(request Request, desiredHash string) bool {
	return z.matchesFencePayload(request, desiredHash) &&
		z.NotBefore != "" &&
		z.ExpiresAt != "" &&
		z.NotBefore == request.NotBefore &&
		z.ExpiresAt == request.ExpiresAt
}

func (z zoneFence) canAdvance(request Request, now time.Time) bool {
	if z.ZoneID != request.ZoneID || z.ZoneName != strings.ToLower(request.ZoneName) {
		return false
	}
	desiredSOASerial, err := requestSOASerial(request)
	if err != nil || desiredSOASerial <= z.Result.ObservedSOASerial {
		return false
	}
	if request.RecoveryEpoch < z.RecoveryEpoch ||
		request.ZoneEpoch < z.ZoneEpoch ||
		request.ZoneGeneration < z.ZoneGeneration ||
		request.FencingToken <= z.FencingToken {
		return false
	}
	if request.ZoneEpoch != z.ZoneEpoch {
		return request.ZoneEpoch > z.ZoneEpoch && request.ZoneGeneration > z.ZoneGeneration && z.writerWindowExpired(now)
	}
	if request.RecoveryEpoch != z.RecoveryEpoch {
		return request.RecoveryEpoch > z.RecoveryEpoch && request.ZoneGeneration > z.ZoneGeneration && z.writerWindowExpired(now)
	}
	if request.ZoneGeneration != z.ZoneGeneration {
		return request.ZoneGeneration > z.ZoneGeneration
	}
	return false
}

func (z zoneFence) writerWindowExpired(now time.Time) bool {
	expiresAt, err := time.Parse(time.RFC3339Nano, z.ExpiresAt)
	return err == nil && !now.Before(expiresAt.Add(writerWindowSkewMargin))
}

func (z zoneFence) canRecoverForward(request Request) bool {
	if z.ZoneID != request.ZoneID || z.ZoneName != strings.ToLower(request.ZoneName) {
		return false
	}
	if z.reusesIdentity(request) {
		return false
	}
	if request.RecoveryEpoch <= z.RecoveryEpoch ||
		request.ZoneEpoch < z.ZoneEpoch ||
		request.ZoneGeneration <= z.ZoneGeneration ||
		request.FencingToken <= z.FencingToken {
		return false
	}
	if z.DesiredSOASerial == 0 {
		return false
	}
	desiredSOASerial, err := requestSOASerial(request)
	if err != nil || desiredSOASerial <= z.DesiredSOASerial {
		return false
	}
	if request.ZoneEpoch != z.ZoneEpoch {
		return request.ZoneEpoch > z.ZoneEpoch
	}
	return true
}

func (z zoneFence) authorityMarker() (string, bool) {
	if z.DesiredSOASerial == 0 || z.DesiredSOASerial == legacyUnknownDesiredSOASerial || !validHash(z.DesiredStateHash) {
		return "", false
	}
	digest, err := hashCanonicalWriterDocument(canonicalAuthorityMarkerDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		ZoneID:               z.ZoneID,
		ZoneName:             strings.ToLower(z.ZoneName),
		ZoneGeneration:       z.ZoneGeneration,
		ZoneEpoch:            z.ZoneEpoch,
		RecoveryEpoch:        z.RecoveryEpoch,
		FencingToken:         z.FencingToken,
		DesiredStateHash:     z.DesiredStateHash,
		DesiredSOASerial:     z.DesiredSOASerial,
	})
	if err != nil {
		return "", false
	}
	return AuthorityMarkerPrefix + digest, true
}

func requestSOASerial(request Request) (uint32, error) {
	return ReadbackSOASerial(request.ZoneName, Readback{
		ZoneName:   request.ZoneName,
		RecordSets: request.RecordSets,
	})
}

func verifiedReadbackResult(ctx context.Context, backend Backend, request Request, desiredHash string) (Result, error) {
	readback, err := backend.Read(ctx, request.ZoneName)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if err := VerifyReadback(request, readback); err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	observedSOASerial, err := ReadbackSOASerial(request.ZoneName, readback)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	return Result{
		Applied:           true,
		DesiredStateHash:  desiredHash,
		ObservedStateHash: mustRecordSetHash(readback.ZoneName, readback.RecordSets),
		ObservedSOASerial: observedSOASerial,
	}, nil
}

func verifyCommittedReplayServingState(ctx context.Context, backend Backend, request Request, desiredHash string, replay Result) error {
	readback, err := backend.Read(ctx, request.ZoneName)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	readback, err = readbackWithSerialEvidence(request.ZoneName, readback)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if err := VerifyReadback(request, readback); err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	observedSOASerial, err := ReadbackSOASerial(request.ZoneName, readback)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if observedSOASerial != replay.ObservedSOASerial || mustRecordSetHash(readback.ZoneName, readback.RecordSets) != replay.ObservedStateHash || replay.DesiredStateHash != desiredHash {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	return nil
}

func rejectUnexpectedBackendAuthorityMarker(ctx context.Context, backend Backend, zoneName string) error {
	reader, ok := backend.(backendAuthorityMarkerReader)
	if !ok {
		return nil
	}
	marker, present, err := reader.ReadAuthorityMarker(ctx, zoneName)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if present || marker != "" {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	return nil
}

func verifyBackendAuthorityMarker(ctx context.Context, backend Backend, existing zoneFence) error {
	return verifyBackendAuthorityMarkerWithPresence(ctx, backend, existing, true)
}

func verifyBackendAuthorityMarkerIfPresent(ctx context.Context, backend Backend, existing zoneFence) error {
	return verifyBackendAuthorityMarkerWithPresence(ctx, backend, existing, false)
}

func verifyBackendAuthorityMarkerWithPresence(ctx context.Context, backend Backend, existing zoneFence, requirePresent bool) error {
	reader, ok := backend.(backendAuthorityMarkerReader)
	if !ok {
		return nil
	}
	expected, expectedOK := existing.authorityMarker()
	marker, present, err := reader.ReadAuthorityMarker(ctx, existing.ZoneName)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if !present {
		if requirePresent && expectedOK {
			return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
		}
		return nil
	}
	if !expectedOK || marker != expected {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	return nil
}

func verifyBackendSerialAdvance(ctx context.Context, backend Backend, request Request) error {
	desiredSOASerial, err := requestSOASerial(request)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	readback, err := backend.Read(ctx, request.ZoneName)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	readback, err = readbackWithSerialEvidence(request.ZoneName, readback)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	observedSOASerial, err := ReadbackSOASerial(request.ZoneName, readback)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if desiredSOASerial <= observedSOASerial {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	return nil
}

func fenceKey(request Request) string {
	return strings.ToLower(request.ZoneName)
}

func newZoneFence(status string, request Request, desiredHash string, result Result) zoneFence {
	desiredSOASerial, _ := requestSOASerial(request)
	return zoneFence{
		Status:               status,
		Protocol:             request.Protocol,
		CanonicalizerVersion: request.CanonicalizerVersion,
		DeliveryID:           request.DeliveryID,
		ZoneID:               request.ZoneID,
		ZoneName:             request.ZoneName,
		ZoneGeneration:       request.ZoneGeneration,
		ZoneEpoch:            request.ZoneEpoch,
		RecoveryEpoch:        request.RecoveryEpoch,
		FencingToken:         request.FencingToken,
		DesiredStateHash:     desiredHash,
		DesiredSOASerial:     desiredSOASerial,
		IdempotencyKey:       request.IdempotencyKey,
		NotBefore:            request.NotBefore,
		ExpiresAt:            request.ExpiresAt,
		Result:               result,
		UpdatedAt:            time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func (s *DurableFenceStore) recoverUnresolved(ctx context.Context, backend Backend, state fenceState, key string, existing zoneFence, request Request, desiredHash string) (Result, error) {
	if !existing.sameRequest(request, desiredHash) {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if err := request.Validate(); err != nil {
		return Result{}, err
	}
	if !readOnlyRecoveryWindowReached(request, time.Now().UTC()) {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if err := verifyBackendAuthorityMarker(ctx, backend, existing); err != nil {
		return Result{}, err
	}
	readback, err := backend.Read(ctx, request.ZoneName)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if err := VerifyReadback(request, readback); err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	observedSOASerial, err := ReadbackSOASerial(request.ZoneName, readback)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if err := verifyBackendAuthorityMarker(ctx, backend, existing); err != nil {
		return Result{}, err
	}
	result := Result{
		Applied:           true,
		Idempotent:        true,
		DesiredStateHash:  desiredHash,
		ObservedStateHash: mustRecordSetHash(readback.ZoneName, readback.RecordSets),
		ObservedSOASerial: observedSOASerial,
	}
	persisted := result
	persisted.Idempotent = false
	state.Zones[key] = newZoneFence(fenceStatusCommitted, request, desiredHash, persisted)
	if err := s.save(state); err != nil {
		return Result{}, err
	}
	return result, nil
}

func (s *DurableFenceStore) recoverForwardByObservation(ctx context.Context, backend Backend, state fenceState, key string, existing zoneFence, request Request, desiredHash string) (Result, error) {
	if err := request.Validate(); err != nil {
		return Result{}, err
	}
	now := time.Now().UTC()
	if !readOnlyRecoveryWindowReached(request, now) {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if !unresolvedFenceWindowExpired(existing, now) {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	candidate := newZoneFence(fenceStatusPending, request, desiredHash, Result{})
	if err := verifyBackendAuthorityMarker(ctx, backend, candidate); err != nil {
		return Result{}, err
	}
	readback, err := backend.Read(ctx, request.ZoneName)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if err := VerifyReadback(request, readback); err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	observedSOASerial, err := ReadbackSOASerial(request.ZoneName, readback)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	if err := verifyBackendAuthorityMarker(ctx, backend, candidate); err != nil {
		return Result{}, err
	}
	result := Result{
		Applied:           true,
		Idempotent:        true,
		DesiredStateHash:  desiredHash,
		ObservedStateHash: mustRecordSetHash(readback.ZoneName, readback.RecordSets),
		ObservedSOASerial: observedSOASerial,
	}
	persisted := result
	persisted.Idempotent = false
	state.Zones[key] = newZoneFence(fenceStatusCommitted, request, desiredHash, persisted)
	if err := s.save(state); err != nil {
		return Result{}, err
	}
	return result, nil
}

func readOnlyRecoveryWindowReached(request Request, now time.Time) bool {
	notBefore, notBeforeErr := time.Parse(time.RFC3339Nano, request.NotBefore)
	if notBeforeErr != nil || now.Before(notBefore) {
		return false
	}
	return true
}

func unresolvedFenceWindowExpired(fence zoneFence, now time.Time) bool {
	expiresAt, err := time.Parse(time.RFC3339Nano, fence.ExpiresAt)
	return err == nil && now.After(expiresAt)
}

func validateActiveWriterWindow(request Request, now time.Time) error {
	if err := request.ValidateAt(now); err != nil {
		return err
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, request.ExpiresAt)
	if err != nil || !now.Add(writerWindowSkewMargin).Before(expiresAt) {
		return fmt.Errorf("%w: %s", ErrGatewayRejected, errWriterFenceRejected)
	}
	return nil
}

func (s *DurableFenceStore) load() (fenceState, error) {
	if err := validateFenceStoreParent(filepath.Dir(s.path)); err != nil {
		return fenceState{}, err
	}
	file, err := openFenceStateFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return fenceState{Version: fenceStoreVersion, Zones: map[string]zoneFence{}}, nil
	}
	if err != nil {
		return fenceState{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFenceStoreSize+1))
	if err != nil || len(data) > maxFenceStoreSize {
		return fenceState{}, errors.New("zone-writer fence state file is invalid")
	}
	if err := rejectDuplicateFenceStateFields(data); err != nil {
		return fenceState{}, errors.New("zone-writer fence state file is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var state fenceState
	if err := decoder.Decode(&state); err != nil {
		return fenceState{}, errors.New("zone-writer fence state file is invalid")
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fenceState{}, errors.New("zone-writer fence state file is invalid")
	}
	state, err = migrateFenceState(state)
	if err != nil {
		return fenceState{}, err
	}
	if err := validateFenceStateForLoad(state); err != nil {
		return fenceState{}, err
	}
	return state, nil
}

func (s *DurableFenceStore) loadForPreflight() (fenceState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fenceStorePreflightLockTimeout)
	defer cancel()
	releaseLock, err := s.acquireLock(ctx)
	if err != nil {
		return fenceState{}, errors.New("zone-writer fence state lock is unavailable")
	}
	defer releaseLock()

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.load()
}

func rejectDuplicateFenceStateFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return rejectDuplicateFenceStateValue(decoder)
}

func rejectDuplicateFenceStateValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("zone-writer fence state object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return errors.New("zone-writer fence state file contains duplicate fields")
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicateFenceStateValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("zone-writer fence state object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicateFenceStateValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("zone-writer fence state array is invalid")
		}
	default:
		return errors.New("zone-writer fence state file is invalid")
	}
	return nil
}

func (s *DurableFenceStore) acquireLock(ctx context.Context) (func(), error) {
	if s == nil {
		return nil, ErrGatewayUnavailable
	}
	lockPath := s.path + ".lock"
	if err := validateFenceStoreParent(filepath.Dir(lockPath)); err != nil {
		return nil, err
	}
	for {
		err := os.Mkdir(lockPath, 0o700)
		if err == nil {
			if err := syncDirectory(filepath.Dir(lockPath)); err != nil {
				_ = os.Remove(lockPath)
				return nil, err
			}
			return func() {
				_ = os.Remove(lockPath)
				_ = syncDirectory(filepath.Dir(lockPath))
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, errors.New("zone-writer fence state lock is unavailable")
		}
		info, statErr := os.Lstat(lockPath)
		if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || !ownedByCurrentUser(info) {
			return nil, errors.New("zone-writer fence state lock is unavailable")
		}
		timer := time.NewTimer(fenceStoreLockPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func openFenceStateFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, errors.New("zone-writer fence state file is unavailable")
	}
	if err := validateFenceStateFileInfo(info); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("zone-writer fence state file is unavailable")
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("zone-writer fence state file is unavailable")
	}
	info, err = file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, errors.New("zone-writer fence state file is unavailable")
	}
	if err := validateFenceStateFileInfo(info); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func validateFenceStateFileInfo(info os.FileInfo) error {
	if info == nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxFenceStoreSize || info.Mode().Perm()&0o077 != 0 {
		return errors.New("zone-writer fence state file is unavailable")
	}
	if !ownedByCurrentUser(info) {
		return errors.New("zone-writer fence state file must be owned by the writer user")
	}
	return nil
}

func (s *DurableFenceStore) save(state fenceState) error {
	if err := validateFenceStoreParent(filepath.Dir(s.path)); err != nil {
		return err
	}
	if err := validateFenceStateForSave(state); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxFenceStoreSize {
		return errors.New("zone-writer fence state file exceeds size limit")
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), "."+filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return errors.New("zone-writer fence state file is unavailable")
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return errors.New("zone-writer fence state file could not be written")
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return errors.New("zone-writer fence state file could not be written")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return errors.New("zone-writer fence state file could not be written")
	}
	if err := tmp.Close(); err != nil {
		return errors.New("zone-writer fence state file could not be written")
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return errors.New("zone-writer fence state file could not be replaced")
	}
	if err := syncDirectory(filepath.Dir(s.path)); err != nil {
		return err
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := openFenceStoreDirectory(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return errors.New("zone-writer fence state directory could not be synced")
	}
	return nil
}

func openFenceStoreDirectory(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("zone-writer fence state parent must be an existing real directory")
	}
	if err := validateFenceStoreDirectoryInfo(info); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("zone-writer fence state parent must be an existing real directory")
	}
	directory := os.NewFile(uintptr(fd), path)
	if directory == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("zone-writer fence state parent must be an existing real directory")
	}
	info, err = directory.Stat()
	if err != nil {
		_ = directory.Close()
		return nil, errors.New("zone-writer fence state parent must be an existing real directory")
	}
	if err := validateFenceStoreDirectoryInfo(info); err != nil {
		_ = directory.Close()
		return nil, err
	}
	return directory, nil
}

func validateFenceStoreDirectoryInfo(info os.FileInfo) error {
	if info == nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("zone-writer fence state parent must be an existing real directory")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("zone-writer fence state parent must not be group/world writable")
	}
	if !ownedByCurrentUser(info) {
		return errors.New("zone-writer fence state parent must be owned by the writer user")
	}
	return nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func validateFenceStoreParent(path string) error {
	if err := validateFenceStorePathComponents(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return errors.New("zone-writer fence state parent must be an existing real directory")
	}
	return validateFenceStoreDirectoryInfo(info)
}

func validateFenceStorePathComponents(path string) error {
	current := filepath.Clean(path)
	target := current
	for {
		info, err := os.Lstat(current)
		if err != nil {
			return errors.New("zone-writer fence state parent must be an existing real directory")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("zone-writer fence state parent must be an existing real directory")
		}
		if current != target {
			if err := validateProtectedPathAncestorInfo(info); err != nil {
				return errors.New("zone-writer fence state parent must be an existing real directory")
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

func validateFenceStateForLoad(state fenceState) error {
	return validateFenceState(state, true)
}

func validateFenceStateForSave(state fenceState) error {
	return validateFenceState(state, false)
}

func validateFenceState(state fenceState, allowMigratedLegacyUnknownSOA bool) error {
	if state.Version != fenceStoreVersion || state.Zones == nil {
		return errors.New("zone-writer fence state file is invalid")
	}
	zoneIDs := make(map[string]struct{}, len(state.Zones))
	for key, zone := range state.Zones {
		if key == "" || !validFenceStatus(zone.Status) || key != strings.ToLower(zone.ZoneName) || !validZoneIdentityName(zone.ZoneName) {
			return errors.New("zone-writer fence state file is invalid")
		}
		if zone.Protocol != ProtocolVersion || zone.CanonicalizerVersion != CanonicalizerVersion {
			return errors.New("zone-writer fence state file is invalid")
		}
		if !validIdentity(zone.ZoneID, MaxZoneIDBytes) || zone.ZoneGeneration <= 0 || zone.ZoneEpoch <= 0 || zone.RecoveryEpoch <= 0 || zone.FencingToken <= 0 {
			return errors.New("zone-writer fence state file is invalid")
		}
		if _, exists := zoneIDs[zone.ZoneID]; exists {
			return errors.New("zone-writer fence state file is invalid")
		}
		zoneIDs[zone.ZoneID] = struct{}{}
		if !validIdentity(zone.DeliveryID, MaxDeliveryIDBytes) {
			return errors.New("zone-writer fence state file is invalid")
		}
		if !validIdentity(zone.IdempotencyKey, MaxIdempotencyKeyBytes) || !validHash(zone.DesiredStateHash) {
			return errors.New("zone-writer fence state file is invalid")
		}
		if zone.DesiredSOASerial == 0 {
			return errors.New("zone-writer fence state file is invalid")
		}
		if zone.DesiredSOASerial == legacyUnknownDesiredSOASerial && (!allowMigratedLegacyUnknownSOA || !zone.legacyUnknownDesiredSOASerial || zone.Status == fenceStatusCommitted) {
			return errors.New("zone-writer fence state file is invalid")
		}
		if !validWindow(zone.NotBefore, zone.ExpiresAt) {
			return errors.New("zone-writer fence state file is invalid")
		}
		if !validFenceUpdatedAt(zone.UpdatedAt, zone.NotBefore) {
			return errors.New("zone-writer fence state file is invalid")
		}
		if zone.Status == fenceStatusCommitted && validatePersistedCommittedResult(zone.Result, zone.DesiredStateHash) != nil {
			return errors.New("zone-writer fence state file is invalid")
		}
		if zone.Status == fenceStatusCommitted && zone.DesiredSOASerial != zone.Result.ObservedSOASerial {
			return errors.New("zone-writer fence state file is invalid")
		}
		if zone.Status != fenceStatusCommitted && zone.Result != (Result{}) {
			return errors.New("zone-writer fence state file is invalid")
		}
	}
	return nil
}

func migrateFenceState(state fenceState) (fenceState, error) {
	switch state.Version {
	case fenceStoreVersion:
		return state, nil
	case fenceStoreLegacyV2:
		if state.Zones == nil {
			return fenceState{}, errors.New("zone-writer fence state file is invalid")
		}
		for key, zone := range state.Zones {
			if zone.Status == fenceStatusCommitted && zone.DesiredSOASerial == 0 {
				zone.DesiredSOASerial = zone.Result.ObservedSOASerial
			}
			if zone.Status != fenceStatusCommitted && zone.DesiredSOASerial == 0 {
				zone.DesiredSOASerial = legacyUnknownDesiredSOASerial
				zone.legacyUnknownDesiredSOASerial = true
			}
			state.Zones[key] = zone
		}
		state.Version = fenceStoreVersion
		return state, nil
	case fenceStoreLegacyV1:
		if state.Zones == nil {
			return fenceState{}, errors.New("zone-writer fence state file is invalid")
		}
		for key, zone := range state.Zones {
			if zone.Protocol != "" || zone.CanonicalizerVersion != "" {
				return fenceState{}, errors.New("zone-writer fence state file is invalid")
			}
			zone.Protocol = ProtocolVersion
			zone.CanonicalizerVersion = CanonicalizerVersion
			state.Zones[key] = zone
		}
		state.Version = fenceStoreLegacyV2
		return migrateFenceState(state)
	default:
		return fenceState{}, errors.New("zone-writer fence state file is invalid")
	}
}

func validHash(value string) bool {
	if len(value) != sha256HexBytes || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validAuthorityMarker(value string) bool {
	if !strings.HasPrefix(value, AuthorityMarkerPrefix) {
		return false
	}
	return validHash(strings.TrimPrefix(value, AuthorityMarkerPrefix))
}

func validFenceStatus(value string) bool {
	return value == fenceStatusPending || value == fenceStatusCommitted || value == fenceStatusUncertain
}

func validFenceUpdatedAt(value string, notBeforeValue string) bool {
	updatedAt, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || updatedAt.IsZero() || updatedAt.UTC().Format(time.RFC3339Nano) != value || updatedAt.After(time.Now().UTC().Add(time.Minute)) {
		return false
	}
	notBefore, err := time.Parse(time.RFC3339Nano, notBeforeValue)
	return err == nil && !updatedAt.Before(notBefore)
}

func validateCommittedResult(result Result, desiredHash string) error {
	if !result.Applied ||
		result.DesiredStateHash != desiredHash ||
		result.ObservedStateHash != desiredHash ||
		result.ObservedSOASerial == 0 ||
		!validHash(result.DesiredStateHash) ||
		!validHash(result.ObservedStateHash) {
		return fmt.Errorf("%w: writer result is not bound to desired state", ErrGatewayRejected)
	}
	return nil
}

func validatePersistedCommittedResult(result Result, desiredHash string) error {
	if result.Idempotent {
		return fmt.Errorf("%w: writer result is not bound to desired state", ErrGatewayRejected)
	}
	return validateCommittedResult(result, desiredHash)
}

func validateCommittedResultForRequest(result Result, request Request, desiredHash string) error {
	if err := validateCommittedResult(result, desiredHash); err != nil {
		return err
	}
	serial, err := ReadbackSOASerial(request.ZoneName, Readback{
		ZoneName:   request.ZoneName,
		RecordSets: request.RecordSets,
	})
	if err != nil || result.ObservedSOASerial != serial {
		return fmt.Errorf("%w: writer result SOA serial is not bound to desired state", ErrGatewayRejected)
	}
	return nil
}

func validateRepairableReadbackMismatchResult(result Result, request Request, desiredHash string) error {
	if !result.Applied ||
		result.DesiredStateHash != desiredHash ||
		!validHash(result.DesiredStateHash) ||
		!validHash(result.ObservedStateHash) ||
		result.ObservedSOASerial == 0 {
		return fmt.Errorf("%w: writer result is not bound to desired state", ErrGatewayRejected)
	}
	serial, err := requestSOASerial(request)
	if err != nil || result.ObservedSOASerial != serial {
		return fmt.Errorf("%w: writer result SOA serial is not bound to desired state", ErrGatewayRejected)
	}
	return nil
}
