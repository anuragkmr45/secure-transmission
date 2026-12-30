package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/enrollment"
	"hexdns.local/agent/internal/state"
	"hexdns.local/agent/internal/writer"
)

const maxWriterApplyErrorBytes = 512

type writerApplyReport struct {
	Status  string              `json:"status"`
	Partial bool                `json:"partial,omitempty"`
	Error   string              `json:"error,omitempty"`
	Results []writerApplyResult `json:"results,omitempty"`
}

type writerApplyResult struct {
	ZoneID   string `json:"zoneId"`
	ZoneName string `json:"zoneName"`
	writer.Result
}

// applyDesiredStateWriter sends each complete, already fence-bound zone
// projection through the node-local gateway. The Agent never receives a
// PowerDNS credential; the gateway owns that boundary and performs exact
// read-back before returning success. The Agent then performs a separate
// gateway read to bind its success report to the observable zone state and
// reject stale observations. A disabled gateway remains the default
// compatibility mode, while a desired state carrying RRsets fails closed in
// verifyDesiredState unless the explicit opt-in is enabled.
func applyDesiredStateWriter(ctx context.Context, cfg config.Config, desired enrollment.DesiredState) (writerApplyReport, error) {
	if !cfg.ZoneWriterEnabled {
		if len(desired.ZoneRecordSets) == 0 {
			return writerApplyReport{Status: "skipped"}, nil
		}
		return writerApplyReport{Status: "failed"}, errors.New("desired state contains zone record sets but the local writer gateway is disabled")
	}
	gateway, err := writer.NewUnixSocketGateway(cfg.ZoneWriterSocketPath, 5*time.Second)
	if err != nil {
		wrapped := fmt.Errorf("configure zone writer gateway: %w", err)
		return failedWriterApplyReport(nil, wrapped), wrapped
	}
	return applyDesiredStateWriterWithGateway(ctx, desired, gateway)
}

func applyDesiredStateWriterWithGateway(ctx context.Context, desired enrollment.DesiredState, gateway writer.Gateway) (writerApplyReport, error) {
	requests, err := desiredStateWriterRequests(desired)
	if err != nil {
		return failedWriterApplyReport(nil, err), err
	}
	if len(requests) == 0 {
		return writerApplyReport{Status: "skipped"}, nil
	}
	if gateway == nil {
		err := errors.New("zone writer gateway is unavailable")
		return failedWriterApplyReport(nil, err), err
	}
	results := make([]writerApplyResult, 0, len(requests))
	for _, request := range requests {
		if err := ctx.Err(); err != nil {
			return failedWriterApplyReport(results, err), err
		}
		result, replaceErr := gateway.Replace(ctx, request)
		if replaceErr != nil {
			err := fmt.Errorf("apply zone %q through writer gateway: %w", request.ZoneName, replaceErr)
			return failedWriterApplyReport(results, err), err
		}
		if err := validateWriterResult(request, result); err != nil {
			wrapped := fmt.Errorf("apply zone %q through writer gateway: %w", request.ZoneName, err)
			return failedWriterApplyReport(results, wrapped), wrapped
		}
		readback, readErr := gateway.Read(ctx, request.ZoneName)
		if readErr != nil {
			err := fmt.Errorf("observe zone %q through writer gateway: %w", request.ZoneName, readErr)
			return failedWriterApplyReport(results, err), err
		}
		if err := writer.VerifyReadback(request, readback); err != nil {
			wrapped := fmt.Errorf("observe zone %q through writer gateway: %w", request.ZoneName, err)
			return failedWriterApplyReport(results, wrapped), wrapped
		}
		observedSOASerial, serialErr := writer.ReadbackSOASerial(request.ZoneName, readback)
		if serialErr != nil {
			err := fmt.Errorf("observe zone %q through writer gateway: %w", request.ZoneName, serialErr)
			return failedWriterApplyReport(results, err), err
		}
		if result.ObservedSOASerial != 0 && observedSOASerial < result.ObservedSOASerial {
			err := fmt.Errorf("observe zone %q through writer gateway: SOA serial regressed from %d to %d", request.ZoneName, result.ObservedSOASerial, observedSOASerial)
			return failedWriterApplyReport(results, err), err
		}
		result.ObservedSOASerial = observedSOASerial
		results = append(results, writerApplyResult{
			ZoneID:   request.ZoneID,
			ZoneName: request.ZoneName,
			Result:   result,
		})
	}
	return writerApplyReport{Status: "succeeded", Results: results}, nil
}

func failedWriterApplyReport(results []writerApplyResult, err error) writerApplyReport {
	return writerApplyReport{
		Status:  "failed",
		Partial: len(results) > 0,
		Error:   writerApplyErrorSummary(err),
		Results: results,
	}
}

func writerApplyErrorSummary(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, writer.ErrGatewayUnavailable):
		return writer.ErrGatewayUnavailable.Error()
	case errors.Is(err, writer.ErrGatewayProtocol):
		return writer.ErrGatewayProtocol.Error()
	case errors.Is(err, writer.ErrGatewayRejected):
		return writer.ErrGatewayRejected.Error()
	case errors.Is(err, writer.ErrInvalidRequest):
		return writer.ErrInvalidRequest.Error()
	case errors.Is(err, writer.ErrInvalidReadback):
		return writer.ErrInvalidReadback.Error()
	case errors.Is(err, writer.ErrReadbackMismatch):
		return writer.ErrReadbackMismatch.Error()
	case errors.Is(err, context.Canceled):
		return "zone-writer operation was canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "zone-writer operation timed out"
	default:
		return sanitizeWriterApplyError(err.Error())
	}
}

func sanitizeWriterApplyError(message string) string {
	message = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, message)
	message = strings.TrimSpace(message)
	if len(message) <= maxWriterApplyErrorBytes {
		return message
	}
	var builder strings.Builder
	for _, r := range message {
		if builder.Len()+len(string(r)) > maxWriterApplyErrorBytes {
			break
		}
		builder.WriteRune(r)
	}
	return strings.TrimSpace(builder.String())
}

func validateWriterResult(request writer.Request, result writer.Result) error {
	desiredHash, err := writer.CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return err
	}
	if !result.Applied || result.DesiredStateHash != desiredHash || result.ObservedStateHash != desiredHash {
		return errors.New("writer result is not bound to desired state")
	}
	if result.ObservedSOASerial == 0 {
		return errors.New("writer result is missing observed SOA serial evidence")
	}
	desiredSOASerial, err := writer.ReadbackSOASerial(request.ZoneName, writer.Readback{
		ZoneName:   request.ZoneName,
		RecordSets: request.RecordSets,
	})
	if err != nil {
		return err
	}
	if result.ObservedSOASerial != desiredSOASerial {
		return errors.New("writer result SOA serial is not bound to desired state")
	}
	return nil
}

// desiredStateWriterRequests converts the complete Manager projection into
// the narrow node-local writer contract. It is intentionally pure: it carries
// no PowerDNS credential and performs no network or filesystem operation.
// Every RRset must bind to exactly one signed per-zone delivery fence before a
// future gateway can receive it.
func desiredStateWriterRequests(desired enrollment.DesiredState) ([]writer.Request, error) {
	if len(desired.ZoneRecordSets) == 0 {
		return nil, nil
	}
	if !validWriterIdentity(desired.Nonce, writer.MaxDeliveryIDBytes) {
		return nil, errors.New("zone record-set payload requires a valid delivery nonce")
	}
	if len(desired.ZoneRecordSets) != len(desired.ZoneDeliveryFences) {
		return nil, errors.New("zone record-set payload must have one fence per zone")
	}
	if err := state.ValidateZoneDeliveryFences(stateZoneDeliveryFences(desired.ZoneDeliveryFences)); err != nil {
		return nil, fmt.Errorf("zone delivery fences are invalid: %w", err)
	}
	fences := make(map[string]enrollment.ZoneDeliveryFence, len(desired.ZoneDeliveryFences))
	fenceZoneNames := make(map[string]struct{}, len(desired.ZoneDeliveryFences))
	for _, fence := range desired.ZoneDeliveryFences {
		if _, exists := fences[fence.ZoneID]; exists || !validWriterIdentity(fence.ZoneID, writer.MaxZoneIDBytes) {
			return nil, errors.New("zone delivery fences contain a duplicate or invalid zone id")
		}
		canonicalFenceZoneName := strings.ToLower(strings.TrimSpace(fence.ZoneName))
		if _, exists := fenceZoneNames[canonicalFenceZoneName]; exists || canonicalFenceZoneName == "" {
			return nil, errors.New("zone delivery fences contain a duplicate or empty zone name")
		}
		fenceZoneNames[canonicalFenceZoneName] = struct{}{}
		fences[fence.ZoneID] = fence
	}
	seen := make(map[string]struct{}, len(desired.ZoneRecordSets))
	seenZoneNames := make(map[string]struct{}, len(desired.ZoneRecordSets))
	requests := make([]writer.Request, 0, len(desired.ZoneRecordSets))
	for _, zone := range desired.ZoneRecordSets {
		if _, exists := seen[zone.ZoneID]; exists || !validWriterIdentity(zone.ZoneID, writer.MaxZoneIDBytes) {
			return nil, errors.New("zone record-set payload contains a duplicate or invalid zone id")
		}
		seen[zone.ZoneID] = struct{}{}
		canonicalZoneName := strings.ToLower(strings.TrimSpace(zone.ZoneName))
		if _, exists := seenZoneNames[canonicalZoneName]; exists || canonicalZoneName == "" {
			return nil, errors.New("zone record-set payload contains a duplicate or empty zone name")
		}
		seenZoneNames[canonicalZoneName] = struct{}{}
		fence, ok := fences[zone.ZoneID]
		if !ok || zone.ZoneName != fence.ZoneName || zone.ZoneGeneration != fence.ZoneGeneration || zone.DesiredZoneHash != fence.DesiredZoneHash {
			return nil, fmt.Errorf("zone record-set payload does not match its delivery fence for %q", zone.ZoneID)
		}
		recordSets := make([]writer.RecordSet, len(zone.RecordSets))
		for index, recordSet := range zone.RecordSets {
			writerRecordSet := writer.RecordSet{
				Name:   recordSet.Name,
				Type:   string(recordSet.Type),
				TTL:    recordSet.TTL,
				Values: append([]string(nil), recordSet.Values...),
			}
			if recordSet.RecordSetHash == "" || recordSet.RecordSetHash != strings.TrimSpace(recordSet.RecordSetHash) {
				return nil, fmt.Errorf("zone record-set hash is missing or invalid for %q", zone.ZoneID)
			}
			recordSetHash, hashErr := writer.CanonicalRecordSetHash(zone.ZoneName, writerRecordSet)
			if hashErr != nil {
				return nil, fmt.Errorf("zone record-set payload for %q is invalid: %w", zone.ZoneID, hashErr)
			}
			if recordSetHash != recordSet.RecordSetHash {
				return nil, fmt.Errorf("zone record-set hash does not match its payload for %q", zone.ZoneID)
			}
			canonicalWriterRecordSet, writerErr := writer.CanonicalWriterRecordSet(zone.ZoneName, writerRecordSet)
			if writerErr != nil {
				return nil, fmt.Errorf("zone record-set payload for %q is invalid: %w", zone.ZoneID, writerErr)
			}
			recordSets[index] = canonicalWriterRecordSet
		}
		canonicalHash, err := writer.CanonicalRecordSetsHash(zone.ZoneName, recordSets)
		if err != nil {
			return nil, fmt.Errorf("zone record-set payload for %q is invalid: %w", zone.ZoneID, err)
		}
		if canonicalHash != zone.DesiredZoneHash {
			return nil, fmt.Errorf("zone record-set payload hash does not match its delivery fence for %q", zone.ZoneID)
		}
		request, err := (writer.Request{
			Protocol:             writer.ProtocolVersion,
			CanonicalizerVersion: writer.CanonicalizerVersion,
			DeliveryID:           desired.Nonce,
			IdempotencyKey:       writerIdempotencyKey(desired.Nonce, zone.ZoneID),
			ZoneID:               zone.ZoneID,
			ZoneName:             zone.ZoneName,
			ZoneGeneration:       zone.ZoneGeneration,
			ZoneEpoch:            fence.ZoneEpoch,
			RecoveryEpoch:        fence.RecoveryEpoch,
			FencingToken:         fence.FencingToken,
			NotBefore:            fence.NotBefore,
			ExpiresAt:            fence.ExpiresAt,
			RecordSets:           recordSets,
		}).Canonicalize()
		if err != nil {
			return nil, fmt.Errorf("zone record-set payload for %q is invalid: %w", zone.ZoneID, err)
		}
		requests = append(requests, request)
	}
	for zoneID := range fences {
		if _, ok := seen[zoneID]; !ok {
			return nil, fmt.Errorf("zone delivery fence %q has no record-set payload", zoneID)
		}
	}
	sort.Slice(requests, func(i, j int) bool { return requests[i].ZoneID < requests[j].ZoneID })
	return requests, nil
}

func writerIdempotencyKey(deliveryID string, zoneID string) string {
	digest := sha256.Sum256([]byte(deliveryID + "\x00" + zoneID))
	return "zone-writer-" + hex.EncodeToString(digest[:])
}

func validWriterIdentity(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes || value != strings.TrimSpace(value) {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return false
		}
	}
	return true
}
