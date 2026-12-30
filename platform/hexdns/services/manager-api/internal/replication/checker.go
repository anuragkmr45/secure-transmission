package replication

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
)

type CheckInput struct {
	ZoneName      string
	ZoneID        string
	PolicyID      string
	SourceNodeID  string
	TargetNodeID  string
	SourceAddress string
	TargetAddress string
	TransferMode  string
	TSIGKeyID     string
	TSIGRequired  bool
	TSIGValidated bool
	Timeout       time.Duration
	LagWarning    time.Duration
	LagCritical   time.Duration
	SLOEnabled    bool
}

type Checker struct{}

func NewChecker() Checker {
	return Checker{}
}

func (Checker) Check(ctx context.Context, input CheckInput) models.ZoneReplicationStatus {
	now := time.Now().UTC()
	timeout := input.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	status := models.ZoneReplicationStatus{
		PolicyID:      input.PolicyID,
		ZoneID:        input.ZoneID,
		SourceNodeID:  input.SourceNodeID,
		TargetNodeID:  input.TargetNodeID,
		Status:        "unknown",
		TransferMode:  defaultString(input.TransferMode, "axfr"),
		TSIGRequired:  input.TSIGRequired,
		TSIGValidated: input.TSIGValidated,
		LastCheckedAt: now.Format(time.RFC3339Nano),
		CreatedAt:     now.Format(time.RFC3339Nano),
		UpdatedAt:     now.Format(time.RFC3339Nano),
		Messages:      []string{},
	}
	zone := ensureDot(input.ZoneName)
	if zone == "." || strings.TrimSpace(zone) == "" {
		status.Status = "failed"
		status.LastError = "zone name is required"
		return status
	}
	sourceSerial, err := querySOASerial(ctx, input.SourceAddress, zone, timeout)
	if err != nil {
		status.Status = "failed"
		status.LastError = safeErr("source SOA query failed", err)
		status.Messages = append(status.Messages, "source SOA query failed")
		return status
	}
	targetSerial, err := querySOASerial(ctx, input.TargetAddress, zone, timeout)
	if err != nil {
		status.Status = "failed"
		status.SourceSOASerial = sourceSerial
		status.SOASerial = sourceSerial
		status.LastError = safeErr("target SOA query failed", err)
		status.Messages = append(status.Messages, "target SOA query failed")
		return status
	}
	status.SourceSOASerial = sourceSerial
	status.TargetSOASerial = targetSerial
	status.SOASerial = targetSerial
	status.SerialMatch = sourceSerial == targetSerial
	if status.SerialMatch {
		status.Status = "healthy"
		status.LastSuccessAt = status.LastCheckedAt
		status.Messages = append(status.Messages, "source and target SOA serials match")
		if input.SLOEnabled {
			status.SLOWarningSec = int64(input.LagWarning.Seconds())
			status.SLOCriticalSec = int64(input.LagCritical.Seconds())
			status.SLOStatus = classifySLO(status, input.LagWarning, input.LagCritical)
		}
		return status
	}
	status.Status = "lagging"
	status.Messages = append(status.Messages, "source and target SOA serials differ")
	status.Detail = fmt.Sprintf("source serial %d target serial %d", sourceSerial, targetSerial)
	if input.LagWarning > 0 {
		status.LagSeconds = int64(input.LagWarning.Seconds())
	}
	if input.SLOEnabled {
		status.SLOWarningSec = int64(input.LagWarning.Seconds())
		status.SLOCriticalSec = int64(input.LagCritical.Seconds())
		status.SLOStatus = classifySLO(status, input.LagWarning, input.LagCritical)
	}
	return status
}

func classifySLO(status models.ZoneReplicationStatus, warning time.Duration, critical time.Duration) string {
	if status.Status == "healthy" || status.Status == "in-sync" {
		return "healthy"
	}
	if status.Status == "failed" {
		return "failed"
	}
	if critical > 0 && status.LagSeconds >= int64(critical.Seconds()) {
		return "critical"
	}
	if warning > 0 && status.LagSeconds >= int64(warning.Seconds()) {
		return "warning"
	}
	return "unknown"
}

func querySOASerial(ctx context.Context, address, zone string, timeout time.Duration) (int64, error) {
	address = normalizeAddress(address)
	if strings.TrimSpace(address) == "" {
		return 0, fmt.Errorf("address is required")
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", address)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	query, err := buildSOAQuery(zone)
	if err != nil {
		return 0, err
	}
	if _, err := conn.Write(query); err != nil {
		return 0, err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	return parseSOASerial(buf[:n])
}

func buildSOAQuery(zone string) ([]byte, error) {
	id := uint16(rand.Intn(65535))
	msg := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	for _, label := range strings.Split(strings.TrimSuffix(zone, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label")
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, []byte(label)...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 6)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	return msg, nil
}

func parseSOASerial(msg []byte) (int64, error) {
	if len(msg) < 12 {
		return 0, fmt.Errorf("short DNS response")
	}
	rcode := msg[3] & 0x0f
	if rcode != 0 {
		return 0, fmt.Errorf("DNS rcode %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	offset := 12
	var err error
	for i := 0; i < qd; i++ {
		offset, err = skipName(msg, offset)
		if err != nil {
			return 0, err
		}
		offset += 4
		if offset > len(msg) {
			return 0, fmt.Errorf("short DNS question")
		}
	}
	for i := 0; i < an; i++ {
		offset, err = skipName(msg, offset)
		if err != nil {
			return 0, err
		}
		if offset+10 > len(msg) {
			return 0, fmt.Errorf("short DNS answer")
		}
		rrType := binary.BigEndian.Uint16(msg[offset : offset+2])
		rdLen := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
		rdata := offset + 10
		if rdata+rdLen > len(msg) {
			return 0, fmt.Errorf("short DNS rdata")
		}
		if rrType == 6 {
			afterMName, err := skipName(msg, rdata)
			if err != nil {
				return 0, err
			}
			afterRName, err := skipName(msg, afterMName)
			if err != nil {
				return 0, err
			}
			if afterRName+4 > rdata+rdLen {
				return 0, fmt.Errorf("short SOA serial")
			}
			return int64(binary.BigEndian.Uint32(msg[afterRName : afterRName+4])), nil
		}
		offset = rdata + rdLen
	}
	return 0, fmt.Errorf("SOA answer not found")
}

func skipName(msg []byte, offset int) (int, error) {
	for {
		if offset >= len(msg) {
			return 0, fmt.Errorf("short DNS name")
		}
		length := int(msg[offset])
		if length&0xc0 == 0xc0 {
			if offset+1 >= len(msg) {
				return 0, fmt.Errorf("short DNS pointer")
			}
			return offset + 2, nil
		}
		offset++
		if length == 0 {
			return offset, nil
		}
		offset += length
		if offset > len(msg) {
			return 0, fmt.Errorf("short DNS label")
		}
	}
}

func normalizeAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if strings.Contains(address, "@") {
		parts := strings.SplitN(address, "@", 2)
		return net.JoinHostPort(parts[0], parts[1])
	}
	host, port, err := net.SplitHostPort(address)
	if err == nil {
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(address, ":") && strings.Count(address, ":") == 1 {
		parts := strings.SplitN(address, ":", 2)
		return net.JoinHostPort(parts[0], parts[1])
	}
	return net.JoinHostPort(address, "53")
}

func ensureDot(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasSuffix(value, ".") {
		return value
	}
	return value + "."
}

func defaultString(value string, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func safeErr(prefix string, err error) string {
	if err == nil {
		return prefix
	}
	msg := err.Error()
	for _, marker := range []string{"secret", "token", "key", "password"} {
		if strings.Contains(strings.ToLower(msg), marker) {
			msg = "[redacted]"
			break
		}
	}
	return prefix + ": " + msg
}
