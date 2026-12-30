package dnsprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

type Probe struct {
	Name            string   `json:"name"`
	Server          string   `json:"server"`
	Port            int      `json:"port"`
	Protocol        string   `json:"protocol"`
	QueryName       string   `json:"queryName"`
	QueryType       string   `json:"queryType"`
	ExpectedRCode   string   `json:"expectedRcode"`
	ExpectedAnswers []string `json:"expectedAnswers"`
	TimeoutMS       int      `json:"timeoutMs"`
	Required        bool     `json:"required"`
}

type Result struct {
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	Required  bool     `json:"required"`
	Protocol  string   `json:"protocol"`
	Server    string   `json:"server"`
	QueryName string   `json:"queryName"`
	QueryType string   `json:"queryType"`
	RCode     string   `json:"rcode,omitempty"`
	Answers   []string `json:"answers,omitempty"`
	Message   string   `json:"message,omitempty"`
	StartedAt string   `json:"startedAt"`
	EndedAt   string   `json:"endedAt"`
}

const (
	maxActivationProbes = 64
	maxProbeTimeoutMS   = 10_000
)

func ValidateActivationProbes(probes []Probe) error {
	if len(probes) == 0 {
		return fmt.Errorf("activation probes must contain at least one required probe")
	}
	if len(probes) > maxActivationProbes {
		return fmt.Errorf("activation probes exceed the maximum of %d", maxActivationProbes)
	}
	required := 0
	names := make(map[string]struct{}, len(probes))
	for index, probe := range probes {
		if err := validateActivationProbe(probe, names); err != nil {
			return fmt.Errorf("activation probe %d: %w", index, err)
		}
		if probe.Required {
			required++
		}
	}
	if required == 0 {
		return fmt.Errorf("activation probes must contain at least one required probe")
	}
	return nil
}

func validateActivationProbe(probe Probe, names map[string]struct{}) error {
	name := strings.TrimSpace(probe.Name)
	if name == "" || name != probe.Name || len(name) > 64 {
		return fmt.Errorf("name must be trimmed and contain 1 to 64 characters")
	}
	nameKey := strings.ToLower(name)
	if _, exists := names[nameKey]; exists {
		return fmt.Errorf("name must be unique")
	}
	names[nameKey] = struct{}{}
	if probe.Server != strings.TrimSpace(probe.Server) || net.ParseIP(probe.Server) == nil {
		return fmt.Errorf("server must be a literal IP address")
	}
	if probe.Port < 1 || probe.Port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	if probe.Protocol != "udp" && probe.Protocol != "tcp" {
		return fmt.Errorf("protocol must be udp or tcp")
	}
	if !validAbsoluteDNSName(probe.QueryName) {
		return fmt.Errorf("queryName must be a valid canonical absolute DNS name")
	}
	if probe.QueryType != "A" && probe.QueryType != "AAAA" && probe.QueryType != "CNAME" && probe.QueryType != "TXT" {
		return fmt.Errorf("queryType must be A, AAAA, CNAME, or TXT")
	}
	if probe.ExpectedRCode != "NOERROR" && probe.ExpectedRCode != "NXDOMAIN" && probe.ExpectedRCode != "SERVFAIL" && probe.ExpectedRCode != "REFUSED" {
		return fmt.Errorf("expectedRcode must be NOERROR, NXDOMAIN, SERVFAIL, or REFUSED")
	}
	if probe.TimeoutMS < 1 || probe.TimeoutMS > maxProbeTimeoutMS {
		return fmt.Errorf("timeoutMs must be between 1 and %d", maxProbeTimeoutMS)
	}
	if probe.ExpectedRCode == "NOERROR" && len(probe.ExpectedAnswers) == 0 {
		return fmt.Errorf("expectedAnswers is required for a NOERROR activation probe")
	}
	if probe.ExpectedRCode != "NOERROR" && len(probe.ExpectedAnswers) != 0 {
		return fmt.Errorf("expectedAnswers must be empty for a non-NOERROR activation probe")
	}
	if len(probe.ExpectedAnswers) > 64 {
		return fmt.Errorf("expectedAnswers exceeds the maximum of 64")
	}
	for _, answer := range probe.ExpectedAnswers {
		if err := validateExpectedAnswer(probe.QueryType, answer); err != nil {
			return err
		}
	}
	return nil
}

func validateExpectedAnswer(queryType string, answer string) error {
	if answer == "" || answer != strings.TrimSpace(answer) || len(answer) > 1024 {
		return fmt.Errorf("expectedAnswers entries must be trimmed and contain 1 to 1024 characters")
	}
	switch queryType {
	case "A":
		ip := net.ParseIP(answer)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("expectedAnswers contains an invalid IPv4 address")
		}
	case "AAAA":
		ip := net.ParseIP(answer)
		if ip == nil || ip.To4() != nil {
			return fmt.Errorf("expectedAnswers contains an invalid IPv6 address")
		}
	case "CNAME":
		if !validAbsoluteDNSName(answer) {
			return fmt.Errorf("expectedAnswers contains an invalid canonical absolute CNAME")
		}
	case "TXT":
		for _, char := range answer {
			if char < 0x20 || char == 0x7f {
				return fmt.Errorf("expectedAnswers contains control characters")
			}
		}
	}
	return nil
}

func validAbsoluteDNSName(value string) bool {
	if value == "." || len(value) < 2 || len(value) > 254 || value != strings.TrimSpace(value) || value != strings.ToLower(value) || !strings.HasSuffix(value, ".") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' && char != '_' {
				return false
			}
		}
	}
	return true
}

func LoadFile(path string) ([]Probe, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var probes []Probe
	if err := json.Unmarshal(data, &probes); err != nil {
		return nil, err
	}
	return probes, nil
}

func RunAll(ctx context.Context, probes []Probe, defaultTimeoutMS int) []Result {
	results := make([]Result, 0, len(probes))
	for _, probe := range probes {
		results = append(results, Run(ctx, normalizeProbe(probe, defaultTimeoutMS)))
	}
	return results
}

func Run(ctx context.Context, probe Probe) Result {
	start := time.Now().UTC()
	result := Result{
		Name:      firstNonEmpty(probe.Name, probe.QueryName),
		Required:  probe.Required,
		Protocol:  strings.ToLower(firstNonEmpty(probe.Protocol, "udp")),
		Server:    probe.Server,
		QueryName: ensureDot(probe.QueryName),
		QueryType: strings.ToUpper(firstNonEmpty(probe.QueryType, "A")),
		StartedAt: start.Format(time.RFC3339Nano),
	}
	if result.Server == "" || result.QueryName == "." {
		result.Status = "failed"
		result.Message = "server and queryName are required"
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	timeout := time.Duration(probe.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	msg, err := query(runCtx, result.Protocol, result.Server, probe.Port, result.QueryName, result.QueryType, timeout)
	if err != nil {
		result.Status = "failed"
		result.Message = err.Error()
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	result.RCode = msg.RCode
	result.Answers = msg.Answers
	sort.Strings(result.Answers)
	expectedRCode := strings.ToUpper(firstNonEmpty(probe.ExpectedRCode, "NOERROR"))
	if expectedRCode != "" && result.RCode != expectedRCode {
		result.Status = "failed"
		result.Message = fmt.Sprintf("expected rcode %s, got %s", expectedRCode, result.RCode)
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	if missing := missingAnswers(probe.ExpectedAnswers, result.Answers); len(missing) > 0 {
		result.Status = "failed"
		result.Message = "missing expected answers: " + strings.Join(missing, ", ")
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	result.Status = "passed"
	result.Message = "DNS probe passed"
	result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return result
}

type response struct {
	RCode   string
	Answers []string
}

func query(ctx context.Context, protocol string, server string, port int, name string, qtype string, timeout time.Duration) (response, error) {
	if port <= 0 {
		port = 53
	}
	address := net.JoinHostPort(server, fmt.Sprintf("%d", port))
	request, id, err := buildQuery(name, qtype)
	if err != nil {
		return response{}, err
	}
	switch protocol {
	case "tcp":
		return queryTCP(ctx, address, request, id, timeout)
	default:
		return queryUDP(ctx, address, request, id, timeout)
	}
}

func queryUDP(ctx context.Context, address string, request []byte, id uint16, timeout time.Duration) (response, error) {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", address)
	if err != nil {
		return response{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(request); err != nil {
		return response{}, err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return response{}, err
	}
	return parseResponse(buf[:n], id)
}

func queryTCP(ctx context.Context, address string, request []byte, id uint16, timeout time.Duration) (response, error) {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return response{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	frame := make([]byte, len(request)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(request)))
	copy(frame[2:], request)
	if _, err := conn.Write(frame); err != nil {
		return response{}, err
	}
	header := make([]byte, 2)
	if _, err := conn.Read(header); err != nil {
		return response{}, err
	}
	size := binary.BigEndian.Uint16(header)
	buf := make([]byte, size)
	if _, err := readFull(conn, buf); err != nil {
		return response{}, err
	}
	return parseResponse(buf, id)
}

func buildQuery(name string, qtype string) ([]byte, uint16, error) {
	id := uint16(rand.New(rand.NewSource(time.Now().UnixNano())).Intn(65535))
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, id)
	_ = binary.Write(&b, binary.BigEndian, uint16(0x0100))
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	_ = binary.Write(&b, binary.BigEndian, uint16(0))
	_ = binary.Write(&b, binary.BigEndian, uint16(0))
	_ = binary.Write(&b, binary.BigEndian, uint16(0))
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) > 63 {
			return nil, 0, fmt.Errorf("label too long")
		}
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0)
	_ = binary.Write(&b, binary.BigEndian, qtypeCode(qtype))
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	return b.Bytes(), id, nil
}

func parseResponse(data []byte, expectedID uint16) (response, error) {
	if len(data) < 12 {
		return response{}, fmt.Errorf("short DNS response")
	}
	if binary.BigEndian.Uint16(data[:2]) != expectedID {
		return response{}, fmt.Errorf("DNS response id mismatch")
	}
	rcode := rcodeName(data[3] & 0x0f)
	qd := int(binary.BigEndian.Uint16(data[4:6]))
	an := int(binary.BigEndian.Uint16(data[6:8]))
	offset := 12
	var err error
	for i := 0; i < qd; i++ {
		_, offset, err = readName(data, offset, 0)
		if err != nil {
			return response{}, err
		}
		offset += 4
		if offset > len(data) {
			return response{}, fmt.Errorf("short DNS question")
		}
	}
	answers := []string{}
	for i := 0; i < an; i++ {
		_, next, err := readName(data, offset, 0)
		if err != nil {
			return response{}, err
		}
		offset = next
		if offset+10 > len(data) {
			return response{}, fmt.Errorf("short DNS answer")
		}
		typ := binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 8
		rdlen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		offset += 2
		if offset+rdlen > len(data) {
			return response{}, fmt.Errorf("short DNS rdata")
		}
		rdata := data[offset : offset+rdlen]
		switch typ {
		case 1:
			if len(rdata) == 4 {
				answers = append(answers, net.IP(rdata).String())
			}
		case 28:
			if len(rdata) == 16 {
				answers = append(answers, net.IP(rdata).String())
			}
		case 5:
			name, _, err := readName(data, offset, 0)
			if err == nil {
				answers = append(answers, name)
			}
		case 16:
			txt := parseTXT(rdata)
			if txt != "" {
				answers = append(answers, txt)
			}
		}
		offset += rdlen
	}
	return response{RCode: rcode, Answers: answers}, nil
}

func readName(data []byte, offset int, depth int) (string, int, error) {
	if depth > 8 {
		return "", offset, fmt.Errorf("DNS name compression loop")
	}
	labels := []string{}
	start := offset
	for {
		if offset >= len(data) {
			return "", offset, fmt.Errorf("short DNS name")
		}
		length := int(data[offset])
		if length&0xc0 == 0xc0 {
			if offset+1 >= len(data) {
				return "", offset, fmt.Errorf("short DNS compression pointer")
			}
			ptr := ((length & 0x3f) << 8) | int(data[offset+1])
			suffix, _, err := readName(data, ptr, depth+1)
			if err != nil {
				return "", offset, err
			}
			if suffix != "." {
				labels = append(labels, strings.TrimSuffix(suffix, "."))
			}
			return strings.Join(labels, ".") + ".", offset + 2, nil
		}
		offset++
		if length == 0 {
			if len(labels) == 0 {
				return ".", offset, nil
			}
			return strings.Join(labels, ".") + ".", offset, nil
		}
		if offset+length > len(data) {
			return "", start, fmt.Errorf("short DNS label")
		}
		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}
}

func parseTXT(data []byte) string {
	parts := []string{}
	for len(data) > 0 {
		size := int(data[0])
		data = data[1:]
		if size > len(data) {
			return ""
		}
		parts = append(parts, string(data[:size]))
		data = data[size:]
	}
	return strings.Join(parts, "")
}

func qtypeCode(qtype string) uint16 {
	switch strings.ToUpper(qtype) {
	case "AAAA":
		return 28
	case "CNAME":
		return 5
	case "TXT":
		return 16
	default:
		return 1
	}
}

func rcodeName(value byte) string {
	switch value {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", value)
	}
}

func normalizeProbe(probe Probe, defaultTimeoutMS int) Probe {
	if probe.Port <= 0 {
		probe.Port = 53
	}
	if probe.Protocol == "" {
		probe.Protocol = "udp"
	}
	if probe.QueryType == "" {
		probe.QueryType = "A"
	}
	if probe.ExpectedRCode == "" {
		probe.ExpectedRCode = "NOERROR"
	}
	if probe.TimeoutMS <= 0 {
		probe.TimeoutMS = defaultTimeoutMS
	}
	return probe
}

func missingAnswers(expected []string, actual []string) []string {
	actualSet := map[string]struct{}{}
	for _, answer := range actual {
		actualSet[strings.ToLower(strings.TrimSuffix(answer, "."))] = struct{}{}
	}
	missing := []string{}
	for _, answer := range expected {
		key := strings.ToLower(strings.TrimSuffix(answer, "."))
		if _, ok := actualSet[key]; !ok {
			missing = append(missing, answer)
		}
	}
	return missing
}

func ensureDot(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "."
	}
	if strings.HasSuffix(value, ".") {
		return value
	}
	return value + "."
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}
