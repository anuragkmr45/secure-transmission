package dnsprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strings"
	"time"
)

type Probe struct {
	Server          string   `json:"server"`
	Port            int      `json:"port"`
	Protocol        string   `json:"protocol"`
	QueryName       string   `json:"queryName"`
	QueryType       string   `json:"queryType"`
	ExpectedAnswers []string `json:"expectedAnswers,omitempty"`
	TimeoutMS       int      `json:"timeoutMs"`
}

type Result struct {
	Status      string   `json:"status"`
	Protocol    string   `json:"protocol"`
	Server      string   `json:"server"`
	Port        int      `json:"port"`
	QueryName   string   `json:"queryName"`
	QueryType   string   `json:"queryType"`
	RCode       string   `json:"rcode,omitempty"`
	Answers     []string `json:"answers,omitempty"`
	ObservedTTL int      `json:"observedTtl,omitempty"`
	Message     string   `json:"message,omitempty"`
	StartedAt   string   `json:"startedAt"`
	EndedAt     string   `json:"endedAt"`
}

func Run(ctx context.Context, probe Probe) Result {
	start := time.Now().UTC()
	result := Result{
		Status:    "failed",
		Protocol:  strings.ToLower(firstNonEmpty(probe.Protocol, "udp")),
		Server:    strings.TrimSpace(probe.Server),
		Port:      probe.Port,
		QueryName: ensureDot(probe.QueryName),
		QueryType: strings.ToUpper(firstNonEmpty(probe.QueryType, "A")),
		StartedAt: start.Format(time.RFC3339Nano),
	}
	if result.Port <= 0 {
		result.Port = 53
	}
	if result.Protocol != "udp" && result.Protocol != "tcp" {
		result.Message = "protocol must be udp or tcp"
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	if result.Server == "" || result.QueryName == "." {
		result.Message = "server and queryName are required"
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	if _, ok := qtypeCode(result.QueryType); !ok {
		result.Message = "unsupported DNS query type"
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}

	timeout := time.Duration(probe.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	msg, err := query(runCtx, result.Protocol, result.Server, result.Port, result.QueryName, result.QueryType, timeout)
	if err != nil {
		result.Message = err.Error()
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	result.RCode = msg.RCode
	result.Answers = msg.Answers
	result.ObservedTTL = msg.ObservedTTL
	sort.Strings(result.Answers)
	if result.RCode != "NOERROR" {
		result.Message = "DNS query returned " + result.RCode
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	if missing := missingAnswers(probe.ExpectedAnswers, result.Answers); len(missing) > 0 {
		result.Message = "missing expected answers: " + strings.Join(missing, ", ")
		result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return result
	}
	result.Status = "passed"
	result.Message = "DNS query verified"
	result.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return result
}

type response struct {
	RCode       string
	Answers     []string
	ObservedTTL int
	Truncated   bool
}

func query(ctx context.Context, protocol string, server string, port int, name string, qtype string, timeout time.Duration) (response, error) {
	address := net.JoinHostPort(server, fmt.Sprintf("%d", port))
	request, id, err := buildQuery(name, qtype)
	if err != nil {
		return response{}, err
	}
	switch strings.ToLower(protocol) {
	case "tcp":
		return queryTCP(ctx, address, request, id, timeout)
	default:
		result, err := queryUDP(ctx, address, request, id, timeout)
		if err == nil && result.Truncated {
			return queryTCP(ctx, address, request, id, timeout)
		}
		return result, err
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
	if _, err := readFull(conn, header); err != nil {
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
	code, ok := qtypeCode(qtype)
	if !ok {
		return nil, 0, fmt.Errorf("unsupported DNS query type %q", qtype)
	}
	id := uint16(rand.New(rand.NewSource(time.Now().UnixNano())).Intn(65535))
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, id)
	_ = binary.Write(&b, binary.BigEndian, uint16(0x0100))
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	_ = binary.Write(&b, binary.BigEndian, uint16(0))
	_ = binary.Write(&b, binary.BigEndian, uint16(0))
	_ = binary.Write(&b, binary.BigEndian, uint16(0))
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			return nil, 0, fmt.Errorf("invalid DNS query name")
		}
		if len(label) > 63 {
			return nil, 0, fmt.Errorf("DNS label too long")
		}
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0)
	_ = binary.Write(&b, binary.BigEndian, code)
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
	truncated := data[2]&0x02 != 0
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
	resultTTL := 0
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
		offset += 2
		offset += 2
		ttl := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		offset += 4
		rdlen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		offset += 2
		if offset+rdlen > len(data) {
			return response{}, fmt.Errorf("short DNS rdata")
		}
		if answer := formatRData(data, offset, typ, rdlen); answer != "" {
			answers = append(answers, answer)
			if ttl > 0 && (resultTTL == 0 || ttl < resultTTL) {
				resultTTL = ttl
			}
		}
		offset += rdlen
	}
	return response{RCode: rcode, Answers: answers, ObservedTTL: resultTTL, Truncated: truncated}, nil
}

func formatRData(data []byte, offset int, typ uint16, rdlen int) string {
	rdata := data[offset : offset+rdlen]
	switch typ {
	case 1:
		if len(rdata) == 4 {
			return net.IP(rdata).String()
		}
	case 28:
		if len(rdata) == 16 {
			return net.IP(rdata).String()
		}
	case 2, 5, 12:
		name, _, err := readName(data, offset, 0)
		if err == nil {
			return name
		}
	case 6:
		mname, next, err := readName(data, offset, 0)
		if err != nil {
			return ""
		}
		rname, next, err := readName(data, next, 0)
		if err != nil || next+20 > offset+rdlen {
			return ""
		}
		serial := binary.BigEndian.Uint32(data[next : next+4])
		return fmt.Sprintf("%s %s %d", mname, rname, serial)
	case 15:
		if len(rdata) >= 3 {
			pref := binary.BigEndian.Uint16(rdata[:2])
			name, _, err := readName(data, offset+2, 0)
			if err == nil {
				return fmt.Sprintf("%d %s", pref, name)
			}
		}
	case 16:
		return parseTXT(rdata)
	case 33:
		if len(rdata) >= 7 {
			priority := binary.BigEndian.Uint16(rdata[:2])
			weight := binary.BigEndian.Uint16(rdata[2:4])
			port := binary.BigEndian.Uint16(rdata[4:6])
			target, _, err := readName(data, offset+6, 0)
			if err == nil {
				return fmt.Sprintf("%d %d %d %s", priority, weight, port, target)
			}
		}
	case 257:
		if len(rdata) >= 2 {
			tagLen := int(rdata[1])
			if 2+tagLen <= len(rdata) {
				return fmt.Sprintf("%d %s %s", rdata[0], string(rdata[2:2+tagLen]), string(rdata[2+tagLen:]))
			}
		}
	}
	return ""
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

func qtypeCode(qtype string) (uint16, bool) {
	switch strings.ToUpper(qtype) {
	case "A":
		return 1, true
	case "NS":
		return 2, true
	case "CNAME":
		return 5, true
	case "SOA":
		return 6, true
	case "PTR":
		return 12, true
	case "MX":
		return 15, true
	case "TXT":
		return 16, true
	case "AAAA":
		return 28, true
	case "SRV":
		return 33, true
	case "CAA":
		return 257, true
	default:
		return 0, false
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
