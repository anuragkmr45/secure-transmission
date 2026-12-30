package resolvercache

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

type DNSObservation struct {
	RCode   string
	TTL     int
	Values  []string
	Present bool
	Serial  int64
}

func QueryRRSet(ctx context.Context, protocol string, server string, port int, name string, recordType string, timeout time.Duration) (DNSObservation, error) {
	if protocol != "udp" && protocol != "tcp" || net.ParseIP(server) == nil || port < 1 || port > 65535 || canonicalDNSName(name) != name || !validRecordType(recordType) {
		return DNSObservation{}, errors.New("invalid local DNS probe configuration")
	}
	var err error
	timeout, err = remainingProbeTimeout(ctx, timeout)
	if err != nil {
		return DNSObservation{}, err
	}
	query, id, err := buildDNSQuery(name, recordType)
	if err != nil {
		return DNSObservation{}, err
	}
	address := net.JoinHostPort(server, fmt.Sprintf("%d", port))
	if protocol == "tcp" {
		response, err := exchangeDNSTCP(ctx, address, query, timeout)
		if err != nil {
			return DNSObservation{}, err
		}
		return parseDNSObservation(response, id, name, recordType)
	}
	response, truncated, err := exchangeDNSUDP(ctx, address, query, timeout)
	if err != nil {
		return DNSObservation{}, err
	}
	if truncated {
		timeout, err = remainingProbeTimeout(ctx, timeout)
		if err != nil {
			return DNSObservation{}, err
		}
		response, err = exchangeDNSTCP(ctx, address, query, timeout)
		if err != nil {
			return DNSObservation{}, err
		}
	}
	return parseDNSObservation(response, id, name, recordType)
}

func remainingProbeTimeout(ctx context.Context, maximum time.Duration) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if maximum <= 0 || maximum > 2*time.Second {
		maximum = 2 * time.Second
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, context.DeadlineExceeded
		}
		if remaining < maximum {
			maximum = remaining
		}
	}
	return maximum, nil
}

func buildDNSQuery(name string, recordType string) ([]byte, uint16, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	var buffer bytes.Buffer
	_ = binary.Write(&buffer, binary.BigEndian, id)
	_ = binary.Write(&buffer, binary.BigEndian, uint16(0x0100))
	_ = binary.Write(&buffer, binary.BigEndian, uint16(1))
	_ = binary.Write(&buffer, binary.BigEndian, uint16(0))
	_ = binary.Write(&buffer, binary.BigEndian, uint16(0))
	_ = binary.Write(&buffer, binary.BigEndian, uint16(0))
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, errors.New("invalid DNS query label")
		}
		buffer.WriteByte(byte(len(label)))
		buffer.WriteString(label)
	}
	buffer.WriteByte(0)
	_ = binary.Write(&buffer, binary.BigEndian, dnsTypeCode(recordType))
	_ = binary.Write(&buffer, binary.BigEndian, uint16(1))
	return buffer.Bytes(), id, nil
}

func exchangeDNSUDP(ctx context.Context, address string, query []byte, timeout time.Duration) ([]byte, bool, error) {
	connection, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "udp", address)
	if err != nil {
		return nil, false, err
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(timeout))
	if _, err := connection.Write(query); err != nil {
		return nil, false, err
	}
	buffer := make([]byte, 65535)
	read, err := connection.Read(buffer)
	if err != nil {
		return nil, false, err
	}
	if read < 12 {
		return nil, false, errors.New("short DNS response")
	}
	return buffer[:read], buffer[2]&0x02 != 0, nil
}

func exchangeDNSTCP(ctx context.Context, address string, query []byte, timeout time.Duration) ([]byte, error) {
	connection, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(timeout))
	if err := binary.Write(connection, binary.BigEndian, uint16(len(query))); err != nil {
		return nil, err
	}
	if _, err := connection.Write(query); err != nil {
		return nil, err
	}
	var length uint16
	if err := binary.Read(connection, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length < 12 {
		return nil, errors.New("short DNS response")
	}
	response := make([]byte, int(length))
	if _, err := ioReadFull(connection, response); err != nil {
		return nil, err
	}
	return response, nil
}

func parseDNSObservation(data []byte, expectedID uint16, wantedName string, wantedType string) (DNSObservation, error) {
	if len(data) < 12 || binary.BigEndian.Uint16(data[:2]) != expectedID {
		return DNSObservation{}, errors.New("invalid DNS response header")
	}
	observation := DNSObservation{RCode: dnsRCodeName(data[3] & 0x0f)}
	questionCount := int(binary.BigEndian.Uint16(data[4:6]))
	answerCount := int(binary.BigEndian.Uint16(data[6:8]))
	offset := 12
	for index := 0; index < questionCount; index++ {
		_, next, err := readDNSName(data, offset, 0)
		if err != nil || next+4 > len(data) {
			return DNSObservation{}, errors.New("invalid DNS question")
		}
		offset = next + 4
	}
	wantedCode := dnsTypeCode(wantedType)
	minimumTTL := 0
	for index := 0; index < answerCount; index++ {
		answerName, next, err := readDNSName(data, offset, 0)
		if err != nil || next+10 > len(data) {
			return DNSObservation{}, errors.New("invalid DNS answer")
		}
		offset = next
		typeCode := binary.BigEndian.Uint16(data[offset : offset+2])
		class := binary.BigEndian.Uint16(data[offset+2 : offset+4])
		ttl := int(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
		length := int(binary.BigEndian.Uint16(data[offset+8 : offset+10]))
		rdataOffset := offset + 10
		if rdataOffset+length > len(data) {
			return DNSObservation{}, errors.New("invalid DNS rdata length")
		}
		offset = rdataOffset + length
		if class != 1 || typeCode != wantedCode || answerName != wantedName {
			continue
		}
		value, err := parseDNSRData(data, rdataOffset, length, typeCode)
		if err != nil {
			return DNSObservation{}, err
		}
		if minimumTTL == 0 || ttl < minimumTTL {
			minimumTTL = ttl
		}
		observation.Values = append(observation.Values, value)
	}
	sort.Strings(observation.Values)
	observation.Present = len(observation.Values) > 0
	observation.TTL = minimumTTL
	if wantedType == "SOA" && observation.Present {
		parts := strings.Fields(observation.Values[0])
		if len(parts) == 7 {
			var serial uint32
			if _, err := fmt.Sscan(parts[2], &serial); err == nil {
				observation.Serial = int64(serial)
			}
		}
	}
	return observation, nil
}

func parseDNSRData(message []byte, offset int, length int, typeCode uint16) (string, error) {
	rdata := message[offset : offset+length]
	switch typeCode {
	case 1:
		if len(rdata) != 4 {
			return "", errors.New("invalid A rdata")
		}
		return net.IP(rdata).String(), nil
	case 28:
		if len(rdata) != 16 {
			return "", errors.New("invalid AAAA rdata")
		}
		return net.IP(rdata).String(), nil
	case 2, 5, 12:
		name, _, err := readDNSName(message, offset, 0)
		return name, err
	case 15:
		if len(rdata) < 3 {
			return "", errors.New("invalid MX rdata")
		}
		name, _, err := readDNSName(message, offset+2, 0)
		return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(rdata[:2]), name), err
	case 16:
		parts := make([]string, 0)
		for len(rdata) > 0 {
			size := int(rdata[0])
			rdata = rdata[1:]
			if size > len(rdata) {
				return "", errors.New("invalid TXT rdata")
			}
			parts = append(parts, string(rdata[:size]))
			rdata = rdata[size:]
		}
		return strings.Join(parts, ""), nil
	case 33:
		if len(rdata) < 7 {
			return "", errors.New("invalid SRV rdata")
		}
		name, _, err := readDNSName(message, offset+6, 0)
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(rdata[:2]), binary.BigEndian.Uint16(rdata[2:4]), binary.BigEndian.Uint16(rdata[4:6]), name), err
	case 6:
		mname, next, err := readDNSName(message, offset, 0)
		if err != nil {
			return "", err
		}
		rname, next, err := readDNSName(message, next, 0)
		if err != nil || next+20 > offset+length {
			return "", errors.New("invalid SOA rdata")
		}
		return fmt.Sprintf("%s %s %d %d %d %d %d", mname, rname,
			binary.BigEndian.Uint32(message[next:next+4]), binary.BigEndian.Uint32(message[next+4:next+8]),
			binary.BigEndian.Uint32(message[next+8:next+12]), binary.BigEndian.Uint32(message[next+12:next+16]),
			binary.BigEndian.Uint32(message[next+16:next+20])), nil
	case 257:
		if len(rdata) < 2 || int(rdata[1])+2 > len(rdata) {
			return "", errors.New("invalid CAA rdata")
		}
		tagEnd := 2 + int(rdata[1])
		return fmt.Sprintf("%d %s %s", rdata[0], strings.ToLower(string(rdata[2:tagEnd])), strconv.Quote(string(rdata[tagEnd:]))), nil
	default:
		return "", errors.New("unsupported DNS rdata type")
	}
}

func readDNSName(data []byte, offset int, depth int) (string, int, error) {
	if depth > 16 || offset < 0 || offset >= len(data) {
		return "", offset, errors.New("invalid DNS name")
	}
	labels := make([]string, 0)
	for {
		if offset >= len(data) {
			return "", offset, errors.New("short DNS name")
		}
		length := int(data[offset])
		if length&0xc0 == 0xc0 {
			if offset+1 >= len(data) {
				return "", offset, errors.New("short DNS compression pointer")
			}
			pointer := ((length & 0x3f) << 8) | int(data[offset+1])
			suffix, _, err := readDNSName(data, pointer, depth+1)
			if err != nil {
				return "", offset, err
			}
			labels = append(labels, strings.TrimSuffix(suffix, "."))
			return strings.ToLower(strings.Join(labels, ".")) + ".", offset + 2, nil
		}
		offset++
		if length == 0 {
			if len(labels) == 0 {
				return ".", offset, nil
			}
			return strings.ToLower(strings.Join(labels, ".")) + ".", offset, nil
		}
		if length > 63 || offset+length > len(data) {
			return "", offset, errors.New("invalid DNS label")
		}
		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}
}

func dnsTypeCode(value string) uint16 {
	switch value {
	case "NS":
		return 2
	case "CNAME":
		return 5
	case "SOA":
		return 6
	case "PTR":
		return 12
	case "MX":
		return 15
	case "TXT":
		return 16
	case "AAAA":
		return 28
	case "SRV":
		return 33
	case "CAA":
		return 257
	default:
		return 1
	}
}

func dnsRCodeName(value byte) string {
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

func ioReadFull(connection net.Conn, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		read, err := connection.Read(data[total:])
		total += read
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
