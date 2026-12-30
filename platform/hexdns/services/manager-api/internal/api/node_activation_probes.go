package api

import (
	"fmt"
	"net"
	"strings"

	"hexdns.local/manager-api/internal/models"
)

const (
	maxDesiredStateActivationProbes = 64
	maxActivationProbeTimeoutMS     = 10_000
)

func validateDesiredStateActivationProbes(probes []models.DesiredStateActivationProbe) error {
	if len(probes) == 0 {
		return nil
	}
	if len(probes) > maxDesiredStateActivationProbes {
		return fmt.Errorf("activationProbes exceeds the maximum of %d", maxDesiredStateActivationProbes)
	}
	required := 0
	names := make(map[string]struct{}, len(probes))
	for index, probe := range probes {
		if err := validateDesiredStateActivationProbe(probe, names); err != nil {
			return fmt.Errorf("activationProbes[%d]: %w", index, err)
		}
		if probe.Required {
			required++
		}
	}
	if required == 0 {
		return fmt.Errorf("activationProbes must contain at least one required probe")
	}
	return nil
}

func validateDesiredStateActivationProbe(probe models.DesiredStateActivationProbe, names map[string]struct{}) error {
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
	if !validDesiredStateProbeDNSName(probe.QueryName) {
		return fmt.Errorf("queryName must be a valid canonical absolute DNS name")
	}
	if probe.QueryType != "A" && probe.QueryType != "AAAA" && probe.QueryType != "CNAME" && probe.QueryType != "TXT" {
		return fmt.Errorf("queryType must be A, AAAA, CNAME, or TXT")
	}
	if probe.ExpectedRCode != "NOERROR" && probe.ExpectedRCode != "NXDOMAIN" && probe.ExpectedRCode != "SERVFAIL" && probe.ExpectedRCode != "REFUSED" {
		return fmt.Errorf("expectedRcode must be NOERROR, NXDOMAIN, SERVFAIL, or REFUSED")
	}
	if probe.TimeoutMS < 1 || probe.TimeoutMS > maxActivationProbeTimeoutMS {
		return fmt.Errorf("timeoutMs must be between 1 and %d", maxActivationProbeTimeoutMS)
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
		if err := validateDesiredStateProbeAnswer(probe.QueryType, answer); err != nil {
			return err
		}
	}
	return nil
}

func validateDesiredStateProbeAnswer(queryType string, answer string) error {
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
		if !validDesiredStateProbeDNSName(answer) {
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

func validDesiredStateProbeDNSName(value string) bool {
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

func cloneDesiredStateActivationProbes(input []models.DesiredStateActivationProbe) []models.DesiredStateActivationProbe {
	if input == nil {
		return nil
	}
	out := make([]models.DesiredStateActivationProbe, len(input))
	for index, probe := range input {
		out[index] = probe
		out[index].ExpectedAnswers = append([]string(nil), probe.ExpectedAnswers...)
	}
	return out
}
