package store

import "hexdns.local/manager-api/internal/models"

func seedNodes() []models.Node {
	return []models.Node{
		{ID: "node-dc1-manager", Hostname: "hexdns-manager-dc1", Site: "DC1", ManagementIP: "10.20.0.10", Roles: []models.NodeRole{models.NodeRoleManager}, Status: models.NodeStatusHealthy, AgentVersion: "seed", ConfigVersion: "seed-20260607", LastKnownGoodVersion: "seed-20260607", LastHeartbeatAt: "2026-06-07T10:00:00Z", CreatedAt: "2026-06-07T10:00:00Z", UpdatedAt: "2026-06-07T10:00:00Z"},
		{ID: "node-dc1-auth1", Hostname: "pdns-auth-dc1", Site: "DC1", ManagementIP: "10.20.0.11", Roles: []models.NodeRole{models.NodeRoleAuthPrimary}, Status: models.NodeStatusHealthy, AgentVersion: "seed", ConfigVersion: "seed-20260607", LastKnownGoodVersion: "seed-20260607", LastHeartbeatAt: "2026-06-07T10:00:00Z", CreatedAt: "2026-06-07T10:00:00Z", UpdatedAt: "2026-06-07T10:00:00Z"},
		{ID: "node-dc2-auth2", Hostname: "pdns-auth-dc2", Site: "DC2", ManagementIP: "10.30.0.11", Roles: []models.NodeRole{models.NodeRoleAuthSecondary}, Status: models.NodeStatusWarning, AgentVersion: "seed", ConfigVersion: "seed-20260607", LastKnownGoodVersion: "seed-20260607", LastHeartbeatAt: "2026-06-07T09:58:00Z", CreatedAt: "2026-06-07T10:00:00Z", UpdatedAt: "2026-06-07T10:00:00Z"},
		{ID: "node-dc1-resolver", Hostname: "unbound-dc1", Site: "DC1", ManagementIP: "10.20.0.20", Roles: []models.NodeRole{models.NodeRoleResolver}, Status: models.NodeStatusHealthy, AgentVersion: "seed", ConfigVersion: "seed-20260607", LastKnownGoodVersion: "seed-20260607", LastHeartbeatAt: "2026-06-07T10:00:00Z", CreatedAt: "2026-06-07T10:00:00Z", UpdatedAt: "2026-06-07T10:00:00Z"},
		{ID: "node-dc1-edge", Hostname: "dnsdist-dc1", Site: "DC1", ManagementIP: "10.20.0.30", Roles: []models.NodeRole{models.NodeRoleEdge}, Status: models.NodeStatusHealthy, AgentVersion: "seed", ConfigVersion: "seed-20260607", LastKnownGoodVersion: "seed-20260607", LastHeartbeatAt: "2026-06-07T10:00:00Z", CreatedAt: "2026-06-07T10:00:00Z", UpdatedAt: "2026-06-07T10:00:00Z"},
	}
}

func seedTopologySites() []models.Site {
	return []models.Site{
		{ID: "site-dc1", Name: "Datacenter 1", Code: "DC1", Location: "Primary lab datacenter", NetworkCIDRs: []string{"10.20.0.0/16"}, Status: models.SiteStatusActive, Production: true, CreatedAt: "2026-06-07T10:00:00Z", UpdatedAt: "2026-06-07T10:00:00Z"},
		{ID: "site-dc2", Name: "Datacenter 2", Code: "DC2", Location: "Secondary lab datacenter", NetworkCIDRs: []string{"10.30.0.0/16"}, Status: models.SiteStatusWarning, Production: true, CreatedAt: "2026-06-07T10:00:00Z", UpdatedAt: "2026-06-07T10:00:00Z"},
	}
}

func seedAuthoritativeClusters() []models.AuthoritativeCluster {
	return []models.AuthoritativeCluster{{
		ID:            "auth-cluster-corp",
		Name:          "corp-internal-authoritative",
		ZoneNames:     []string{"corp.internal.", "prod.corp.internal.", "dev.corp.internal.", "infra.corp.internal.", "0.10.in-addr.arpa."},
		PrimaryNodeID: "node-dc1-auth1",
		HiddenPrimary: true,
		Members: []models.AuthoritativeClusterMember{
			{NodeID: "node-dc1-auth1", Address: "10.20.0.11:53", Role: "primary", Site: "DC1", Priority: 10, ClientFacing: false, Status: "healthy"},
			{NodeID: "node-dc2-auth2", Address: "10.30.0.11:53", Role: "secondary", Site: "DC2", Priority: 20, ClientFacing: true, Status: "warning"},
		},
		TSIGKeyID: "tsig-corp-transfer",
		Status:    "warning",
		CreatedAt: "2026-06-07T10:00:00Z",
		UpdatedAt: "2026-06-07T10:00:00Z",
	}}
}

func seedResolverPools() []models.ResolverPool {
	return []models.ResolverPool{{
		ID:           "resolver-pool-dc1",
		Name:         "dc1-resolvers",
		Site:         "DC1",
		Members:      []models.ResolverPoolMember{{NodeID: "node-dc1-resolver", Address: "10.20.0.20:53", Priority: 10, Status: "healthy"}},
		AuthServers:  []string{"10.20.0.11:53", "10.30.0.11:53"},
		TrustedCIDRs: []string{"10.20.0.0/16"},
		StrictAirgap: true,
		Status:       "healthy",
		CreatedAt:    "2026-06-07T10:00:00Z",
		UpdatedAt:    "2026-06-07T10:00:00Z",
	}}
}

func seedEdgePools() []models.EdgePool {
	return []models.EdgePool{{
		ID:             "edge-pool-dc1",
		Name:           "dc1-edge",
		Site:           "DC1",
		Members:        []models.EdgePoolMember{{NodeID: "node-dc1-edge", Address: "10.20.0.30:53", Priority: 10, Status: "healthy"}},
		ResolverPoolID: "resolver-pool-dc1",
		Backends:       []string{"10.20.0.20:53"},
		Status:         "healthy",
		CreatedAt:      "2026-06-07T10:00:00Z",
		UpdatedAt:      "2026-06-07T10:00:00Z",
	}}
}

func seedReplicationPolicies() []models.ZoneReplicationPolicy {
	return []models.ZoneReplicationPolicy{{
		ID:            "replication-corp-internal",
		ZoneID:        "z1",
		ZoneName:      "corp.internal.",
		SourceNodeID:  "node-dc1-auth1",
		TargetNodeIDs: []string{"node-dc2-auth2"},
		TSIGKeyID:     "tsig-corp-transfer",
		Mode:          "axfr-ixfr",
		Status:        "seeded",
		CreatedAt:     "2026-06-07T10:00:00Z",
		UpdatedAt:     "2026-06-07T10:00:00Z",
	}}
}

func seedReplicationStatuses() []models.ZoneReplicationStatus {
	return []models.ZoneReplicationStatus{{
		ID:              "replication-status-corp-dc2",
		PolicyID:        "replication-corp-internal",
		ZoneID:          "z1",
		SourceNodeID:    "node-dc1-auth1",
		TargetNodeID:    "node-dc2-auth2",
		Status:          "in-sync",
		SOASerial:       2026060701,
		SourceSOASerial: 2026060701,
		TargetSOASerial: 2026060701,
		SerialMatch:     true,
		SLOStatus:       "healthy",
		SLOWarningSec:   300,
		SLOCriticalSec:  900,
		LastCheckedAt:   "2026-06-07T10:00:00Z",
		Detail:          "seeded lab replication status; real AXFR proof is deferred",
		CreatedAt:       "2026-06-07T10:00:00Z",
		UpdatedAt:       "2026-06-07T10:00:00Z",
	}}
}

func seedZones() []models.Zone {
	return []models.Zone{
		{ID: "z1", Name: "corp.internal", Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive, Records: 142, Serial: 2026060701, Replication: "in-sync", Owner: "platform", LastChanged: "2026-06-06T14:21:00Z", Site: "DC1"},
		{ID: "z2", Name: "prod.corp.internal", Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive, Records: 86, Serial: 2026060704, Replication: "in-sync", Owner: "sre", LastChanged: "2026-06-07T09:02:00Z", Site: "DC1"},
		{ID: "z3", Name: "dev.corp.internal", Type: models.ZoneTypePrimary, Status: models.ZoneStatusSyncing, Records: 211, Serial: 2026060710, Replication: "lagging", Owner: "dev-platform", LastChanged: "2026-06-07T11:42:00Z", Site: "DC2"},
		{ID: "z4", Name: "infra.corp.internal", Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive, Records: 64, Serial: 2026060702, Replication: "in-sync", Owner: "infra", LastChanged: "2026-06-05T22:11:00Z", Site: "DC1"},
		{ID: "z5", Name: "0.10.in-addr.arpa", Type: models.ZoneTypeReverse, Status: models.ZoneStatusActive, Records: 318, Serial: 2026060705, Replication: "in-sync", Owner: "infra", LastChanged: "2026-06-06T18:00:00Z", Site: "DC1"},
	}
}

func seedRecords() []models.DNSRecord {
	return []models.DNSRecord{
		record("z1", "@", models.RecordTypeSOA, "ns1.corp.internal hostmaster.corp.internal 2026060701 7200 3600 1209600 3600", 3600, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "@", models.RecordTypeNS, "ns1.corp.internal", 3600, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "@", models.RecordTypeNS, "ns2.corp.internal", 3600, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "@", models.RecordTypeMX, "10 mail.corp.internal", 3600, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "@", models.RecordTypeTXT, "v=spf1 ip4:10.20.0.0/16 -all", 3600, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "@", models.RecordTypeCAA, "0 issue \"internal-ca.corp.internal\"", 3600, "security", "2026-06-06T12:00:00Z"),
		record("z1", "repo", models.RecordTypeA, "10.20.4.11", 300, "platform", "2026-05-21T09:14:00Z"),
		record("z1", "repo", models.RecordTypeAAAA, "fd00:c0:4::11", 300, "platform", "2026-05-21T09:14:00Z"),
		record("z1", "git", models.RecordTypeA, "10.20.4.12", 300, "platform", "2026-05-24T17:02:00Z"),
		record("z1", "git", models.RecordTypeAAAA, "fd00:c0:4::12", 300, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "registry", models.RecordTypeA, "10.20.4.20", 300, "platform", "2026-06-01T11:08:00Z"),
		record("z1", "registry", models.RecordTypeAAAA, "fd00:c0:4::20", 300, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "ntp", models.RecordTypeA, "10.20.4.30", 900, "infra", "2026-06-06T12:00:00Z"),
		record("z1", "ca", models.RecordTypeA, "10.20.4.40", 900, "security", "2026-06-06T12:00:00Z"),
		record("z1", "ldap", models.RecordTypeA, "10.20.4.50", 300, "identity", "2026-06-06T12:00:00Z"),
		record("z1", "ldap", models.RecordTypeAAAA, "fd00:c0:4::50", 300, "identity", "2026-06-06T12:00:00Z"),
		record("z1", "maven", models.RecordTypeCNAME, "repo.corp.internal", 600, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "pypi", models.RecordTypeCNAME, "repo.corp.internal", 600, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "docker", models.RecordTypeCNAME, "registry.corp.internal", 600, "platform", "2026-06-06T12:00:00Z"),
		record("z1", "_kerberos._tcp", models.RecordTypeSRV, "0 100 88 kdc1.corp.internal", 300, "identity", "2026-06-06T12:00:00Z"),
		record("z1", "_ldap._tcp", models.RecordTypeSRV, "0 100 389 ldap.corp.internal", 300, "identity", "2026-06-06T12:00:00Z"),
		record("z2", "@", models.RecordTypeSOA, "ns1.corp.internal hostmaster.corp.internal 2026060704 7200 3600 1209600 3600", 3600, "sre", "2026-06-07T09:02:00Z"),
		record("z2", "@", models.RecordTypeNS, "ns1.corp.internal", 3600, "sre", "2026-06-07T09:02:00Z"),
		record("z2", "api", models.RecordTypeA, "10.30.10.21", 60, "sre", "2026-06-07T09:02:00Z"),
		record("z2", "api", models.RecordTypeA, "10.30.10.22", 60, "sre", "2026-06-07T09:02:00Z"),
		record("z2", "k8s-api", models.RecordTypeA, "10.30.0.10", 30, "sre", "2026-06-06T12:00:00Z"),
		record("z2", "k8s-api", models.RecordTypeA, "10.30.0.11", 30, "sre", "2026-06-06T12:00:00Z"),
		record("z2", "ingress", models.RecordTypeA, "10.30.30.10", 60, "sre", "2026-06-06T12:00:00Z"),
		record("z2", "ingress", models.RecordTypeAAAA, "fd00:c0:30::10", 60, "sre", "2026-06-06T12:00:00Z"),
		record("z2", "grafana", models.RecordTypeCNAME, "ingress.prod.corp.internal", 300, "sre", "2026-06-06T12:00:00Z"),
		record("z3", "ci", models.RecordTypeA, "10.40.10.10", 300, "dev-platform", "2026-06-06T12:00:00Z"),
		record("z3", "ci", models.RecordTypeAAAA, "fd00:c0:40::10", 300, "dev-platform", "2026-06-06T12:00:00Z"),
		record("z3", "maven", models.RecordTypeCNAME, "repo.corp.internal", 600, "dev-platform", "2026-06-06T12:00:00Z"),
		record("z4", "syslog", models.RecordTypeA, "10.50.1.10", 600, "infra", "2026-06-06T12:00:00Z"),
		record("z4", "metrics", models.RecordTypeA, "10.50.1.20", 600, "infra", "2026-06-06T12:00:00Z"),
		record("z4", "_syslog._udp", models.RecordTypeSRV, "0 100 514 syslog.infra.corp.internal", 600, "infra", "2026-06-06T12:00:00Z"),
		record("z5", "11.4", models.RecordTypePTR, "repo.corp.internal", 3600, "infra", "2026-06-06T18:00:00Z"),
		record("z5", "12.4", models.RecordTypePTR, "git.corp.internal", 3600, "infra", "2026-06-06T18:00:00Z"),
		record("z5", "20.4", models.RecordTypePTR, "registry.corp.internal", 3600, "infra", "2026-06-06T18:00:00Z"),
		record("z5", "30.4", models.RecordTypePTR, "ntp.corp.internal", 3600, "infra", "2026-06-06T18:00:00Z"),
		record("z5", "40.4", models.RecordTypePTR, "ca.corp.internal", 3600, "infra", "2026-06-06T18:00:00Z"),
		record("z5", "50.4", models.RecordTypePTR, "ldap.corp.internal", 3600, "infra", "2026-06-06T18:00:00Z"),
	}
}

func record(zoneID string, name string, recordType models.RecordType, value string, ttl int, owner string, lastChanged string) models.DNSRecord {
	return models.DNSRecord{
		ID:          recordID(zoneID, name, recordType, value),
		ZoneID:      zoneID,
		Name:        name,
		Type:        recordType,
		TTL:         ttl,
		Value:       value,
		Status:      models.RecordStatusActive,
		LastChanged: lastChanged,
		Owner:       owner,
	}
}

func recordID(zoneID string, name string, recordType models.RecordType, value string) string {
	id := zoneID + "-" + name + "-" + string(recordType) + "-" + value
	out := make([]rune, 0, len(id))
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z':
			out = append(out, r)
		case r >= 'A' && r <= 'Z':
			out = append(out, r)
		case r >= '0' && r <= '9':
			out = append(out, r)
		case r == '-':
			out = append(out, r)
		default:
			out = append(out, '_')
		}
		if len(out) >= 80 {
			break
		}
	}
	return string(out)
}
