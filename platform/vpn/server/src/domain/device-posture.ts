export type DevicePostureSeverity = 'info' | 'warning' | 'high' | 'critical';
export type DevicePostureDisposition = 'review' | 'auto_quarantine';

export interface DevicePostureMeasurements {
  installation_binding_sha256: string;
  hardware_identity_hmac_sha256: string | null;
  tpm_present: boolean;
  tpm_ek_public_sha256: string | null;
  secure_boot_enabled: boolean;
  os: {
    family: 'windows';
    version: string;
    build: string;
    architecture: 'x64' | 'arm64';
  };
  client: {
    version: string;
    executable_sha256: string;
  };
  wfp: {
    enforced: boolean;
    policy_sha256: string;
  };
  protected_dns: {
    enforced: boolean;
    policy_sha256: string;
  };
  network_identity_hmac_sha256: string | null;
}

export interface UnixDevicePostureMeasurements extends Omit<DevicePostureMeasurements, 'os' | 'wfp'> {
  os: { family: 'linux' | 'macos'; version: string; build: string; architecture: 'x64' | 'arm64' };
  traffic_protection: { engine: 'nftables' | 'pf'; enforced: boolean; policy_sha256: string };
}
export type AnyDevicePostureMeasurements = DevicePostureMeasurements | UnixDevicePostureMeasurements;

function trafficProtection(measurement: AnyDevicePostureMeasurements) {
  return 'wfp' in measurement ? measurement.wfp : measurement.traffic_protection;
}

export interface DevicePostureFindingDraft {
  code: string;
  severity: DevicePostureSeverity;
  disposition: DevicePostureDisposition;
  field: string;
  previous_value: string | boolean | null;
  current_value: string | boolean | null;
  title: string;
  guidance: string;
  re_enrollment_required: boolean;
}

export interface DevicePostureAssessment {
  assessment: 'healthy' | 'review' | 'quarantine';
  findings: DevicePostureFindingDraft[];
  auto_quarantine: boolean;
}

interface AssessmentInput {
  current: AnyDevicePostureMeasurements;
  previous: AnyDevicePostureMeasurements | null;
  expectedInstallationBindingSha256: string | null;
}

function changed<T>(previous: T, current: T): boolean {
  return previous !== current;
}

export function assessDevicePosture(input: AssessmentInput): DevicePostureAssessment {
  const findings: DevicePostureFindingDraft[] = [];
  const add = (finding: DevicePostureFindingDraft) => findings.push(finding);
  const { current, previous } = input;
  const traffic = trafficProtection(current);
  const windows = current.os.family === 'windows';

  if (previous && previous.os.family !== current.os.family) {
    add({ code: 'os_platform_changed', severity: 'critical', disposition: 'auto_quarantine',
      field: 'os.family', previous_value: previous.os.family, current_value: current.os.family,
      title: 'Enrolled operating system platform changed',
      guidance: 'Verify custody and perform governed re-enrollment before restoring access on another operating system.',
      re_enrollment_required: true });
  }

  if (
    input.expectedInstallationBindingSha256
    && current.installation_binding_sha256 !== input.expectedInstallationBindingSha256
  ) {
    add({
      code: 'installation_binding_not_issued',
      severity: 'critical',
      disposition: 'auto_quarantine',
      field: 'installation_binding_sha256',
      previous_value: input.expectedInstallationBindingSha256,
      current_value: current.installation_binding_sha256,
      title: 'Installed client no longer matches its issued setup',
      guidance: 'Keep this computer quarantined. Remove the client using the governed uninstall path, verify custody, and issue a fresh device-bound installation after re-enrollment.',
      re_enrollment_required: true,
    });
  } else if (
    previous
    && changed(previous.installation_binding_sha256, current.installation_binding_sha256)
  ) {
    add({
      code: 'installation_binding_changed',
      severity: 'critical',
      disposition: 'auto_quarantine',
      field: 'installation_binding_sha256',
      previous_value: previous.installation_binding_sha256,
      current_value: current.installation_binding_sha256,
      title: 'Device-bound installation identity changed',
      guidance: 'Do not reactivate this computer by acknowledging the alert. Verify the physical computer and perform governed re-enrollment with a new device-bound installation.',
      re_enrollment_required: true,
    });
  }

  if (!current.tpm_present) {
    add({
      code: 'tpm_unavailable',
      severity: 'warning',
      disposition: 'review',
      field: 'tpm_present',
      previous_value: previous?.tpm_present ?? null,
      current_value: false,
      title: 'TPM protection was not reported',
      guidance: 'Confirm TPM 2.0 is enabled and healthy. This telemetry is certificate-authenticated but is not a remote TPM quote.',
      re_enrollment_required: false,
    });
  }

  if (current.hardware_identity_hmac_sha256 === null) {
    add({
      code: 'hardware_identity_unavailable',
      severity: 'warning',
      disposition: 'review',
      field: 'hardware_identity_hmac_sha256',
      previous_value: previous?.hardware_identity_hmac_sha256 ?? null,
      current_value: null,
      title: 'Keyed hardware fingerprint was not available',
      guidance: 'Verify the Secure Transmission service can read its protected device-local fingerprint key and approved Windows hardware signals. Raw identifiers must never be uploaded or substituted with an unsalted hash.',
      re_enrollment_required: false,
    });
  }

  if (current.network_identity_hmac_sha256 === null) {
    add({
      code: 'network_identity_unavailable',
      severity: 'info',
      disposition: 'review',
      field: 'network_identity_hmac_sha256',
      previous_value: previous?.network_identity_hmac_sha256 ?? null,
      current_value: null,
      title: 'Keyed network fingerprint was not available',
      guidance: 'Verify Windows can enumerate the approved physical adapter signals. Treat this as supporting evidence only; do not weaken tunnel, WFP, protected-DNS, certificate, or installation checks.',
      re_enrollment_required: false,
    });
  }

  if (!current.secure_boot_enabled) {
    add({
      code: 'secure_boot_disabled',
      severity: 'high',
      disposition: 'review',
      field: 'secure_boot_enabled',
      previous_value: previous?.secure_boot_enabled ?? null,
      current_value: false,
      title: 'Secure Boot is disabled',
      guidance: 'Review the firmware state before granting new access. Automatic quarantine is withheld because this demo has no commissioned remote-attestation verifier for live posture reports.',
      re_enrollment_required: false,
    });
  }

  if (!traffic.enforced) {
    add({
      code: windows ? 'wfp_not_enforced' : 'traffic_protection_not_enforced',
      severity: 'high',
      disposition: 'review',
      field: windows ? 'wfp.enforced' : 'traffic_protection.enforced',
      previous_value: previous ? trafficProtection(previous).enforced : null,
      current_value: false,
      title: 'Endpoint traffic protection is not enforced',
      guidance: 'Keep protected applications closed and repair the native traffic policy. Certificate-authenticated telemetry is not remote attestation.',
      re_enrollment_required: false,
    });
  }

  if (!current.protected_dns.enforced) {
    add({
      code: 'protected_dns_not_enforced',
      severity: 'high',
      disposition: 'review',
      field: 'protected_dns.enforced',
      previous_value: previous?.protected_dns.enforced ?? null,
      current_value: false,
      title: 'Protected DNS policy is not enforced',
      guidance: 'Repair the device DNS policy and verify that protected names resolve only through the commissioned HexDNS path.',
      re_enrollment_required: false,
    });
  }

  if (previous) {
    if (
      previous.hardware_identity_hmac_sha256 !== null
      && current.hardware_identity_hmac_sha256 !== null
      && changed(previous.hardware_identity_hmac_sha256, current.hardware_identity_hmac_sha256)
    ) {
      add({
        code: 'hardware_identity_changed',
        severity: 'high',
        disposition: 'review',
        field: 'hardware_identity_hmac_sha256',
        previous_value: previous.hardware_identity_hmac_sha256,
        current_value: current.hardware_identity_hmac_sha256,
        title: 'Keyed hardware fingerprint changed',
        guidance: 'Verify physical custody and re-enroll if a board replacement was not approved. A keyed digest is used so raw serials and firmware identifiers are never uploaded.',
        re_enrollment_required: true,
      });
    }
    if (changed(previous.tpm_ek_public_sha256, current.tpm_ek_public_sha256)) {
      add({
        code: 'tpm_identity_changed',
        severity: 'high',
        disposition: 'review',
        field: 'tpm_ek_public_sha256',
        previous_value: previous.tpm_ek_public_sha256,
        current_value: current.tpm_ek_public_sha256,
        title: 'TPM public identity fingerprint changed',
        guidance: 'Verify an approved TPM or motherboard replacement. Re-enroll the computer if the change is legitimate; this digest alone is not a verified TPM quote.',
        re_enrollment_required: true,
      });
    }
    if (changed(previous.client.executable_sha256, current.client.executable_sha256)) {
      add({
        code: 'client_executable_changed',
        severity: 'high',
        disposition: 'review',
        field: 'client.executable_sha256',
        previous_value: previous.client.executable_sha256,
        current_value: current.client.executable_sha256,
        title: 'VPN client executable changed',
        guidance: 'Compare the new digest with the approved signed release before acknowledging this finding.',
        re_enrollment_required: false,
      });
    }
    if (changed(trafficProtection(previous).policy_sha256, traffic.policy_sha256)) {
      add({
        code: windows ? 'wfp_policy_changed' : 'traffic_protection_policy_changed',
        severity: 'warning',
        disposition: 'review',
        field: windows ? 'wfp.policy_sha256' : 'traffic_protection.policy_sha256',
        previous_value: trafficProtection(previous).policy_sha256,
        current_value: traffic.policy_sha256,
        title: 'Endpoint traffic policy changed',
        guidance: 'Confirm this digest matches the approved native traffic policy release.',
        re_enrollment_required: false,
      });
    }
    if (changed(previous.protected_dns.policy_sha256, current.protected_dns.policy_sha256)) {
      add({
        code: 'protected_dns_policy_changed',
        severity: 'warning',
        disposition: 'review',
        field: 'protected_dns.policy_sha256',
        previous_value: previous.protected_dns.policy_sha256,
        current_value: current.protected_dns.policy_sha256,
        title: 'Protected DNS policy changed',
        guidance: 'Confirm this digest matches the approved HexDNS client policy.',
        re_enrollment_required: false,
      });
    }
    if (
      changed(previous.os.version, current.os.version)
      || changed(previous.os.build, current.os.build)
      || changed(previous.os.architecture, current.os.architecture)
    ) {
      add({
        code: 'os_release_changed',
        severity: 'info',
        disposition: 'review',
        field: 'os',
        previous_value: `${previous.os.version}/${previous.os.build}/${previous.os.architecture}`,
        current_value: `${current.os.version}/${current.os.build}/${current.os.architecture}`,
        title: 'Operating system release changed',
        guidance: 'Confirm this is an expected operating system update or approved architecture change.',
        re_enrollment_required: false,
      });
    }
    if (
      previous.network_identity_hmac_sha256 !== null
      && current.network_identity_hmac_sha256 !== null
      && changed(previous.network_identity_hmac_sha256, current.network_identity_hmac_sha256)
    ) {
      add({
        code: 'network_identity_changed',
        severity: 'info',
        disposition: 'review',
        field: 'network_identity_hmac_sha256',
        previous_value: previous.network_identity_hmac_sha256,
        current_value: current.network_identity_hmac_sha256,
        title: 'Network address fingerprint changed',
        guidance: 'IP, adapter, dock, Wi-Fi, and MAC randomization changes are review-only. Do not quarantine solely for this finding unless other evidence indicates impersonation.',
        re_enrollment_required: false,
      });
    }
  }

  const autoQuarantine = findings.some((finding) => finding.disposition === 'auto_quarantine');
  return {
    assessment: autoQuarantine ? 'quarantine' : findings.length > 0 ? 'review' : 'healthy',
    findings,
    auto_quarantine: autoQuarantine,
  };
}
