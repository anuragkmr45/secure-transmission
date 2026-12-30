using SecureTransmission.Client.Enrollment;

namespace SecureTransmission.Client.Platform.Windows.Enrollment;

/// <summary>
/// Deliberately fails closed for deployments that require TPM key attestation.
/// A reviewed NCrypt/AIK implementation must replace this adapter before that
/// enrollment profile can ship.
/// </summary>
public sealed class UnavailableTpmAttestationProvider : ITpmAttestationProvider
{
    public Task<TpmAttestationEvidence?> CreateEvidenceAsync(
        DeviceKeyDescriptor key,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        DeviceKeyRequirements.Validate(key);
        return Task.FromResult<TpmAttestationEvidence?>(null);
    }
}
