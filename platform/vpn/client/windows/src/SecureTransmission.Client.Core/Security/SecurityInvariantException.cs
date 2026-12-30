namespace SecureTransmission.Client.Security;

/// <summary>
/// Raised when continuing would weaken a mandatory client security invariant.
/// Callers must fail closed; this is not a recoverable policy denial.
/// </summary>
public sealed class SecurityInvariantException : InvalidOperationException
{
    public SecurityInvariantException(string message)
        : base(message)
    {
    }

    public SecurityInvariantException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
