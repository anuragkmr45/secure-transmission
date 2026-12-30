using System.Net;
using System.Text;
using System.Text.Json;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Service;

namespace SecureTransmission.Client.Tests;

public sealed class DevicePostureReporterTests
{
    private static readonly Guid DeviceId =
        new("22222222-2222-4222-8222-222222222222");
    private static readonly DateTimeOffset Now =
        new(2026, 8, 9, 10, 30, 0, TimeSpan.Zero);
    private static readonly string CertificateThumbprint = new('a', 64);

    [Fact]
    public async Task MutualTlsTransport_UsesExactBrokerRouteAndCertificateBinding()
    {
        using var certificates = TestCertificateChain.Create(
            "broker.example.test");
        var requests = new List<(HttpMethod Method, Uri Uri, Version Version, string Body)>();
        var configuration = new TunnelBrokerConfiguration(
            new Uri("https://broker.example.test/api/v1/"),
            certificates.CreatePolicy(),
            TimeSpan.FromSeconds(5),
            64 * 1024);
        var client = new MutualTlsDevicePostureTransport(
            DeviceId,
            configuration,
            _ => Task.FromResult<IMutualTlsHttpTransport>(
                new RecordingMutualTlsTransport(
                    new ProvenMachineCertificate(
                        DeviceId,
                        CertificateThumbprint.ToUpperInvariant()),
                    async (request, cancellationToken) =>
                    {
                        var body = request.Content is null
                            ? string.Empty
                            : await request.Content.ReadAsStringAsync(
                                cancellationToken);
                        requests.Add((
                            request.Method,
                            request.RequestUri!,
                            request.Version,
                            body));
                        return request.Method == HttpMethod.Get
                            ? JsonResponse(CursorJson())
                            : JsonResponse(SubmissionJson(), HttpStatusCode.Created);
                    })));

        var cursor = await client.GetCursorAsync(CancellationToken.None);
        var checkIn = CheckIn(cursor.NextGeneration, new string('N', 43));
        var result = await client.SubmitAsync(checkIn, CancellationToken.None);

        Assert.Equal(1, cursor.NextGeneration);
        Assert.Equal("recorded_no_automatic_action", result.Action);
        Assert.Equal(2, requests.Count);
        Assert.All(requests, request =>
        {
            Assert.Equal(
                $"https://broker.example.test/api/v1/devices/{DeviceId:D}/posture/check-ins",
                request.Uri.AbsoluteUri);
            Assert.Equal(HttpVersion.Version20, request.Version);
        });
        Assert.Equal(HttpMethod.Get, requests[0].Method);
        Assert.Equal(HttpMethod.Post, requests[1].Method);
        Assert.Contains(
            $"\"certificate_thumbprint_sha256\":\"{CertificateThumbprint}\"",
            requests[1].Body,
            StringComparison.Ordinal);
        Assert.DoesNotContain("00:11:22:33:44:55", requests[1].Body, StringComparison.Ordinal);
        Assert.DoesNotContain("192.0.2.10", requests[1].Body, StringComparison.Ordinal);
        Assert.Contains(
            "\"remote_attestation_of_live_report\":false",
            SubmissionJson(),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task TransportFailure_RetainsExactPendingReportUntilAccepted()
    {
        var transport = new ScriptedTransport
        {
            Cursor = Cursor(0),
            SubmitFailures = 1,
        };
        var fixture = Fixture(transport);

        await fixture.Reporter.RunOnceAsync(CancellationToken.None);
        var pending = Assert.IsType<DevicePostureCheckIn>(fixture.Store.State!.Pending);
        Assert.Equal(1, pending.Generation);
        Assert.Equal("degraded", fixture.Runtime.Read().State);

        await fixture.Reporter.RunOnceAsync(CancellationToken.None);

        Assert.Equal(2, transport.Submissions.Count);
        Assert.Same(transport.Submissions[0], transport.Submissions[1]);
        Assert.Equal(pending.Nonce, transport.Submissions[1].Nonce);
        Assert.Equal(pending.ObservedAt, transport.Submissions[1].ObservedAt);
        Assert.Equal(1, fixture.Store.State!.LastAcceptedGeneration);
        Assert.Null(fixture.Store.State.Pending);
        Assert.Equal("healthy", fixture.Runtime.Read().State);
        Assert.Equal(0, fixture.Containment.Count);
    }

    [Fact]
    public async Task LostResponse_IsReconciledByGenerationAndNonceWithoutSecondPost()
    {
        var transport = new ScriptedTransport
        {
            Cursor = Cursor(0),
            SubmitFailures = 1,
        };
        var fixture = Fixture(transport);
        await fixture.Reporter.RunOnceAsync(CancellationToken.None);
        var pending = fixture.Store.State!.Pending!;
        transport.Cursor = Cursor(
            pending.Generation,
            DevicePostureContract.NonceSha256(pending.Nonce));

        await fixture.Reporter.RunOnceAsync(CancellationToken.None);

        Assert.Single(transport.Submissions);
        Assert.Equal(1, fixture.Store.State!.LastAcceptedGeneration);
        Assert.Null(fixture.Store.State.Pending);
        Assert.Equal("reconciled", fixture.Runtime.Read().State);
        Assert.Contains(
            "device_posture_response_loss_reconciled",
            fixture.Events.Codes);
    }

    [Fact]
    public async Task ReplayedGenerationWithDifferentNonce_LatchesContainment()
    {
        var transport = new ScriptedTransport
        {
            Cursor = Cursor(0),
            SubmitFailures = 1,
        };
        var fixture = Fixture(transport);
        await fixture.Reporter.RunOnceAsync(CancellationToken.None);
        transport.Cursor = Cursor(1, new string('f', 64));

        await fixture.Reporter.RunOnceAsync(CancellationToken.None);

        Assert.Equal(1, fixture.Containment.Count);
        Assert.Equal("posture_replay_nonce_conflict", fixture.Containment.Codes[0]);
        Assert.Equal(
            "posture_replay_nonce_conflict",
            fixture.Store.State!.BlockedCode);
        Assert.Null(fixture.Store.State.Pending);
        Assert.Equal("blocked", fixture.Runtime.Read().State);
    }

    [Fact]
    public async Task SecurityTransportFailure_ImmediatelyFailsClosed()
    {
        var transport = new ScriptedTransport
        {
            CursorFailure = new DevicePostureTransportException(
                "posture_mtls_binding_failed",
                DevicePostureTransportFailureKind.Security),
        };
        var fixture = Fixture(transport);

        await fixture.Reporter.RunOnceAsync(CancellationToken.None);

        Assert.Equal(1, fixture.Containment.Count);
        Assert.Equal(
            "posture_mtls_binding_failed",
            fixture.Store.State!.BlockedCode);
        Assert.Equal(0, fixture.Store.State.LastAcceptedGeneration);
    }

    [Fact]
    public async Task AuthoritativeServerQuarantine_AcceptsReportThenFailsClosed()
    {
        var transport = new ScriptedTransport
        {
            Cursor = Cursor(0),
            SubmissionResult = new DevicePostureSubmissionResult(
                DeviceId,
                1,
                "quarantine",
                "quarantined_and_active_tunnels_terminated",
                "quarantined",
                "noncompliant",
                1),
        };
        var fixture = Fixture(transport);

        await fixture.Reporter.RunOnceAsync(CancellationToken.None);

        Assert.Equal(1, fixture.Store.State!.LastAcceptedGeneration);
        Assert.Null(fixture.Store.State.Pending);
        Assert.Equal("contained", fixture.Runtime.Read().State);
        Assert.Equal(["server_quarantine"], fixture.Containment.Codes);
    }

    [Fact]
    public void ResponseParser_RejectsInflatedRemoteAttestationClaim()
    {
        var encoded = Encoding.UTF8.GetBytes(
            SubmissionJson().Replace(
                "\"remote_attestation_of_live_report\":false",
                "\"remote_attestation_of_live_report\":true",
                StringComparison.Ordinal));

        var exception = Assert.Throws<DevicePostureTransportException>(() =>
            DevicePostureResponseParser.ParseSubmission(encoded, DeviceId, 1));

        Assert.Equal(
            DevicePostureTransportFailureKind.Contract,
            exception.Kind);
        Assert.Equal("posture_assurance_claim_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task ProlongedTransportSilence_FailsClosedWithoutAdvancingGeneration()
    {
        var time = new MutableTimeProvider(Now);
        var transport = new ScriptedTransport
        {
            CursorFailure = new DevicePostureTransportException(
                "posture_cursor_unavailable",
                DevicePostureTransportFailureKind.Transient),
        };
        var fixture = Fixture(
            transport,
            time,
            maximumTelemetrySilence: TimeSpan.FromMinutes(2));
        await fixture.Reporter.RunOnceAsync(CancellationToken.None);
        Assert.Equal("degraded", fixture.Runtime.Read().State);
        Assert.Equal(0, fixture.Containment.Count);

        time.Advance(TimeSpan.FromMinutes(3));
        await fixture.Reporter.RunOnceAsync(CancellationToken.None);

        Assert.Equal(1, fixture.Containment.Count);
        Assert.Equal(
            "posture_telemetry_silence_exceeded",
            fixture.Store.State!.BlockedCode);
        Assert.Equal(0, fixture.Store.State.LastAcceptedGeneration);
        Assert.Null(fixture.Store.State.Pending);
    }

    [Fact]
    public async Task StatePersistenceFailure_DoesNotPreventLocalContainment()
    {
        var fixture = Fixture(new ScriptedTransport());
        fixture.Store.FailSave = true;

        await fixture.Reporter.RunOnceAsync(CancellationToken.None);

        Assert.Equal(1, fixture.Containment.Count);
        Assert.Equal(
            "posture_local_evidence_invalid",
            fixture.Containment.Codes[0]);
        Assert.Equal("blocked", fixture.Runtime.Read().State);
        Assert.Contains(
            "device_posture_block_state_persistence_failed",
            fixture.Events.Codes);
    }

    [Fact]
    public void ApplicationAccessGate_RequiresAcceptedNonStaleNonContainedState()
    {
        var runtime = new DevicePostureRuntimeState();
        Assert.False(runtime.IsApplicationAccessCurrent(Now));

        runtime.Publish(new DevicePostureRuntimeSnapshot(
            "healthy",
            7,
            Now,
            null,
            null,
            "healthy",
            "recorded_no_automatic_action",
            RemoteAttestationVerified: false,
            RawIdentifiersUploaded: false));

        Assert.True(runtime.IsApplicationAccessCurrent(
            Now + TimeSpan.FromMinutes(14)));
        Assert.False(runtime.IsApplicationAccessCurrent(
            Now + TimeSpan.FromMinutes(15)));
        Assert.False(runtime.IsApplicationAccessCurrent(
            Now - TimeSpan.FromSeconds(1)));

        runtime.Publish(runtime.Read() with { State = "contained" });
        Assert.False(runtime.IsApplicationAccessCurrent(Now));
    }

    private static ReporterFixture Fixture(
        ScriptedTransport transport,
        TimeProvider? timeProvider = null,
        TimeSpan? maximumTelemetrySilence = null)
    {
        var store = new RecordingStore();
        var containment = new RecordingContainment();
        var runtime = new DevicePostureRuntimeState();
        var events = new RecordingEvents();
        var reporter = new DevicePostureReporter(
            DeviceId,
            transport,
            new StaticCollector(),
            store,
            containment,
            runtime,
            events,
            timeProvider ?? new FixedTimeProvider(Now),
            maximumTelemetrySilence);
        return new ReporterFixture(
            reporter,
            store,
            containment,
            runtime,
            events);
    }

    private static DevicePostureCheckIn CheckIn(long generation, string nonce) =>
        new(
            DeviceId,
            generation,
            nonce,
            Now,
            CertificateThumbprint,
            new DevicePostureMeasurements(
                new string('b', 64),
                HardwareIdentityHmacSha256: null,
                TpmPresent: true,
                TpmEkPublicSha256: null,
                SecureBootEnabled: true,
                new DevicePostureOperatingSystem(
                    "windows",
                    "11.0",
                    "26100.1",
                    "x64"),
                new DevicePostureClientExecutable(
                    "1.0.0",
                    new string('c', 64)),
                new DevicePostureControlState(true, new string('d', 64)),
                new DevicePostureControlState(true, new string('e', 64)),
                NetworkIdentityHmacSha256: null));

    private static DevicePostureServerCursor Cursor(
        long generation,
        string? nonceSha256 = null) =>
        new(
            DeviceId,
            generation,
            generation + 1,
            nonceSha256,
            generation == 0 ? null : Now,
            "active",
            "compliant");

    private static string CursorJson() => JsonSerializer.Serialize(new
    {
        device_id = DeviceId,
        last_generation = 0,
        next_generation = 1,
        last_nonce_sha256 = (string?)null,
        last_received_at = (string?)null,
        device = new
        {
            status = "active",
            posture_state = "compliant",
            version = 1,
        },
        limitations = Limitations(),
    });

    private static string SubmissionJson() => JsonSerializer.Serialize(new
    {
        report = new
        {
            device_id = DeviceId,
            generation = 1,
            assessment = "healthy",
        },
        findings = Array.Empty<object>(),
        action = "recorded_no_automatic_action",
        device = new
        {
            id = DeviceId,
            status = "active",
            posture_state = "compliant",
        },
        limitations = Limitations(),
    });

    private static object Limitations() => new
    {
        universal_hardware_identity = false,
        remote_attestation_of_live_report = false,
        raw_hardware_or_network_identifiers_stored = false,
    };

    private static HttpResponseMessage JsonResponse(
        string json,
        HttpStatusCode status = HttpStatusCode.OK) =>
        new(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

    private sealed record ReporterFixture(
        DevicePostureReporter Reporter,
        RecordingStore Store,
        RecordingContainment Containment,
        DevicePostureRuntimeState Runtime,
        RecordingEvents Events);

    private sealed class StaticCollector : IDevicePostureCollector
    {
        public Task<DevicePostureCheckIn> CollectAsync(
            long generation,
            string nonce,
            DateTimeOffset observedAt,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(CheckIn(generation, nonce) with
            {
                ObservedAt = observedAt,
            });
        }
    }

    private sealed class ScriptedTransport : IDevicePostureTransport
    {
        public DevicePostureServerCursor Cursor { get; set; } =
            DevicePostureReporterTests.Cursor(0);

        public DevicePostureTransportException? CursorFailure { get; set; }

        public int SubmitFailures { get; set; }

        public DevicePostureSubmissionResult? SubmissionResult { get; set; }

        public List<DevicePostureCheckIn> Submissions { get; } = [];

        public Task<DevicePostureServerCursor> GetCursorAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return CursorFailure is null
                ? Task.FromResult(Cursor)
                : Task.FromException<DevicePostureServerCursor>(CursorFailure);
        }

        public Task<DevicePostureSubmissionResult> SubmitAsync(
            DevicePostureCheckIn checkIn,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Submissions.Add(checkIn);
            if (SubmitFailures-- > 0)
            {
                return Task.FromException<DevicePostureSubmissionResult>(
                    new DevicePostureTransportException(
                        "posture_submit_unavailable",
                        DevicePostureTransportFailureKind.Transient));
            }

            return Task.FromResult(
                SubmissionResult ?? new DevicePostureSubmissionResult(
                    DeviceId,
                    checkIn.Generation,
                    "healthy",
                    "recorded_no_automatic_action",
                    "active",
                    "compliant",
                    0));
        }
    }

    private sealed class RecordingStore : IDevicePostureStateStore
    {
        public DevicePostureDurableState? State { get; private set; }

        public bool FailSave { get; set; }

        public DevicePostureDurableState? Load(Guid expectedDeviceId) => State;

        public void Save(DevicePostureDurableState state)
        {
            if (FailSave)
            {
                throw new IOException("simulated posture-state failure");
            }

            State = state;
        }
    }

    private sealed class RecordingContainment : IDevicePostureContainment
    {
        public List<string> Codes { get; } = [];

        public int Count => Codes.Count;

        public Task ContainAsync(
            string safeCode,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Codes.Add(safeCode);
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingEvents : IServiceEventSink
    {
        public List<string> Codes { get; } = [];

        public void Write(string safeCode) => Codes.Add(safeCode);

        public void WriteFailure(string safeCode) => Codes.Add(safeCode);
    }

    private sealed class MutableTimeProvider(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan duration) => _now += duration;
    }
}
