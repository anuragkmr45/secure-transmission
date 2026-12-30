using System.Diagnostics;
using System.Security;
using System.Security.Principal;
using SecureTransmission.Client.Platform.Windows.Firewall;
using SecureTransmission.Client.Tunnel;
using Windows.Win32;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;

namespace SecureTransmission.Client.Tests;

public sealed class WindowsFilteringPlatformKillSwitchTests
{
    [Fact]
    public void IdentitySnapshot_ReadsTheProcessTokenExplicitly()
    {
        var snapshot = WfpIdentitySnapshot.Capture();
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var localSystem = new SecurityIdentifier(
            WellKnownSidType.LocalSystemSid,
            null);

        Assert.Equal("ok", snapshot.CaptureStatusCode);
        Assert.Equal(identity.User?.Equals(localSystem) == true, snapshot.IsSystem);
        Assert.Equal(
            Process.GetCurrentProcess().SessionId == 0,
            snapshot.IsSessionZero);
    }

    [Fact]
    public async Task Apply_UsesOneTransactionToReplaceTheCompleteGeneration()
    {
        var events = new List<string>();
        var session = new RecordingSession(events);
        var policy = Policy();
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events),
            new RecordingSessionFactory(events, session));

        await killSwitch.ApplyFailClosedAsync(policy, CancellationToken.None);

        var expectedRuleCount = WfpKillSwitchRuleCompiler.Compile(policy).Count;
        Assert.Equal("authority", events[0]);
        Assert.Equal("engine:open-write", events[1]);
        Assert.Equal("objects:repair-acl", events[2]);
        Assert.Equal("transaction:begin", events[3]);
        Assert.Equal("objects:ensure-persistent", events[4]);
        Assert.Equal("filters:read-generations", events[5]);
        Assert.Equal("filters:delete-managed", events[6]);
        Assert.Equal(expectedRuleCount, events.Count(value => value.StartsWith("filter:add:", StringComparison.Ordinal)));
        Assert.Equal("transaction:commit", events[^2]);
        Assert.Equal("engine:dispose", events[^1]);
        Assert.DoesNotContain("transaction:abort", events);
        Assert.All(session.AddedRules, item => Assert.Equal(policy.PolicyGeneration, item.Generation));
    }

    [Fact]
    public async Task Apply_RejectsUnauthorizedIdentityBeforeOpeningWfpEngine()
    {
        var events = new List<string>();
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events, reject: true),
            new RecordingSessionFactory(events, new RecordingSession(events)));

        await Assert.ThrowsAsync<SecurityException>(() =>
            killSwitch.ApplyFailClosedAsync(Policy(), CancellationToken.None));

        Assert.Equal(["authority"], events);
    }

    [Fact]
    public async Task Apply_AddFailureAbortsAndNeverCommitsPartialReplacement()
    {
        var events = new List<string>();
        var session = new RecordingSession(events, failAtAdd: 3);
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events),
            new RecordingSessionFactory(events, session));

        await Assert.ThrowsAsync<IOException>(() =>
            killSwitch.ApplyFailClosedAsync(Policy(), CancellationToken.None));

        Assert.Contains("transaction:abort", events);
        Assert.DoesNotContain("transaction:commit", events);
        Assert.Equal("engine:dispose", events[^1]);
    }

    [Fact]
    public async Task Apply_RejectsPolicyGenerationRollbackInsideTheTransaction()
    {
        var events = new List<string>();
        var session = new RecordingSession(events, installedGenerations: [20]);
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events),
            new RecordingSessionFactory(events, session));

        await Assert.ThrowsAsync<SecurityException>(() =>
            killSwitch.ApplyFailClosedAsync(Policy(), CancellationToken.None));

        Assert.Contains("filters:read-generations", events);
        Assert.DoesNotContain("filters:delete-managed", events);
        Assert.DoesNotContain(
            events,
            value => value.StartsWith("filter:add:", StringComparison.Ordinal));
        Assert.Contains("transaction:abort", events);
        Assert.DoesNotContain("transaction:commit", events);
    }

    [Fact]
    public async Task Apply_CancellationDuringReplacementAbortsAndNeverCommits()
    {
        var events = new List<string>();
        using var cancellation = new CancellationTokenSource();
        var session = new RecordingSession(events, cancelAfterAdd: cancellation);
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events),
            new RecordingSessionFactory(events, session));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            killSwitch.ApplyFailClosedAsync(Policy(), cancellation.Token));

        Assert.Contains("transaction:abort", events);
        Assert.DoesNotContain("transaction:commit", events);
        Assert.Equal("engine:dispose", events[^1]);
    }

    [Fact]
    public async Task UninstallCleanup_RemovesManagedProviderObjectsInOneTransaction()
    {
        var events = new List<string>();
        var session = new RecordingSession(
            events,
            uninstallCleanupResult: new WfpUninstallCleanupResult(
                true,
                DeletedFilterCount: 12,
                ProviderRemoved: true,
                SubLayerRemoved: true,
                "ok"));
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events),
            new RecordingSessionFactory(events, session));

        var result = await killSwitch.RemoveManagedObjectsForUninstallAsync(
            CancellationToken.None);

        Assert.True(result.IsValid);
        Assert.Equal(12, result.DeletedFilterCount);
        Assert.True(result.ProviderRemoved);
        Assert.True(result.SubLayerRemoved);
        Assert.Equal(
            [
                "authority",
                "engine:open-write",
                "transaction:begin",
                "objects:remove-managed-provider",
                "transaction:commit",
                "engine:dispose",
            ],
            events);
        Assert.DoesNotContain("transaction:abort", events);
    }

    [Fact]
    public async Task UninstallCleanup_RejectsUnauthorizedIdentityBeforeOpeningWfpEngine()
    {
        var events = new List<string>();
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events, reject: true),
            new RecordingSessionFactory(events, new RecordingSession(events)));

        await Assert.ThrowsAsync<SecurityException>(() =>
            killSwitch.RemoveManagedObjectsForUninstallAsync(CancellationToken.None));

        Assert.Equal(["authority"], events);
    }

    [Fact]
    public async Task UninstallCleanup_FailureAbortsAndReportsInactiveResult()
    {
        var events = new List<string>();
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events),
            new RecordingSessionFactory(
                events,
                new RecordingSession(events, failUninstallCleanup: true)));

        var result = await killSwitch.RemoveManagedObjectsForUninstallAsync(
            CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal("wfp_uninstall_cleanup_failed", result.StatusCode);
        Assert.Contains("transaction:abort", events);
        Assert.DoesNotContain("transaction:commit", events);
        Assert.Equal("engine:dispose", events[^1]);
    }

    [Fact]
    public async Task UninstallCleanup_ResidualManagedObjectAbortsTransaction()
    {
        var events = new List<string>();
        var session = new RecordingSession(
            events,
            uninstallCleanupResult: new WfpUninstallCleanupResult(
                false,
                DeletedFilterCount: 11,
                ProviderRemoved: false,
                SubLayerRemoved: true,
                "wfp_uninstall_residual_objects",
                ResidualFilterCount: 1,
                ProviderStillInstalled: true));
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events),
            new RecordingSessionFactory(events, session));

        var result = await killSwitch.RemoveManagedObjectsForUninstallAsync(
            CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal("wfp_uninstall_cleanup_failed", result.StatusCode);
        Assert.Contains("transaction:abort", events);
        Assert.DoesNotContain("transaction:commit", events);
    }

    [Fact]
    public async Task Inspect_WhenControllerLockIsRetainedReportsInactiveWithoutWaitingForNativeRpc()
    {
        var events = new List<string>();
        using var addStarted = new ManualResetEventSlim();
        using var releaseAdd = new ManualResetEventSlim();
        var session = new RecordingSession(
            events,
            blockFirstAddStarted: addStarted,
            releaseBlockedAdd: releaseAdd);
        var policy = Policy();
        using var killSwitch = new WindowsFilteringPlatformKillSwitch(
            new RecordingAuthority(events),
            new RecordingSessionFactory(events, session),
            updateLockWaitBudget: TimeSpan.FromMilliseconds(25));

        var applyTask = Task.Run(() =>
            killSwitch.ApplyFailClosedAsync(policy, CancellationToken.None));
        Assert.True(
            addStarted.Wait(TimeSpan.FromSeconds(2)),
            "The test apply did not reach the simulated native RPC hold.");

        try
        {
            var elapsed = Stopwatch.StartNew();
            var health = await killSwitch.InspectFailClosedAsync(
                policy,
                CancellationToken.None);
            elapsed.Stop();

            Assert.False(health.IsActive);
            Assert.Equal(policy.PolicyGeneration, health.ExpectedPolicyGeneration);
            Assert.Empty(health.ObservedPolicyGenerations);
            Assert.Equal("wfp_controller_lock_unavailable", health.StatusCode);
            Assert.True(
                elapsed.Elapsed < TimeSpan.FromSeconds(1),
                $"Inspection waited too long behind the retained controller lock: {elapsed.Elapsed}.");
        }
        finally
        {
            releaseAdd.Set();
        }

        await applyTask.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public void FilterIdentity_IsStableAndGenerationScoped()
    {
        var first = WfpFilterIdentity.Create(
            7,
            WfpRuleLayer.OutboundTransport,
            "permit-tunnel-interface-v4");
        var repeated = WfpFilterIdentity.Create(
            7,
            WfpRuleLayer.OutboundTransport,
            "permit-tunnel-interface-v4");
        var nextGeneration = WfpFilterIdentity.Create(
            8,
            WfpRuleLayer.OutboundTransport,
            "permit-tunnel-interface-v4");
        var nextLayer = WfpFilterIdentity.Create(
            7,
            WfpRuleLayer.AleAuthConnect,
            "permit-tunnel-interface-v4");

        Assert.Equal(first, repeated);
        Assert.NotEqual(first, nextGeneration);
        Assert.NotEqual(first, nextLayer);
        Assert.NotEqual(Guid.Empty, first);
    }

    [Fact]
    public void NativeLayerInventory_CoversTransportAndAleForBothAddressFamilies()
    {
        Assert.Equal(4, WfpLayerSelector.ManagedLayers.Count);
        Assert.Equal(
            [
                PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
                PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
                PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ],
            WfpLayerSelector.ManagedLayers);
        Assert.Equal(
            PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            WfpLayerSelector.Select(
                WfpRuleLayer.AleAuthConnect,
                WfpRuleAddressFamily.Ipv4));
        Assert.Equal(
            PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            WfpLayerSelector.Select(
                WfpRuleLayer.OutboundTransport,
                WfpRuleAddressFamily.Ipv6));
    }

    [Fact]
    public unsafe void NativeFilterEnumerationTemplate_AcceptsEveryActionType()
    {
        var providerKey = NativeWfpEngineSession.ProviderKey;
        var layer = PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V4;
        var template = NativeWfpEngineSession.CreateManagedFilterEnumerationTemplate(
            layer,
            &providerKey);

        Assert.Equal(providerKey, *template.providerKey);
        Assert.Equal(layer, template.layerKey);
        Assert.Equal(
            FWP_FILTER_ENUM_TYPE.FWP_FILTER_ENUM_FULLY_CONTAINED,
            template.enumType);
        Assert.Equal(uint.MaxValue, template.actionMask);
        Assert.Equal(0U, template.numFilterConditions);
        Assert.True(template.filterCondition is null);
        Assert.True(template.providerContextTemplate is null);
        Assert.True(template.calloutKey is null);
    }

    [Fact]
    public void FilterProviderData_RoundTripsOnlyTheVersionedPositiveGeneration()
    {
        var encoded = new byte[WfpFilterProviderData.EncodedLength];
        WfpFilterProviderData.Write(19, encoded);

        Assert.True(WfpFilterProviderData.TryRead(encoded, out var generation));
        Assert.Equal(19, generation);
        Assert.Equal("STWFPGEN"u8.ToArray(), encoded[..8]);
        Assert.Equal([1, 0, 0, 0], encoded[8..12]);
        Assert.Equal([0, 0, 0, 0], encoded[12..16]);

        var invalidMagic = (byte[])encoded.Clone();
        invalidMagic[0] ^= 0xff;
        Assert.False(WfpFilterProviderData.TryRead(invalidMagic, out _));

        var invalidVersion = (byte[])encoded.Clone();
        invalidVersion[8] = 2;
        Assert.False(WfpFilterProviderData.TryRead(invalidVersion, out _));

        var invalidReserved = (byte[])encoded.Clone();
        invalidReserved[12] = 1;
        Assert.False(WfpFilterProviderData.TryRead(invalidReserved, out _));

        var zeroGeneration = (byte[])encoded.Clone();
        zeroGeneration.AsSpan(16, 8).Clear();
        Assert.False(WfpFilterProviderData.TryRead(zeroGeneration, out _));

        Assert.False(
            WfpFilterProviderData.TryRead(
                encoded.AsSpan(0, encoded.Length - 1),
                out _));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            WfpFilterProviderData.Write(
                0,
                new byte[WfpFilterProviderData.EncodedLength]));
        Assert.Throws<ArgumentException>(() =>
            WfpFilterProviderData.Write(
                1,
                new byte[WfpFilterProviderData.EncodedLength - 1]));
    }

    [Fact]
    public unsafe void NativeManagedFilter_UsesProviderDataNotClassificationContext()
    {
        const long generation = 19;
        var rule = WfpKillSwitchRuleCompiler.Compile(Policy())[0];
        var filterKey = WfpFilterIdentity.Create(
            generation,
            rule.Layer,
            rule.RuleId);
        var providerKey = NativeWfpEngineSession.ProviderKey;
        var subLayerKey = NativeWfpEngineSession.SubLayerKey;
        var layerKey = WfpLayerSelector.Select(rule.Layer, rule.AddressFamily);
        var conditions = stackalloc FWPM_FILTER_CONDITION0[rule.Conditions.Count];
        var providerData = stackalloc byte[WfpFilterProviderData.EncodedLength];
        var weight = rule.Weight;
        var displayName = "Secure Transmission native filter test";
        fixed (char* displayNamePointer = displayName)
        {
            var filter = NativeWfpEngineSession.CreateManagedFilter(
                generation,
                rule,
                filterKey,
                layerKey,
                subLayerKey,
                &providerKey,
                conditions,
                providerData,
                &weight,
                displayNamePointer,
                FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT);

            Assert.Equal(0UL, filter.rawContext);
            Assert.Equal(
                FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_NONE,
                filter.flags &
                FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT);
            Assert.Equal(
                checked((uint)WfpFilterProviderData.EncodedLength),
                filter.providerData.size);
            Assert.True(filter.providerData.data == providerData);
            Assert.True(
                WfpFilterProviderData.TryRead(
                    new ReadOnlySpan<byte>(
                        filter.providerData.data,
                        WfpFilterProviderData.EncodedLength),
                    out var observedGeneration));
            Assert.Equal(generation, observedGeneration);
            Assert.Equal(filterKey, filter.filterKey);
            Assert.Equal(layerKey, filter.layerKey);
            Assert.Equal(subLayerKey, filter.subLayerKey);
            Assert.Equal(providerKey, *filter.providerKey);
        }
    }

    [Fact]
    public unsafe void NativeTunnelPermit_UsesExactOutboundInterfaceIndexCondition()
    {
        const uint interfaceIndex = 42;
        const long generation = 19;
        var rule = Assert.Single(
            WfpKillSwitchRuleCompiler.Compile(
                Policy() with { TunnelInterfaceIndex = interfaceIndex }),
            candidate => candidate.RuleId == "permit-tunnel-interface-v4");
        var condition = Assert.Single(rule.Conditions);
        var providerKey = NativeWfpEngineSession.ProviderKey;
        var conditions = stackalloc FWPM_FILTER_CONDITION0[rule.Conditions.Count];
        FWP_BYTE_ARRAY16 remoteV6 = default;
        FWP_V4_ADDR_AND_MASK remoteV4Network = default;
        FWP_V6_ADDR_AND_MASK remoteV6Network = default;
        var hasRemoteV6 = false;
        var hasRemoteNetwork = false;
        var hasApplicationId = false;
        conditions[0] = NativeWfpEngineSession.ToNativeCondition(
            condition,
            rule.AddressFamily,
            &remoteV6,
            ref hasRemoteV6,
            &remoteV4Network,
            &remoteV6Network,
            ref hasRemoteNetwork,
            applicationId: null,
            ref hasApplicationId);
        var providerData = stackalloc byte[WfpFilterProviderData.EncodedLength];
        var weight = rule.Weight;
        var displayName = "Secure Transmission interface filter test";
        fixed (char* displayNamePointer = displayName)
        {
            _ = NativeWfpEngineSession.CreateManagedFilter(
                generation,
                rule,
                WfpFilterIdentity.Create(generation, rule.Layer, rule.RuleId),
                WfpLayerSelector.Select(rule.Layer, rule.AddressFamily),
                NativeWfpEngineSession.SubLayerKey,
                &providerKey,
                conditions,
                providerData,
                &weight,
                displayNamePointer,
                FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT);

            Assert.Equal(PInvoke.FWPM_CONDITION_INTERFACE_INDEX, conditions[0].fieldKey);
            Assert.Equal(FWP_MATCH_TYPE.FWP_MATCH_EQUAL, conditions[0].matchType);
            Assert.Equal(FWP_DATA_TYPE.FWP_UINT32, conditions[0].conditionValue.type);
            Assert.Equal(interfaceIndex, conditions[0].conditionValue.uint32);
        }
    }

    [Fact]
    public void NativeRuleValidator_RequiresExactApplicationPermitAndAllProcessBlock()
    {
        var rules = WfpKillSwitchRuleCompiler.Compile(Policy());
        const string endpointId = "v4-198-51-100-10-443-6";
        var permitForValidation = Assert.Single(
            rules,
            rule =>
                rule.Layer == WfpRuleLayer.AleAuthConnect &&
                rule.Action == WfpRuleAction.Permit &&
                rule.RuleId.Contains(endpointId, StringComparison.Ordinal));
        var block = Assert.Single(
            rules,
            rule =>
                rule.Layer == WfpRuleLayer.AleAuthConnect &&
                rule.Action == WfpRuleAction.Block &&
                rule.RuleId.Contains(endpointId, StringComparison.Ordinal));

        Assert.Equal(
            NetworkPolicyTestFixtures.ApplicationPaths()
                .Single(application =>
                    application.Role == KillSwitchApplicationRole.ClientService)
                .ExecutablePath,
            WfpNativeRuleValidator.GetApplicationPath(permitForValidation));
        Assert.Null(WfpNativeRuleValidator.GetApplicationPath(block));

        Assert.Throws<InvalidOperationException>(() =>
            WfpNativeRuleValidator.GetApplicationPath(
                permitForValidation with { Layer = WfpRuleLayer.OutboundTransport }));
        Assert.Throws<InvalidOperationException>(() =>
            WfpNativeRuleValidator.GetApplicationPath(
                permitForValidation with { Action = WfpRuleAction.Block }));
        Assert.Throws<InvalidOperationException>(() =>
            WfpNativeRuleValidator.GetApplicationPath(
                permitForValidation with { Action = (WfpRuleAction)100 }));
        Assert.Throws<InvalidOperationException>(() =>
            WfpNativeRuleValidator.GetApplicationPath(
                permitForValidation with
                {
                    Conditions = permitForValidation.Conditions
                        .Where(condition =>
                            condition.Kind != WfpConditionKind.ApplicationPath)
                        .ToArray(),
                }));
    }

    [Fact]
    public void HealthEvaluation_RequiresExactEnabledPersistentInventory()
    {
        var policy = Policy();
        var healthyInspection = HealthyInspection(policy);

        var healthy =
            WindowsFilteringPlatformKillSwitch.EvaluateInspection(
                policy,
                healthyInspection);
        var missingFilter =
            WindowsFilteringPlatformKillSwitch.EvaluateInspection(
                policy,
                healthyInspection with
                {
                    ManagedFilterKeys =
                        healthyInspection.ManagedFilterKeys.Skip(1).ToArray(),
                });
        var wrongGeneration =
            WindowsFilteringPlatformKillSwitch.EvaluateInspection(
                policy,
                healthyInspection with
                {
                    PolicyGenerations = [policy.PolicyGeneration + 1],
                });
        var disabledFilter =
            WindowsFilteringPlatformKillSwitch.EvaluateInspection(
                policy,
                healthyInspection with
                {
                    AllManagedFiltersPersistentAndEnabled = false,
                });
        var weakObjectAcl =
            WindowsFilteringPlatformKillSwitch.EvaluateInspection(
                policy,
                healthyInspection with
                {
                    AllManagedObjectSecurityDescriptorsRestricted = false,
                });
        var changedShape =
            WindowsFilteringPlatformKillSwitch.EvaluateInspection(
                policy,
                healthyInspection with
                {
                    ManagedFilterShapes =
                        healthyInspection.ManagedFilterShapes
                            .Skip(1)
                            .Prepend(
                                healthyInspection.ManagedFilterShapes.First() with
                                {
                                    Action = WfpRuleAction.Permit,
                                    Weight = 1,
                                })
                            .ToArray(),
                });
        var changedConditionValue =
            WindowsFilteringPlatformKillSwitch.EvaluateInspection(
                policy,
                healthyInspection with
                {
                    ManagedFilterShapes =
                        healthyInspection.ManagedFilterShapes
                            .Skip(1)
                            .Prepend(
                                healthyInspection.ManagedFilterShapes.First() with
                                {
                                    ConditionFingerprint =
                                        "tampered-condition-fingerprint",
                                })
                            .ToArray(),
                });
        var missingProvider =
            WindowsFilteringPlatformKillSwitch.EvaluateInspection(
                policy,
                healthyInspection with
                {
                    ProviderInstalled = false,
                    StatusCode = "incomplete_installation",
                });

        Assert.True(healthy.IsActive);
        Assert.Equal("ok", healthy.StatusCode);
        Assert.False(missingFilter.IsActive);
        Assert.False(wrongGeneration.IsActive);
        Assert.False(disabledFilter.IsActive);
        Assert.False(weakObjectAcl.IsActive);
        Assert.False(changedShape.IsActive);
        Assert.False(changedConditionValue.IsActive);
        Assert.False(missingProvider.IsActive);
        Assert.Equal("incomplete_installation", missingProvider.StatusCode);
    }

    [Fact]
    public void NativeApplicationId_ResolvesAndReleasesCurrentExecutable()
    {
        var executablePath = Assert.IsType<string>(Environment.ProcessPath);
        Assert.False(string.IsNullOrWhiteSpace(executablePath));

        var applicationId = NativeWfpApplicationId.Resolve(executablePath);
        Assert.True(applicationId.Size > 0);
        Assert.False(applicationId.IsClosed);
        var fingerprint = NativeWfpApplicationId.FingerprintForPath(executablePath);
        Assert.StartsWith(
            "application-id-sha256:",
            fingerprint,
            StringComparison.Ordinal);

        applicationId.Dispose();
        Assert.True(applicationId.IsClosed);
        Assert.Equal(0U, applicationId.Size);
        applicationId.Dispose();
    }

    [Fact]
    public void WfpObjectSecurityDescriptor_RestrictsMutationToLocalSystem()
    {
        Assert.Equal(
            "O:SYG:SYD:P(A;;GA;;;SY)(A;;GR;;;BA)",
            WfpObjectSecurityDescriptor.RestrictiveSddl);
        Assert.Equal(
            "O:SYG:SYD:(A;;GA;;;SY)(A;;GR;;;BA)",
            WfpObjectSecurityDescriptor.RestrictiveWfpReadbackSddl);
        Assert.Equal(
            "O:SYG:SYD:PAI(A;;0xf07ff;;;SY)(A;;LCRPDTLOCRRC;;;BA)",
            WfpObjectSecurityDescriptor.RestrictiveMappedWfpReadbackSddl);
        Assert.Equal(0x00000007U, WfpObjectSecurityDescriptor.SecurityInformationForMutation);
        Assert.True(WfpObjectSecurityDescriptor.IsRestrictiveSddl(
            WfpObjectSecurityDescriptor.RestrictiveSddl));
        Assert.True(WfpObjectSecurityDescriptor.IsRestrictiveSddl(
            WfpObjectSecurityDescriptor.RestrictiveWfpReadbackSddl));
        Assert.True(WfpObjectSecurityDescriptor.IsRestrictiveSddl(
            WfpObjectSecurityDescriptor.RestrictiveMappedWfpReadbackSddl));
        Assert.False(WfpObjectSecurityDescriptor.IsRestrictiveSddl(
            "O:SYG:SYD:(A;;GA;;;SY)(A;;GA;;;BA)"));
        Assert.False(WfpObjectSecurityDescriptor.IsRestrictiveSddl(
            "O:SYG:SYD:PAI(A;;0xf07ff;;;SY)(A;;LCRPDTLOCRRC;;;BA)(A;;GR;;;BU)"));
        Assert.False(WfpObjectSecurityDescriptor.IsRestrictiveSddl(
            "O:BAG:SYD:PAI(A;;0xf07ff;;;SY)(A;;LCRPDTLOCRRC;;;BA)"));

        using var descriptor = WfpObjectSecurityDescriptor.Create();
        Assert.NotEqual(IntPtr.Zero, (IntPtr)descriptor.Pointer);
        descriptor.Dispose();
        Assert.Throws<ObjectDisposedException>(() => _ = descriptor.Pointer);
    }

    [Fact]
    public void HealthEvaluationWithNativeApplicationIdsRequiresExactResolvedAppBlob()
    {
        var executablePath = Assert.IsType<string>(Environment.ProcessPath);
        var applicationDirectory = Path.Combine(
            Path.GetTempPath(),
            "SecureTransmission.WfpAppIdTests",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(applicationDirectory);

        try
        {
            var applicationPaths = Enum.GetValues<KillSwitchApplicationRole>()
                .Select((role, index) =>
                {
                    var rolePath = Path.Combine(
                        applicationDirectory,
                        $"SecureTransmission.Test.{role}.{index}.exe");
                    File.Copy(executablePath, rolePath);
                    return new KillSwitchApplicationPath(role, rolePath);
                })
                .ToArray();

            var policy = Policy() with
            {
                ApplicationPaths = applicationPaths,
            };
            var healthyInspection = HealthyInspection(
                policy,
                NativeWfpApplicationId.FingerprintForPath);

            var healthy =
                WindowsFilteringPlatformKillSwitch
                    .EvaluateInspectionWithNativeApplicationIds(
                        policy,
                        healthyInspection);
            var applicationShape = healthyInspection.ManagedFilterShapes
                .First(shape =>
                    shape.ConditionFingerprint.Contains(
                        "application-id-sha256:",
                        StringComparison.Ordinal));
            var tampered =
                WindowsFilteringPlatformKillSwitch
                    .EvaluateInspectionWithNativeApplicationIds(
                        policy,
                        healthyInspection with
                        {
                            ManagedFilterShapes = healthyInspection.ManagedFilterShapes
                                .Select(shape =>
                                    shape == applicationShape
                                        ? shape with
                                        {
                                            ConditionFingerprint =
                                                shape.ConditionFingerprint.Replace(
                                                    "application-id-sha256:",
                                                    "application-id-sha256:00",
                                                    StringComparison.Ordinal),
                                        }
                                        : shape)
                                .ToArray(),
                        });

            Assert.True(healthy.IsActive);
            Assert.Equal("ok", healthy.StatusCode);
            Assert.False(tampered.IsActive);
        }
        finally
        {
            Directory.Delete(applicationDirectory, recursive: true);
        }
    }

    [Fact]
    public void Inspector_ReadsWfpStateWithoutChangingManagedObjects()
    {
        var before = WindowsFilteringPlatformInspector.Inspect();
        var after = WindowsFilteringPlatformInspector.Inspect();

        Assert.True(before.EngineAvailable, before.StatusCode);
        Assert.Equal(before.ProviderInstalled, after.ProviderInstalled);
        Assert.Equal(before.SubLayerInstalled, after.SubLayerInstalled);
        Assert.Equal(
            before.OutboundTransportIpv4FilterCount,
            after.OutboundTransportIpv4FilterCount);
        Assert.Equal(
            before.OutboundTransportIpv6FilterCount,
            after.OutboundTransportIpv6FilterCount);
        Assert.Equal(
            before.AleAuthConnectIpv4FilterCount,
            after.AleAuthConnectIpv4FilterCount);
        Assert.Equal(
            before.AleAuthConnectIpv6FilterCount,
            after.AleAuthConnectIpv6FilterCount);
        Assert.Equal(before.Ipv4FilterCount, after.Ipv4FilterCount);
        Assert.Equal(before.Ipv6FilterCount, after.Ipv6FilterCount);
        Assert.Equal(before.PolicyGenerations, after.PolicyGenerations);
    }

    private static FailClosedNetworkPolicy Policy() =>
        NetworkPolicyTestFixtures.Create(policyGeneration: 19);

    private static WfpReadOnlyInspection HealthyInspection(
        FailClosedNetworkPolicy policy,
        Func<string, string>? applicationIdFingerprintResolver = null)
    {
        var rules = WfpKillSwitchRuleCompiler.Compile(policy);
        return new WfpReadOnlyInspection(
            EngineAvailable: true,
            ProviderInstalled: true,
            SubLayerInstalled: true,
            OutboundTransportIpv4FilterCount: rules.Count(rule =>
                rule.Layer == WfpRuleLayer.OutboundTransport &&
                rule.AddressFamily == WfpRuleAddressFamily.Ipv4),
            OutboundTransportIpv6FilterCount: rules.Count(rule =>
                rule.Layer == WfpRuleLayer.OutboundTransport &&
                rule.AddressFamily == WfpRuleAddressFamily.Ipv6),
            AleAuthConnectIpv4FilterCount: rules.Count(rule =>
                rule.Layer == WfpRuleLayer.AleAuthConnect &&
                rule.AddressFamily == WfpRuleAddressFamily.Ipv4),
            AleAuthConnectIpv6FilterCount: rules.Count(rule =>
                rule.Layer == WfpRuleLayer.AleAuthConnect &&
                rule.AddressFamily == WfpRuleAddressFamily.Ipv6),
            PolicyGenerations: [policy.PolicyGeneration],
            IsLocalSystem: true,
            IsElevatedAdministrator: true,
            IsSessionZero: true,
            MutationIdentityAccepted: true,
            StatusCode: "ok")
        {
            ManagedFilterKeys = rules
                .Select(rule =>
                    WfpFilterIdentity.Create(
                        policy.PolicyGeneration,
                        rule.Layer,
                        rule.RuleId))
                .ToArray(),
            ManagedFilterShapes = rules
                .Select(rule =>
                    ManagedFilterShape.FromCompiledRule(
                        policy.PolicyGeneration,
                        rule,
                        applicationIdFingerprintResolver))
                .ToArray(),
            AllManagedFiltersPersistentAndEnabled = true,
            AllManagedObjectSecurityDescriptorsRestricted = true,
        };
    }

    private sealed class RecordingAuthority(List<string> events, bool reject = false)
        : IWfpAuthorityVerifier
    {
        public void EnsureCanMutate()
        {
            events.Add("authority");
            if (reject)
            {
                throw new SecurityException("test-only rejection");
            }
        }
    }

    private sealed class RecordingSessionFactory(
        List<string> events,
        RecordingSession session) : IWfpEngineSessionFactory
    {
        public IWfpEngineSession OpenWritable()
        {
            events.Add("engine:open-write");
            return session;
        }
    }

    private sealed class RecordingSession(
        List<string> events,
        int? failAtAdd = null,
        CancellationTokenSource? cancelAfterAdd = null,
        IReadOnlyCollection<long>? installedGenerations = null,
        ManualResetEventSlim? blockFirstAddStarted = null,
        ManualResetEventSlim? releaseBlockedAdd = null,
        WfpUninstallCleanupResult? uninstallCleanupResult = null,
        bool failUninstallCleanup = false) : IWfpEngineSession
    {
        private int _addCount;

        public List<(long Generation, WfpCompiledRule Rule)> AddedRules { get; } = [];

        public void RepairManagedObjectSecurityDescriptors() =>
            events.Add("objects:repair-acl");

        public void BeginTransaction() => events.Add("transaction:begin");

        public void EnsurePersistentProviderAndSubLayer() =>
            events.Add("objects:ensure-persistent");

        public IReadOnlyCollection<long> ReadManagedPolicyGenerations()
        {
            events.Add("filters:read-generations");
            return installedGenerations ?? [];
        }

        public void DeleteManagedFilters() => events.Add("filters:delete-managed");

        public void AddPersistentFilter(long generation, WfpCompiledRule rule)
        {
            _addCount++;
            events.Add($"filter:add:{rule.RuleId}");
            if (_addCount == 1 && blockFirstAddStarted is not null)
            {
                blockFirstAddStarted.Set();
                releaseBlockedAdd?.Wait();
            }

            if (_addCount == failAtAdd)
            {
                throw new IOException("test-only add failure");
            }

            AddedRules.Add((generation, rule));
            cancelAfterAdd?.Cancel();
        }

        public WfpUninstallCleanupResult RemoveManagedProviderObjects()
        {
            events.Add("objects:remove-managed-provider");
            if (failUninstallCleanup)
            {
                throw new InvalidOperationException("test-only uninstall failure");
            }

            return uninstallCleanupResult ??
                new WfpUninstallCleanupResult(
                    true,
                    0,
                    ProviderRemoved: false,
                    SubLayerRemoved: false,
                    "ok");
        }

        public bool IsProviderSecurityDescriptorRestricted() => true;

        public bool IsSubLayerSecurityDescriptorRestricted() => true;

        public void CommitTransaction() => events.Add("transaction:commit");

        public void AbortTransaction() => events.Add("transaction:abort");

        public void Dispose() => events.Add("engine:dispose");
    }
}
