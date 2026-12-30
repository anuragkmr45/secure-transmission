# Secure Transmission Java Windows Client

This tree is the staged Java replacement for the Windows desktop client.

The first migration boundary replaces the unprivileged WPF UI with JavaFX while
retaining the commissioned LocalSystem service. The Java client uses the same
versioned named-pipe protocol and authenticates that the server pipe is owned by
LocalSystem in Windows session zero before sending a request.

The privileged service remains authoritative for WFP, TPM/CNG keys, certificate
stores, IKEv2, protected DNS, OIDC state, and caller authorization until each
native subsystem has a Java implementation with parity evidence. Do not remove
the existing service merely because this UI is functional.

The UI opens a keyboard-accessible first-run walkthrough with Previous, Next,
Skip, and Help/reopen controls. Its live steps cover browser sign-in, approved
application selection, verified connection, link-loss reauthentication, and
safe diagnostics. Completion is deliberately session-local; no identity or
service state is persisted by the tutorial. The status contract also exposes
protected automatic-recovery phases: the UI waits during
`RecoveringProtected` and offers the same application for an explicit fresh
attempt after `RecoveryExhaustedProtected`.

## Toolchain

- Temurin JDK 25 LTS
- JavaFX 25.0.4 LTS
- Gradle 9.6.1 wrapper
- Jackson 2.21 LTS line
- Java 25 Foreign Function and Memory API for the narrow Windows pipe trust boundary

## Commands

```powershell
.\gradlew.bat clean test
.\gradlew.bat :desktop-ui:run
.\gradlew.bat :desktop-ui:jpackageImage
```

For a checkout inside a OneDrive-synchronized folder, keep transient compiler
output outside that folder to avoid Windows sync locks:

```powershell
$env:ORG_GRADLE_PROJECT_secureTransmissionBuildRoot = "$env:TEMP\secure-transmission-windows-java-build"
.\gradlew.bat clean test --no-problems-report
```

The runtime enables native access only for the named Windows FFM module and
JavaFX graphics module. The Gradle run configuration and packaged launcher
supply that JVM option. The shipping image contains no JNA dispatcher DLL and
must never weaken native access to `ALL-UNNAMED`.

The `jpackageImage` output is self-contained and does not require a system JDK.
Its launcher remains `SecureTransmission.VpnClient.Ui.exe` so the service,
installer evidence, Start Menu shortcut, and diagnostics retain one stable UI
path while the implementation moves from WPF to JavaFX.

## Windows trust boundary

The self-contained Java image avoids unsigned application DLL loading: Java
classes remain in signed release artifacts and the bundled runtime native files
retain their vendor signatures. The custom launcher and the privileged .NET
service are still Windows PE executables and must be RSA Authenticode signed by a
publisher rooted in the Microsoft Trusted Root Program for production deployment
to Smart App Control devices. A locally self-signed certificate cannot satisfy
that production trust requirement, even when Windows reports its Authenticode
signature as valid. Do not disable Smart App Control to run a local package.
