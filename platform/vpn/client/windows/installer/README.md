# Windows client installer scaffolding

This folder contains the production WiX authoring scaffold for the
secureTransmission Windows VPN client. It is intentionally separate from the
runtime solution until the commissioned build host has the site-approved WiX SDK,
IKEv2/IPsec transport inventory, code-signing certificate in the Windows
certificate store, SBOM tooling, and target acceptance evidence.

Production rules:

- Build a per-machine x64 MSI and a WiX Burn `setup.exe`.
- Sign EXE, DLL, MSI, bootstrapper, driver/catalog, update manifest, SBOM and
  installer evidence manifest with the site-approved Authenticode certificate.
- Use RSA Authenticode backed by a certificate rooted in the Microsoft Trusted
  Root Program for Smart App Control compatibility. Microsoft Trusted Signing is
  the preferred managed option. A locally self-signed publisher is validation
  evidence only and is not a production signing identity.
- Use a certificate-store thumbprint or HSM-backed provider. Do not use PFX,
  PKCS#12, private-key files, certificate passwords, OTPs, tokens, seeds, or
  raw key material in installer inputs.
- Install the service as LocalSystem, Automatic start, with recovery actions.
- Keep the JavaFX UI `asInvoker`; never elevate the desktop process.
- Package its complete `app` and `runtime` trees so target machines do not
  require a separately installed JDK or JavaFX runtime.
- Place binaries under `%ProgramFiles%\Secure Transmission` and mutable
  configuration/evidence under `%ProgramData%\Secure Transmission` with exact
  ACLs.
- Reject downgrade, unsigned repair, unsigned rollback and partial installation.
- Never disable Smart App Control to make a package install. The local helper
  detects Enforce mode and exits before certificate import or installation.

The static guard is:

```powershell
node scripts\windows\run-windows-client-installer-scaffold-guard.mjs
```

The guard proves this repository contains the required packaging structure and
fail-closed signing hooks. It does not replace a real WiX build, Authenticode
verification, target installation, rollback, repair, uninstall, WFP, or
IKEv2/IPsec acceptance evidence.
