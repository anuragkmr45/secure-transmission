# Script catalog

The scripts are grouped by operator workflow. The repository root no longer
contains a flat list of unrelated entry points.

## Current demo launcher

`demo-windows.ps1` is the canonical and latest Windows demo command. It is a
stable compatibility entry point for the maintained implementation at
`demo/demo-windows.ps1`, so existing demo commands and runbooks continue to
work.

```powershell
.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.0.2.121 `
  -LanCidr 192.168.1.0/24 `
  -ManagementDeviceIp 192.0.2.121
```

PowerShell backticks must be the final character on their line. A one-line
command avoids invisible continuation whitespace.

## Directories

- `demo/`: demo implementation, LAN inventory, firewall, strongSwan, and
  protected-application helpers.
- `operations/`: install, deploy, lifecycle, backup, restore, offline bundle,
  smoke, and support commands.
- `windows/`: Windows client builders, release payload, commissioning, and
  promotion guards.
- `assurance/`: production guards, gates, proof packs, evidence, dossier, and
  verification commands.
- `documents/`: architecture and controlled-document generators and validators.
- `lib/`: shared implementation used by operator scripts.
- `tests/`: script contract and regression tests.

Run the complete script contract suite from the repository root:

```powershell
node --test scripts/tests/*.test.mjs
```

The canonical operator sequence is in
`../Docs/OPERATIONS.md#ref-operations-24-forward-deployment-engineer-manual`; current demo
procedures are indexed by `../Docs/ARCHITECTURE.md`. The remaining
production blockers and the exact inputs needed to close them are in
`../Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan`.
