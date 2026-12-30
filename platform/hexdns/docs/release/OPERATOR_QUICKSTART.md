# Operator Quickstart

Version: `0.22.0-rc3`

## Start The Lab

```bash
make lab-up
make lab-dns-smoke
```

## Validate The Admin Console Contract

```bash
make frontend-build
make frontend-lint
make fullstack-smoke
```

## Run Core Operations Smokes

```bash
make lab-workflow-smoke
make lab-rollback-smoke
make lab-agent-secure-smoke
make observability-smoke
make support-bundle-smoke
```

## Generate The RC Bundle

```bash
make rc-bundle
```

The bundle is written under `.hexdns-rc-bundles/`, which is ignored by Git.

## Shut Down The Lab

```bash
make lab-down
```

## Safe Defaults

Production-dangerous operations are disabled by default. Enable lab/dev-only execution flags only for documented smoke tests or controlled UAT exercises.
