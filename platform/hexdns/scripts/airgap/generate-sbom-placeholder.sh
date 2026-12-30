#!/usr/bin/env bash
set -euo pipefail

output="${1:-sbom/sbom-placeholder.json}"
mkdir -p "$(dirname "$output")"
cp sbom/sbom-placeholder.json "$output"
printf 'generate-sbom-placeholder: PASS %s\n' "$output"
