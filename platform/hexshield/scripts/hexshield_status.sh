#!/usr/bin/env sh
set -eu

echo "HexShield status"
echo

echo "Git status:"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git status --short
else
  echo "not a git repository"
fi

echo
echo "Current active slice:"
if [ -f IMPLEMENTATION_STATUS.md ]; then
  awk '
    /^## Current Active Slice/ {capture=1; next}
    capture && /^`/ {gsub(/`/, ""); print; found=1; exit}
    END {if (!found) print "unknown"}
  ' IMPLEMENTATION_STATUS.md
else
  echo "IMPLEMENTATION_STATUS.md missing"
fi

echo
echo "Next NOT_STARTED slice:"
if [ -f WORK_QUEUE.md ]; then
  awk -F'|' '
    $2 ~ /Slice ID/ {next}
    $2 ~ /---/ {next}
    {
      slice=$2; name=$3; status=$6;
      gsub(/^ +| +$/, "", slice);
      gsub(/^ +| +$/, "", name);
      gsub(/^ +| +$/, "", status);
      if (status == "NOT_STARTED") {
        print slice " - " name;
        found=1;
        exit;
      }
    }
    END {if (!found) print "none"}
  ' WORK_QUEUE.md
else
  echo "WORK_QUEUE.md missing"
fi

echo
echo "Available test commands:"
[ -f package.json ] && echo "npm test | npm run lint | npm run fmt | npm run build | npm run secret-scan"
[ -f Makefile ] && echo "make test | make lint | make fmt | make build | make secret-scan"
[ -f go.mod ] && echo "go test ./..."
[ -f Taskfile.yml ] && echo "task --list"
[ -f justfile ] && echo "just --list"

exit 0
