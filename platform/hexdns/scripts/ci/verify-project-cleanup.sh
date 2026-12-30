#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  printf '%s\n' 'ERROR: expected one Compose project name.' >&2
  exit 2
fi

project_name=$1
case "$project_name" in
  ''|*[!A-Za-z0-9_.-]*)
    printf '%s\n' 'ERROR: invalid Compose project name.' >&2
    exit 2
    ;;
esac

project_label="label=com.docker.compose.project=$project_name"

if ! remaining_containers=$(docker ps -aq --filter "$project_label"); then
  printf '%s\n' "ERROR: CI could not verify container cleanup for project $project_name." >&2
  exit 1
fi
if [ -n "$remaining_containers" ]; then
  printf '%s\n' "ERROR: CI project $project_name still has container resources after teardown." >&2
  exit 1
fi

if ! remaining_volumes=$(docker volume ls -q --filter "$project_label"); then
  printf '%s\n' "ERROR: CI could not verify volume cleanup for project $project_name." >&2
  exit 1
fi
if [ -n "$remaining_volumes" ]; then
  printf '%s\n' "ERROR: CI project $project_name still has volume resources after teardown." >&2
  exit 1
fi

if ! remaining_networks=$(docker network ls -q --filter "$project_label"); then
  printf '%s\n' "ERROR: CI could not verify network cleanup for project $project_name." >&2
  exit 1
fi
if [ -n "$remaining_networks" ]; then
  printf '%s\n' "ERROR: CI project $project_name still has network resources after teardown." >&2
  exit 1
fi

printf '%s\n' "PASS CI project $project_name has no labeled containers, volumes, or networks."
