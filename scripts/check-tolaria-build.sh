#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 1
[[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]] || exit 1
[[ "${SYMBI_TOLARIA_LOCK_DISCOVERY:-false}" == true || "${SYMBI_TOLARIA_LOCK_DISCOVERY:-false}" == false ]] || exit 1
root=$(git rev-parse --show-toplevel)
evidence="$root/.cache/tolaria-build-evidence"
mkdir -p "$evidence"
unit="symbi-tolaria-build-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
set +e
sudo systemd-run --unit="$unit" --wait --pipe --working-directory="$root" \
  --property=MemoryMax=8G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=TasksMax=256 --property=Nice=10 --property=RuntimeMaxSec=150min \
  --property=Delegate=yes --property=DelegateSubgroup=supervisor --property=KillMode=control-group \
  --property=UMask=0077 \
  /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/root LANG=C.UTF-8 \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted "GITHUB_SHA=$GITHUB_SHA" \
  "GITHUB_RUN_ID=$GITHUB_RUN_ID" "GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT" \
  "SYMBI_TOLARIA_LOCK_DISCOVERY=${SYMBI_TOLARIA_LOCK_DISCOVERY:-false}" \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
  PYTHONDONTWRITEBYTECODE=1 python3 -m image.tolaria.hosted_build \
  2>&1 | tee "$evidence/hosted-build.log"
results=("${PIPESTATUS[@]}")
set -e
for path in "$evidence" "$root/.cache/tolaria-build-payload" "$root/.cache/tolaria-lock-proposal"; do
  if [[ -d "$path" && ! -L "$path" ]]; then
    sudo chown -R --no-dereference "$(id -u):$(id -g)" "$path"
  fi
done
if (( results[0] != 0 || results[1] != 0 )); then exit 1; fi
