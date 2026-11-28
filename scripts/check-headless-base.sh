#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Headless base verification requires a GitHub-hosted runner.' >&2
  exit 1
}
root=$(git rev-parse --show-toplevel)
evidence="$root/.cache/headless-base-evidence"
mkdir -p "$evidence"
unit="symbi-headless-base-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
set +e
sudo systemd-run --unit="$unit" --wait --pipe --working-directory="$root" \
  --property=MemoryMax=1G --property=MemorySwapMax=0 --property=CPUQuota=100% \
  --property=TasksMax=128 --property=Nice=10 --property=Delegate=yes --property=DelegateSubgroup=supervisor \
  --property=RuntimeMaxSec=12min --property=KillMode=control-group \
  /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/root USER=root GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  "GITHUB_SHA=$GITHUB_SHA" python3 image/headless/verify_base.py \
  2>&1 | tee "$evidence/hosted-verification.log"
status=${PIPESTATUS[0]}
set -e
sudo chown -R "$(id -u):$(id -g)" "$evidence"
exit "$status"
