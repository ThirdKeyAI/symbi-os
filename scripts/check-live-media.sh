#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Live media builds require a disposable hosted runner.' >&2; exit 1;
}
[[ "${1:-}" == discover ]] || exit 2
root=$(git rev-parse --show-toplevel)
mkdir -p "$root/.cache/live-evidence"
unit="symbi-live-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
set +e
sudo systemd-run --unit="$unit" --wait --pipe --working-directory="$root" \
  --property=MemoryMax=4G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=TasksMax=256 --property=Nice=10 --property=RuntimeMaxSec=60min \
  --property=Delegate=yes --property=DelegateSubgroup=supervisor --property=KillMode=control-group \
  /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted "GITHUB_SHA=$GITHUB_SHA" \
  PYTHONDONTWRITEBYTECODE=1 python3 -m image.live.hosted "$1" \
  2>&1 | tee "$root/.cache/live-evidence/hosted.log"
status=${PIPESTATUS[0]}
set -e
sudo chown -R "$(id -u):$(id -g)" "$root/.cache/live-evidence"
if [[ -d "$root/.cache/live-packages" ]]; then
  sudo chown -R "$(id -u):$(id -g)" "$root/.cache/live-packages"
fi
exit "$status"
