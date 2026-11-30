#!/usr/bin/env bash
set -euo pipefail
[[ $# -le 1 ]] || { echo 'Expected at most one package profile.' >&2; exit 2; }
profile=${1:-hyprland}
case "$profile" in
  hyprland|hyprland-runtime|launcher|elephant-build|walker-build|tolaria-build|container-runtime|headless-selinux) ;;
  *) echo 'Unknown package discovery profile.' >&2; exit 2 ;;
esac
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Package discovery requires GitHub-hosted CI.' >&2
  exit 1
}
root=$(git rev-parse --show-toplevel)
evidence="$root/.cache/fedora-package-evidence"
output="$root/.cache/fedora-package-output"
mkdir -p "$evidence"
caller_uid=$(id -u)
caller_gid=$(id -g)

restore_artifact_ownership() {
  local status=$?
  local restore_status=0
  local path
  trap - EXIT
  set +e
  for path in "$evidence" "$output"; do
    if [[ -e "$path" || -L "$path" ]]; then
      sudo chown -R --no-dereference "$caller_uid:$caller_gid" -- "$path" || restore_status=1
    fi
  done
  if (( status == 0 && restore_status != 0 )); then
    status=$restore_status
  fi
  exit "$status"
}
trap restore_artifact_ownership EXIT

unit="symbi-fedora-packages-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
memory_max=3G
if [[ "$profile" == headless-selinux ]]; then
  memory_max=4G
fi
post_status=0
evidence_status=0
set +e
sudo systemd-run --unit="$unit" --wait --pipe --working-directory="$root" \
  --property="MemoryMax=$memory_max" --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=TasksMax=256 --property=Nice=10 --property=RuntimeMaxSec=45min \
  --property=Delegate=yes --property=DelegateSubgroup=supervisor --property=KillMode=control-group \
  --property=PrivateMounts=yes --property=UMask=0077 \
  /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted "GITHUB_SHA=$GITHUB_SHA" \
  "GITHUB_RUN_ID=$GITHUB_RUN_ID" "GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT" \
  PYTHONDONTWRITEBYTECODE=1 python3 image/hyprland/package_inventory.py --profile "$profile" \
  2>&1 | tee "$evidence/hosted-discovery.log"
primary_pipeline=("${PIPESTATUS[@]}")
status=${primary_pipeline[0]}
hosted_log_status=${primary_pipeline[1]}
if (( hosted_log_status != 0 )); then
  evidence_status=$hosted_log_status
fi

if [[ "$profile" == headless-selinux ]]; then
  sudo systemd-run --unit="${unit}-cleanup" --wait --pipe --working-directory="$root" \
    --property=MemoryMax=256M --property=MemorySwapMax=0 --property=CPUQuota=50% \
    --property=TasksMax=64 --property=RuntimeMaxSec=3min --property=KillMode=control-group \
    /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME=/root GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
    "GITHUB_SHA=$GITHUB_SHA" "GITHUB_RUN_ID=$GITHUB_RUN_ID" \
    "GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT" PYTHONDONTWRITEBYTECODE=1 \
    python3 image/hyprland/package_inventory.py --post-unit-cleanup \
    2>&1 | tee "$evidence/post-unit-cleanup.log"
  cleanup_pipeline=("${PIPESTATUS[@]}")
  post_status=${cleanup_pipeline[0]}
  cleanup_log_status=${cleanup_pipeline[1]}
  if (( evidence_status == 0 && cleanup_log_status != 0 )); then
    evidence_status=$cleanup_log_status
  fi
fi
printf 'PrimaryStatus=%s\nPostUnitCleanupStatus=%s\n' \
  "$status" "$post_status" > "$evidence/unit-status.txt"
unit_status_write=$?
if (( evidence_status == 0 && unit_status_write != 0 )); then
  evidence_status=$unit_status_write
fi
observation_status=0
systemd_evidence_status=0
load_state=$(sudo systemctl show "$unit" --property=LoadState --value)
load_state_status=$?
if (( load_state_status != 0 )); then
  observation_status=$load_state_status
  printf 'LoadState=unavailable\nObservation=systemctl show failed with status %s\n' \
    "$load_state_status" > "$evidence/systemd-result.txt"
  systemd_evidence_status=$?
elif [[ "$load_state" == not-found ]]; then
  printf 'LoadState=not-found\nObservation=unit collected; use cgroup-final.json\n' > "$evidence/systemd-result.txt"
  systemd_evidence_status=$?
else
  unit_result=$(sudo systemctl show "$unit" --property=LoadState,Result,ExecMainStatus,MemoryPeak,MemoryMax,MemorySwapMax,CPUQuotaPerSecUSec,CPUUsageNSec,RuntimeMaxUSec)
  unit_result_status=$?
  if (( unit_result_status != 0 )); then
    observation_status=$unit_result_status
    printf 'LoadState=%s\nObservation=unit details failed with status %s\n' \
      "$load_state" "$unit_result_status" > "$evidence/systemd-result.txt"
    systemd_evidence_status=$?
  else
    printf '%s\n' "$unit_result" > "$evidence/systemd-result.txt"
    systemd_evidence_status=$?
  fi
fi
if (( evidence_status == 0 && systemd_evidence_status != 0 )); then
  evidence_status=$systemd_evidence_status
fi
if (( status != 0 )); then
  exit "$status"
fi
if (( post_status != 0 )); then
  exit "$post_status"
fi
if (( evidence_status != 0 )); then
  exit "$evidence_status"
fi
exit "$observation_status"
