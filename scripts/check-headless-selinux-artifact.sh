#!/usr/bin/env bash
set -euo pipefail

[[ "${GITHUB_ACTIONS:-}" == true \
   && "${RUNNER_ENVIRONMENT:-}" == github-hosted \
   && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch \
   && "${GITHUB_REPOSITORY:-}" == ThirdKeyAI/symbi-os ]] || {
  echo 'Headless SELinux artifact production requires the manual hosted workflow.' >&2
  exit 1
}

root=$(/usr/bin/git rev-parse --show-toplevel)
evidence="$root/.cache/headless-selinux-artifact-evidence"
candidates="$root/.cache/headless-selinux-artifact-candidates"
hosted_log="$root/.cache/headless-selinux-artifact-hosted.log"
[[ ! -e "$evidence" && ! -L "$evidence" \
   && ! -e "$candidates" && ! -L "$candidates" \
   && ! -e "$hosted_log" && ! -L "$hosted_log" ]] || {
  echo 'Headless SELinux hosted outputs must start absent.' >&2
  exit 1
}
/usr/bin/mkdir -m 0700 -- "$evidence"

caller_uid=$(/usr/bin/id -u)
caller_gid=$(/usr/bin/id -g)
restore_ownership() {
  local status=$?
  local restore_status=0
  local path
  trap - EXIT
  set +e
  for path in "$evidence" "$candidates" "$hosted_log"; do
    if [[ -e "$path" || -L "$path" ]]; then
      /usr/bin/sudo /usr/bin/chown -R --no-dereference \
        "$caller_uid:$caller_gid" -- "$path" || restore_status=1
    fi
  done
  if (( status == 0 && restore_status != 0 )); then
    status=$restore_status
  fi
  exit "$status"
}
trap restore_ownership EXIT

for tool_path in /usr/bin/git /usr/bin/python3 /usr/bin/sudo \
  /usr/bin/systemd-run /usr/bin/tee /usr/bin/podman /usr/bin/mount \
  /usr/bin/umount /usr/bin/findmnt /usr/sbin/losetup /usr/sbin/mkfs.ext4 \
  /usr/sbin/blkid; do
  [[ -x "$tool_path" ]] || {
    printf 'Required hosted tool is missing: %s\n' "$tool_path" >&2
    exit 1
  }
done

unit="symbi-headless-selinux-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
primary_status=0
primary_log_status=0
post_status=0
post_log_status=0
observation_status=0
evidence_status=0

set +e
/usr/bin/sudo /usr/bin/systemd-run \
  --unit="$unit" --wait --pipe --working-directory="$root" \
  --property=MemoryMax=4G --property=MemorySwapMax=0 \
  --property=CPUQuota=100% --property=TasksMax=256 --property=Nice=10 \
  --property=Delegate=yes --property=DelegateSubgroup=supervisor \
  --property=PrivateMounts=yes --property=UMask=0077 \
  --property=RuntimeMaxSec=45min --property=KillMode=control-group \
  /usr/bin/env -i \
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/root USER=root PYTHONDONTWRITEBYTECODE=1 \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  GITHUB_EVENT_NAME=workflow_dispatch \
  "GITHUB_REPOSITORY=$GITHUB_REPOSITORY" \
  "GITHUB_SHA=$GITHUB_SHA" "GITHUB_RUN_ID=$GITHUB_RUN_ID" \
  "GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT" \
  "RUNNER_OS=${RUNNER_OS:-}" "RUNNER_ARCH=${RUNNER_ARCH:-}" \
  /usr/bin/python3 -m image.headless.selinux_artifact_hosted \
  2>&1 | /usr/bin/tee "$hosted_log"
primary_pipeline=("${PIPESTATUS[@]}")
primary_status=${primary_pipeline[0]}
primary_log_status=${primary_pipeline[1]}

/usr/bin/sudo /usr/bin/systemd-run \
  --unit="${unit}-cleanup" --wait --pipe --working-directory="$root" \
  --property=MemoryMax=256M --property=MemorySwapMax=0 \
  --property=CPUQuota=50% --property=TasksMax=64 \
  --property=Delegate=yes --property=DelegateSubgroup=supervisor \
  --property=RuntimeMaxSec=3min --property=KillMode=control-group \
  /usr/bin/env -i \
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/root USER=root PYTHONDONTWRITEBYTECODE=1 \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  GITHUB_EVENT_NAME=workflow_dispatch \
  "GITHUB_REPOSITORY=$GITHUB_REPOSITORY" \
  "GITHUB_SHA=$GITHUB_SHA" "GITHUB_RUN_ID=$GITHUB_RUN_ID" \
  "GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT" \
  "RUNNER_OS=${RUNNER_OS:-}" "RUNNER_ARCH=${RUNNER_ARCH:-}" \
  /usr/bin/python3 -m image.headless.selinux_artifact_hosted \
  --post-unit-cleanup \
  2>&1 | /usr/bin/tee "$evidence/post-unit-cleanup.log"
post_pipeline=("${PIPESTATUS[@]}")
post_status=${post_pipeline[0]}
post_log_status=${post_pipeline[1]}
set -e

if ! /usr/bin/mv -- "$hosted_log" "$evidence/hosted-controller.log"; then
  evidence_status=1
fi
if ! /usr/bin/printf \
  'PrimaryStatus=%s\nPrimaryLogStatus=%s\nPostUnitStatus=%s\nPostUnitLogStatus=%s\n' \
  "$primary_status" "$primary_log_status" "$post_status" \
  "$post_log_status" > "$evidence/unit-status.txt"; then
  evidence_status=1
fi

set +e
load_state=$(/usr/bin/sudo /usr/bin/systemctl show "$unit" \
  --property=LoadState --value)
show_status=$?
set -e
if (( show_status != 0 )); then
  observation_status=$show_status
  if ! /usr/bin/printf \
    'LoadState=unavailable\nObservation=systemctl show failed with status %s\n' \
    "$show_status" > "$evidence/systemd-result.txt"; then
    evidence_status=1
  fi
elif [[ "$load_state" == not-found ]]; then
  if ! /usr/bin/printf \
    'LoadState=not-found\nObservation=unit collected; use result.json\n' \
    > "$evidence/systemd-result.txt"; then
    evidence_status=1
  fi
else
  set +e
  unit_result=$(/usr/bin/sudo /usr/bin/systemctl show "$unit" \
    --property=LoadState,Result,ExecMainStatus,MemoryPeak,MemoryMax,MemorySwapMax,CPUQuotaPerSecUSec,CPUUsageNSec,RuntimeMaxUSec)
  show_status=$?
  set -e
  if (( show_status != 0 )); then
    observation_status=$show_status
    if ! /usr/bin/printf \
      'LoadState=%s\nObservation=unit details failed with status %s\n' \
      "$load_state" "$show_status" > "$evidence/systemd-result.txt"; then
      evidence_status=1
    fi
  elif ! /usr/bin/printf '%s\n' "$unit_result" \
    > "$evidence/systemd-result.txt"; then
    evidence_status=1
  fi
fi

for status in "$primary_status" "$post_status" "$primary_log_status" \
  "$post_log_status" "$evidence_status" "$observation_status"; do
  if (( status != 0 )); then
    exit "$status"
  fi
done
