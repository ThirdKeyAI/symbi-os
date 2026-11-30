#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Headless base verification requires a GitHub-hosted runner.' >&2
  exit 1
}
root=$(/usr/bin/git rev-parse --show-toplevel)
evidence="$root/.cache/headless-base-evidence"
/usr/bin/rm -rf -- "$evidence"
/usr/bin/mkdir -p "$evidence"
: > "$evidence/preflight.log"
for tool_path in /usr/bin/sudo /usr/bin/systemd-run /usr/bin/python3 /usr/bin/tee; do
  [[ -x "$tool_path" ]] || {
    message="Required hosted headless-base tool is missing: $tool_path"
    printf '%s\n' "$message" >> "$evidence/preflight.log"
    printf '%s\n' "$message" >&2
    exit 1
  }
  printf '%s\n' "$tool_path" >> "$evidence/preflight.log"
done
unit="symbi-headless-base-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
set +e
/usr/bin/sudo /usr/bin/systemd-run --unit="$unit" --wait --pipe --working-directory="$root" \
  --property=MemoryMax=2G --property=MemorySwapMax=0 --property=CPUQuota=100% \
  --property=TasksMax=256 --property=Nice=10 --property=Delegate=yes --property=DelegateSubgroup=supervisor \
  --property=PrivateMounts=yes --property=UMask=0077 \
  --property=RuntimeMaxSec=40min --property=KillMode=control-group \
  /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/root USER=root GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  "RUNNER_IMAGE_OS=${ImageOS:-unknown}" "RUNNER_IMAGE_VERSION=${ImageVersion:-unknown}" \
  "GITHUB_SHA=$GITHUB_SHA" "GITHUB_RUN_ID=$GITHUB_RUN_ID" \
  "GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT" /usr/bin/python3 image/headless/verify_base.py \
  2>&1 | /usr/bin/tee "$evidence/hosted-verification.log"
status=${PIPESTATUS[0]}
/usr/bin/sudo /usr/bin/systemd-run --unit="${unit}-cleanup" --wait --pipe --working-directory="$root" \
  --property=MemoryMax=256M --property=MemorySwapMax=0 --property=CPUQuota=50% \
  --property=TasksMax=64 --property=RuntimeMaxSec=3min --property=KillMode=control-group \
  /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/root USER=root GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  "GITHUB_SHA=$GITHUB_SHA" "GITHUB_RUN_ID=$GITHUB_RUN_ID" \
  "GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT" \
  /usr/bin/python3 image/headless/verify_base.py --post-unit-cleanup \
  2>&1 | /usr/bin/tee "$evidence/post-unit-cleanup.log"
post_status=${PIPESTATUS[0]}
set -e
/usr/bin/sudo /usr/bin/chown -R "$(/usr/bin/id -u):$(/usr/bin/id -g)" "$evidence"
if (( status != 0 || post_status != 0 )); then
  exit 1
fi
