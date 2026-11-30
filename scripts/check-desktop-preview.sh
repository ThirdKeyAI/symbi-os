#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Desktop preview requires a disposable hosted runner.' >&2
  exit 1
}
[[ "${SYMBI_IMAGE_VARIANT:-}" == generic && "${SYMBI_QUALIFICATION:-}" == preview ]] || exit 2
[[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]] || exit 2
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || exit 2
root=$(git rev-parse --show-toplevel)
source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
[[ $source_commit == "$GITHUB_SHA" && $source_tree =~ ^[0-9a-f]{40}$ ]] || exit 2
for tool in /usr/bin/Xvfb /usr/bin/xvfb-run /usr/bin/xauth; do
  [[ -x $tool ]] || {
    echo 'Desktop-preview hosted display tool is unavailable.' >&2
    exit 2
  }
done
for path in \
  "$root/.cache/atomic-disk-evidence" \
  "$root/.cache/atomic-disk-storage" \
  "$root/.cache/desktop-preview-artifact" \
  "$root/.cache/desktop-preview-evidence" \
  "$root/.cache/desktop-preview-safe-failure.json"; do
  [[ ! -e $path && ! -L $path ]] || {
    echo 'Desktop-preview output path must be new.' >&2
    exit 3
  }
done
unit="symbi-preview-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
display_runtime="${unit}-display"
display_directory="/run/${display_runtime}"
display_error="${display_directory}/xvfb.log"
[[ ! -e $display_directory && ! -L $display_directory ]] || {
  echo 'Desktop-preview display runtime path must be new.' >&2
  exit 3
}
set +e
sudo systemd-run --unit="$unit" --wait --quiet --collect --working-directory="$root" \
  --property=Type=oneshot --property=OOMPolicy=stop \
  --property=UMask=0077 \
  --property="RuntimeDirectory=$display_runtime" --property=RuntimeDirectoryMode=0700 \
  --property=MemoryMax=5G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=TasksMax=256 --property=RuntimeMaxSec=85min \
  --property=TimeoutStartSec=85min --property=TimeoutStopSec=30s \
  --property=Nice=10 --property=Delegate=yes --property=DelegateSubgroup=supervisor \
  --property=KillMode=control-group \
  /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted "GITHUB_SHA=$source_commit" \
  GITHUB_RUN_ID="$GITHUB_RUN_ID" GITHUB_RUN_ATTEMPT="$GITHUB_RUN_ATTEMPT" \
  SYMBI_IMAGE_VARIANT=generic SYMBI_QUALIFICATION=preview PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/xvfb-run --auto-servernum --error-file="$display_error" \
  --server-args='-screen 0 640x480x24 -nolisten tcp' \
  python3 -m image.atomic.hosted
unit_status=$?
set -e
if [[ -e $display_directory || -L $display_directory ]]; then
  echo 'Desktop-preview display runtime was not removed.' >&2
  unit_status=1
fi
sudo /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  PYTHONPATH="$root" PYTHONDONTWRITEBYTECODE=1 "GITHUB_SHA=$source_commit" \
  "GITHUB_RUN_ID=$GITHUB_RUN_ID" "GITHUB_RUN_ATTEMPT=$GITHUB_RUN_ATTEMPT" \
  "SYMBI_PREVIEW_SOURCE_TREE=$source_tree" \
  /usr/bin/python3 -m image.preview.hosted --finalize
PYTHONDONTWRITEBYTECODE=1 python3 -m image.preview.hosted --validate
exit "$unit_status"
