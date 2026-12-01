#!/usr/bin/env bash
set -euo pipefail
umask 077

[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted \
  && "${GITHUB_REPOSITORY:-}" == ThirdKeyAI/symbi-os \
  && "${SYMBI_REQUESTED_QUALIFICATION:-}" == containers ]] || {
  echo 'Derived container image transfer requires the disposable hosted container gate.' >&2
  exit 1
}
[[ "${GITHUB_SHA:-}" =~ ^[a-f0-9]{40}$ \
  && "${GITHUB_RUN_ID:-}" =~ ^[1-9][0-9]*$ \
  && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[1-9][0-9]*$ ]] || {
  echo 'Derived container image transfer requires exact hosted run identity.' >&2
  exit 1
}
case "${SYMBI_IMAGE_VARIANT:-}" in
  generic|nvidia) ;;
  *) echo 'Derived container image transfer requires an exact image variant.' >&2; exit 1 ;;
esac
github_token=${SYMBI_GITHUB_TOKEN:?Derived container image transfer requires the Actions token.}
unset SYMBI_GITHUB_TOKEN GH_TOKEN GITHUB_TOKEN

root=$(git rev-parse --show-toplevel)
cache="$root/.cache"
[[ -d "$cache" && ! -L "$cache" ]] || {
  echo 'Derived container image transfer requires a direct cache directory.' >&2
  exit 1
}

set +e
values_output=$(PYTHONDONTWRITEBYTECODE=1 python3 -m image.container.native_image_inputs \
  --root "$root" --variant "$SYMBI_IMAGE_VARIANT" pre-transfer)
status=$?
set -e
(( status == 0 )) || exit "$status"
readarray -t values <<< "$values_output"
unset values_output
if (( ${#values[@]} != 5 )); then
  PYTHONDONTWRITEBYTECODE=1 python3 -m image.container.native_image_inputs \
    --root "$root" --variant "$SYMBI_IMAGE_VARIANT" \
    record-transfer-failure --stage selection-output --exit-code 1 || true
  exit 1
fi

record_failure() {
  local stage=$1
  local code=$2
  PYTHONDONTWRITEBYTECODE=1 python3 -m image.container.native_image_inputs \
    --root "$root" --variant "$SYMBI_IMAGE_VARIANT" \
    record-transfer-failure --stage "$stage" --exit-code "$code" || true
  exit "$code"
}

download() {
  local stage=$1
  local seconds=$2
  local endpoint=$3
  local target=$4
  local maximum=$5
  local expected_bytes=${6:-}
  local expected_sha256=${7:-}
  local identity=()
  if [[ -n "$expected_bytes" && -n "$expected_sha256" ]]; then
    identity=(--expected-bytes "$expected_bytes" \
      --expected-sha256 "$expected_sha256")
  fi
  [[ ! -e "$target" && ! -L "$target" ]] || record_failure "$stage" 1
  set +e
  GH_TOKEN="$github_token" timeout --signal=TERM --kill-after=5s "$seconds" \
    gh api "$endpoint" | \
    PYTHONDONTWRITEBYTECODE=1 python3 -m image.container.transfer \
      --root "$root" --output "$target" --maximum "$maximum" "${identity[@]}"
  local codes=("${PIPESTATUS[@]}")
  set -e
  local code=0 observed
  for observed in "${codes[@]}"; do
    if (( observed != 0 )); then
      code=$observed
      break
    fi
  done
  if (( code != 0 )); then
    [[ ! -e "$target" || ( -f "$target" && ! -L "$target" ) ]] && rm -f -- "$target"
  fi
  (( code == 0 )) || record_failure "$stage" "$code"
}

download run-metadata 30 \
  "repos/ThirdKeyAI/symbi-os/actions/runs/${values[0]}/attempts/${values[1]}" \
  "$cache/container-runtime-image-run.json" 4194304
download artifact-metadata 30 \
  "repos/ThirdKeyAI/symbi-os/actions/artifacts/${values[2]}" \
  "$cache/container-runtime-image-artifact.json" 4194304

set +e
PYTHONDONTWRITEBYTECODE=1 python3 -m image.container.native_image_inputs \
  --root "$root" --variant "$SYMBI_IMAGE_VARIANT" record-transfer-metadata
status=$?
set -e
(( status == 0 )) || exit "$status"

download artifact-download 1200 \
  "repos/ThirdKeyAI/symbi-os/actions/artifacts/${values[2]}/zip" \
  "$cache/container-runtime-development-image.zip" "${values[3]}" \
  "${values[3]}" "${values[4]}"

set +e
PYTHONDONTWRITEBYTECODE=1 python3 -m image.container.native_image_inputs \
  --root "$root" --variant "$SYMBI_IMAGE_VARIANT" record-transfer-complete
status=$?
set -e
(( status == 0 )) || exit "$status"
