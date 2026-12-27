#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(git rev-parse --show-toplevel)
cache="$root/.cache"
evidence_ready="$cache/interactive-appliance-evidence.ready"
paths=(
  "$cache/atomic-disk-evidence"
  "$cache/interactive-appliance-evidence"
  "$cache/interactive-appliance-stage"
  "$cache/interactive-appliance-artifact"
)
if [[ -L $cache || ( -e $cache && ! -d $cache ) ]]; then
  echo 'Appliance cache root is not a direct directory.' >&2
  exit 3
fi
mkdir -p "$cache"
if [[ -e $evidence_ready || -L $evidence_ready ]]; then
  rm -f -- "$evidence_ready"
fi
[[ ! -e $evidence_ready && ! -L $evidence_ready ]] || exit 3
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Interactive appliance production requires a disposable GitHub-hosted runner.' >&2
  exit 1
}
[[ "${SYMBI_IMAGE_VARIANT:-}" == generic && "${SYMBI_QUALIFICATION:-}" == appliance ]] || exit 2
[[ "${SYMBI_APPLIANCE_EXPECTED_EXPIRY:-}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || exit 2
[[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]] || exit 2
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || exit 2
source_commit=$(git rev-parse HEAD)
source_tree=$(git rev-parse 'HEAD^{tree}')
[[ $source_commit == "$GITHUB_SHA" && $source_tree =~ ^[0-9a-f]{40}$ ]] || exit 2

consume_cleanup_receipt() {
  sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONPATH="$root" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
    "GITHUB_SHA=$source_commit" "SYMBI_APPLIANCE_SOURCE_TREE=$source_tree" \
    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m image.appliance.hosted \
    --consume-cleanup-receipt
}
for path in "${paths[@]}"; do
  if [[ -e $path || -L $path ]]; then
    echo "Appliance output path must be new: $path" >&2
    exit 3
  fi
done
unit="symbi-appliance-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
unit_started=0
unit_terminal=0
unit_outcome=
unit_control_group=
expected_control_group="/system.slice/${unit}.service"
control_group_probe=unavailable
control_group_mismatch_seen=0

capture_control_group() {
  local control='' control_seen=0 key load='' load_seen=0 parsed=1 show_status=0 \
    snapshot value
  control_group_probe=unavailable
  if snapshot=$(sudo systemctl show "$unit" --property=LoadState \
      --property=ControlGroup 2>/dev/null); then
    show_status=0
  else
    show_status=$?
  fi
  while IFS='=' read -r key value; do
    case "$key" in
      LoadState)
        if (( load_seen == 1 )); then parsed=0; fi
        load=$value
        load_seen=1
        ;;
      ControlGroup)
        if (( control_seen == 1 )); then parsed=0; fi
        control=$value
        control_seen=1
        if [[ -n $control && $control != "$expected_control_group" ]]; then
          control_group_probe=mismatched
          control_group_mismatch_seen=1
        fi
        ;;
      *) parsed=0 ;;
    esac
  done <<< "$snapshot"
  if (( control_group_mismatch_seen == 1 )); then
    control_group_probe=mismatched
    return 1
  fi
  (( show_status == 0 )) || return 1
  (( parsed == 1 && load_seen == 1 && control_seen == 1 )) || return 1
  if [[ -z $control ]]; then
    control_group_probe=empty
    return 1
  fi
  unit_control_group=$control
  control_group_probe=matched
  [[ $load == loaded ]] || return 1
}

stop_and_reset_unit() {
  local cgroup_path cleanup_unprovable=0 control control_seen deadline key load \
    load_seen parsed show_status snapshot value
  (( unit_started == 1 )) || return 0
  if (( control_group_mismatch_seen == 1 )); then
    cleanup_unprovable=1
    capture_failure=control-group-mismatch
  fi
  if [[ -z $unit_control_group ]]; then
    if ! capture_control_group; then
      if [[ $control_group_probe == mismatched ]]; then
        cleanup_unprovable=1
        capture_failure=control-group-mismatch
      elif (( unit_terminal == 0 )); then
        cleanup_unprovable=1
      fi
    fi
  fi
  timeout 30 sudo systemctl stop "$unit" >/dev/null 2>&1 || true
  timeout 30 sudo systemctl reset-failed "$unit" >/dev/null 2>&1 || true
  (( cleanup_unprovable == 0 )) || return 1
  deadline=$((SECONDS + 30))
  while (( SECONDS < deadline )); do
    load=
    control=
    load_seen=0
    control_seen=0
    parsed=1
    if snapshot=$(sudo systemctl show "$unit" --property=LoadState \
        --property=ControlGroup 2>/dev/null); then
      show_status=0
    else
      show_status=$?
    fi
    while IFS='=' read -r key value; do
      case "$key" in
        LoadState)
          if (( load_seen == 1 )); then parsed=0; fi
          load=$value
          load_seen=1
          ;;
        ControlGroup)
          if (( control_seen == 1 )); then parsed=0; fi
          control=$value
          control_seen=1
          if [[ -n $control && $control != "$expected_control_group" ]]; then
            control_group_probe=mismatched
            control_group_mismatch_seen=1
          fi
          ;;
        *) parsed=0 ;;
      esac
    done <<< "$snapshot"
    if (( control_group_mismatch_seen == 1 )); then
      control_group_probe=mismatched
      capture_failure=control-group-mismatch
      return 1
    fi
    if (( show_status == 0 && parsed == 1 && load_seen == 1 \
        && control_seen == 1 )) && [[ $load == not-found && -z $control ]]; then
      cgroup_path="/sys/fs/cgroup${expected_control_group}"
      if [[ ! -e $cgroup_path && ! -L $cgroup_path ]]; then
        unit_started=0
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}

# shellcheck disable=SC2329  # Invoked indirectly by the EXIT trap.
cleanup_on_exit() {
  stop_and_reset_unit || true
}
trap cleanup_on_exit EXIT

wait_for_terminal_unit() {
  local active deadline grace key load observed snapshot sub value
  deadline=$((SECONDS + 12120))
  grace=$((SECONDS + 10))
  observed=0
  while (( SECONDS < deadline )); do
    load=
    active=
    sub=
    if snapshot=$(sudo systemctl show "$unit" --property=LoadState \
        --property=ActiveState --property=SubState 2>/dev/null); then
      while IFS='=' read -r key value; do
        case "$key" in
          LoadState) load=$value ;;
          ActiveState) active=$value ;;
          SubState) sub=$value ;;
        esac
      done <<< "$snapshot"
      if [[ $load == loaded ]]; then
        observed=1
      elif (( observed == 1 || SECONDS >= grace )); then
        return 125
      fi
      if [[ $load == loaded && $active == active && $sub == exited ]]; then
        unit_outcome=success
        return 0
      fi
      if [[ $load == loaded && $active == failed && $sub == failed ]]; then
        unit_outcome=failure
        return 0
      fi
    elif (( observed == 1 || SECONDS >= grace )); then
      return 126
    fi
    sleep 2
  done
  return 124
}

set +e
sudo systemd-run --unit="$unit" --no-block --working-directory="$root" \
  --property=Type=oneshot --property=RemainAfterExit=yes \
  --property=OOMPolicy=stop \
  --property=MemoryMax=5G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=TasksMax=256 --property=TimeoutStartSec=200min \
  --property=TimeoutStopSec=30s --property=RuntimeMaxSec=200min --property=Nice=10 \
  --property=Delegate=yes --property=DelegateSubgroup=supervisor --property=KillMode=control-group \
  /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted "GITHUB_SHA=$GITHUB_SHA" \
  SYMBI_IMAGE_VARIANT=generic SYMBI_QUALIFICATION=appliance PYTHONDONTWRITEBYTECODE=1 \
  "SYMBI_APPLIANCE_EXPECTED_EXPIRY=$SYMBI_APPLIANCE_EXPECTED_EXPIRY" \
  python3 -m image.atomic.hosted
launch_status=$?
status=$launch_status
if (( launch_status == 0 )); then
  unit_started=1
  wait_for_terminal_unit
  wait_status=$?
  if (( wait_status == 0 )); then
    unit_terminal=1
    if [[ $unit_outcome == success ]]; then
      status=0
    else
      status=1
    fi
  else
    status=$wait_status
  fi
fi
set -e
if (( unit_started == 1 && unit_terminal == 0 )); then
  stop_and_reset_unit || true
fi
ownership_status=0
inner_evidence_absent=0
inner_cleanup_receipt=0
sanitize_evidence() {
  sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONPATH="$root" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
    "GITHUB_SHA=$source_commit" "SYMBI_APPLIANCE_SOURCE_TREE=$source_tree" \
    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m image.appliance.hosted --sanitize-failure
}

sanitize_uncaptured_evidence() {
  local reason=$1
  sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONPATH="$root" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
    "GITHUB_SHA=$source_commit" "SYMBI_APPLIANCE_SOURCE_TREE=$source_tree" \
    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m image.appliance.hosted \
    --sanitize-uncaptured-failure "$reason"
}

create_outer_evidence() {
  sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONPATH="$root" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
    "GITHUB_SHA=$source_commit" "SYMBI_APPLIANCE_SOURCE_TREE=$source_tree" \
    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m image.appliance.hosted \
    --create-outer-failure
}

create_uncaptured_outer_evidence() {
  local reason=$1
  sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONPATH="$root" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
    "GITHUB_SHA=$source_commit" "SYMBI_APPLIANCE_SOURCE_TREE=$source_tree" \
    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m image.appliance.hosted \
    --create-outer-capture-failure "$reason"
}

adopt_evidence() {
  local directory="$cache/interactive-appliance-evidence"
  if (( inner_evidence_absent == 0 && inner_cleanup_receipt != 1 )); then
    return 1
  fi
  [[ -d $directory && ! -L $directory ]] || return 1
  [[ -z "$(sudo find -P "$directory" -xdev ! -type d ! \( -type f -links 1 \) -print -quit)" ]] || return 1
  sudo find -P "$directory" -xdev \( -type d -o \( -type f -links 1 \) \) \
    -exec chown --no-dereference "$(id -u):$(id -g)" -- {} +
}

systemd_result=
systemd_captured=0
capture_failure=none
outer_cgroup_events_before_base64=
outer_cgroup_events_after_base64=
outer_memory_events_base64=
outer_memory_events_local_base64=

capture_outer_memory_events() {
  local cgroup_after cgroup_before cgroup_path events events_local resource
  if [[ $unit_control_group != "$expected_control_group" ]]; then
    control_group_mismatch_seen=1
    capture_failure=control-group-mismatch
    return 1
  fi
  cgroup_path="/sys/fs/cgroup${expected_control_group}"
  if ! timeout 5 sudo /usr/bin/test -d "$cgroup_path" \
      || ! timeout 5 sudo /usr/bin/test ! -L "$cgroup_path"; then
    capture_failure=cgroup-path
    return 1
  fi
  for resource in cgroup.events memory.events memory.events.local; do
    if ! timeout 5 sudo /usr/bin/test -f "$cgroup_path/$resource" \
        || ! timeout 5 sudo /usr/bin/test ! -L "$cgroup_path/$resource"; then
      capture_failure=cgroup-resource
      return 1
    fi
  done
  if ! cgroup_before=$(timeout 5 sudo /usr/bin/base64 --wrap=0 -- \
      "$cgroup_path/cgroup.events") \
      || ! events=$(timeout 5 sudo /usr/bin/base64 --wrap=0 -- \
      "$cgroup_path/memory.events") \
      || ! events_local=$(timeout 5 sudo /usr/bin/base64 --wrap=0 -- \
      "$cgroup_path/memory.events.local") \
      || ! cgroup_after=$(timeout 5 sudo /usr/bin/base64 --wrap=0 -- \
      "$cgroup_path/cgroup.events"); then
    capture_failure=cgroup-read
    return 1
  fi
  if [[ -z $cgroup_before || ${#cgroup_before} -gt 2048 \
      || -z $cgroup_after || ${#cgroup_after} -gt 2048 \
      || -z $events || ${#events} -gt 2048 \
      || -z $events_local || ${#events_local} -gt 2048 ]]; then
    capture_failure=evidence-bounds
    return 1
  fi
  outer_cgroup_events_before_base64=$cgroup_before
  outer_cgroup_events_after_base64=$cgroup_after
  outer_memory_events_base64=$events
  outer_memory_events_local_base64=$events_local
}

validate_uncaptured_systemd_failure() {
  local canonical=$1 code key status value
  local -A fields=()
  while IFS='=' read -r key value; do
    case "$key" in
      LoadState|Type|RemainAfterExit|ActiveState|SubState|Result|OOMPolicy|\
        MemoryPeak|MemoryMax|MemorySwapMax|MemorySwapPeak|CPUUsageNSec|\
        ExecMainCode|ExecMainStatus) ;;
      *) return 1 ;;
    esac
    [[ -z ${fields[$key]+present} ]] || return 1
    fields[$key]=$value
  done <<< "${canonical%$'\n'}"
  (( ${#fields[@]} == 14 )) || return 1
  [[ ${fields[LoadState]} == loaded \
      && ${fields[Type]} == oneshot \
      && ${fields[RemainAfterExit]} == yes \
      && ${fields[ActiveState]} == failed \
      && ${fields[SubState]} == failed \
      && ${fields[OOMPolicy]} == stop \
      && ${fields[MemoryMax]} == 5368709120 \
      && ${fields[MemorySwapMax]} == 0 \
      && ${fields[MemorySwapPeak]} == 0 \
      && ${fields[MemoryPeak]} =~ ^(0|[1-9][0-9]{0,19})$ \
      && ${fields[CPUUsageNSec]} =~ ^(0|[1-9][0-9]{0,19})$ \
      && ${fields[ExecMainCode]} =~ ^(0|[1-9][0-9]{0,1})$ \
      && ${fields[ExecMainStatus]} =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
  code=${fields[ExecMainCode]}
  status=${fields[ExecMainStatus]}
  case "${fields[Result]}" in
    exit-code) (( code == 1 && status >= 1 && status <= 255 )) ;;
    signal|timeout) (( code == 2 && status >= 1 && status <= 64 )) ;;
    core-dump) (( code == 3 && status >= 1 && status <= 64 )) ;;
    *) return 1 ;;
  esac
}

capture_systemd_result() {
  local bounds=0 canonical='' control_bound=0 control_seen=0 key snapshot \
    show_status=0 valid=1 value
  if (( unit_started != 1 || unit_terminal != 1 )); then
    capture_failure=unit-state
    return 1
  fi
  if snapshot=$(sudo systemctl show "$unit" --property=LoadState --property=Type \
      --property=RemainAfterExit --property=ActiveState --property=SubState \
      --property=Result --property=OOMPolicy --property=MemoryPeak \
      --property=MemoryMax --property=MemorySwapMax --property=MemorySwapPeak \
      --property=CPUUsageNSec --property=ExecMainCode \
      --property=ExecMainStatus --property=ControlGroup); then
    show_status=0
  else
    show_status=$?
  fi
  if (( ${#snapshot} > 8192 )); then bounds=1; fi
  while IFS='=' read -r key value; do
    if [[ $key == ControlGroup ]]; then
      (( control_seen += 1 ))
      if (( control_seen > 1 )); then valid=0; fi
      if [[ -n $value && $value != "$expected_control_group" ]]; then
        control_group_mismatch_seen=1
        control_group_probe=mismatched
      fi
      if [[ $value == "$expected_control_group" ]]; then
        (( control_bound += 1 ))
      fi
    elif [[ ! $key =~ ^[A-Za-z][A-Za-z0-9]*$ || -z $value ]] || \
         (( ${#value} > 256 )); then
      valid=0
    elif ! printf -v canonical '%s%s=%s\n' "$canonical" "$key" "$value"; then
      valid=0
    fi
    if (( ${#canonical} > 4096 )); then
      bounds=1
    fi
  done <<< "$snapshot"
  if (( control_group_mismatch_seen == 1 )); then
    capture_failure=control-group-mismatch
    return 1
  fi
  if (( show_status != 0 )); then
    capture_failure=systemd-show
    return 1
  fi
  if (( bounds == 1 )); then
    capture_failure=evidence-bounds
    return 1
  fi
  if (( valid == 0 )); then
    capture_failure=systemd-record
    return 1
  fi
  if (( control_seen != 1 )); then
    capture_failure=systemd-record
    return 1
  fi
  if (( control_bound != 1 )); then
    if validate_uncaptured_systemd_failure "$canonical"; then
      capture_failure=control-group-empty
    else
      capture_failure=systemd-unsafe
    fi
    return 1
  fi
  if [[ -z $canonical ]]; then
    capture_failure=systemd-record
    return 1
  fi
  unit_control_group=$expected_control_group
  control_group_probe=matched
  capture_outer_memory_events || return 1
  if ! printf -v canonical \
      '%sCgroupEventsBeforeBase64=%s\nCgroupMemoryEventsBase64=%s\nCgroupMemoryEventsLocalBase64=%s\nCgroupEventsAfterBase64=%s\n' \
      "$canonical" "$outer_cgroup_events_before_base64" \
      "$outer_memory_events_base64" "$outer_memory_events_local_base64" \
      "$outer_cgroup_events_after_base64"; then
    capture_failure=systemd-record
    return 1
  fi
  if (( ${#canonical} > 4096 )); then
    capture_failure=evidence-bounds
    return 1
  fi
  systemd_result=$canonical
  systemd_captured=1
  capture_failure=none
}

write_systemd_result() {
  local resource temporary
  (( systemd_captured == 1 )) || return 1
  resource="$cache/interactive-appliance-evidence/systemd-result.txt"
  [[ ! -e $resource && ! -L $resource ]] || return 1
  temporary=$(mktemp --tmpdir="$(dirname "$resource")" .systemd-result.XXXXXX) || return 1
  if ! printf '%s' "$systemd_result" > "$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  if [[ -L $temporary || ! -f $temporary ]] || \
     (( $(stat --format=%h "$temporary") != 1 || $(stat --format=%s "$temporary") > 4096 )); then
    rm -f -- "$temporary"
    return 1
  fi
  mv -- "$temporary" "$resource"
  /usr/bin/sync -f "$resource"
}

validate_evidence() {
  /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONPATH="$root" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted PYTHONDONTWRITEBYTECODE=1 \
    "GITHUB_SHA=$source_commit" "SYMBI_APPLIANCE_SOURCE_TREE=$source_tree" \
    "SYMBI_APPLIANCE_EXPECTED_EXPIRY=$SYMBI_APPLIANCE_EXPECTED_EXPIRY" \
    /usr/bin/python3 -m image.appliance.hosted --validate-evidence
}

discard_appliance_output() {
  local failed=0 path
  for path in "$cache/interactive-appliance-evidence" \
              "$cache/interactive-appliance-stage" \
              "$cache/interactive-appliance-artifact"; do
    if [[ -e $path || -L $path ]]; then
      sudo rm -rf --one-file-system -- "$path" || failed=1
    fi
    [[ ! -e $path && ! -L $path ]] || failed=1
  done
  if [[ -e $evidence_ready || -L $evidence_ready ]]; then
    rm -f -- "$evidence_ready" || failed=1
  fi
  [[ ! -e $evidence_ready && ! -L $evidence_ready ]] || failed=1
  return "$failed"
}

evidence_prepared=0
evidence_status=0
evidence_valid=0
fallback_requested=0
uncaptured_fallback_requested=0
uncaptured_inner_requested=0
capture_failure_retainable=0
uncaptured_inner_eligible=0
capture_systemd_result || true
if (( systemd_captured == 0 )); then
  printf 'Appliance systemd evidence unavailable: capture_failure=%s\n' \
    "$capture_failure" >&2
fi
if (( systemd_captured == 0 && control_group_mismatch_seen == 0 \
      && status != 0 && unit_started == 1 \
      && unit_terminal == 1 )) && [[ $unit_outcome == failure ]]; then
  case "$capture_failure" in
    systemd-show|systemd-record|control-group-empty|cgroup-path|\
      cgroup-resource|cgroup-read|evidence-bounds)
      capture_failure_retainable=1
      ;;
  esac
fi
if (( capture_failure_retainable == 1 )) \
    && [[ $capture_failure == control-group-empty ]]; then
  uncaptured_inner_eligible=1
fi
if (( systemd_captured == 1 || uncaptured_inner_eligible == 1 )); then
  if [[ ! -e $cache/interactive-appliance-evidence && \
        ! -L $cache/interactive-appliance-evidence ]]; then
    inner_evidence_absent=1
  fi
  if (( inner_evidence_absent == 0 )) && consume_cleanup_receipt; then
    inner_cleanup_receipt=1
  elif (( inner_evidence_absent == 1 )) \
      && [[ -e $evidence_ready || -L $evidence_ready ]]; then
    rm -f -- "$evidence_ready" || ownership_status=5
    [[ ! -e $evidence_ready && ! -L $evidence_ready ]] || ownership_status=5
  fi
fi
if (( (systemd_captured == 1 \
        && (inner_evidence_absent == 1 || inner_cleanup_receipt == 1)) \
      || (uncaptured_inner_eligible == 1 && inner_cleanup_receipt == 1) )); then
  for path in "$cache/atomic-disk-evidence" "$cache/interactive-appliance-evidence" \
              "$cache/interactive-appliance-artifact"; do
    if [[ -e $path || -L $path ]]; then
      if [[ -L $path || ! -d $path ]] || \
         [[ -n "$(sudo find -P "$path" -xdev ! -type d ! \( -type f -links 1 \) -print -quit)" ]]; then
        echo "Refusing unsafe appliance output: $path" >&2
        ownership_status=3
      elif ! sudo find -P "$path" -xdev \( -type d -o \( -type f -links 1 \) \) \
        -exec chown --no-dereference "$(id -u):$(id -g)" -- {} +; then
        ownership_status=4
      fi
    fi
  done
fi
if (( status != 0 && ownership_status == 0 && inner_evidence_absent == 1 \
      && unit_started == 1 && unit_terminal == 1 && systemd_captured == 1 )) \
      && [[ $unit_outcome == failure ]]; then
  fallback_requested=1
fi
if (( capture_failure_retainable == 1 )); then
  if (( uncaptured_inner_eligible == 1 && inner_cleanup_receipt == 1 \
        && ownership_status == 0 )); then
    uncaptured_inner_requested=1
  elif (( uncaptured_inner_eligible == 0 || inner_cleanup_receipt == 0 )); then
    uncaptured_fallback_requested=1
  fi
fi
if (( fallback_requested == 0 && uncaptured_fallback_requested == 0 \
      && uncaptured_inner_requested == 0 )); then
  if (( status != 0 || ownership_status != 0 )) && ! sanitize_evidence; then
    evidence_status=4
  elif ! adopt_evidence; then
    evidence_status=4
  else
    evidence_prepared=1
  fi
fi
if (( uncaptured_inner_requested == 1 )); then
  if ! sanitize_uncaptured_evidence "$capture_failure"; then
    evidence_status=0
    uncaptured_inner_requested=0
    uncaptured_fallback_requested=1
  elif ! adopt_evidence; then
    evidence_status=0
    uncaptured_inner_requested=0
    uncaptured_fallback_requested=1
  else
    evidence_prepared=1
  fi
fi
cleanup_status=0
if ! stop_and_reset_unit; then
  cleanup_status=9
fi
if (( fallback_requested == 1 && cleanup_status == 0 )); then
  if ! create_outer_evidence; then
    evidence_status=4
  elif ! adopt_evidence; then
    evidence_status=4
  else
    evidence_prepared=1
  fi
fi
if (( uncaptured_fallback_requested == 1 && cleanup_status == 0 )); then
  if ! create_uncaptured_outer_evidence "$capture_failure"; then
    evidence_status=4
  else
    inner_evidence_absent=1
    if ! adopt_evidence; then
      evidence_status=4
    else
      evidence_prepared=1
    fi
  fi
fi
if (( evidence_prepared == 1 && cleanup_status == 0 )); then
  if (( systemd_captured == 1 )) && ! write_systemd_result; then
    evidence_status=5
  elif (( systemd_captured == 0 && uncaptured_fallback_requested == 0 \
          && uncaptured_inner_requested == 0 )); then
    evidence_status=5
  fi
  if (( evidence_status == 0 )); then
    if ! adopt_evidence; then
      evidence_status=6
    elif ! validate_evidence; then
      evidence_status=7
    elif (( status != 0 || ownership_status != 0 )) && \
        [[ -e $cache/interactive-appliance-artifact || \
           -L $cache/interactive-appliance-artifact ]]; then
      evidence_status=7
    else
      evidence_valid=1
    fi
  fi
fi
if (( evidence_valid == 1 )); then
  if [[ -n "${GITHUB_OUTPUT:-}" && -f "$GITHUB_OUTPUT" && ! -L "$GITHUB_OUTPUT" ]] \
      && printf 'evidence_ready=true\n' >> "$GITHUB_OUTPUT"; then
    :
  else
    evidence_valid=0
    evidence_status=8
  fi
fi
if (( evidence_valid == 0 )); then
  printf 'Appliance evidence unavailable: status=%d ownership=%d terminal=%d outcome=%s captured=%d capture_failure=%s prepared=%d cleanup=%d evidence_status=%d\n' \
    "$status" "$ownership_status" "$unit_terminal" "${unit_outcome:-unknown}" \
    "$systemd_captured" "$capture_failure" "$evidence_prepared" \
    "$cleanup_status" "$evidence_status" >&2
  if ! discard_appliance_output && (( evidence_status == 0 )); then
    evidence_status=10
  fi
fi
(( status == 0 )) || exit "$status"
(( ownership_status == 0 )) || exit "$ownership_status"
(( cleanup_status == 0 )) || exit "$cleanup_status"
exit "$evidence_status"
