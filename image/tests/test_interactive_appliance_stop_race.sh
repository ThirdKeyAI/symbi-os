#!/usr/bin/env bash
set -euo pipefail

repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
temporary=$(mktemp -d)
fixture="$temporary/repository"
commands="$temporary/commands"
writer_pid=

cleanup() {
  if [[ -f $temporary/writer.pid ]]; then
    writer_pid=$(<"$temporary/writer.pid")
    kill "$writer_pid" 2>/dev/null || true
  fi
  rm -rf -- "$temporary"
}
trap cleanup EXIT

mkdir -p "$fixture/image/appliance" "$commands"
printf '' > "$temporary/github-output"
printf '' > "$fixture/image/__init__.py"
printf '' > "$fixture/image/appliance/__init__.py"

cat > "$fixture/image/appliance/hosted.py" <<'PY'
from pathlib import Path
import base64
import os
import shutil
import stat
import sys

root = Path.cwd()
evidence = root / ".cache/interactive-appliance-evidence"
if sys.argv[1:] == ["--consume-cleanup-receipt"]:
    receipt = root / ".cache/interactive-appliance-evidence.ready"
    expected = (
        f"source_commit={os.environ['GITHUB_SHA']}\n"
        f"source_tree={os.environ['SYMBI_APPLIANCE_SOURCE_TREE']}\n"
        "outer_cleanup_complete=true\n"
    ).encode()
    info = receipt.lstat()
    if (receipt.is_symlink() or not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
            or info.st_nlink != 1 or receipt.read_bytes() != expected):
        raise SystemExit(1)
    receipt.unlink()
    raise SystemExit(0)
if (len(sys.argv) == 3
        and sys.argv[1] == "--sanitize-uncaptured-failure"):
    capture_failure = sys.argv[2]
    if capture_failure != "control-group-empty":
        raise SystemExit(2)
    if (evidence / "force-sanitizer-failure").exists():
        raise SystemExit(1)
    for path in (
            root / ".cache/interactive-appliance-stage",
            root / ".cache/interactive-appliance-artifact"):
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)
    for path in tuple(evidence.iterdir()):
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)
    (evidence / "result.json").write_bytes(
        b'{"passed":false,"inner_diagnostic":"bounded",'
        b'"systemd_evidence_available":false,'
        b'"capture_failure":"control-group-empty","oom_status":"unknown"}\n')
    raise SystemExit(0)
if sys.argv[1:] == ["--sanitize-failure"]:
    raise SystemExit(0)
if sys.argv[1:] == ["--create-outer-failure"]:
    evidence.mkdir(parents=True)
    (evidence / "result.json").write_bytes(b'{"passed":false}\n')
    raise SystemExit(0)
if len(sys.argv) == 3 and sys.argv[1] == "--create-outer-capture-failure":
    capture_failure = sys.argv[2]
    if capture_failure not in {
            "systemd-show", "systemd-record", "control-group-empty", "cgroup-path",
            "cgroup-resource", "cgroup-read", "evidence-bounds"}:
        raise SystemExit(2)
    for path in (
            root / ".cache/interactive-appliance-evidence",
            root / ".cache/interactive-appliance-stage",
            root / ".cache/interactive-appliance-artifact"):
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)
    ready = root / ".cache/interactive-appliance-evidence.ready"
    if ready.exists() or ready.is_symlink():
        ready.unlink()
    evidence.mkdir(parents=True)
    (evidence / "result.json").write_bytes(
        ('{"passed":false,"systemd_evidence_available":false,'
         f'"capture_failure":"{capture_failure}",'
         '"oom_status":"unknown"}\n').encode())
    raise SystemExit(0)
if sys.argv[1:] != ["--validate-evidence"]:
    raise SystemExit(2)

names = {path.name for path in evidence.iterdir()}
receipt = (evidence / "result.json").read_bytes()
uncaptured_prefix = (
    b'{"passed":false,"systemd_evidence_available":false,'
    b'"capture_failure":"'
)
uncaptured_inner = (
    b'{"passed":false,"inner_diagnostic":"bounded",'
    b'"systemd_evidence_available":false,'
    b'"capture_failure":"control-group-empty","oom_status":"unknown"}\n'
)
if receipt == uncaptured_inner:
    if names != {"result.json"}:
        raise SystemExit(1)
    raise SystemExit(0)
if receipt.startswith(uncaptured_prefix) and receipt.endswith(
        b'","oom_status":"unknown"}\n'):
    if names != {"result.json"}:
        raise SystemExit(1)
    raise SystemExit(0)
systemd = (evidence / "systemd-result.txt").read_bytes()
mutated = receipt not in {b'{"passed":true}\n', b'{"passed":false}\n'}
added = "stop-time-extra.txt" in names
credential = b"PRIVATE KEY-----" in systemd
expected_events = b"low 0\nhigh 0\nmax 7\noom 0\noom_kill 0\noom_group_kill 0\n"
expected_cgroup_events = b"populated 0\nfrozen 0\n"
try:
    fields = dict(line.split(b"=", 1) for line in systemd.splitlines())
    cgroup_before = base64.b64decode(
        fields[b"CgroupEventsBeforeBase64"], validate=True)
    events = base64.b64decode(fields[b"CgroupMemoryEventsBase64"], validate=True)
    events_local = base64.b64decode(
        fields[b"CgroupMemoryEventsLocalBase64"], validate=True)
    cgroup_after = base64.b64decode(
        fields[b"CgroupEventsAfterBase64"], validate=True)
    outer_events_valid = (
        cgroup_before == expected_cgroup_events
        and events == expected_events
        and events_local == expected_events
        and cgroup_after == expected_cgroup_events
    )
except (KeyError, ValueError):
    outer_events_valid = False
if mutated or added or credential or not outer_events_valid:
    if mutated and added and credential:
        (root / "validator-observed-stop-race").touch()
    raise SystemExit(1)
if names != {"result.json", "systemd-result.txt"}:
    raise SystemExit(1)
PY

cat > "$commands/git" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ ${1:-} == rev-parse ]] || exit 2
case "${2:-}" in
  --show-toplevel) printf '%s\n' "$FIXTURE_ROOT" ;;
  HEAD) printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' ;;
  'HEAD^{tree}') printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n' ;;
  *) exit 2 ;;
esac
SH

cat > "$commands/sudo" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
expected=/sys/fs/cgroup/system.slice/symbi-appliance-1-1.service
if [[ ${1:-} == /usr/bin/test ]]; then
  if [[ ${2:-} == -d && ${3:-} == "$expected" ]]; then
    [[ $RACE_MODE != capture-cgroup-path ]]
    exit 0
  fi
  if [[ ${2:-} == '!' && ${3:-} == -L && ${4:-} == "$expected" ]]; then
    exit 0
  fi
  resource=
  if [[ ${2:-} == -f ]]; then
    resource=${3:-}
  elif [[ ${2:-} == '!' && ${3:-} == -L ]]; then
    resource=${4:-}
  fi
  case "$resource" in
    "$expected/cgroup.events"|"$expected/memory.events"|\
      "$expected/memory.events.local")
      if [[ $RACE_MODE == capture-cgroup-resource \
          && $resource == "$expected/memory.events" ]]; then
        exit 1
      fi
      if [[ $RACE_MODE == capture-cgroup-resource-linked \
          && ${2:-} == '!' && $resource == "$expected/memory.events" ]]; then
        exit 1
      fi
      exit 0
      ;;
  esac
  exit 1
fi
if [[ ${1:-} == /usr/bin/base64 && ${2:-} == --wrap=0 && ${3:-} == -- ]]; then
  if [[ $RACE_MODE == capture-cgroup-read ]]; then
    exit 1
  fi
  if [[ $RACE_MODE == capture-evidence-bounds ]]; then
    exit 0
  fi
  case "${4:-}" in
    "$expected/cgroup.events")
      if [[ $RACE_MODE == late-inner-no-receipt \
          && ! -e $FIXTURE_STATE/late-inner-created ]]; then
        evidence="$FIXTURE_ROOT/.cache/interactive-appliance-evidence"
        artifact="$FIXTURE_ROOT/.cache/interactive-appliance-artifact"
        mkdir -p "$evidence" "$artifact"
        printf '{"passed":true}\n' > "$evidence/result.json"
        printf 'late public appliance bytes\n' > "$artifact/fixture.qcow2"
        touch "$FIXTURE_STATE/late-inner-created"
      fi
      printf 'populated 0\nfrozen 0\n' | /usr/bin/base64 --wrap=0
      exit 0
      ;;
    "$expected/memory.events"|"$expected/memory.events.local")
      printf 'low 0\nhigh 0\nmax 7\noom 0\noom_kill 0\noom_group_kill 0\n' \
        | /usr/bin/base64 --wrap=0
      exit 0
      ;;
  esac
  exit 1
fi
exec "$@"
SH

cat > "$commands/systemd-run" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
evidence="$FIXTURE_ROOT/.cache/interactive-appliance-evidence"
artifact="$FIXTURE_ROOT/.cache/interactive-appliance-artifact"
if [[ $RACE_MODE == capture-unit-state ]]; then
  exit 12
fi
mkdir -p "$evidence" "$artifact"
if [[ $RACE_MODE == terminal-empty-failure || $RACE_MODE == terminal-no-inner \
    || $RACE_MODE == terminal-mismatched-cgroup ]]; then
  rm -rf -- "$evidence" "$artifact"
  touch "$FIXTURE_STATE/writer-done"
  exit 0
fi
if [[ $RACE_MODE == late-inner-no-receipt ]]; then
  rm -rf -- "$evidence" "$artifact"
  touch "$FIXTURE_STATE/writer-done"
  exit 0
fi
printf '{"passed":true}\n' > "$evidence/result.json"
printf 'public appliance bytes\n' > "$artifact/fixture.qcow2"
if [[ $RACE_MODE == capture-control-empty ]]; then
  mkdir -p "$FIXTURE_ROOT/.cache/interactive-appliance-stage"
  printf 'PRIVATE KEY-----must-be-discarded\n' > "$evidence/child.log"
  printf 'bearer must-be-discarded\n' \
    > "$FIXTURE_ROOT/.cache/interactive-appliance-stage/private.log"
fi
if [[ $RACE_MODE == capture-control-empty-sanitize-failure ]]; then
  printf 'force bounded sanitizer failure\n' > "$evidence/force-sanitizer-failure"
fi
if [[ $RACE_MODE != missing-cleanup-receipt \
    && $RACE_MODE != capture-control-empty-no-receipt ]]; then
  cat > "$FIXTURE_ROOT/.cache/interactive-appliance-evidence.ready" <<'EOF'
source_commit=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
source_tree=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
outer_cleanup_complete=true
EOF
  case "$RACE_MODE" in
    receipt-extra-newline)
      printf '\n' >> "$FIXTURE_ROOT/.cache/interactive-appliance-evidence.ready"
      ;;
    receipt-nul)
      printf '\0' >> "$FIXTURE_ROOT/.cache/interactive-appliance-evidence.ready"
      ;;
    receipt-wrong-source)
      sed -i 's/^source_commit=a/source_commit=c/' \
        "$FIXTURE_ROOT/.cache/interactive-appliance-evidence.ready"
      ;;
    receipt-wrong-mode)
      chmod 0644 "$FIXTURE_ROOT/.cache/interactive-appliance-evidence.ready"
      ;;
    receipt-symlink)
      rm -f -- "$FIXTURE_ROOT/.cache/interactive-appliance-evidence.ready"
      ln -s interactive-appliance-evidence/result.json \
        "$FIXTURE_ROOT/.cache/interactive-appliance-evidence.ready"
      ;;
    receipt-hardlink)
      ln "$FIXTURE_ROOT/.cache/interactive-appliance-evidence.ready" \
        "$evidence/cleanup-receipt-hardlink"
      ;;
  esac
fi
if [[ $RACE_MODE == mutate ]]; then
  (
    while [[ ! -e $FIXTURE_STATE/stop-writer ]]; do
      sleep 0.01
    done
    printf '{"passed":false,"mutated_during_stop":true}\n' > "$evidence/result.json"
    printf 'unapproved evidence\n' > "$evidence/stop-time-extra.txt"
    printf 'PRIVATE KEY-----injected-during-stop\n' >> "$evidence/systemd-result.txt"
    touch "$FIXTURE_STATE/writer-done"
  ) &
  printf '%s\n' "$!" > "$FIXTURE_STATE/writer.pid"
else
  touch "$FIXTURE_STATE/writer-done"
fi
SH

cat > "$commands/systemctl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
operation=${1:-}
shift || true
terminal_failure=0
case "$RACE_MODE" in
  cleanup-survival|terminal-*|capture-*) terminal_failure=1 ;;
esac
if [[ $RACE_MODE == capture-control-empty-success ]]; then
  terminal_failure=0
fi
case "$operation" in
  show)
    if [[ -e $FIXTURE_STATE/unit-cleaned ]]; then
      if [[ $RACE_MODE == capture-cleanup-error-mismatch ]]; then
        printf 'LoadState=not-found\nControlGroup=/system.slice/unexpected.service\n'
        exit 1
      fi
      if [[ " $* " == *" --value "* ]]; then
        printf 'not-found\n'
      else
        printf 'LoadState=not-found\nControlGroup=\n'
      fi
    elif [[ " $* " == *" --property=MemoryPeak "* ]]; then
      if [[ $RACE_MODE == capture-systemd-show-output-mismatch ]]; then
        printf 'ControlGroup=/system.slice/unexpected.service\n'
        exit 1
      fi
      if [[ $RACE_MODE == capture-systemd-show \
          || $RACE_MODE == capture-systemd-show-cleanup-mismatch \
          || $RACE_MODE == capture-systemd-show-cleanup-malformed-mismatch \
          || $RACE_MODE == capture-systemd-show-cleanup-error-mismatch ]]; then
        exit 1
      fi
      if (( terminal_failure == 1 )); then
        active=failed
        sub=failed
        result=exit-code
        code=1
        status=1
      else
        active=active
        sub=exited
        result=success
        code=1
        status=0
      fi
      swap_peak=0
      if [[ $RACE_MODE == capture-control-empty-oom ]]; then
        result=oom-kill
        code=2
        status=9
      elif [[ $RACE_MODE == capture-control-empty-swap ]]; then
        swap_peak=1
      fi
      if [[ $RACE_MODE == terminal-empty-failure \
          || $RACE_MODE == capture-control-empty \
          || $RACE_MODE == capture-control-empty-no-receipt \
          || $RACE_MODE == capture-control-empty-oom \
          || $RACE_MODE == capture-control-empty-sanitize-failure \
          || $RACE_MODE == capture-control-empty-swap \
          || $RACE_MODE == capture-control-empty-success \
          || $RACE_MODE == capture-control-empty-survival ]]; then
        control_group=
      elif [[ $RACE_MODE == terminal-mismatched-cgroup \
          || $RACE_MODE == capture-control-mismatch \
          || $RACE_MODE == capture-systemd-show-cleanup-mismatch ]]; then
        control_group=/system.slice/unexpected.service
      else
        control_group=/system.slice/symbi-appliance-1-1.service
      fi
      type=oneshot
      if [[ $RACE_MODE == capture-systemd-record ]]; then
        type=
      fi
      cat <<EOF
LoadState=loaded
Type=$type
RemainAfterExit=yes
ActiveState=$active
SubState=$sub
Result=$result
OOMPolicy=stop
MemoryPeak=1
MemoryMax=5368709120
MemorySwapMax=0
MemorySwapPeak=$swap_peak
CPUUsageNSec=1
ExecMainCode=$code
ExecMainStatus=$status
ControlGroup=$control_group
EOF
      if [[ $RACE_MODE == capture-systemd-record-duplicate-mismatch ]]; then
        printf 'ControlGroup=/system.slice/unexpected.service\n'
      fi
    elif [[ " $* " == *" --property=ControlGroup "* ]]; then
      if [[ $RACE_MODE == capture-systemd-show-cleanup-error-mismatch ]]; then
        printf 'LoadState=loaded\nControlGroup=/system.slice/unexpected.service\n'
        exit 1
      elif [[ $RACE_MODE == capture-systemd-show-cleanup-malformed-mismatch ]]; then
        printf 'Unexpected=ignored\nControlGroup=/system.slice/unexpected.service\nLoadState=loaded\n'
      elif [[ $RACE_MODE == terminal-empty-failure \
          || $RACE_MODE == capture-control-empty \
          || $RACE_MODE == capture-control-empty-no-receipt \
          || $RACE_MODE == capture-control-empty-oom \
          || $RACE_MODE == capture-control-empty-sanitize-failure \
          || $RACE_MODE == capture-control-empty-swap \
          || $RACE_MODE == capture-control-empty-success \
          || $RACE_MODE == capture-control-empty-survival ]]; then
        printf 'LoadState=loaded\nControlGroup=\n'
      elif [[ $RACE_MODE == terminal-mismatched-cgroup \
          || $RACE_MODE == capture-control-mismatch \
          || $RACE_MODE == capture-systemd-show-cleanup-mismatch ]]; then
        printf 'LoadState=loaded\nControlGroup=/system.slice/unexpected.service\n'
      else
        printf 'LoadState=loaded\nControlGroup=/system.slice/symbi-appliance-1-1.service\n'
      fi
    elif (( terminal_failure == 1 )); then
      printf 'LoadState=loaded\nActiveState=failed\nSubState=failed\n'
    else
      printf 'LoadState=loaded\nActiveState=active\nSubState=exited\n'
    fi
    ;;
  stop)
    touch "$FIXTURE_STATE/stop-writer"
    for _ in $(seq 1 500); do
      [[ -e $FIXTURE_STATE/writer-done ]] && exit 0
      sleep 0.01
    done
    exit 1
    ;;
  reset-failed)
    [[ -e $FIXTURE_STATE/writer-done ]]
    if [[ $RACE_MODE != capture-control-empty-survival ]]; then
      touch "$FIXTURE_STATE/unit-cleaned"
    fi
    ;;
  *)
    exit 2
    ;;
esac
SH

chmod 0755 "$commands/git" "$commands/sudo" "$commands/systemctl" \
  "$commands/systemd-run"

run_wrapper() {
  local mode=$1
  (
    cd "$fixture"
    PATH="$commands:/usr/bin:/bin" \
    FIXTURE_ROOT="$fixture" FIXTURE_STATE="$temporary" RACE_MODE="$mode" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
    GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1 GITHUB_SHA="$(printf 'a%.0s' {1..40})" \
    GITHUB_OUTPUT="$temporary/github-output" \
    SYMBI_IMAGE_VARIANT=generic SYMBI_QUALIFICATION=appliance \
    SYMBI_APPLIANCE_EXPECTED_EXPIRY=2026-11-30T00:00:00Z \
    bash "$repository/scripts/check-interactive-appliance.sh"
  )
}

set +e
run_wrapper mutate
status=$?
set -e

[[ $status -ne 0 ]]
[[ ! -e $fixture/validator-observed-stop-race ]]
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ -e $temporary/stop-writer ]]
[[ -e $temporary/writer-done ]]
[[ -e $temporary/unit-cleaned ]]
if grep -qx 'evidence_ready=true' "$temporary/github-output"; then
  touch "$temporary/uploaded"
fi
[[ ! -e $temporary/uploaded ]]

rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
  "$temporary/unit-cleaned" "$temporary/writer.pid"
printf '' > "$temporary/github-output"
set +e
run_wrapper cleanup-survival
status=$?
set -e
[[ $status -ne 0 ]]
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]

rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
  "$temporary/unit-cleaned" "$temporary/writer.pid"
printf '' > "$temporary/github-output"
set +e
run_wrapper terminal-empty-failure 2> "$temporary/terminal-empty.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -qx 'evidence_ready=true' "$temporary/github-output"
grep -q 'capture_failure=control-group-empty' "$temporary/terminal-empty.stderr"
[[ -d $fixture/.cache/interactive-appliance-evidence ]]
[[ $(find "$fixture/.cache/interactive-appliance-evidence" -mindepth 1 \
  -maxdepth 1 -type f -printf '%f\n') == result.json ]]
grep -qx '{"passed":false,"systemd_evidence_available":false,"capture_failure":"control-group-empty","oom_status":"unknown"}' \
  "$fixture/.cache/interactive-appliance-evidence/result.json"
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence/systemd-result.txt ]]
rm -rf -- "$fixture/.cache/interactive-appliance-evidence"

rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
  "$temporary/unit-cleaned" "$temporary/writer.pid"
printf '' > "$temporary/github-output"
set +e
run_wrapper terminal-no-inner
status=$?
set -e
[[ $status -ne 0 ]]
grep -qx 'evidence_ready=true' "$temporary/github-output"
[[ -d $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
grep -qx '{"passed":false}' \
  "$fixture/.cache/interactive-appliance-evidence/result.json"
rm -rf -- "$fixture/.cache/interactive-appliance-evidence"

rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
  "$temporary/unit-cleaned" "$temporary/writer.pid"
printf '' > "$temporary/github-output"
set +e
run_wrapper terminal-mismatched-cgroup 2> "$temporary/terminal-mismatch.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -q 'capture_failure=control-group-mismatch' \
  "$temporary/terminal-mismatch.stderr"
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ -e $temporary/stop-writer ]]
[[ -e $temporary/writer-done ]]
[[ -e $temporary/unit-cleaned ]]

reset_capture_case() {
  rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
    "$temporary/unit-cleaned" "$temporary/writer.pid" \
    "$fixture/.cache/interactive-appliance-evidence.ready"
  rm -rf -- "$fixture/.cache/interactive-appliance-evidence" \
    "$fixture/.cache/interactive-appliance-stage" \
    "$fixture/.cache/interactive-appliance-artifact"
  printf '' > "$temporary/github-output"
}

assert_uncaptured_failure() {
  local mode=$1
  local reason=$2
  local stderr="$temporary/$mode.stderr"
  reset_capture_case
  set +e
  run_wrapper "$mode" 2> "$stderr"
  local status=$?
  set -e
  [[ $status -ne 0 ]]
  grep -qx 'evidence_ready=true' "$temporary/github-output"
  grep -q "capture_failure=$reason" "$stderr"
  [[ -d $fixture/.cache/interactive-appliance-evidence ]]
  [[ $(find "$fixture/.cache/interactive-appliance-evidence" -mindepth 1 \
    -maxdepth 1 -type f -printf '%f\n') == result.json ]]
  grep -qx "{\"passed\":false,\"systemd_evidence_available\":false,\"capture_failure\":\"$reason\",\"oom_status\":\"unknown\"}" \
    "$fixture/.cache/interactive-appliance-evidence/result.json"
  [[ ! -e $fixture/.cache/interactive-appliance-evidence/systemd-result.txt ]]
  [[ ! -e $fixture/.cache/interactive-appliance-stage ]]
  [[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
  [[ ! -e $fixture/.cache/interactive-appliance-evidence.ready ]]
}

for case_and_reason in \
    capture-systemd-show:systemd-show \
    capture-systemd-record:systemd-record \
    capture-control-empty-no-receipt:control-group-empty \
    capture-cgroup-path:cgroup-path \
    capture-cgroup-resource:cgroup-resource \
    capture-cgroup-resource-linked:cgroup-resource \
    capture-cgroup-read:cgroup-read \
    capture-evidence-bounds:evidence-bounds; do
  assert_uncaptured_failure "${case_and_reason%%:*}" "${case_and_reason#*:}"
done
! grep -R -q -e 'PRIVATE KEY-----' -e 'bearer must-be-discarded' \
  "$fixture/.cache/interactive-appliance-evidence"

reset_capture_case
set +e
run_wrapper capture-control-empty 2> "$temporary/capture-control-empty.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -qx 'evidence_ready=true' "$temporary/github-output"
grep -q 'capture_failure=control-group-empty' \
  "$temporary/capture-control-empty.stderr"
[[ -d $fixture/.cache/interactive-appliance-evidence ]]
[[ $(find "$fixture/.cache/interactive-appliance-evidence" -mindepth 1 \
  -maxdepth 1 -type f -printf '%f\n') == result.json ]]
grep -qx '{"passed":false,"inner_diagnostic":"bounded","systemd_evidence_available":false,"capture_failure":"control-group-empty","oom_status":"unknown"}' \
  "$fixture/.cache/interactive-appliance-evidence/result.json"
[[ ! -e $fixture/.cache/interactive-appliance-evidence/systemd-result.txt ]]
[[ ! -e $fixture/.cache/interactive-appliance-stage ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence.ready ]]

assert_uncaptured_failure \
  capture-control-empty-sanitize-failure control-group-empty

for mode in capture-control-empty-oom capture-control-empty-swap; do
  reset_capture_case
  set +e
  run_wrapper "$mode" 2> "$temporary/$mode.stderr"
  status=$?
  set -e
  [[ $status -ne 0 ]]
  grep -q 'capture_failure=systemd-unsafe' "$temporary/$mode.stderr"
  [[ ! -s $temporary/github-output ]]
  [[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
  [[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
  [[ ! -e $fixture/.cache/interactive-appliance-evidence.ready ]]
done

reset_capture_case
set +e
run_wrapper capture-unit-state 2> "$temporary/capture-unit-state.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -q 'capture_failure=unit-state' "$temporary/capture-unit-state.stderr"
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]

reset_capture_case
set +e
run_wrapper capture-systemd-show-cleanup-mismatch \
  2> "$temporary/capture-systemd-show-cleanup-mismatch.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -q 'capture_failure=systemd-show' \
  "$temporary/capture-systemd-show-cleanup-mismatch.stderr"
grep -q 'cleanup=9' \
  "$temporary/capture-systemd-show-cleanup-mismatch.stderr"
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-stage ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ -e $temporary/stop-writer ]]
[[ -e $temporary/writer-done ]]
[[ -e $temporary/unit-cleaned ]]

reset_capture_case
set +e
run_wrapper capture-systemd-show-cleanup-malformed-mismatch \
  2> "$temporary/capture-systemd-show-cleanup-malformed-mismatch.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -q 'capture_failure=systemd-show' \
  "$temporary/capture-systemd-show-cleanup-malformed-mismatch.stderr"
grep -q 'cleanup=9' \
  "$temporary/capture-systemd-show-cleanup-malformed-mismatch.stderr"
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-stage ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ -e $temporary/stop-writer ]]
[[ -e $temporary/writer-done ]]
[[ -e $temporary/unit-cleaned ]]

reset_capture_case
set +e
run_wrapper capture-systemd-record-duplicate-mismatch \
  2> "$temporary/capture-systemd-record-duplicate-mismatch.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -q 'capture_failure=control-group-mismatch' \
  "$temporary/capture-systemd-record-duplicate-mismatch.stderr"
grep -q 'cleanup=9' \
  "$temporary/capture-systemd-record-duplicate-mismatch.stderr"
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-stage ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ -e $temporary/stop-writer ]]
[[ -e $temporary/writer-done ]]
[[ -e $temporary/unit-cleaned ]]

assert_nonzero_mismatch_refusal() {
  local mode=$1
  local stderr="$temporary/$mode.stderr"
  reset_capture_case
  set +e
  run_wrapper "$mode" 2> "$stderr"
  local status=$?
  set -e
  [[ $status -ne 0 ]]
  grep -q 'capture_failure=control-group-mismatch' "$stderr"
  grep -q 'cleanup=9' "$stderr"
  [[ ! -s $temporary/github-output ]]
  [[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
  [[ ! -e $fixture/.cache/interactive-appliance-stage ]]
  [[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
  [[ -e $temporary/stop-writer ]]
  [[ -e $temporary/writer-done ]]
  [[ -e $temporary/unit-cleaned ]]
}

for mode in capture-systemd-show-output-mismatch \
            capture-systemd-show-cleanup-error-mismatch \
            capture-cleanup-error-mismatch; do
  assert_nonzero_mismatch_refusal "$mode"
done

reset_capture_case
set +e
run_wrapper capture-control-empty-success \
  2> "$temporary/capture-control-empty-success.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -q 'capture_failure=systemd-unsafe' \
  "$temporary/capture-control-empty-success.stderr"
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]

reset_capture_case
set +e
run_wrapper capture-control-empty-survival \
  2> "$temporary/capture-control-empty-survival.stderr"
status=$?
set -e
[[ $status -ne 0 ]]
grep -q 'capture_failure=control-group-empty' \
  "$temporary/capture-control-empty-survival.stderr"
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]

rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
  "$temporary/unit-cleaned" "$temporary/writer.pid"
printf '' > "$temporary/github-output"
set +e
run_wrapper missing-cleanup-receipt
status=$?
set -e
[[ $status -ne 0 ]]
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence.ready ]]

rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
  "$temporary/unit-cleaned" "$temporary/writer.pid" \
  "$temporary/late-inner-created"
printf '' > "$temporary/github-output"
set +e
run_wrapper late-inner-no-receipt
status=$?
set -e
[[ $status -ne 0 ]]
[[ -e $temporary/late-inner-created ]]
[[ ! -s $temporary/github-output ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
[[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
[[ ! -e $fixture/.cache/interactive-appliance-evidence.ready ]]

for mode in receipt-extra-newline receipt-nul receipt-wrong-source \
            receipt-wrong-mode receipt-symlink receipt-hardlink; do
  rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
    "$temporary/unit-cleaned" "$temporary/writer.pid"
  printf '' > "$temporary/github-output"
  set +e
  run_wrapper "$mode"
  status=$?
  set -e
  [[ $status -ne 0 ]]
  [[ ! -s $temporary/github-output ]]
  [[ ! -e $fixture/.cache/interactive-appliance-evidence ]]
  [[ ! -e $fixture/.cache/interactive-appliance-artifact ]]
  [[ ! -e $fixture/.cache/interactive-appliance-evidence.ready ]]
done

rm -f -- "$temporary/stop-writer" "$temporary/writer-done" \
  "$temporary/unit-cleaned" "$temporary/writer.pid"
printf '' > "$temporary/github-output"
run_wrapper clean
grep -qx 'evidence_ready=true' "$temporary/github-output"
[[ -d $fixture/.cache/interactive-appliance-evidence ]]
[[ -d $fixture/.cache/interactive-appliance-artifact ]]
if grep -qx 'evidence_ready=true' "$temporary/github-output"; then
  touch "$temporary/clean-uploaded"
fi
[[ -e $temporary/clean-uploaded ]]
