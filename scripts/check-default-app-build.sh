#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Application compilation requires a disposable hosted runner.' >&2; exit 1;
}
[[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]] || exit 1
root=$(git rev-parse --show-toplevel)
work="$RUNNER_TEMP/symbi-default-app-build-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
[[ ! -e "$work" && ! -L "$work" ]] || { echo 'Refusing stale application build output.' >&2; exit 1; }
mkdir -p "$work/home" "$work/evidence" "$work/cargo" "$work/target"
rustup toolchain install 1.100.0 --profile minimal --no-self-update
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
for phase in fetch build; do
  memory=2G
  private_network=no
  deadline=35min
  if [[ "$phase" == build ]]; then
    memory=6G
    private_network=yes
    deadline=110min
  fi
  unit="symbi-default-app-build-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-$phase"
  sudo systemd-run --unit="$unit" --wait --pipe --working-directory="$root" \
    --uid="$(id -u)" --gid="$(id -g)" \
    --property="MemoryMax=$memory" --property=MemorySwapMax=0 --property=CPUQuota=200% \
    --property=TasksMax=256 --property=Nice=10 --property="RuntimeMaxSec=$deadline" \
    --property=KillMode=control-group --property=TimeoutStopSec=15 \
    --property=NoNewPrivileges=yes --property=CapabilityBoundingSet= \
    --property=PrivateTmp=yes --property="PrivateNetwork=$private_network" \
    --property=ProtectSystem=strict --property="ReadWritePaths=$work" \
    --property="InaccessiblePaths=-/run/user -/run/dbus -/run/systemd/private -/run/docker.sock" \
    --property=UMask=0077 \
    /usr/bin/env -i "PATH=$HOME/.cargo/bin:/usr/bin:/bin" "HOME=$work/home" \
    "RUSTUP_HOME=$rustup_home" "CARGO_HOME=$work/cargo" "CARGO_TARGET_DIR=$work/target" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted "GITHUB_SHA=$GITHUB_SHA" \
    "SYMBI_APP_BUILD_ROOT=$work" \
    LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_RELEASE_DEBUG=0 RUST_TEST_THREADS=1 RAYON_NUM_THREADS=1 \
    CMAKE_BUILD_PARALLEL_LEVEL=1 NUM_JOBS=1 MAKEFLAGS=-j1 \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
    python3 -m image.default_apps.source_build "$phase"
done
