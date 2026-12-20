#!/usr/bin/env bash
# Builds agent-doctor and agent-doctor-ui for one target into dist/raw/<target>/.
# The same commit gives the same files in any folder: local paths are replaced.
set -euo pipefail
target="${1:?usage: scripts/build-release.sh <rust-target>}"
cd "$(dirname "$0")/.."

native() {
  if command -v cygpath > /dev/null; then cygpath -w "$1"; else printf '%s' "$1"; fi
}
flags=(
  "--remap-path-prefix=$(native "${CARGO_HOME:-$HOME/.cargo}")=/cargo"
  "--remap-path-prefix=$(native "$(pwd -P)")=/source"
)
exe=""
if [[ "$target" == *windows* ]]; then
  # No build time in the file, and no separate Visual C++ runtime to install.
  flags+=("-Clink-arg=/Brepro" "-Ctarget-feature=+crt-static")
  exe=".exe"
elif [[ "$target" == *apple* ]]; then
  # Without the list of object files: their folder would change the build ID.
  flags+=("-Clink-arg=-Wl,-S")
fi
# Separated by 0x1f, so that a folder name may contain spaces.
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; printf '%s' "${flags[*]}")"
export CARGO_ENCODED_RUSTFLAGS CARGO_INCREMENTAL=0

cargo build --release --locked --target "$target" -p ad-cli -p ad-server
mkdir -p "dist/raw/$target"
for program in agent-doctor agent-doctor-ui; do
  cp "${CARGO_TARGET_DIR:-target}/$target/release/$program$exe" "dist/raw/$target/"
done
