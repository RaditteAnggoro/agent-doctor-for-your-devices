#!/usr/bin/env bash
# Packs dist/raw/<target>/ of all six targets into dist/*.tar.gz with the licences and
# SHA256SUMS. Needs GNU tar. It only writes to dist/: it never tags or publishes.
set -euo pipefail
cd "$(dirname "$0")/.."
version="$(cargo pkgid --locked -p ad-cli)"
version="${version##*[@#]}"
rust_docs="$(rustc --print sysroot)/share/doc/rust"

pack() {
  local target="$1" name="agent-doctor-$version-$2" exe="$3"
  rm -rf "dist/$name"
  mkdir -p "dist/$name"
  for program in agent-doctor agent-doctor-ui; do
    install -m 755 "dist/raw/$target/$program$exe" "dist/$name/"
  done
  install -m 644 LICENSE NOTICE.md THIRD_PARTY_NOTICES.md "dist/$name/"
  install -m 644 "$rust_docs/COPYRIGHT-library.html" "dist/$name/RUST-LIBRARY-NOTICES.html"
  cargo run --quiet --locked -p notices -- "$target" > "dist/$name/DEPENDENCY-LICENSES.txt"
  if [[ "$target" == *musl* ]]; then
    cat tools/notices/musl.txt "$rust_docs/licenses/Apache-2.0.txt" \
      "$rust_docs/licenses/LLVM-exception.txt" > "dist/$name/LINUX-LIBRARY-NOTICES.txt"
  fi
  chmod 644 "dist/$name"/*.txt
  chmod 755 "dist/$name"
  tar --sort=name --mtime='UTC 2026-01-01' --owner=0 --group=0 --numeric-owner \
    -C dist -cf - "$name" | gzip -n > "dist/$name.tar.gz"
}

pack aarch64-apple-darwin darwin-arm64 ""
pack x86_64-apple-darwin darwin-amd64 ""
pack aarch64-pc-windows-msvc windows-arm64 .exe
pack x86_64-pc-windows-msvc windows-amd64 .exe
pack aarch64-unknown-linux-musl linux-arm64 ""
pack x86_64-unknown-linux-musl linux-amd64 ""
cd dist
sha256sum -- *.tar.gz > SHA256SUMS
