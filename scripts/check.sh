#!/usr/bin/env bash
# The full check of the repository, for release-level verification on request. It runs neither the
# full-size tests nor the browser checks, which need the pinned browsers (AGENTS.md).
#
# Needs the pinned Rust toolchain, wasm-bindgen 0.2.130, Emscripten 6.0.12 and Python 3.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
# Every build below writes the builder's directories under the fixed names of
# packaging/remap-builder-paths.sh, as the canonical build does, since
# scripts/check-release-artifacts.sh refuses a release program or WebAssembly that names one. One
# set of flags for every step, so that no step rebuilds what another built.
. packaging/remap-builder-paths.sh
remap_builder_paths "$repo_root"

# The vendored Argon2 code must be byte for byte the recorded upstream files, and nothing else.
vendored_list() {
  sed -n '/^```text$/,/^```$/p' vendor/phc-winner-argon2.md | grep -v '^```'
}
vendored_list | (cd vendor/phc-winner-argon2 && sha256sum --check --quiet)
diff <(vendored_list | sed 's/^[0-9a-f]*  //' | LC_ALL=C sort) \
  <(cd vendor/phc-winner-argon2 && find . -type f | sed 's|^\./||' | LC_ALL=C sort)

# The Rust crates part of THIRD_PARTY_NOTICES.md must match the crates every release target ships.
# The generator reads their sources offline, so fetch the sources of every target first (a no-op
# when they are there).
cargo fetch --locked
cargo xtask licences --check
# The terminal cell table of the line editor, from the Unicode 18.0.0 data.
cargo xtask cell-widths --check
# The rules of the coding guide that the compiler, Clippy and the formatters cannot see.
cargo xtask code-rules
# The table of published rounds that the self-checks replay must be what the fixtures give.
cargo xtask published-rounds --check
# The API and command references must be what the sources, the declaration files and the help
# give, every export and declaration must say what it does, and the guides must name only what
# the references list.
cargo xtask reference --check
# package-release.sh refuses an unknown or repeated package before it builds or writes anything.
cargo xtask package-release-args

cargo fmt --all --check
# The fuzz targets, a workspace of their own with their own lockfile (RUST-18); libfuzzer-sys
# compiles libFuzzer, so this needs a C++ compiler.
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --locked --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
# No code copied from one place to another in the library, the tool, the bindings, the page
# classes or the repository's tools: each rule lives in one function that every front end calls
# (AGENTS.md). The checker's own controls are unit tests of xtask, run below.
cargo xtask copies
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --package xtask --all-targets -- -D warnings
cargo clippy --locked --lib --target wasm32-unknown-unknown --features wasm -- -D warnings
# Each browser module builds alone, so that another program can take one part without the rest.
for module in browser-core browser-repair browser-passwords browser-wallet; do
  cargo clippy --locked --lib --target wasm32-unknown-unknown --no-default-features \
    --features "$module" -- -D warnings
done
cargo test --locked
cargo test --locked --package xtask
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo build --locked --release
# The terminal in a pseudo-terminal: hidden input (control characters refused, editing keys,
# Ctrl+C), the self-test report, a start that prints nothing, and damaged copies of the program
# that stop before any prompt.
# The program the release build above made, wherever CARGO_TARGET_DIR puts it.
target_dir="$(cargo xtask target-dir)"
cargo xtask terminal "$target_dir/release/mhfe"

scripts/build-wasm.sh
# The built package's manifest, build, WebAssembly paths and scripts, without a JavaScript
# engine. `cargo xtask package-check`, `cargo xtask browsers` and `cargo xtask parity` run its code
# in real browsers, by hand and for a release.
cargo xtask wasm verify dist
# The Python launcher of the fast mode behaves as `mhfe serve`.
cargo xtask fast-mode
scripts/check-release-artifacts.sh
echo "All checks passed."
