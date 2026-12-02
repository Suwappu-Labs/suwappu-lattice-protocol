#!/usr/bin/env bash
# Build zkvm/sp1-mldsa-verifier with a stock nightly Rust toolchain instead of
# Succinct's prebuilt one (whose GitHub release download may be unavailable).
# The target spec mirrors `riscv64im-succinct-zkvm-elf` from Succinct's rustc
# fork, branch succinct-1.96.0-64bit (the toolchain SP1 6.10 expects), and the
# flags mirror sp1-build 6.10 (crates/build/src/command/utils.rs).
#
# The resulting ELF is a valid SP1 program but is not byte-identical to one
# built with Succinct's toolchain, so its program verification key differs.
#
# Usage: zkvm/stock-toolchain/build-guest.sh [guest-dir]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
guest="${1:-$here/../sp1-mldsa-verifier}"
rustup toolchain install nightly --profile minimal -c rust-src >/dev/null
flags=(
  -C passes=lower-atomic
  -C link-arg=--image-base=2013265920   # sp1_primitives::consts::STACK_TOP = 0x7800_0000
  -C panic=abort
  --cfg 'getrandom_backend="custom"'
  -C llvm-args=-misched-prera-direction=bottomup
  -C llvm-args=-misched-postra-direction=bottomup
)
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")"
export CARGO_ENCODED_RUSTFLAGS
cd "$guest"
RUSTC_BOOTSTRAP=1 cargo +nightly build --release \
  -Zbuild-std=std,panic_abort -Zbuild-std-features=compiler-builtins-mem \
  -Zjson-target-spec --target "$here/riscv64im-succinct-zkvm-elf.json"
echo "ELF: $guest/target/riscv64im-succinct-zkvm-elf/release/sp1-mldsa-verifier"
