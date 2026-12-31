#!/bin/sh
# Analysis-only RUSTC_WRAPPER for `make unwind-audit`: compiles UEFI library
# crates (`nkkernel` and those it links) with `-C panic=unwind` so LLVM emits
# `__CxxFrameHandler3` cleanup FuncInfo tables, while keeping the final binary
# (`--crate-type bin`) and host build scripts on `panic=abort`.
# Never used in shipping or booted builds.
rustc="$1"
shift
uefi=0
bin=0
prev=
for a in "$@"; do
    case "$prev $a" in
        "--target "*-unknown-uefi) uefi=1 ;;
        "--crate-type bin") bin=1 ;;
    esac
    prev="$a"
done
if [ "$uefi" = 1 ] && [ "$bin" = 0 ]; then
    exec "$rustc" "$@" -C panic=unwind
fi
exec "$rustc" "$@"
