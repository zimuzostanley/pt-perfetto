#!/bin/sh
# Records callgraph and gotchas as root (needed for kernel tracing and for the
# system trace), in every mode: user, kernel or both scopes, each of the
# program's tasks or system-wide (-a). For run.sh to check:
#   sudo TRACEBOX=/path/to/tracebox tests/e2e/record-root.sh OUT_DIR
#   for d in OUT_DIR/*-*; do REUSE=1 tests/e2e/run.sh $d; done
# PT_PERFETTO picks the binary to record with (default target/release);
# RECORD_ARGS adds record arguments to every mode (e.g. "--cyc off").
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: record-root.sh OUT_DIR}
# Record with a copy: the launcher's own code is traced up to the exec, and
# decoding needs that same file after later rebuilds.
mkdir -p "$out"
pt=$out/pt-perfetto
cp "${PT_PERFETTO:-$here/../../target/release/pt-perfetto}" "$pt"
user=${SUDO_USER:-$(id -un)}
for scope in user kernel both; do
  for target in task system; do
    dir=$out/$scope-$target
    mkdir -p "$dir"
    set -- --scope "$scope" $RECORD_ARGS
    [ "$target" = system ] && set -- "$@" -a
    [ -n "$TRACEBOX" ] && set -- "$@" --tracebox "$TRACEBOX"
    cc -O1 -g -fno-inline -fno-optimize-sibling-calls -pthread "$here/callgraph.c" -o "$dir/callgraph"
    rm -rf "$dir/rec"
    # The program runs as the invoking user (record drops root for it).
    "$pt" record -o "$dir/rec" "$@" -- "$dir/callgraph" >/dev/null
    c++ -O2 -g "$here/gotchas.cc" -o "$dir/gotchas"
    rm -rf "$dir/gotchas-rec"
    "$pt" record -o "$dir/gotchas-rec" "$@" -- "$dir/gotchas" >/dev/null
    chown -R "$user" "$dir"
  done
done
chown "$user" "$out" "$pt"
echo "recorded to $out"
