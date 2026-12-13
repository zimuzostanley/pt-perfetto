#!/bin/sh
# Records callgraph and gotchas as root (needed for kernel tracing and for the system
# trace): user code; user+kernel per task; user+kernel system-wide. For
# run.sh to check:
#   sudo TRACEBOX=/path/to/tracebox tests/e2e/record-root.sh OUT_DIR
#   REUSE=1 tests/e2e/run.sh OUT_DIR/{user,task,system}
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: record-root.sh OUT_DIR}
# Record with a copy: the launcher's own code is traced up to the exec, and
# decoding needs that same file after later rebuilds.
mkdir -p "$out"
pt=$out/pt-perfetto
cp "$here/../../target/release/pt-perfetto" "$pt"
user=${SUDO_USER:-$(id -un)}
for mode in user task system; do
  mkdir -p "$out/$mode"
  cc -O1 -g -fno-inline -fno-optimize-sibling-calls -pthread "$here/callgraph.c" -o "$out/$mode/callgraph"
  rm -rf "$out/$mode/rec"
  case $mode in
    user) set -- ;;
    task) set -- --scope both ;;
    system) set -- --scope both -a ;;
  esac
  [ -n "$TRACEBOX" ] && set -- "$@" --tracebox "$TRACEBOX"
  # The program runs as the invoking user (record drops root for it).
  "$pt" record -o "$out/$mode/rec" "$@" -- "$out/$mode/callgraph" >/dev/null
  c++ -O2 -g "$here/gotchas.cc" -o "$out/$mode/gotchas"
  rm -rf "$out/$mode/gotchas-rec"
  "$pt" record -o "$out/$mode/gotchas-rec" "$@" -- "$out/$mode/gotchas" >/dev/null
  chown -R "$user" "$out/$mode"
done
chown "$user" "$out" "$pt"
echo "recorded to $out"
