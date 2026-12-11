#!/bin/sh
# End-to-end check: record callgraph under PT, decode, compare to ground truth.
#   tests/e2e/run.sh [OUT_DIR]   (needs perf_event_paranoid <= 0)
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$(mktemp -d)}
tp=${TRACE_PROCESSOR:-trace_processor_shell}
cc -O1 -g -fno-inline -fno-optimize-sibling-calls -pthread "$here/callgraph.c" -o "$out/callgraph"
pt=$here/../../target/release/pt-perfetto
rm -rf "$out/rec"
"$pt" record -o "$out/rec" -- "$out/callgraph" >/dev/null
"$pt" decode "$out/rec" 2>/dev/null || true
"$tp" -q "$here/check.sql" "$out/rec/trace.pftrace.gz" 2>/dev/null
