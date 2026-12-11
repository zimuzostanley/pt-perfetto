#!/bin/sh
# End-to-end check: record callgraph under PT, decode, compare to ground truth.
#   tests/e2e/run.sh [OUT_DIR]   (needs perf_event_paranoid <= 0)
# Exits non-zero, printing the problems, if the trace does not match.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$(mktemp -d)}
tp=${TRACE_PROCESSOR:-trace_processor_shell}
pt=$here/../../target/release/pt-perfetto
cc -O1 -g -fno-inline -fno-optimize-sibling-calls -pthread "$here/callgraph.c" -o "$out/callgraph"
rm -rf "$out/rec"
"$pt" record -o "$out/rec" -- "$out/callgraph" >/dev/null
# Exit code 3 (suspicious) is judged by the checks below, with the report kept.
"$pt" decode "$out/rec" --min-dur 0 2>"$out/decode.log" || [ $? -eq 3 ] || { cat "$out/decode.log"; exit 1; }
"$tp" -q "$here/check.sql" "$out/rec/trace.pftrace.gz" >"$out/check.txt" 2>"$out/tp.log" || { cat "$out/tp.log"; exit 1; }
# The query prints a header line, then one line per problem.
if [ "$(wc -l <"$out/check.txt")" -gt 1 ]; then
  cat "$out/decode.log" "$out/check.txt"
  echo "FAIL ($out)"
  exit 1
fi
# Units cut at every PSB must give the same slices as the default units.
PT_PERFETTO_UNIT_BYTES=1 "$pt" decode "$out/rec" --min-dur 0 -o "$out/small-units.pftrace" 2>/dev/null || [ $? -eq 3 ]
dump="select s.track_id, s.ts, s.dur, s.depth, s.name from slice s order by 1, 2, 4;"
"$tp" -q /dev/stdin "$out/rec/trace.pftrace.gz" <<SQL >"$out/default.txt" 2>/dev/null
$dump
SQL
"$tp" -q /dev/stdin "$out/small-units.pftrace" <<SQL >"$out/small-units.txt" 2>/dev/null
$dump
SQL
if ! cmp -s "$out/default.txt" "$out/small-units.txt"; then
  diff "$out/default.txt" "$out/small-units.txt" | head -20
  echo "FAIL: decoding in small units differs ($out)"
  exit 1
fi
echo "ok ($out)"
