#!/bin/sh
# End-to-end check: record callgraph under PT, decode, compare to ground truth.
#   tests/e2e/run.sh [OUT_DIR [RECORD_ARGS..]]   (needs perf_event_paranoid <= 0)
# RECORD_ARGS go to `pt-perfetto record`, e.g. `--scope both -a` (as root).
# With REUSE=1, OUT_DIR/rec (recorded before, e.g. by record-root.sh) is
# checked instead of recording. Exits non-zero, printing the problems, if
# the trace does not match.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$(mktemp -d)}
[ $# -gt 0 ] && shift
tp=${TRACE_PROCESSOR:-trace_processor_shell}
pt=$here/../../target/release/pt-perfetto
[ -x "$pt" ] || { echo "build first: cargo build --release"; exit 1; }
if [ "$REUSE" != 1 ]; then
  cc -O1 -g -fno-inline -fno-optimize-sibling-calls -pthread "$here/callgraph.c" -o "$out/callgraph"
  rm -rf "$out/rec"
  "$pt" record -o "$out/rec" "$@" -- "$out/callgraph" >/dev/null
fi
# Exit code 3 (suspicious) is judged by the checks below, with the report kept.
"$pt" decode "$out/rec" --min-dur 0 2>"$out/decode.log" || [ $? -eq 3 ] || { cat "$out/decode.log"; exit 1; }
"$tp" -q "$here/check.sql" "$out/rec/trace.pftrace.gz" >"$out/check.txt" 2>"$out/tp.log" || { cat "$out/tp.log"; exit 1; }
if [ -d "$out/rec/pt.data/kcore_dir" ]; then
  "$tp" -q "$here/check-kernel.sql" "$out/rec/trace.pftrace.gz" >"$out/check-kernel.txt" 2>>"$out/tp.log" ||
    { cat "$out/tp.log"; exit 1; }
  tail -n +2 "$out/check-kernel.txt" >>"$out/check.txt"
fi
# With a system trace: slices against the sched and syscall record.
if [ -f "$out/rec/system.pftrace" ] && ! "$pt" verify "$out/rec" --tp "$(command -v "$tp")" >"$out/verify.txt" 2>&1; then
  cat "$out/verify.txt"
  echo "FAIL: verify ($out)"
  exit 1
fi
# The queries print a header line, then one line per problem.
if [ "$(wc -l <"$out/check.txt")" -gt 1 ]; then
  cat "$out/decode.log" "$out/check.txt"
  echo "FAIL ($out)"
  exit 1
fi
# Units cut at every PSB must give the same slices as the default units:
# the same functions at the same depths in the same order. Times may differ
# by a timing-packet interval: at the end of a unit, a block's time is the
# last MTC (every ~0.3us with mtc_period=3), not the next PSB's TSC.
PT_PERFETTO_UNIT_BYTES=1 "$pt" decode "$out/rec" --min-dur 0 -o "$out/small-units.pftrace" 2>/dev/null || [ $? -eq 3 ]
order="order by s.track_id, s.ts, s.depth"
for t in default:rec/trace.pftrace.gz small-units:small-units.pftrace; do
  "$tp" -q /dev/stdin "$out/${t#*:}" >"$out/${t%%:*}.shape" 2>/dev/null <<SQL
select s.track_id, s.depth, s.name from slice s $order;
SQL
  "$tp" -q /dev/stdin "$out/${t#*:}" >"$out/${t%%:*}.times" 2>/dev/null <<SQL
select s.ts, s.dur from slice s $order;
SQL
done
if ! cmp -s "$out/default.shape" "$out/small-units.shape"; then
  diff "$out/default.shape" "$out/small-units.shape" | head -20
  echo "FAIL: decoding in small units gives other slices ($out)"
  exit 1
fi
moved=$(paste -d, "$out/default.times" "$out/small-units.times" | awk -F, -v max=1000 '
  NR > 1 { d = $1 - $3; e = $2 - $4; if (d < 0) d = -d; if (e < 0) e = -e; if (d > max || e > max) n++ }
  END { print n + 0 }')
if [ "$moved" -gt 0 ]; then
  echo "FAIL: decoding in small units moves $moved slices by more than 1us ($out)"
  exit 1
fi
echo "ok ($out)"
