# pt-perfetto design

Record Intel PT next to a normal Perfetto system trace, decode PT into exact
nested function-call slices, and merge them into that trace so call stacks sit
under the right thread next to sched/wakeup/thread-state, CPU frequency and
memory counters. Primary use: finding optimisation opportunities in user-space
programs (first target: `trace_processor_shell`).

## Commands

```
pt-perfetto record [-o DIR] [--duration S] (-p PID | -- CMD...)
pt-perfetto decode DIR [-o OUT.pftrace.gz] [--min-dur NS]
pt-perfetto verify OUT.pftrace.gz
```

`record` writes one directory:

| file             | content                                                              |
|------------------|----------------------------------------------------------------------|
| `pt.data`        | `perf record -e intel_pt/cyc=1,mtc=1,tsc=1,noretcomp=1/u`, per task  |
| `system.pftrace` | Perfetto: sched switch/waking, thread state, syscalls, irq, cpufreq, idle, rss_stat, process memory |
| `clock.txt`      | (tsc, boottime_ns) pairs sampled before and after recording         |
| `vdso.so`        | this kernel's vdso image                                             |

`decode` writes `OUT.pftrace.gz` (system trace + PT slices) and `OUT.pb.gz`
(pprof: exact call counts and self/total time, from the *unfiltered* stream).
`verify` checks slices against sched ground truth with `trace_processor_shell`.
Compare two runs with `pprof -diff_base before.pb.gz after.pb.gz`.

Not in v1: kernel tracing, system-wide (`-a`) recording.

## Pipeline

```
perf.rs       perf.data: attrs, sideband, AUX chunks, AUX records
addrspace.rs  per-pid executable mappings -> binaries, libipt images, code bytes
symbols.rs    ELF symbol tables, demangling, function ranges
ipt.rs        libipt FFI (the only unsafe code besides mmap)
x86.rs        length/class of the last instruction of a block
decode.rs     AUX range -> Elements with final ns timestamps (+ timing.rs)
stack.rs      Elements -> slices (pure, no I/O)
writer.rs     Perfetto output appended to system.pftrace, atomic write
pprof.rs      unfiltered slice stream -> pprof profile
verify.rs     SQL checks through trace_processor_shell
record.rs     orchestrates perf + tracebox
```

### Work units and thread attribution

perf records `intel_pt` per task with per-cpu AUX buffers. When a task is
scheduled out its PT data is closed by a `PERF_RECORD_AUX` carrying that task's
tid, so each AUX byte range belongs to exactly one thread. A range is one work
unit: decoded independently (rayon), synced at its first PSB. A thread's
ranges are ordered by time and fed to its stack builder in order.

### Elements

An element is a maximal run of blocks in one function with no call, return or
trace event inside:

```
Element { func: FuncKey, start_ns, ninsn, end: Call{ret_addr} | Ret{to} | Jump | Next, kind }
kind = Range | Resume (clean restart) | Lost (overflow, truncated, decode error)
```

`FuncKey = (binary, function start)`: a symbol start, or for code without
symbols the call target that entered it. It is a value, so output does not
depend on thread count. `.cold`/`.part.N` symbols map to their parent.

### Timing

`pt_blk_time` (TSC refined by MTC/CYC inside libipt) after each block is the
raw time. Elements sharing a raw time are spread linearly by instruction count
up to the next distinct raw time. After a restart the raw time is stale until
the next timing packet; those elements take the first fresh time. tsc -> ns is
a linear fit of `clock.txt` (BOOTTIME). Times are clamped non-decreasing per
range; clamps are counted.

### Call stacks

- CALL pushes (callee, ret_addr). RET pops to the frame whose ret_addr
  matches; else to the nearest frame in the target function (longjmp, unwind).
- An unmatched RET adopts the caller below the stack only while the stack
  bottom is unknown (attached mid-run, or after loss). Otherwise it is a jump.
- A jump into another function replaces the top frame (tail call).
- A clean restart (syscall, interrupt, switch) keeps the stack. If execution
  resumes in a deeper frame's function, frames above it are closed.
- Lost data closes the stack at the loss point; the bottom becomes unknown.
- Slices shorter than `--min-dur` are not written (pprof still sees them).

### Output

One `TrackDescriptor` per thread with `ThreadDescriptor{pid,tid}`, interned
`EventName`s, and an "Intel PT trace loss" track. Serialized `Trace` messages
concatenate, so merge = system trace bytes + PT packets. Written to `.tmp`,
renamed on success.

Exit codes: 0 clean, 1 fatal, 2 usage, 3 written but suspicious (empty, decode
errors, code mismatches, high loss).
