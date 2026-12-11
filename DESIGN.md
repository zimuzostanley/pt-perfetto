# pt-perfetto design

Record Intel PT next to a normal Perfetto system trace, decode PT into exact
nested function-call slices, and merge them into that trace so call stacks sit
under the right thread next to sched/wakeup/thread-state, CPU frequency and
memory counters. Primary use: finding optimisation opportunities in user-space
programs (first target: `trace_processor_shell`).

## Commands

```
pt-perfetto record [-o DIR] [--duration SECS] [--aux SIZE] [--tracebox PATH]
                   (-p PID[,PID..] | -t TID[,TID..] | -- CMD...)
pt-perfetto decode DIR [-o OUT.pftrace[.gz]] [--min-dur DUR] [-j THREADS]
pt-perfetto verify DIR|TRACE.pftrace.gz [--tp trace_processor_shell]
```

`record` writes one directory:

| file             | content                                                              |
|------------------|----------------------------------------------------------------------|
| `pt.data`        | `perf record -e intel_pt/cyc=0,mtc=1,mtc_period=3,tsc=1,noretcomp=1/u`, per-cpu AUX buffers |
| `system.pftrace` | Perfetto: sched switch/waking, thread state, syscalls, irq, cpufreq, idle, rss_stat, process memory; streamed to disk every second |
| `clock.txt`      | (tsc, boottime_ns) pairs sampled before and after recording         |
| `vdso.so`        | this kernel's vdso image                                             |
| `meta.txt`, `perfetto.cfg`, `tracebox.log` | the command line, the Perfetto config, tracebox's log |

With `-- CMD`, the command starts held at a barrier, perf attaches and enables
PT, and only then is the command exec'd: tracing covers it from its first
instruction. If anything fails before that, the command never runs.

`decode` writes `OUT` (system trace + PT slices) and `OUT.pb.gz` (pprof: exact
call counts and self/total time, from the unfiltered stream). `--min-dur`
(default 1us) drops shorter slices from the trace only.
`verify` checks, per thread, that slice boundaries lie inside that thread's
Running intervals and outside its syscalls. Compare two runs with
`pprof -diff_base before.pb.gz after.pb.gz`.

Not yet: kernel tracing, system-wide (`-a`) recording.

## Pipeline

```
perf.rs       perf.data: attrs, sideband, AUX chunks, AUX records
units.rs      AUX streams -> units cut at PSBs; which thread wrote each byte
addrspace.rs  per-pid executable mappings -> binaries, code bytes, exec times
symbols.rs    ELF symbol tables, demangling, function ranges
ipt.rs        libipt FFI
x86.rs        length/class of the last instruction of a block
decode.rs     unit -> runs of Elements with final ns timestamps (+ timing.rs)
pipeline.rs   units decoded on all cpus, merged back in time order
stack.rs      Elements -> slices (pure, no I/O)
writer.rs     Perfetto output appended to system.pftrace; gzip on all cpus
pprof.rs      unfiltered slice stream -> pprof profile
verify.rs     SQL checks through trace_processor_shell
record.rs     orchestrates perf + tracebox
```

```
units -> decoder threads (-j) -> merge by time -> stack builders -> writer thread -> gzip threads
                                                                \-> pprof
```

### Units and parallel decoding

perf writes one AUX byte stream per cpu. Gaps between its chunks are lost data
(`Lost(Missing)`), as is the end of a truncated AUX record (`Lost(Truncated)`).
Each contiguous segment is cut into ~1 MiB units at PSB packets, where libipt
can start decoding from scratch. Units decode on a thread pool, earliest
first; at most 2 x threads units are decoded ahead of the consumer, which
bounds memory, and the unit the consumer waits for always goes next.

Past its last packet a decoder keeps going through code that needs no packets
(direct calls and jumps) up to the first branch that does. The next unit
starts at its PSB's FUP ip, earlier on that same path, so a unit stops
decoding where the next one starts. Decoding in units of any size gives the
same slices (the e2e test checks with a unit per PSB).

### Thread attribution

perf records `intel_pt` per task. When a task is scheduled out, perf closes its
PT data with a `PERF_RECORD_AUX` carrying that task's tid, so each AUX byte
range belongs to exactly one thread. Each PT restart (TIP.PGE) starts a new
run, attributed by the byte offset where it starts. The switch sideband is a
fallback only (counted). Runs before their process's last exec ran in an
image that is gone and are dropped (e.g. the launcher before the workload).

A thread runs on one cpu at a time, so merging runs from all cpus by their
first timestamp orders each thread's execution.

### Elements

An element is a run of blocks in one function with no call, return or trace
event inside:

```
Element { ts, item: Code { func, entry, ip, ninsn, end } | Resume | Pause | Lost(loss) }
end = Next | Call{ret} | Ret | Syscall{ret} | Interrupt{ret} | Iret
```

`FuncKey = (binary, function start)`: a symbol start, or for code without
symbols the address that entered it. `.cold`/`.part.N` symbols map to their
parent.

### Timing

`pt_blk_time` (TSC refined by MTC inside libipt) after each block is the raw
time. Elements sharing a raw time are spread linearly by instruction count up
to the next distinct raw time. After a restart the raw time is stale until the
next timing packet; those elements take the first fresh time. tsc -> ns is a
linear fit of `clock.txt` (BOOTTIME). Times are clamped non-decreasing per
run; clamps are counted. No CYC packets: on trace_processor they caused 7x
more internal overflows for no better timing.

### Call stacks

- CALL pushes (callee, ret_addr). RET pops to the frame whose ret_addr
  matches; else to the nearest frame in the target function (longjmp, unwind).
- A jump into another function replaces the top frame (tail call).
- A clean restart (syscall, interrupt, switch) keeps the stack. Resuming in a
  deeper frame's function closes the frames above it; resuming somewhere
  else pushes an asynchronous frame (a signal handler).
- An unmatched RET out of an asynchronous frame is the handler returning into
  the sigreturn trampoline, which replaces it until the interrupted code
  resumes. An unmatched RET out of the bottom frame adopts the caller (tracing
  started below it); the caller spans everything closed at the bottom so far.
- Lost data keeps the stack: the frames below the gap are most likely still
  there. A return into a caller that was called during the gap replaces the
  top frame; frames that returned during the gap close at the next return into
  one of their callers (late by at most the gap).

### Output

One `TrackDescriptor` per thread with `ThreadDescriptor{pid,tid}`, set as the
sequence's default track, interned `EventName`s, and an "Intel PT trace loss"
track. Serialized `Trace` messages concatenate, so merge = system trace bytes
+ PT packets. Gzip output is independent 4 MiB gzip members compressed in
parallel (a valid gzip file). Written to `.tmp`, renamed on success.

Exit codes: 0 clean, 1 fatal, 2 usage, 3 written but suspicious (empty, decode
errors, lost data, unattributed runs).
