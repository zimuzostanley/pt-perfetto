# pt-perfetto design

Record Intel PT next to a normal Perfetto system trace, decode PT into exact
nested function-call slices, and merge them into that trace so call stacks sit
under the right thread next to sched/wakeup/thread-state, CPU frequency and
memory counters, down into the kernel. Primary use: finding optimisation
opportunities (first target: `trace_processor_shell`).

## Commands

```
pt-perfetto record [-o DIR] [--scope user|kernel|both] [--syscalls on|off] [--duration SECS]
                   [--aux SIZE] [--tracebox PATH] (-p PID[,PID..] | -t TID[,TID..] | [-a] [-- CMD...])
pt-perfetto decode DIR [-o OUT.pftrace[.gz]] [--min-dur DUR] [-j THREADS]
pt-perfetto verify DIR|TRACE.pftrace.gz [--tp trace_processor_shell]
```

`record` writes one directory:

| file             | content                                                              |
|------------------|----------------------------------------------------------------------|
| `pt.data`        | `perf record --buildid-mmap -e intel_pt/cyc=1,mtc=1,mtc_period=3,tsc=1/{u,k,}` (`cyc=0` with `--cyc off`, or where the CPU has no CYC), per-cpu AUX buffers; with kernel tracing a directory that also holds `kcore_dir/` (the kernel's code and kallsyms) |
| `system.pftrace` | Perfetto: sched switch/waking, thread state, syscalls (by default only without kernel tracing, which shows them; `--syscalls on|off`), irq, cpufreq, idle, rss_stat, process memory; streamed to disk every second |
| `clock.txt`      | (tsc, boottime_ns) pairs sampled before and after recording         |
| `vdso.so`        | this kernel's vdso image                                             |
| `saved/`         | copies of ELF files that traced tasks run but that are not at their path: deleted (replaced by an update), or in another mount namespace (containers); from `/proc/PID/map_files` (needs root), named `INODE-PATH`. Decode uses the file at the path or a copy, whichever has the recorded build-id |
| `meta.txt`, `perfetto.cfg`, `tracebox.log` | the command line, scope and system-wide flag; the Perfetto config, tracebox's log |

`--scope` picks user code (default), kernel code or both. Kernel tracing needs
root: perf copies the kernel's code from `/proc/kcore`. `-a` traces every task
(per cpu), while CMD runs or until Ctrl-C / `--duration`.

With `-- CMD`, the command starts held at a barrier, perf attaches and enables
PT, and only then is the command exec'd: tracing covers it from its first
instruction. If anything fails before that, the command never runs.

`decode` writes `OUT` (system trace + PT slices) and a pprof profile next to
it, `OUT` with `.pftrace[.gz]` replaced by `.pb.gz` (exact call counts and
self/total time, from the unfiltered stream). `--min-dur`
(default 1us) drops shorter slices from the trace only.
`verify` checks, per thread, that slice boundaries lie inside that thread's
Running intervals and that user code's lie outside its syscalls (when
recorded). Compare two runs with
`pprof -diff_base before.pb.gz after.pb.gz`.

## Pipeline

```
perf.rs       perf.data: attrs, sideband, AUX chunks, AUX records
units.rs      AUX streams -> units cut at PSBs; which thread wrote each byte
addrspace.rs  per-process address spaces (one per exec) and the kernel -> binaries, code bytes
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
can start decoding from scratch. Units decode on a thread pool, earliest first
(by the TSC of their first PSB); at most 2 x threads units are decoded ahead of
the consumer, which bounds memory, and the unit the consumer waits for always
goes next.

Past its last packet a decoder keeps going through code that needs no packets
(direct calls and jumps) up to the first branch that does. The next unit
starts at its PSB's FUP ip, earlier on that same path, so a unit stops
decoding where the next one starts. Decoding in units of any size gives the
same slices (the e2e test checks with a unit per PSB); only times can differ,
by up to a timing-packet interval: at a unit's end libipt has the last MTC,
not yet the next PSB's TSC.

### Thread attribution

Per task (`-p`, `-t`, CMD), perf stops PT at every context switch and closes
the task's data with a `PERF_RECORD_AUX` carrying its tid, so each AUX byte
range belongs to exactly one thread. Each PT restart (TIP.PGE) starts a new
run, attributed by the byte offset where it starts. The switch sideband is a
fallback only (counted).

System-wide (`-a`), PT never stops: a run starts at a sync point with the task
the switch records say is running, and with kernel tracing a new run starts
at every entry to `__switch_to`, for the task the next switch record names.
perf writes the switch-out record before `__switch_to` and the switch-in
record after it. A run that starts between the two is the old task's until
it reaches `__switch_to`; if it reaches the switch-in record's time first, it
started after `__switch_to`, and is the new task's from its start.
The idle task (tid 0 on every cpu) is one task per cpu (`swapper/N`).

A thread runs on one cpu at a time, so merging runs from all cpus by their
first timestamp orders each thread's execution.

### Address spaces and exec

Each process has an address space per exec: its mappings since the exec (or
since perf saw it). A run decodes in the space current at its start. With
kernel tracing a run can go on through an exec; the run moves to the new space
at the exec's page-table switch, or at the first page-table switch after the
exec record (the way back to user code, under page-table isolation). The
stack builder ends the old program's frames when the new program's first user
code runs. A binary is a path plus the identity of the mapped file (build-id,
else inode): containers map other files at the same paths. A file that is not
the one mapped is not decoded at all (decode errors show where it ran).

Kernel code comes from perf's kcore copy, mapped in every space, with
kallsyms for names.

### Elements

An element is a run of blocks in one function with no call, return or trace
event inside:

```
Element { ts, item: Code { func, entry, ip, ninsn, end, kernel } | Resume | SwitchedIn | Pause | Lost(loss) }
end = Next | Call{ret} | Ret | Syscall{ret} | Interrupt{ret} | Iret
```

`FuncKey = (binary, function start)`: a symbol start, or for code without
symbols the address that entered it (such code spans the gap between the
functions with symbols around it). `.cold`/`.part.N` symbols map to their
parent. A symbol without a size ends at the next symbol or the end of its
section. PLT stubs are named `foo@plt` from the dynamic relocation of the GOT
slot they jump through (for an ifunc, the exported ifunc at the resolver).
Inlined functions are not shown: the trace has no event for entering one.

### Timing

`pt_blk_time` (TSC refined by MTC inside libipt) after each block is the raw
time. Elements sharing a raw time are spread linearly by instruction count up
to the next distinct raw time. After a restart the raw time is stale until the
next timing packet; those elements take the first fresh time. tsc -> ns is a
linear fit of `clock.txt` (BOOTTIME). Times are clamped non-decreasing within
a unit; clamps are counted. CYC packets are on by default (`record --cyc off`
turns them off): libipt then refines the raw time between MTCs by cycle
count, calibrated against MTCs and following frequency changes (CBR packets),
so fewer elements share one raw time, and the shares follow execution, stalls
included. They add trace bandwidth: more risk of internal overflows.

libipt's estimate can run ahead (e.g. across a deep C-state) and be set back by
the next timing packet. An event (e.g. an overflow) stamped with the
overestimate would hold every later element of the unit at it (the clamp), so
an event's time is capped at libipt's clock when it is delivered. Without CYC,
a stretch with no timing packets at all (the CPU stopped, e.g. in SMM) is
indistinguishable from slow code: the elements before it are spread over it.

With CYC, such stops are found (`ipt::stopped`, a pass over each unit's
packets): between crystal-clock readings (MTCs, and the TMA after a TSC, which
is where a stop usually ends) the time that passed is compared with the time
the CYC packets account for at the last CBR's frequency; at least 1 us more is
a stop. Readings are compared only while tracing is on (MTCs and CYCs go on
while it is off, e.g. in the kernel when tracing user code); tracing going
off or on, and overflows, restart the comparison. Perf turning PT off at a
task switch leaves nothing in the trace, and turning it on again sends TSC,
TMA and CBR as a stop does: a stop whose next packet of code is a TIP.PGE is
that, not a stop. MTCs carry 8 bits of the crystal clock, so a stop of 256
MTC ticks or more is measured short by multiples of that (it is still found
unless it is nearly exactly a multiple). The decoder marks a stop at the jump of libipt's clock
that takes its time (libipt reads ahead, so that comes a little after the
stop's packet, and by the third reading after it), from the reading before
the jump. In the idle task the core stops in C-states and that is not marked.
A stop followed by a CBR with a new ratio is a frequency change; others are
most likely SMIs (or an I/O-port delay: `out` to port 0x80 stalls the core
too). Nothing is lost: the thread's slices go on across the stop.

### Call stacks

- CALL pushes (callee, ret_addr). RET pops to the frame whose ret_addr
  matches; else to the nearest frame in the target function (longjmp, unwind).
- A jump into another function replaces the top frame (tail call), unless it
  lands inside (not at the entry of) the function of a frame further down:
  then it pops to that frame (glibc's longjmp and exception landing pads are
  jumps). Entries are only ever called or jumped to, never returned to.
- A RET that matches nothing, landing on a function entry or out of a frame
  whose caller we know, is a jump in disguise (`push addr; ret`, retpolines,
  `swapcontext`): the target replaces the top frame. A coroutine resumed this
  way shows as a new slice under whoever resumed it; switching back returns
  to the resumer's frame by address.
- A clean restart (syscall, interrupt, switch) keeps the stack. Resuming
  where the kernel was entered continues there (the branch that led there
  completed); in a deeper frame's function closes the frames above it;
  somewhere else pushes an asynchronous frame (a signal handler). A return
  from the kernel to somewhere other than where it was entered (signal
  delivery, `rt_sigreturn`) is placed the same way.
- An unmatched RET out of an asynchronous frame is the handler returning into
  the sigreturn trampoline, which replaces it until the interrupted code
  resumes. An unmatched RET out of the bottom frame adopts the caller. If tracing
  started below it, the caller spans everything closed at the bottom so far;
  if we saw the program start (an exec), its call was lost in a gap and it
  starts when seen.
- A call into the middle of the calling function is a jump (the kernel's
  return-stack-buffer stuffing; `call 1f; 1: pop`).
- libipt ends a block with a call or return only once it has executed, so
  an interrupt right after one (e.g. a page fault on the first instruction
  of the called function) was taken at its destination: the call or return
  is kept, and the interrupt is attributed to the destination.
- Kernel entries (syscall, interrupt, exception) push a floor that returns
  never cross; `iret`/`sysret` closes the innermost, and any move from
  kernel to user code closes them all. An interrupt whose return address is
  the innermost entry's was taken at its `iret`, which completed. Jumps
  between labels of the entry assembly (`.entry.text`) stay in one frame.
- A task switched back in inside the kernel (per task: PT restarts in the
  scheduler; `-a`: at `__switch_to`) closes the switch-out path above
  `__schedule` at the pause, and is somewhere in the switch-in path, whose
  callers were never seen: returns into them replace the top frame until one
  returns into `__schedule`.
- Lost data keeps the stack: the frames below the gap are most likely still
  there. A return into a caller that was called during the gap replaces the
  top frame; frames that returned during the gap close at the next return into
  one of their callers (late by at most the gap).

### Output

One `TrackDescriptor` per thread with `ThreadDescriptor{pid,tid}` (per-cpu idle
tasks: a named track) and a child track named like the thread for the slices,
set as the sequence's default track (the system trace's syscall slices are on
the thread track; kernel slices would interleave with them), interned
`EventName`s, categories `user` / `kernel`, and an "Intel PT trace loss" track:
one row of slices, one per stretch of time with something missing or not as
traced (on any thread or cpu; overlapping ones merged), named by the worst
kind in it. Its args: `causes`, and per cause `<cause>.threads`, `.cpus`,
`.count` and `.detail` (so a thread that only stopped is not listed as having
lost data where the stop overlaps another thread's loss):

| name | causes |
|---|---|
| `data_loss` | `overflow` (the cpu's PT buffer), `aux_buffer_full` (perf's), `aux_data_missing`, `perf_records_lost` (sideband: mmaps, switches) |
| `not_decoded` | `decode_error` (libipt's message in `detail`), `unsynced_bytes` (skipped before a unit's first PSB) |
| `dropped` | `unattributed_run` (code of no known thread: not shown), `untimed_run` (no timing: shown at the time before) |
| `cpu_stopped` | `smi_or_unknown`, `frequency_change` (see Timing; nothing lost) |

A loss on a thread runs from the last traced time before the gap to the first
after it. Serialized `Trace` messages concatenate, so
merge = system trace bytes + PT packets. Gzip output is independent 4 MiB gzip
members compressed in parallel (a valid gzip file). Written to `.tmp`, renamed
on success.

Exit codes: 0 clean, 1 fatal, 2 usage, 3 written but suspicious (empty, decode
errors, lost data, unattributed runs).
