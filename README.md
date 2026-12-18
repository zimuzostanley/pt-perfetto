# pt-perfetto

pt-perfetto records a program with Intel Processor Trace (PT) and turns the
trace into a [Perfetto](https://perfetto.dev) trace: every function call the
program made, as nested slices with sub-microsecond timing on each thread's
track, next to the usual system data (scheduling, thread state, CPU
frequency, memory). It also writes a pprof profile with exact call counts
and times.

User code, kernel code, or both. One program (a command, `-p`, `-t`) or the
whole machine (`-a`).

Example: [trace_processor loading a trace and running a query](https://github.com/zimuzostanley/pt-perfetto/releases/download/example-trace/trace_processor-user-kernel.pftrace.gz),
1.4 s of user and kernel code (8 MB; open it in
[ui.perfetto.dev](https://ui.perfetto.dev)). It holds the PT slices only; a
normal recording also has the system trace around them.

## Intel PT in brief

PT is a hardware feature of Intel CPUs (Broadwell and later). While enabled,
the CPU writes a compressed log of the control flow it executes into a memory
buffer, without stopping the program. It only records what cannot be worked
out from the code itself:

- one bit per conditional branch (taken or not),
- the target of each indirect branch, indirect call and return,
- where tracing starts and stops (e.g. entering and leaving the kernel),
- timestamps (the full TSC now and then, small periodic timing packets in
  between),
- sync points every few kilobytes, where a decoder can start.

A decoder ([libipt](https://github.com/intel/libipt)) replays this against the
exact binaries that ran and recovers every instruction executed, in order.
pt-perfetto turns that instruction stream into calls and returns, then into
slices.

The cost is volume, not CPU: a busy core produces hundreds of MB of trace per
second (here, 1 GB for a 1.4 s run of trace_processor). When the buffer
cannot drain fast enough the CPU drops data and says so; those gaps show up on
an "Intel PT trace loss" track, along with anything else not decoded or left
out, and the stops of a CPU in firmware (SMIs), which cycle-accurate timing
reveals. Recordings are therefore seconds long, and
decoding takes a while (about 40x the recorded time on all cores of a laptop).

## Compared with stack sampling

A sampling profiler (perf record -g, simpleperf, gperftools) stops each thread
every millisecond or so and records its stack. That is cheap and fine for
"where does the time go overall", but it is a statistical picture:

| | stack sampling | Intel PT (this tool) |
|---|---|---|
| what you get | stacks at sample points | every call and return |
| short functions | missed or blurred | all of them, timed |
| call counts | no | exact |
| order of events | no | yes: what ran before what |
| one slow call among many fast ones | averaged away | visible |
| kernel time inside a call | as samples | as nested kernel slices (page faults, syscalls, interrupts) |
| overhead | low | low CPU, high memory bandwidth |
| recording length | minutes to hours | seconds |

PT is useful once sampling has told you roughly where to look: it shows
exactly what one slow request, frame or query did, call by call, and why it
differs from a fast one. With kernel tracing it shows what each page fault or
syscall cost at the point it happened.

## Requirements

- Linux on x86-64, with an Intel CPU with PT
  (`/sys/bus/event_source/devices/intel_pt` exists). Not inside most VMs.
- `perf` (linux-tools) and the libipt runtime (`libipt2` on Debian/Ubuntu).
- Rust 1.83 or later to build.
- For the system trace: `tracebox` from Perfetto (on `PATH`, or `--tracebox`).
  Without it you get PT slices only.
- For `verify`: `trace_processor_shell` from Perfetto.

Tested on Ubuntu with kernel 6.11, perf 6.11, libipt 2.0.6, on an i5-8350U.

## Build

```sh
cargo build --release
```

The binary is `target/release/pt-perfetto`.

## Permissions

- User-space tracing needs `kernel.perf_event_paranoid <= 0`, or root.
- Kernel tracing (`--scope kernel|both`) needs root: perf copies the kernel's
  code from `/proc/kcore` so that it can be decoded.
- The system trace (ftrace) needs root.

`tools/sysctl-setup.sh` lowers `perf_event_paranoid` and `kptr_restrict` until
the next reboot. In practice it is simplest to record with `sudo`;
`record` hands the output back to the invoking user, and a command given after
`--` runs as that user, not as root.

## Usage

Record a command, user code only (the default):

```sh
sudo pt-perfetto record -o rec -- ./my_program --some-flag
```

User and kernel code:

```sh
sudo pt-perfetto record --scope both -o rec -- ./my_program
```

Attach to running threads for 2 seconds, or trace everything on the machine:

```sh
sudo pt-perfetto record -p 1234 --duration 2 -o rec
sudo pt-perfetto record -a --scope both --duration 1 -o rec
```

Decode, then check the result against the scheduler's own record:

```sh
pt-perfetto decode rec   # writes rec/trace.pftrace.gz and rec/trace.pb.gz
pt-perfetto verify rec
```

Open `rec/trace.pftrace.gz` in [ui.perfetto.dev](https://ui.perfetto.dev). Each
traced thread has a track named after it with the call slices (category `user`
or `kernel`), under the thread's usual tracks. Query them with SQL in the UI or
with `trace_processor_shell`.

The profile works with pprof, including diffs between two runs:

```sh
pprof -http=: rec/trace.pb.gz
pprof -diff_base before.pb.gz after.pb.gz
```

Useful options:

- `--aux SIZE` (record): the per-CPU trace buffer, default `64M`. Raise it if
  the loss track shows `aux_buffer_full` (perf could not keep up). An
  `overflow` is the CPU's own buffer; a bigger AUX buffer does not help, but
  `--cyc off` (less trace) does.
- `--min-dur DUR` (decode): slices shorter than this are left out of the trace
  (not the profile), default `1us`; `0` keeps all.
- `--syscalls on|off` (record): syscall events in the system trace. Off by
  default when tracing the kernel, which shows every syscall anyway.

`pt-perfetto` with no arguments prints the full usage. Exit code 3 means the
output was written but something looks wrong (lost data, decode errors); the
report printed by `decode` says what.

## Limitations

- Decoding needs the exact files that ran. Do not rebuild or replace a traced
  binary before decoding its recording; pt-perfetto detects it (by build-id or
  inode) and leaves that code out.
- Symbols come from the binaries (or their separate debug files). Code without
  symbols is named `binary+offset`.
- JIT-compiled code is not decoded.
- Recording is short and the data is large: see "Intel PT in brief".

## How it works

[DESIGN.md](DESIGN.md) covers the pipeline: how the trace is cut into units and
decoded in parallel, how each byte of trace is attributed to a thread, how
calls, returns, interrupts, context switches and lost data become a call
stack, and how timestamps are assigned.

## Tests

```sh
cargo test
```

The end-to-end test records `tests/e2e/callgraph.c` (threads calling known
functions a known number of times while migrating between CPUs) and checks
the decoded trace against what the program does: exact call counts, nesting
across migrations, kernel entry points, that decoding in tiny units gives the
same slices as the default, and `verify` against the system trace. It also
records `tests/e2e/gotchas.cc`, built with optimisation, whose control flow
breaks call/return pairing (tail calls, PLT stubs, libc calling back,
`longjmp`, C++ exceptions, a signal handler, a `swapcontext` coroutine), and
checks the exact tree. It needs
`trace_processor_shell` and `tracebox` on `PATH`, and root, because kernel
tracing and the system trace do:

```sh
sudo TRACEBOX=$(command -v tracebox) tests/e2e/record-root.sh out
for d in out/*-*; do REUSE=1 tests/e2e/run.sh $d; done
```

That records every mode: `SCOPE-TARGET`, with scope `user`, `kernel` or
`both` (`--scope`), and target `task` (the program's threads) or `system`
(every task, `-a`). With kernel code only, the check is that each worker
makes its syscalls, and gotchas.cc is not checked.

## License

Apache 2.0; see [LICENSE](LICENSE). `third_party/intel-pt.h` is from
[libipt](https://github.com/intel/libipt) (BSD-3-Clause, notice in the file).
