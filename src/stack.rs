//! Call-stack reconstruction: a time-ordered stream of decoded elements for
//! one thread becomes closed, properly nested function slices.
//!
//! Pure logic, no I/O and no symbols: everything is keyed by `FuncKey`.

use crate::addrspace::{is_kernel, FuncKey};
use crate::util::FastMap;

/// How a run of code inside one function ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Fell through or jumped; the next code may be in another function.
    Next,
    Call {
        ret: u64,
    },
    Ret,
    /// `syscall`/`int n`: enters the kernel, returns to `ret`.
    Syscall {
        ret: u64,
    },
    /// Interrupt or exception taken at this point; returns to `ret`.
    Interrupt {
        ret: u64,
    },
    /// `iret`/`sysret`.
    Iret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Loss {
    /// PT buffer overflow inside the CPU.
    Overflow,
    /// AUX buffer full: perf dropped data.
    Truncated,
    /// Bytes missing between AUX chunks.
    Missing,
    /// libipt decode error (`pt_error_code`, made positive).
    Decode(i32),
    /// Bytes before the first sync point (PSB) of a unit, with nothing lost
    /// before it that would explain them.
    Unsynced,
    /// Code whose thread is unknown; not output.
    Unattributed,
    /// A run without any timing; output at the time before it.
    Untimed,
    /// Time passed while the core ran (almost) no cycles, outside the idle
    /// task, with no frequency change after: firmware (SMI) most likely.
    /// Nothing is lost from the trace.
    CpuStopped,
    /// As `CpuStopped`, followed by a new core frequency: the core stops
    /// while its clock changes.
    FrequencyChange,
    /// perf lost this many sideband records (mmaps, switches, AUX ranges).
    RecordsLost(u64),
}

/// A loss for the loss track: from `begin` to `end` (ns), on a thread and/or
/// cpu where known.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LossMark {
    pub begin: u64,
    pub end: u64,
    pub tid: Option<i32>,
    pub cpu: Option<i32>,
    pub loss: Loss,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Item {
    /// Code executed inside one function.
    Code(Code),
    /// Tracing restarted without losing data (after syscall, interrupt, switch).
    Resume,
    /// The task was switched back in inside traced kernel code: it goes on
    /// where it was switched out, with no break in tracing.
    SwitchedIn,
    /// Tracing stopped cleanly.
    Pause,
    Lost(Loss),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Code {
    /// Function containing `ip`, if the binary has symbols.
    pub func: Option<FuncKey>,
    /// `ip` as a key; names a frame entered here when there are no symbols.
    pub entry: FuncKey,
    pub ip: u64,
    pub ninsn: u32,
    pub end: End,
    pub kernel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Element {
    /// Raw TSC from the decoder, then boottime ns once timed (`Timer::finish`);
    /// 0 when unknown.
    pub ts: u64,
    pub item: Item,
}

/// A closed slice, as delivered to sinks.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Slice {
    pub tid: i32,
    pub func: FuncKey,
    pub begin: u64,
    pub end: u64,
    pub depth: u32,
    pub self_ns: u64,
    /// Call path id in the shared `Trie`.
    pub node: u32,
}

/// Receives frames as they open and close. Closes are strictly LIFO per thread.
pub trait Sink {
    fn begin(&mut self, tid: i32, func: FuncKey, ts: u64);
    fn slice(&mut self, s: &Slice);
    /// Data was lost between `begin` (the last traced time before the gap)
    /// and `end` (the first after it).
    fn loss(&mut self, tid: i32, begin: u64, end: u64, loss: Loss);
}

/// Interns call paths: node = (parent node, function). Node 0 is the root.
pub struct Trie {
    pub nodes: Vec<(u32, FuncKey)>,
    index: FastMap<(u32, FuncKey), u32>,
}

impl Trie {
    pub fn new() -> Trie {
        Trie {
            nodes: vec![(
                0,
                FuncKey {
                    bin: u32::MAX,
                    addr: 0,
                },
            )],
            index: FastMap::default(),
        }
    }

    pub fn child(&mut self, parent: u32, func: FuncKey) -> u32 {
        *self.index.entry((parent, func)).or_insert_with(|| {
            self.nodes.push((parent, func));
            self.nodes.len() as u32 - 1
        })
    }

    /// Functions from the root down to `node`.
    #[cfg(test)]
    pub fn path(&self, mut node: u32) -> Vec<FuncKey> {
        let mut out = vec![];
        while node != 0 {
            out.push(self.nodes[node as usize].1);
            node = self.nodes[node as usize].0;
        }
        out.reverse();
        out
    }
}

#[derive(Debug, Clone)]
struct Frame {
    func: FuncKey,
    symbolized: bool,
    /// Expected return address; 0 if unknown.
    ret: u64,
    begin: u64,
    child_ns: u64,
    node: u32,
    /// Entered asynchronously (signal handler, or its return trampoline):
    /// no call was seen, so its return goes to an unknown place.
    async_entry: bool,
    kernel: bool,
}

/// Kernel entry (syscall, interrupt, exception). Returns never pop below `floor`.
#[derive(Debug, Clone)]
struct ExceptionFrame {
    floor: usize,
    ret: u64,
    /// Synchronous (syscall/trap) as opposed to an asynchronous interrupt.
    sync: bool,
    /// Kernel code was traced inside this entry.
    handler_seen: bool,
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub ret_by_addr: u64,
    pub ret_by_func: u64,
    pub ret_as_jump: u64,
    pub callers_adopted: u64,
    pub tail_calls: u64,
    /// Jumps back into a caller's body (longjmp, exception landing pads).
    pub jumps_into_caller: u64,
    pub resumed_in_place: u64,
    pub resumed_deeper: u64,
    pub resumed_elsewhere: u64,
    pub out_of_view_traps: u64,
    /// Tasks switched back in inside the kernel.
    pub kernel_switches: u64,
    pub losses: u64,
    /// Returns into callers whose frames were lost in a data loss.
    pub ret_into_lost: u64,
    /// Returns out of signal handlers (into the sigreturn trampoline).
    pub async_returns: u64,
    /// Elements earlier than the one before them (clamped): a sign of
    /// misattributed or misordered runs.
    pub backward_ts: u64,
}

impl Stats {
    pub fn add(&mut self, o: &Stats) {
        self.ret_by_addr += o.ret_by_addr;
        self.ret_by_func += o.ret_by_func;
        self.ret_as_jump += o.ret_as_jump;
        self.callers_adopted += o.callers_adopted;
        self.tail_calls += o.tail_calls;
        self.jumps_into_caller += o.jumps_into_caller;
        self.resumed_in_place += o.resumed_in_place;
        self.resumed_deeper += o.resumed_deeper;
        self.resumed_elsewhere += o.resumed_elsewhere;
        self.out_of_view_traps += o.out_of_view_traps;
        self.kernel_switches += o.kernel_switches;
        self.losses += o.losses;
        self.ret_into_lost += o.ret_into_lost;
        self.async_returns += o.async_returns;
        self.backward_ts += o.backward_ts;
    }
}

pub struct StackBuilder {
    tid: i32,
    frames: Vec<Frame>,
    exceptions: Vec<ExceptionFrame>,
    /// How the previous code element ended.
    pending: End,
    resumed: bool,
    /// Begin time and total duration of bottom frames closed while the bottom
    /// was unknown; a caller adopted later spans them.
    orphans: Option<(u64, u64)>,
    /// We saw the program start (at an exec), so it has no callers from
    /// before tracing.
    seen_start: bool,
    /// Stack depth at the last data loss, while frames above it may be
    /// missing callers (we saw neither their calls nor returns).
    loss_depth: Option<usize>,
    /// Data lost since the last code: (last traced time before it, cause).
    lost: Option<(u64, Loss)>,
    last_ts: u64,
    /// Time of the last code element (before any pause).
    last_code_ts: u64,
    /// Times of this task's execs not yet reached, latest first.
    execs: Vec<u64>,
    /// An exec happened: the old program's frames end when user code runs.
    exec_pending: bool,
    kernel: Kernel,
    pub stats: Stats,
}

/// What the stack builder knows about the traced kernel.
#[derive(Debug, Clone, Default)]
pub struct Kernel {
    /// `__schedule`: tasks switch out and back in below it.
    pub schedule: Option<FuncKey>,
    /// The entry assembly (`.entry.text`). Its labels (e.g. the shared
    /// return-to-user paths) are jumped between, not called: all one frame.
    pub entry_text: std::ops::Range<u64>,
}

impl StackBuilder {
    pub fn new(tid: i32, kernel: Kernel) -> StackBuilder {
        StackBuilder {
            tid,
            last_code_ts: 0,
            execs: vec![],
            exec_pending: false,
            kernel,
            frames: vec![],
            exceptions: vec![],
            pending: End::Next,
            resumed: false,
            orphans: None,
            seen_start: false,
            loss_depth: None,
            lost: None,
            last_ts: 0,
            stats: Stats::default(),
        }
    }

    /// Sets the times (ns, as element times) at which the task execs.
    pub fn with_execs(mut self, mut execs: Vec<u64>) -> Self {
        execs.sort_unstable_by(|a, b| b.cmp(a));
        self.execs = execs;
        self
    }

    pub fn push(&mut self, e: &Element, trie: &mut Trie, sink: &mut dyn Sink) {
        if e.ts < self.last_ts {
            self.stats.backward_ts += 1;
        }
        let ts = e.ts.max(self.last_ts);
        while self.execs.last().is_some_and(|&t| t <= ts) {
            self.execs.pop();
            self.exec_pending = true;
        }
        match e.item {
            Item::Code(c) => {
                if let Some((begin, loss)) = self.lost.take() {
                    sink.loss(self.tid, begin, ts, loss);
                }
                self.code(&c, ts, trie, sink);
                self.last_code_ts = ts;
            }
            Item::Resume | Item::SwitchedIn => self.resumed = true,
            Item::Pause => {}
            Item::Lost(loss) => {
                // The frames below the gap are most likely still there: keep
                // them and resume as after a clean restart. If they returned
                // during the gap, the next return into one of their callers
                // closes them (late by at most that long). Kernel state is not
                // kept: exception frames are dropped.
                // The gap runs from the last traced time to the next code.
                if self.lost.is_none() {
                    let begin = if self.last_ts == 0 { ts } else { self.last_ts };
                    self.lost = Some((begin, loss));
                }
                if let Some(ex) = self.exceptions.first() {
                    self.close_from(ex.floor, self.last_ts, sink);
                }
                self.exceptions.clear();
                self.pending = End::Next;
                self.resumed = true;
                self.loss_depth = Some(self.frames.len()).filter(|&d| d > 0);
                self.stats.losses += 1;
            }
        }
        self.last_ts = ts;
    }

    /// Closes every open frame at the last seen time.
    pub fn finish(&mut self, sink: &mut dyn Sink) {
        if let Some((begin, loss)) = self.lost.take() {
            sink.loss(self.tid, begin, self.last_ts, loss);
        }
        self.close_from(0, self.last_ts, sink);
    }

    fn floor(&self) -> usize {
        self.exceptions.last().map_or(0, |e| e.floor)
    }

    fn code(&mut self, c: &Code, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        if self.exec_pending && !c.kernel {
            // The first user code since an exec is the new program's: the
            // old program's stack (and the exec syscall) is gone.
            self.exec_pending = false;
            self.close_from(0, self.last_ts, sink);
            self.seen_start = true;
            self.exceptions.clear();
            self.pending = End::Next;
            self.resumed = false;
            self.loss_depth = None;
            self.orphans = None;
        }
        let mut pending = std::mem::replace(&mut self.pending, c.end);
        if !c.kernel && self.frames.last().is_some_and(|f| f.kernel) && self.floor() > 0 {
            // Kernel code only reaches user code by returning to user mode,
            // even where the block did not end in a classified `sysret`/`iret`.
            pending = End::Iret;
        }
        if std::mem::take(&mut self.resumed) {
            if pending == End::Iret {
                // Left the kernel, then tracing paused (kernel-only tracing).
                self.leave_kernel(!c.kernel, self.last_ts, sink);
                pending = End::Next;
            }
            self.resume(c, pending, ts, trie, sink);
        } else {
            match pending {
                End::Next => self.continue_or_jump(c, ts, trie, sink),
                // A call into the middle of the calling function is no call:
                // e.g. the kernel stuffing the return stack buffer
                // (FILL_RETURN_BUFFER), or `call 1f; 1: pop` to read the ip.
                End::Call { .. } if self.within_top(c) => self.continue_or_jump(c, ts, trie, sink),
                End::Call { ret } => self.push_frame(c, ret, ts, trie, sink),
                End::Ret => self.ret(c, ts, trie, sink),
                End::Syscall { ret } => self.enter_kernel(c, ret, true, ts, trie, sink),
                End::Interrupt { ret } => {
                    if self.exceptions.last().is_some_and(|ex| ex.ret == ret) {
                        // Interrupted at the `iret`: it completed, and the
                        // interrupt came before the next instruction.
                        self.leave_kernel(!is_kernel(ret), ts, sink);
                    }
                    self.enter_kernel(c, ret, false, ts, trie, sink)
                }
                End::Iret => self.iret(c, ts, trie, sink),
            }
        }
        if c.kernel {
            if let Some(ex) = self.exceptions.last_mut() {
                ex.handler_seen = true;
            }
        }
    }

    /// `c` is inside the top frame's function, not at its start.
    fn within_top(&self, c: &Code) -> bool {
        self.frames.last().is_some_and(|top| {
            c.func
                .is_some_and(|k| k == top.func && k.bin == c.entry.bin && k.addr != c.entry.addr)
        })
    }

    fn same_func(f: &Frame, c: &Code) -> bool {
        match c.func {
            Some(k) => f.func == k,
            // Without symbols we cannot see function boundaries inside a binary.
            None => !f.symbolized && f.func.bin == c.entry.bin,
        }
    }

    /// `c` is at the start of its function: it was called or jumped to, not
    /// returned or unwound to.
    fn at_entry(c: &Code) -> bool {
        c.func == Some(c.entry)
    }

    /// The innermost frame (above the kernel floor) in whose function's body
    /// `c` is: not at its entry.
    fn frame_in_body(&self, c: &Code) -> Option<usize> {
        if Self::at_entry(c) {
            return None;
        }
        (self.floor()..self.frames.len())
            .rev()
            .find(|&j| Self::same_func(&self.frames[j], c))
    }

    fn push_frame(&mut self, c: &Code, ret: u64, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        self.push_frame_as(c, ret, false, ts, trie, sink);
    }

    fn push_frame_as(
        &mut self,
        c: &Code,
        ret: u64,
        async_entry: bool,
        ts: u64,
        trie: &mut Trie,
        sink: &mut dyn Sink,
    ) {
        let func = c.func.unwrap_or(c.entry);
        let parent = self.frames.last().map_or(0, |f| f.node);
        if self.frames.is_empty() && self.orphans.is_none() && self.floor() == 0 {
            self.orphans = Some((ts, 0));
        }
        let node = trie.child(parent, func);
        self.frames.push(Frame {
            func,
            symbolized: c.func.is_some(),
            ret,
            begin: ts,
            child_ns: 0,
            node,
            async_entry,
            kernel: c.kernel,
        });
        sink.begin(self.tid, func, ts);
    }

    /// The top frame is replaced by `c`'s function, which inherits its return.
    fn replace_top(&mut self, c: &Code, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        let top = self.frames.last().expect("replace_top on an empty stack");
        let (ret, async_entry) = (top.ret, top.async_entry);
        self.close_from(self.frames.len() - 1, ts, sink);
        self.push_frame_as(c, ret, async_entry, ts, trie, sink);
    }

    fn continue_or_jump(&mut self, c: &Code, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        match self.frames.last() {
            Some(top) if self.frames.len() > self.floor() => {
                let in_entry = |ip| self.kernel.entry_text.contains(&ip);
                if Self::same_func(top, c) || in_entry(top.func.addr) && in_entry(c.ip) {
                    // Still in the same function.
                } else if let Some(j) = c.func.and(self.frame_in_body(c)) {
                    // Jumped back into a caller's body: longjmp, or unwinding
                    // to an exception landing pad. (Not for code without
                    // symbols, where a "function" is a whole binary.)
                    self.close_from(j + 1, ts, sink);
                    self.stats.jumps_into_caller += 1;
                } else {
                    // Tail call: the new function returns where the old one would have.
                    self.replace_top(c, ts, trie, sink);
                    self.stats.tail_calls += 1;
                }
            }
            _ => self.push_frame(c, 0, ts, trie, sink),
        }
    }

    fn ret(&mut self, c: &Code, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        let floor = self.floor();
        if let Some(i) = (floor..self.frames.len())
            .rev()
            .find(|&i| self.frames[i].ret == c.ip)
        {
            self.close_from(i, ts, sink);
            self.stats.ret_by_addr += 1;
            self.continue_or_jump(c, ts, trie, sink);
        } else if let Some(j) = self.frame_in_body(c) {
            // Returned past frames without matching addresses: longjmp, unwinding.
            self.close_from(j + 1, ts, sink);
            self.stats.ret_by_func += 1;
        } else if self.frames.len() > floor && self.frames.last().is_some_and(|f| f.async_entry) {
            // A signal handler returned into the sigreturn trampoline, which
            // stays on top until the interrupted code resumes.
            self.stats.async_returns += 1;
            self.replace_top(c, ts, trie, sink);
        } else if self
            .loss_depth
            .is_some_and(|d| self.frames.len() > d.max(floor))
        {
            // Returned into a caller lost in the gap: it takes the top frame's place.
            self.stats.ret_into_lost += 1;
            self.replace_top(c, ts, trie, sink);
        } else if floor == 0 && self.frames.len() <= 1 && !Self::at_entry(c) {
            self.adopt_caller(c, ts, trie, sink);
        } else {
            // A jump in disguise: `push addr; ret`, a retpoline, or a switch
            // to another stack (`swapcontext`). A frame whose caller we know
            // returning elsewhere is not a return to a caller we never saw.
            self.stats.ret_as_jump += 1;
            self.continue_or_jump(c, ts, trie, sink);
        }
    }

    /// We returned out of the bottom frame into a caller we never saw being
    /// called. If tracing started below it, it becomes the new bottom frame,
    /// spanning everything closed at the bottom so far. If we saw the program
    /// start, its call was lost in a gap: it starts now.
    fn adopt_caller(&mut self, c: &Code, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        self.close_from(0, ts, sink);
        self.loss_depth = None;
        // 1 ns before its first child, so it sorts first at equal timestamps;
        // its true start is before tracing began anyway.
        let (begin, child_ns) = match self.orphans {
            Some((b, ns)) if !self.seen_start => (b.saturating_sub(1), ns),
            _ => (ts, 0),
        };
        let func = c.func.unwrap_or(c.entry);
        let node = trie.child(0, func);
        self.frames.push(Frame {
            func,
            symbolized: c.func.is_some(),
            ret: 0,
            begin,
            child_ns,
            node,
            async_entry: false,
            kernel: c.kernel,
        });
        sink.begin(self.tid, func, begin);
        self.orphans = Some((begin, 0));
        self.stats.callers_adopted += 1;
    }

    fn enter_kernel(
        &mut self,
        c: &Code,
        ret: u64,
        sync: bool,
        ts: u64,
        trie: &mut Trie,
        sink: &mut dyn Sink,
    ) {
        if !c.kernel {
            // Kernel not traced: we only see user code continue.
            return self.continue_or_jump(c, ts, trie, sink);
        }
        self.exceptions.push(ExceptionFrame {
            floor: self.frames.len(),
            ret,
            sync,
            handler_seen: false,
        });
        self.push_frame(c, 0, ts, trie, sink);
    }

    fn iret(&mut self, c: &Code, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        let to_user = !c.kernel;
        let entry = if to_user {
            self.exceptions.first()
        } else {
            self.exceptions.last()
        };
        let expected = entry.map(|ex| ex.ret);
        self.leave_kernel(to_user, ts, sink);
        let in_top =
            !Self::at_entry(c) && self.frames.last().is_some_and(|f| Self::same_func(f, c));
        if expected.is_none_or(|ret| ret == c.ip) || in_top {
            // Back where the kernel was entered (or nearby: a restarted
            // syscall, an rseq abort).
            self.continue_or_jump(c, ts, trie, sink);
        } else {
            // Somewhere else: into a signal handler, or back from one
            // (rt_sigreturn) into the interrupted code.
            self.continue_elsewhere(c, ts, trie, sink);
        }
    }

    /// `iret`/`sysret`: the innermost kernel entry is done; on the way to
    /// user code, every kernel entry is (whether or not we saw each return).
    fn leave_kernel(&mut self, to_user: bool, ts: u64, sink: &mut dyn Sink) {
        let floor = if to_user {
            self.exceptions.first()
        } else {
            self.exceptions.last()
        };
        match floor.map(|ex| ex.floor) {
            Some(floor) => {
                self.exceptions.truncate(if to_user {
                    0
                } else {
                    self.exceptions.len() - 1
                });
                self.close_from(floor, ts, sink);
            }
            None => {
                // Entered the kernel before tracing started: drop kernel frames.
                let user = self
                    .frames
                    .iter()
                    .rposition(|f| !f.kernel)
                    .map_or(0, |i| i + 1);
                self.close_from(user, ts, sink);
            }
        }
    }

    /// Tracing restarted without data loss. The stack is kept; we find where
    /// in it execution continues.
    fn resume(&mut self, c: &Code, pending: End, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        if c.kernel {
            if let Some(i) = self.schedule_frame() {
                // Switched out in the scheduler and now back in: the switch-out
                // path above `__schedule` ended when tracing paused, and we
                // are somewhere in the switch-in path, whose callers we never
                // saw. Returns into them replace the top frame (as after a
                // loss) until one returns into `__schedule`.
                self.close_from(i + 1, self.last_code_ts, sink);
                self.exceptions.retain(|e| e.floor <= i + 1);
                self.push_frame(c, 0, ts, trie, sink);
                self.loss_depth = Some(i + 1);
                self.stats.kernel_switches += 1;
                return;
            }
        }
        if let Some(ex) = self.exceptions.last() {
            if ex.sync && !ex.handler_seen {
                // The trap was handled out of view (hypervisor, SMM, filter).
                let (floor, ret) = (ex.floor, ex.ret);
                self.close_from(floor, ts, sink);
                self.exceptions.pop();
                self.stats.out_of_view_traps += 1;
                // At the return address, or just past it if the trap
                // re-executed or skipped that one instruction (<= 15 bytes).
                if (ret..ret + 16).contains(&c.ip) {
                    self.stats.resumed_in_place += 1;
                    return self.continue_or_jump(c, ts, trie, sink);
                }
            }
        }
        match pending {
            // Tracing paused across the call instruction itself.
            End::Call { ret } => return self.push_frame(c, ret, ts, trie, sink),
            // Back in user code exactly where the kernel was entered: the
            // branch that led there (e.g. a jump to a function's first
            // instruction, which page-faulted) completed.
            End::Syscall { ret } | End::Interrupt { ret } if !c.kernel && c.ip == ret => {
                self.stats.resumed_in_place += 1;
                return self.continue_or_jump(c, ts, trie, sink);
            }
            End::Syscall { ret } | End::Interrupt { ret } if c.kernel => {
                let sync = matches!(pending, End::Syscall { .. });
                return self.enter_kernel(c, ret, sync, ts, trie, sink);
            }
            _ => {}
        }
        self.continue_elsewhere(c, ts, trie, sink);
    }

    /// Execution continues at `c` without a branch to it: after a restart,
    /// or a return from the kernel to somewhere other than where it was
    /// entered. Finds where in the stack that is.
    fn continue_elsewhere(&mut self, c: &Code, ts: u64, trie: &mut Trie, sink: &mut dyn Sink) {
        if self.frames.len() == self.floor() {
            return self.push_frame(c, 0, ts, trie, sink);
        }
        if !Self::at_entry(c) && Self::same_func(self.frames.last().unwrap(), c) {
            self.stats.resumed_in_place += 1;
        } else if let Some(j) = self.frame_in_body(c) {
            // e.g. back from a signal handler into an interrupted function.
            self.close_from(j + 1, ts, sink);
            self.stats.resumed_deeper += 1;
        } else {
            // Asynchronous entry (signal handler) on top of the interrupted
            // stack; after a loss, more likely a callee of a lost caller.
            let after_loss = self.loss_depth == Some(self.frames.len());
            self.push_frame_as(c, 0, !after_loss, ts, trie, sink);
            self.stats.resumed_elsewhere += 1;
        }
    }

    /// The innermost `__schedule` frame of the current kernel entry.
    fn schedule_frame(&self) -> Option<usize> {
        let schedule = self.kernel.schedule?;
        (self.floor()..self.frames.len())
            .rev()
            .find(|&i| self.frames[i].func == schedule)
    }

    /// Closes frames `i..` (top first) at `ts`.
    fn close_from(&mut self, i: usize, ts: u64, sink: &mut dyn Sink) {
        // Frames below `i` stay; any frame pushed later was seen being called.
        self.loss_depth = self.loss_depth.map(|d| d.min(i)).filter(|&d| d > 0);
        while self.frames.len() > i {
            let f = self.frames.pop().unwrap();
            let end = ts.max(f.begin);
            let dur = end - f.begin;
            match self.frames.last_mut() {
                Some(parent) => parent.child_ns += dur,
                None => {
                    if let Some((_, orphan_ns)) = &mut self.orphans {
                        *orphan_ns += dur;
                    }
                }
            }
            sink.slice(&Slice {
                tid: self.tid,
                func: f.func,
                begin: f.begin,
                end,
                depth: self.frames.len() as u32,
                self_ns: dur.saturating_sub(f.child_ns),
                node: f.node,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Binary id of kernel functions in these tests.
    const KERNEL: u32 = 99;

    #[derive(Default)]
    struct Collect {
        slices: Vec<Slice>,
        losses: Vec<(u64, u64, Loss)>,
    }

    impl Sink for Collect {
        fn begin(&mut self, _tid: i32, _func: FuncKey, _ts: u64) {}
        fn slice(&mut self, s: &Slice) {
            self.slices.push(*s);
        }
        fn loss(&mut self, _tid: i32, begin: u64, end: u64, loss: Loss) {
            self.losses.push((begin, end, loss));
        }
    }

    fn f(addr: u64) -> FuncKey {
        FuncKey { bin: 0, addr }
    }
    fn k(addr: u64) -> FuncKey {
        FuncKey { bin: KERNEL, addr }
    }

    /// Code in function `func` at `ip`, ending with `end`.
    fn code(ts: u64, func: FuncKey, ip: u64, end: End) -> Element {
        let kernel = func.bin == KERNEL;
        Element {
            ts,
            item: Item::Code(Code {
                func: Some(func),
                entry: FuncKey {
                    bin: func.bin,
                    addr: ip,
                },
                ip,
                ninsn: 1,
                end,
                kernel,
            }),
        }
    }
    /// Code at `ip` in binary `bin`, which has no symbols.
    fn nosym(ts: u64, bin: u32, ip: u64, end: End) -> Element {
        Element {
            ts,
            item: Item::Code(Code {
                func: None,
                entry: FuncKey { bin, addr: ip },
                ip,
                ninsn: 1,
                end,
                kernel: false,
            }),
        }
    }
    fn at(ts: u64, item: Item) -> Element {
        Element { ts, item }
    }

    fn run(elems: &[Element]) -> (Vec<(u64, u64, u64, u32)>, Stats) {
        let mut b = StackBuilder::new(1, Kernel::default());
        let (mut trie, mut sink) = (Trie::new(), Collect::default());
        for e in elems {
            b.push(e, &mut trie, &mut sink);
        }
        b.finish(&mut sink);
        // Output order: by begin, longer first; for equal intervals the outer
        // slice closed later.
        let mut out: Vec<_> = sink
            .slices
            .iter()
            .enumerate()
            .map(|(i, s)| (s.begin, std::cmp::Reverse(s.end), std::cmp::Reverse(i), s))
            .collect();
        out.sort_by_key(|t| (t.0, t.1, t.2));
        (
            out.iter()
                .map(|t| (t.3.func.addr, t.3.begin, t.3.end, t.3.depth))
                .collect(),
            b.stats,
        )
    }

    // main(0x100) calls a(0x200) at 10, a returns at 20 to 0x105, main ends at 30.
    #[test]
    fn call_and_return_by_address() {
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(10, f(0x200), 0x200, End::Ret),
            code(20, f(0x100), 0x105, End::Next),
            code(30, f(0x100), 0x110, End::Next),
        ]);
        assert_eq!(s, vec![(0x100, 0, 30, 0), (0x200, 10, 20, 1)]);
        assert_eq!(st.ret_by_addr, 1);
    }

    #[test]
    fn tail_call_replaces_frame_and_keeps_return_address() {
        // main calls a; a tail-jumps to b; b returns to main.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(10, f(0x200), 0x200, End::Next),
            code(15, f(0x300), 0x300, End::Ret),
            code(20, f(0x100), 0x105, End::Next),
        ]);
        assert_eq!(
            s,
            vec![(0x100, 0, 20, 0), (0x200, 10, 15, 1), (0x300, 15, 20, 1)]
        );
        assert_eq!((st.tail_calls, st.ret_by_addr), (1, 1));
    }

    #[test]
    fn caller_adopted_when_trace_starts_mid_function() {
        // Trace starts inside a(0x200), which calls c, then returns to unseen main.
        let (s, st) = run(&[
            code(5, f(0x200), 0x210, End::Call { ret: 0x215 }),
            code(6, f(0x400), 0x400, End::Ret),
            code(7, f(0x200), 0x215, End::Ret),
            code(10, f(0x100), 0x105, End::Next),
            code(12, f(0x100), 0x110, End::Next),
        ]);
        // main spans from the start of the trace (1 ns earlier, to sort first) and contains a.
        assert_eq!(
            s,
            vec![(0x100, 4, 12, 0), (0x200, 5, 10, 0), (0x400, 6, 7, 1)]
        );
        assert_eq!(st.callers_adopted, 1);
    }

    #[test]
    fn longjmp_returns_by_function() {
        // main -> a -> b; b "returns" straight into main at an unexpected address.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Call { ret: 0x205 }),
            code(2, f(0x300), 0x300, End::Ret),
            code(3, f(0x100), 0x180, End::Next),
            code(4, f(0x100), 0x190, End::Next),
        ]);
        assert_eq!(
            s,
            vec![(0x100, 0, 4, 0), (0x200, 1, 3, 1), (0x300, 2, 3, 2)]
        );
        assert_eq!(st.ret_by_func, 1);
    }

    #[test]
    fn clean_restart_keeps_stack() {
        // read() makes a syscall; user-only trace pauses and resumes in read.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Syscall { ret: 0x202 }),
            at(2, Item::Pause),
            at(50, Item::Resume),
            code(50, f(0x200), 0x202, End::Ret),
            code(51, f(0x100), 0x105, End::Next),
        ]);
        assert_eq!(s, vec![(0x100, 0, 51, 0), (0x200, 1, 51, 1)]);
        assert_eq!(st.resumed_in_place, 1);
    }

    #[test]
    fn resume_in_deeper_frame_closes_signal_handler() {
        // main -> work; signal handler runs (resume elsewhere), then sigreturn
        // resumes inside work.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Next),
            at(2, Item::Pause),
            at(3, Item::Resume),
            code(3, f(0x900), 0x900, End::Next),
            at(4, Item::Pause),
            at(5, Item::Resume),
            code(5, f(0x200), 0x210, End::Next),
            code(6, f(0x200), 0x220, End::Next),
        ]);
        assert_eq!(
            s,
            vec![(0x100, 0, 6, 0), (0x200, 1, 6, 1), (0x900, 3, 5, 2)]
        );
        assert_eq!((st.resumed_elsewhere, st.resumed_deeper), (1, 1));
    }

    #[test]
    fn signal_handler_returns_into_trampoline() {
        // main -> work; a signal handler (0x900) runs, calls h2, returns into
        // the sigreturn trampoline (0x950, never called), then work resumes.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Next),
            at(2, Item::Pause),
            at(3, Item::Resume),
            code(3, f(0x900), 0x900, End::Call { ret: 0x905 }),
            code(4, f(0xa00), 0xa00, End::Ret),
            code(5, f(0x900), 0x905, End::Ret),
            code(6, f(0x950), 0x950, End::Syscall { ret: 0x952 }),
            at(7, Item::Pause),
            at(8, Item::Resume),
            code(8, f(0x200), 0x210, End::Next),
            code(9, f(0x200), 0x220, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 9, 0),
                (0x200, 1, 9, 1),
                (0x900, 3, 6, 2),
                (0xa00, 4, 5, 3),
                (0x950, 6, 8, 2)
            ]
        );
        assert_eq!(
            (st.async_returns, st.callers_adopted, st.resumed_deeper),
            (1, 0, 1)
        );
    }

    #[test]
    fn loss_keeps_stack_and_reconnects() {
        // main -> a -> b; data lost while b called x, which called c. We resume
        // in c, return into x (never seen), then into b, then a.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Call { ret: 0x205 }),
            code(2, f(0x300), 0x300, End::Next),
            at(3, Item::Lost(Loss::Overflow)),
            code(10, f(0x500), 0x500, End::Ret),
            code(11, f(0x600), 0x610, End::Ret),
            code(12, f(0x300), 0x310, End::Ret),
            code(13, f(0x200), 0x205, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 13, 0),
                (0x200, 1, 13, 1),
                (0x300, 2, 13, 2),
                (0x500, 10, 11, 3),
                (0x600, 11, 12, 3)
            ]
        );
        assert_eq!(
            (
                st.losses,
                st.ret_into_lost,
                st.ret_by_func,
                st.ret_by_addr,
                st.callers_adopted
            ),
            (1, 1, 1, 1, 0)
        );
    }

    #[test]
    fn caller_adopted_after_exec_starts_when_seen() {
        // The old program makes the exec syscall. The new program starts in
        // `_start` (0x900) and, after data lost there, returns out of its
        // bottom frame into a caller never seen being called. We saw the
        // program start, so that caller is not older than it: it starts when
        // seen, and nothing overlaps the old program.
        let mut b = StackBuilder::new(1, Kernel::default()).with_execs(vec![5]);
        let (mut trie, mut sink) = (Trie::new(), Collect::default());
        for e in [
            code(1, f(0x100), 0x100, End::Syscall { ret: 0x105 }),
            code(5, k(0x1000), 0x1000, End::Next),
            code(5, f(0x900), 0x900, End::Ret),
            code(7, f(0xb00), 0xb10, End::Next),
        ] {
            b.push(&e, &mut trie, &mut sink);
        }
        b.finish(&mut sink);
        let span = |a| {
            let s = sink.slices.iter().find(|s| s.func == f(a)).unwrap();
            (s.begin, s.end, s.depth)
        };
        assert_eq!(b.stats.callers_adopted, 1);
        assert_eq!(
            (span(0x100), span(0x900), span(0xb00)),
            ((1, 5, 0), (5, 7, 0), (7, 7, 0))
        );
    }

    #[test]
    fn page_fault_on_a_callees_first_instruction_keeps_the_call() {
        // main calls f, whose first instruction faults: decode emits the call,
        // then f's first instruction (no instructions run) interrupted.
        let (s, _) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Interrupt { ret: 0x200 }),
            code(2, k(0x1000), 0x1000, End::Iret),
            code(3, f(0x200), 0x200, End::Ret),
            code(4, f(0x100), 0x105, End::Next),
        ]);
        let f_slice = s.iter().find(|x| x.0 == 0x200).unwrap();
        assert_eq!((f_slice.1, f_slice.2, f_slice.3), (1, 4, 1));
    }

    #[test]
    fn loss_spans_the_gap() {
        // Two losses in a row are one gap: from the last code (2) to the next (10).
        let mut b = StackBuilder::new(1, Kernel::default());
        let (mut trie, mut sink) = (Trie::new(), Collect::default());
        for e in [
            code(2, f(0x100), 0x100, End::Next),
            at(3, Item::Lost(Loss::Overflow)),
            at(5, Item::Lost(Loss::Decode(-1))),
            code(10, f(0x100), 0x110, End::Next),
        ] {
            b.push(&e, &mut trie, &mut sink);
        }
        b.finish(&mut sink);
        assert_eq!(sink.losses, vec![(2, 10, Loss::Overflow)]);
    }

    #[test]
    fn loss_spanning_returns_closes_frames_at_resume() {
        // main -> a; a returned during the gap and we resume in main: a ends
        // at the resume, the earliest time we know it was gone.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Next),
            at(2, Item::Lost(Loss::Overflow)),
            code(10, f(0x100), 0x140, End::Next),
        ]);
        assert_eq!(s, vec![(0x100, 0, 10, 0), (0x200, 1, 10, 1)]);
        assert_eq!((st.losses, st.resumed_deeper), (1, 1));
    }

    #[test]
    fn interrupt_floor_protects_interrupted_stack() {
        // user main -> a; IRQ at 0x205; kernel handler does an unmatched return
        // that must not pop user frames; iret back to 0x205.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Interrupt { ret: 0x205 }),
            code(2, k(0x1000), 0x1000, End::Ret),
            code(3, k(0x2000), 0x2000, End::Iret),
            code(4, f(0x200), 0x205, End::Ret),
            code(5, f(0x100), 0x105, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 5, 0),
                (0x200, 1, 5, 1),
                (0x1000, 2, 3, 2),
                (0x2000, 3, 4, 2)
            ]
        );
        assert_eq!((st.ret_as_jump, st.ret_by_addr), (1, 1));
    }

    #[test]
    fn interrupt_at_iret_completes_the_iret() {
        // Fault at 0x205; its iret back to 0x205 takes an interrupt before
        // 0x205 runs (the interrupt's return address is the fault's). The
        // fault's entry ends at that iret, so the next interrupt nests in
        // user code, not under the fault.
        let (s, _) = run(&[
            code(0, f(0x200), 0x200, End::Interrupt { ret: 0x205 }),
            code(1, k(0x1000), 0x1000, End::Interrupt { ret: 0x205 }),
            code(2, k(0x3000), 0x3000, End::Iret),
            code(3, f(0x200), 0x205, End::Interrupt { ret: 0x208 }),
            code(4, k(0x1000), 0x1000, End::Iret),
            code(5, f(0x200), 0x208, End::Next),
            code(6, f(0x200), 0x20a, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x200, 0, 6, 0),
                (0x1000, 1, 2, 1),
                (0x3000, 2, 3, 1),
                (0x1000, 4, 5, 1)
            ]
        );
    }

    #[test]
    fn traced_trap_is_not_out_of_view() {
        // A trap whose handler is not traced (VMEXIT/SMI): clean restart at ret.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Syscall { ret: 0x102 }),
            code(1, k(0x1000), 0x1000, End::Next), // kernel entry seen
            code(2, k(0x1000), 0x1010, End::Iret),
            code(3, f(0x100), 0x102, End::Interrupt { ret: 0x110 }),
            at(4, Item::Pause),
            at(9, Item::Resume),
            code(9, f(0x100), 0x110, End::Next),
        ]);
        assert_eq!(s, vec![(0x100, 0, 9, 0), (0x1000, 1, 3, 1)]);
        assert_eq!(st.out_of_view_traps, 0, "interrupt is async, not a trap");

        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Syscall { ret: 0x102 }),
            at(1, Item::Pause),
            at(5, Item::Resume),
            code(5, k(0x1000), 0x1000, End::Next),
            code(6, k(0x1000), 0x1010, End::Iret),
            code(7, f(0x100), 0x102, End::Next),
        ]);
        assert_eq!(s, vec![(0x100, 0, 7, 0), (0x1000, 5, 7, 1)]);
        assert_eq!(st.out_of_view_traps, 0);
    }

    #[test]
    fn out_of_view_trap_closed_when_handler_not_traced() {
        let mut b = StackBuilder::new(1, Kernel::default());
        let (mut trie, mut sink) = (Trie::new(), Collect::default());
        let user_trap = code(0, f(0x100), 0x100, End::Syscall { ret: 0x102 });
        b.push(&user_trap, &mut trie, &mut sink);
        // The trap entered the kernel, but the handler was out of view.
        b.exceptions.push(ExceptionFrame {
            floor: 1,
            ret: 0x102,
            sync: true,
            handler_seen: false,
        });
        b.push(&at(1, Item::Resume), &mut trie, &mut sink);
        b.push(&code(2, f(0x100), 0x102, End::Next), &mut trie, &mut sink);
        assert!(b.exceptions.is_empty());
        assert_eq!(b.stats.out_of_view_traps, 1);
        assert_eq!(b.stats.resumed_in_place, 1);
    }

    #[test]
    fn self_time_and_paths_with_recursion() {
        // r calls r calls leaf.
        let mut b = StackBuilder::new(1, Kernel::default());
        let (mut trie, mut sink) = (Trie::new(), Collect::default());
        for e in [
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(10, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(20, f(0x200), 0x200, End::Ret),
            code(25, f(0x100), 0x105, End::Ret),
            code(40, f(0x100), 0x105, End::Next),
            code(100, f(0x100), 0x120, End::Next),
        ] {
            b.push(&e, &mut trie, &mut sink);
        }
        b.finish(&mut sink);
        let by_depth: Vec<(u32, u64, usize)> = sink
            .slices
            .iter()
            .map(|s| (s.depth, s.self_ns, trie.path(s.node).len()))
            .collect();
        // The leaf runs 5ns; the inner frame spans 30ns, 5 of them in the leaf.
        assert_eq!(by_depth, vec![(2, 5, 3), (1, 25, 2), (0, 70, 1)]);
    }

    #[test]
    fn longjmp_jumps_back_into_a_caller() {
        // main -> a -> b; b (glibc's __longjmp) jumps into main's body.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Call { ret: 0x205 }),
            code(2, f(0x300), 0x300, End::Next),
            code(3, f(0x100), 0x180, End::Next),
            code(4, f(0x100), 0x190, End::Next),
        ]);
        assert_eq!(
            s,
            vec![(0x100, 0, 4, 0), (0x200, 1, 3, 1), (0x300, 2, 3, 2)]
        );
        assert_eq!((st.jumps_into_caller, st.tail_calls), (1, 0));
    }

    #[test]
    fn exception_unwinds_through_a_cleanup_pad() {
        // main -> a -> b -> throw; the unwinder jumps to b's cleanup pad, b
        // calls _Unwind_Resume, which jumps to a's handler; a returns.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Call { ret: 0x205 }),
            code(2, f(0x300), 0x300, End::Call { ret: 0x305 }),
            code(3, f(0x800), 0x800, End::Next),
            code(4, f(0x300), 0x340, End::Call { ret: 0x345 }),
            code(5, f(0x900), 0x900, End::Next),
            code(6, f(0x200), 0x260, End::Ret),
            code(7, f(0x100), 0x105, End::Next),
            code(8, f(0x100), 0x110, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 8, 0),
                (0x200, 1, 7, 1),
                (0x300, 2, 6, 2),
                (0x800, 3, 4, 3),
                (0x900, 5, 6, 3),
            ]
        );
        assert_eq!((st.jumps_into_caller, st.ret_by_addr), (2, 1));
    }

    #[test]
    fn recursive_tail_call_to_an_entry_is_a_tail_call() {
        // main -> f -> g; g tail-calls f, whose entry is lower on the stack.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Call { ret: 0x205 }),
            code(2, f(0x300), 0x300, End::Next),
            code(3, f(0x200), 0x200, End::Ret),
            code(4, f(0x200), 0x205, End::Ret),
            code(5, f(0x100), 0x105, End::Next),
            code(6, f(0x100), 0x110, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 6, 0),
                (0x200, 1, 5, 1),
                (0x300, 2, 3, 2),
                (0x200, 3, 4, 2)
            ]
        );
        assert_eq!((st.tail_calls, st.jumps_into_caller), (1, 0));
    }

    #[test]
    fn jumps_do_not_cross_the_interrupt_floor() {
        // k1 -> k2, interrupted; the handler jumps into k1's body: a tail
        // call within the interrupt, not a return out of it.
        let (s, st) = run(&[
            code(0, k(0x1000), 0x1000, End::Call { ret: 0x1005 }),
            code(1, k(0x2000), 0x2000, End::Interrupt { ret: 0x2010 }),
            code(2, k(0x3000), 0x3000, End::Next),
            code(3, k(0x1000), 0x1040, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x1000, 0, 3, 0),
                (0x2000, 1, 3, 1),
                (0x3000, 2, 3, 2),
                (0x1000, 3, 3, 2)
            ]
        );
        assert_eq!((st.tail_calls, st.jumps_into_caller), (1, 0));
    }

    #[test]
    fn retpoline_ret_to_an_entry_is_a_jump() {
        // main calls the thunk, which calls into itself and returns to g's
        // entry: g takes the thunk's place and returns to main.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x800), 0x800, End::Call { ret: 0x80a }),
            code(2, f(0x800), 0x810, End::Ret),
            code(3, f(0x300), 0x300, End::Ret),
            code(4, f(0x100), 0x105, End::Next),
        ]);
        assert_eq!(
            s,
            vec![(0x100, 0, 4, 0), (0x800, 1, 3, 1), (0x300, 3, 4, 1)]
        );
        assert_eq!((st.ret_as_jump, st.callers_adopted), (1, 0));
    }

    #[test]
    fn unmatched_ret_above_the_bottom_keeps_the_callers() {
        // y's caller (main) is known; y returning elsewhere does not close main.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Ret),
            code(2, f(0x500), 0x520, End::Next),
            code(3, f(0x500), 0x530, End::Next),
        ]);
        assert_eq!(
            s,
            vec![(0x100, 0, 3, 0), (0x200, 1, 2, 1), (0x500, 2, 3, 1)]
        );
        assert_eq!((st.ret_as_jump, st.callers_adopted), (1, 0));
    }

    #[test]
    fn coroutine_switches_nest_under_the_resumer() {
        // main switches (swapcontext, 0x700) to coroutine f three times; f
        // switches back from the same call site each time.
        let swap = |ts| code(ts, f(0x700), 0x700, End::Ret);
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            swap(1),
            code(2, f(0x400), 0x400, End::Call { ret: 0x405 }),
            swap(3),
            code(4, f(0x100), 0x105, End::Call { ret: 0x115 }),
            swap(5),
            code(6, f(0x400), 0x405, End::Call { ret: 0x405 }),
            swap(7),
            code(8, f(0x100), 0x115, End::Call { ret: 0x125 }),
            swap(9),
            code(10, f(0x400), 0x405, End::Call { ret: 0x405 }),
            swap(11),
            code(12, f(0x100), 0x125, End::Next),
            code(13, f(0x100), 0x130, End::Next),
        ]);
        assert_eq!(st.callers_adopted, 0);
        assert_eq!(s.iter().filter(|s| s.0 == 0x100).count(), 1);
        let co: Vec<_> = s.iter().filter(|s| s.0 == 0x400).collect();
        assert_eq!(co.len(), 3);
        assert!(co.iter().all(|s| s.3 == 1));
    }

    #[test]
    fn traced_kernel_delivers_a_signal_and_sigreturns() {
        // work is interrupted; the kernel returns into the handler, which
        // returns into the trampoline; rt_sigreturn returns into work.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Interrupt { ret: 0x210 }),
            code(2, k(0x1000), 0x1000, End::Iret),
            code(3, f(0x900), 0x900, End::Ret),
            code(4, f(0x950), 0x950, End::Syscall { ret: 0x952 }),
            code(5, k(0x1000), 0x1000, End::Iret),
            code(6, f(0x200), 0x210, End::Next),
            code(7, f(0x200), 0x220, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 7, 0),
                (0x200, 1, 7, 1),
                (0x1000, 2, 3, 2),
                (0x900, 3, 4, 2),
                (0x950, 4, 6, 2),
                (0x1000, 5, 6, 3),
            ]
        );
        assert_eq!(
            (st.resumed_elsewhere, st.resumed_deeper, st.async_returns),
            (1, 1, 1)
        );
    }

    #[test]
    fn restarted_syscall_stays_in_place() {
        // The kernel rewinds to the `syscall` instruction (2 bytes back).
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Syscall { ret: 0x212 }),
            code(2, k(0x1000), 0x1000, End::Iret),
            code(3, f(0x200), 0x210, End::Syscall { ret: 0x212 }),
            code(4, k(0x1000), 0x1000, End::Iret),
            code(5, f(0x200), 0x212, End::Ret),
            code(6, f(0x100), 0x105, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 6, 0),
                (0x200, 1, 6, 1),
                (0x1000, 2, 3, 2),
                (0x1000, 4, 5, 2)
            ]
        );
        assert_eq!(st.resumed_elsewhere, 0);
    }

    #[test]
    fn signal_handler_already_on_the_stack_is_pushed() {
        // main -> h -> work; interrupted, the kernel enters h (the handler)
        // at its entry: a new frame, not a return into the h below.
        let (s, _) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x900), 0x900, End::Call { ret: 0x905 }),
            code(2, f(0x200), 0x200, End::Interrupt { ret: 0x210 }),
            code(3, k(0x1000), 0x1000, End::Iret),
            code(4, f(0x900), 0x900, End::Next),
            code(5, f(0x900), 0x910, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 5, 0),
                (0x900, 1, 5, 1),
                (0x200, 2, 5, 2),
                (0x1000, 3, 4, 3),
                (0x900, 4, 5, 3),
            ]
        );
    }

    #[test]
    fn page_fault_on_a_jump_target_keeps_the_jump() {
        // main calls a PLT stub, which jumps to swapcontext; its first
        // instruction faults (user-only: tracing pauses). Resuming there is
        // the jump completing: a tail call, not a signal handler.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x500), 0x500, End::Interrupt { ret: 0x700 }),
            at(2, Item::Pause),
            at(5, Item::Resume),
            code(5, f(0x700), 0x700, End::Ret),
            code(6, f(0x100), 0x105, End::Next),
        ]);
        assert_eq!(
            s,
            vec![(0x100, 0, 6, 0), (0x500, 1, 5, 1), (0x700, 5, 6, 1)]
        );
        assert_eq!((st.tail_calls, st.resumed_elsewhere), (1, 0));
    }

    #[test]
    fn jump_into_a_stripped_binary_lower_on_the_stack_is_a_tail_call() {
        // main -> x (no symbols) -> f; f jumps elsewhere in x's binary. Without
        // symbols that may be another function: not an unwind into x.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            nosym(1, 5, 0x5000, End::Call { ret: 0x5005 }),
            code(2, f(0x300), 0x300, End::Next),
            nosym(3, 5, 0x5400, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 3, 0),
                (0x5000, 1, 3, 1),
                (0x300, 2, 3, 2),
                (0x5400, 3, 3, 2)
            ]
        );
        assert_eq!((st.tail_calls, st.jumps_into_caller), (1, 0));
    }

    #[test]
    fn signal_handler_entering_the_interrupted_function_is_pushed() {
        // h is interrupted at 0x910 and is also the handler: the kernel enters
        // it at its entry. A new frame, with kernel tracing and without.
        let expected = |k_slice: bool| {
            let mut v = vec![(0x100, 0, 5, 0), (0x900, 1, 5, 1)];
            if k_slice {
                v.push((0x1000, 2, 3, 2));
            }
            v.push((0x900, 3, 5, 2));
            v
        };
        let (s, _) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x900), 0x900, End::Interrupt { ret: 0x910 }),
            code(2, k(0x1000), 0x1000, End::Iret),
            code(3, f(0x900), 0x900, End::Next),
            code(5, f(0x900), 0x910, End::Next),
        ]);
        assert_eq!(s, expected(true));
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x900), 0x900, End::Interrupt { ret: 0x910 }),
            at(2, Item::Pause),
            at(3, Item::Resume),
            code(3, f(0x900), 0x900, End::Next),
            code(5, f(0x900), 0x910, End::Next),
        ]);
        assert_eq!(s, expected(false));
        assert_eq!(st.resumed_elsewhere, 1);
    }

    #[test]
    fn kernel_iret_elsewhere_in_the_kernel_pushes_a_frame() {
        // k1 traps (int3); the handler returns to k3's entry instead (call
        // emulation), which runs on top of k1.
        let (s, st) = run(&[
            code(0, k(0x1000), 0x1000, End::Interrupt { ret: 0x1010 }),
            code(1, k(0x2000), 0x2000, End::Iret),
            code(2, k(0x3000), 0x3000, End::Next),
            code(3, k(0x3000), 0x3010, End::Next),
        ]);
        assert_eq!(
            s,
            vec![(0x1000, 0, 3, 0), (0x2000, 1, 2, 1), (0x3000, 2, 3, 1)]
        );
        assert_eq!(st.resumed_elsewhere, 1);
    }

    #[test]
    fn user_only_signal_from_an_interrupt_and_back_by_sigreturn() {
        // As the decoder reports it without kernel tracing: work is
        // interrupted at 0x210; tracing resumes in the handler, which returns
        // into the trampoline; rt_sigreturn resumes work at 0x210.
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            code(1, f(0x200), 0x200, End::Interrupt { ret: 0x210 }),
            at(2, Item::Pause),
            at(3, Item::Resume),
            code(3, f(0x900), 0x900, End::Ret),
            code(4, f(0x950), 0x950, End::Syscall { ret: 0x952 }),
            at(5, Item::Pause),
            at(6, Item::Resume),
            code(6, f(0x200), 0x210, End::Next),
            code(7, f(0x200), 0x220, End::Next),
        ]);
        assert_eq!(
            s,
            vec![
                (0x100, 0, 7, 0),
                (0x200, 1, 7, 1),
                (0x900, 3, 4, 2),
                (0x950, 4, 6, 2)
            ]
        );
        assert_eq!(
            (st.resumed_elsewhere, st.resumed_deeper, st.async_returns),
            (1, 1, 1)
        );
    }

    #[test]
    fn coroutine_suspended_two_frames_deep() {
        // The coroutine f calls g, which switches back to main; resuming it
        // returns into g, which takes the switch's place under main.
        let swap = |ts| code(ts, f(0x700), 0x700, End::Ret);
        let (s, st) = run(&[
            code(0, f(0x100), 0x100, End::Call { ret: 0x105 }),
            swap(1),
            code(2, f(0x400), 0x400, End::Call { ret: 0x405 }),
            code(3, f(0x500), 0x500, End::Call { ret: 0x505 }),
            swap(4),
            code(5, f(0x100), 0x105, End::Call { ret: 0x115 }),
            swap(6),
            code(7, f(0x500), 0x505, End::Ret),
            code(8, f(0x400), 0x405, End::Next),
        ]);
        assert_eq!(st.callers_adopted, 0);
        assert_eq!(s.iter().filter(|s| s.0 == 0x100).count(), 1);
        // The resumed g at depth 1, where the switch was; its caller f, never
        // seen calling it this time, replaces it when g returns.
        assert!(s.contains(&(0x500, 7, 8, 1)));
        assert!(s.contains(&(0x400, 8, 8, 1)));
    }
}
