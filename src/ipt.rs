//! Minimal FFI to Intel's libipt (2.0 ABI), block decoder only.
//!
//! Layouts follow third_party/intel-pt.h and are pinned by `layout` tests.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::rc::Rc;

#[repr(C)]
pub struct BlockDecoder {
    _private: [u8; 0],
}
#[repr(C)]
pub struct PacketDecoder {
    _private: [u8; 0],
}
#[repr(C)]
pub struct Image {
    _private: [u8; 0],
}
#[repr(C)]
pub struct SectionCache {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Cpu {
    pub vendor: u32, // 1 = intel
    pub family: u16,
    pub model: u8,
    pub stepping: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    pub size: usize,
    pub begin: *mut u8,
    pub end: *mut u8,
    pub decode_callback: *mut c_void,
    pub decode_context: *mut c_void,
    pub cpu: Cpu,
    pub errata: [u32; 16],
    pub cpuid_0x15_eax: u32,
    pub cpuid_0x15_ebx: u32,
    pub mtc_freq: u8,
    pub nom_freq: u8,
    /// `variant.block`: bit0 end_on_call, bit1 enable_tick_events, bit2 end_on_jump.
    pub flags: [u32; 4],
    pub addr_filter: [u64; 17],
}

pub const BLOCK_END_ON_CALL: u32 = 1 << 0;
pub const BLOCK_END_ON_JUMP: u32 = 1 << 2;

impl Config {
    pub fn new(trace: &[u8]) -> Self {
        Config {
            size: std::mem::size_of::<Config>(),
            begin: trace.as_ptr() as *mut u8,
            end: unsafe { trace.as_ptr().add(trace.len()) as *mut u8 },
            decode_callback: std::ptr::null_mut(),
            decode_context: std::ptr::null_mut(),
            cpu: Cpu::default(),
            errata: [0; 16],
            cpuid_0x15_eax: 0,
            cpuid_0x15_ebx: 0,
            mtc_freq: 0,
            nom_freq: 0,
            flags: [0; 4],
            addr_filter: [0; 17],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Block {
    pub ip: u64,
    pub end_ip: u64,
    pub isid: c_int,
    pub mode: u32,
    pub iclass: u32,
    pub ninsn: u16,
    pub raw: [u8; 15],
    pub size: u8,
    /// bit0 speculative, bit1 truncated.
    pub flags: u8,
    _pad: u8,
}

impl Block {
    pub fn zeroed() -> Self {
        unsafe { std::mem::zeroed() }
    }
    pub fn truncated(&self) -> bool {
        self.flags & 2 != 0
    }
}

/// `enum pt_insn_class`.
pub mod iclass {
    pub const ERROR: u32 = 0;
    pub const OTHER: u32 = 1;
    pub const CALL: u32 = 2;
    pub const RETURN: u32 = 3;
    pub const FAR_CALL: u32 = 6;
    pub const FAR_RETURN: u32 = 7;
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub kind: u32,
    /// bit2: has_tsc.
    pub flags: u32,
    pub tsc: u64,
    pub lost_mtc: u32,
    pub lost_cyc: u32,
    _reserved: [u64; 2],
    /// Union payload; meaning depends on `kind`, see accessors.
    pub variant: [u64; 3],
}

/// `enum pt_event_type`.
pub mod ev {
    pub const ENABLED: u32 = 0;
    pub const DISABLED: u32 = 1;
    pub const ASYNC_DISABLED: u32 = 2;
    pub const ASYNC_BRANCH: u32 = 3;
    pub const PAGING: u32 = 4;
    pub const ASYNC_PAGING: u32 = 5;
    pub const OVERFLOW: u32 = 6;
    pub const STOP: u32 = 9;
}

impl Event {
    pub fn zeroed() -> Self {
        unsafe { std::mem::zeroed() }
    }
    pub fn has_tsc(&self) -> bool {
        self.flags & 4 != 0
    }
    /// paging, async_paging: the new CR3.
    pub fn cr3(&self) -> u64 {
        self.variant[0]
    }
    /// async_branch: (from, to)
    pub fn async_branch(&self) -> (u64, u64) {
        (self.variant[0], self.variant[1])
    }
    /// async_disabled: where the interrupt or exception was taken.
    pub fn async_disabled_at(&self) -> u64 {
        self.variant[0]
    }
}

/// `pt_status_flag`
pub const PTS_EVENT_PENDING: c_int = 1 << 0;
pub const PTS_EOS: c_int = 1 << 2;

/// Error codes (`enum pt_error_code`), negated in return values.
pub mod err {
    pub const EOS: i32 = 7;
}

#[repr(C)]
pub struct Asid {
    pub size: usize,
    pub cr3: u64,
    pub vmcs: u64,
}

extern "C" {
    pub fn pt_errstr(code: c_int) -> *const c_char;
    pub fn pt_cpu_errata(errata: *mut [u32; 16], cpu: *const Cpu) -> c_int;

    pub fn pt_blk_alloc_decoder(config: *const Config) -> *mut BlockDecoder;
    pub fn pt_blk_free_decoder(d: *mut BlockDecoder);
    pub fn pt_blk_sync_forward(d: *mut BlockDecoder) -> c_int;
    pub fn pt_blk_get_offset(d: *const BlockDecoder, offset: *mut u64) -> c_int;
    pub fn pt_blk_get_sync_offset(d: *const BlockDecoder, offset: *mut u64) -> c_int;
    pub fn pt_blk_set_image(d: *mut BlockDecoder, image: *mut Image) -> c_int;
    pub fn pt_blk_time(
        d: *mut BlockDecoder,
        tsc: *mut u64,
        lost_mtc: *mut u32,
        lost_cyc: *mut u32,
    ) -> c_int;
    pub fn pt_blk_next(d: *mut BlockDecoder, block: *mut Block, size: usize) -> c_int;
    pub fn pt_blk_event(d: *mut BlockDecoder, event: *mut Event, size: usize) -> c_int;

    pub fn pt_pkt_alloc_decoder(config: *const Config) -> *mut PacketDecoder;
    pub fn pt_pkt_free_decoder(d: *mut PacketDecoder);
    pub fn pt_pkt_sync_set(d: *mut PacketDecoder, offset: u64) -> c_int;
    pub fn pt_pkt_next(d: *mut PacketDecoder, packet: *mut Packet, size: usize) -> c_int;
    pub fn pt_pkt_get_offset(d: *const PacketDecoder, offset: *mut u64) -> c_int;

    pub fn pt_image_alloc(name: *const c_char) -> *mut Image;
    pub fn pt_image_free(image: *mut Image);
    pub fn pt_image_add_cached(
        image: *mut Image,
        iscache: *mut SectionCache,
        isid: c_int,
        asid: *const Asid,
    ) -> c_int;

    pub fn pt_iscache_alloc(name: *const c_char) -> *mut SectionCache;
    pub fn pt_iscache_free(iscache: *mut SectionCache);
    pub fn pt_iscache_add_file(
        iscache: *mut SectionCache,
        filename: *const c_char,
        offset: u64,
        size: u64,
        vaddr: u64,
    ) -> c_int;
}

/// `struct pt_packet`: type, size, then a union payload.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Packet {
    pub kind: u32,
    pub size: u8,
    /// fup/tip: `enum pt_ip_compression`, then the ip. tsc: the tsc.
    payload: [u64; 2],
}

const PPT_PAD: u32 = 2;
const PPT_PSB: u32 = 3;
const PPT_PSBEND: u32 = 4;
const PPT_FUP: u32 = 5;
const PPT_TIP_PGE: u32 = 7;
const PPT_TIP_PGD: u32 = 8;
const PPT_MODE: u32 = 11;
const PPT_PIP: u32 = 12;
const PPT_VMCS: u32 = 13;
const PPT_CBR: u32 = 14;
const PPT_TSC: u32 = 15;
const PPT_TMA: u32 = 16;
const PPT_MTC: u32 = 17;
const PPT_CYC: u32 = 18;
const PPT_STOP: u32 = 19;
const PPT_OVF: u32 = 20;
const PPT_MNT: u32 = 21;

/// What the PSB+ at the start of a unit says.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Psb {
    /// Where execution continues; None if tracing was off.
    pub ip: Option<u64>,
    pub tsc: Option<u64>,
}

/// Reads the PSB+ at the start of `trace` (none: all fields None).
pub fn psb(trace: &[u8]) -> Psb {
    let config = Config::new(trace);
    let dec = unsafe { pt_pkt_alloc_decoder(&config) };
    if dec.is_null() {
        return Psb::default();
    }
    let mut psb = Psb::default();
    if unsafe { pt_pkt_sync_set(dec, 0) } >= 0 {
        let mut p = Packet::default();
        // A PSB+ is a few dozen bytes; stop early on garbage.
        for _ in 0..32 {
            if unsafe { pt_pkt_next(dec, &mut p, std::mem::size_of::<Packet>()) } < 0
                || p.kind == PPT_PSBEND
            {
                break;
            }
            let [first, second] = p.payload;
            match p.kind {
                // The last ip is reset at a PSB, so only the payload counts.
                PPT_FUP => {
                    psb.ip = match first as u32 {
                        0 => None,
                        3 => Some(((second << 16) as i64 >> 16) as u64), // sext_48
                        _ => Some(second),
                    }
                }
                PPT_TSC => psb.tsc = Some(first),
                _ => {}
            }
        }
    }
    unsafe { pt_pkt_free_decoder(dec) };
    psb
}

/// Whether `bytes` (skipped before a unit's first PSB) may say where code
/// went: anything but padding and timing packets, or bytes that are not
/// packets at all.
pub fn carries_flow(bytes: &[u8]) -> bool {
    let config = Config::new(bytes);
    let dec = unsafe { pt_pkt_alloc_decoder(&config) };
    if dec.is_null() {
        return true;
    }
    let mut flow = unsafe { pt_pkt_sync_set(dec, 0) } < 0;
    let mut pkt = Packet::default();
    let mut offset = 0;
    while !flow {
        if unsafe { pt_pkt_next(dec, &mut pkt, std::mem::size_of::<Packet>()) } < 0 {
            unsafe { pt_pkt_get_offset(dec, &mut offset) };
            // The end of the bytes, or something that is not a packet.
            flow = offset < bytes.len() as u64;
            break;
        }
        flow = !matches!(
            pkt.kind,
            PPT_PAD | PPT_CYC | PPT_MTC | PPT_TSC | PPT_TMA | PPT_CBR
        );
    }
    unsafe { pt_pkt_free_decoder(dec) };
    flow
}

/// A stretch in which time passed while the core ran (almost) no cycles: at
/// least `MIN_STOPPED_NS` more than the CYC packets account for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stop {
    /// Offset of the crystal-clock reading (MTC or TMA) it ends at.
    pub offset: u64,
    /// Offset of the packet by which a decoder's clock has taken the time
    /// after it: the third reading after it, or a restart before that
    /// (after which time passes legitimately).
    pub until: u64,
    /// The core's frequency changed right after it (a CBR with a new ratio
    /// before the next reading): the core stops while its clock changes.
    pub frequency_change: bool,
}

/// The stops of the core in `trace`, in order. Only for traces with CYC
/// packets.
pub fn stopped(trace: &[u8], p: &Params) -> Vec<Stop> {
    let Some(mut scan) = StopScan::new(p) else {
        return vec![];
    };
    let config = Config::new(trace);
    let dec = unsafe { pt_pkt_alloc_decoder(&config) };
    if dec.is_null() {
        return vec![];
    }
    let mut out: Vec<Stop> = vec![];
    // Readings still to come before the last stop's `until`.
    let mut open = 0;
    // No packet of code ran since the last stop: if the next is a TIP.PGE,
    // tracing was off (TraceEn cleared, as perf does at a task switch, says
    // nothing in the trace; turning it on again sends TSC, TMA and CBR, as
    // a core does after a stop).
    let mut unconfirmed = false;
    let mut offset = 0;
    let mut pkt = Packet::default();
    if unsafe { pt_pkt_sync_set(dec, 0) } >= 0 {
        loop {
            unsafe { pt_pkt_get_offset(dec, &mut offset) };
            if unsafe { pt_pkt_next(dec, &mut pkt, std::mem::size_of::<Packet>()) } < 0 {
                // End of the trace, or bytes that are not packets: the scan
                // stops there (it finds stops, it does not validate).
                break;
            }
            let scanned = scan.packet(pkt.kind, pkt.payload[0]);
            if unconfirmed {
                match pkt.kind {
                    PPT_TIP_PGE => {
                        out.pop();
                        open = 0;
                        unconfirmed = false;
                    }
                    PPT_PAD | PPT_PSB | PPT_PSBEND | PPT_MODE | PPT_PIP | PPT_VMCS | PPT_CBR
                    | PPT_TSC | PPT_TMA | PPT_MTC | PPT_CYC | PPT_MNT => {}
                    _ => unconfirmed = false,
                }
            }
            if open > 0 {
                match scanned {
                    Scanned::Reading | Scanned::Stop => open -= 1,
                    Scanned::Restart => open = 0,
                    _ => {}
                }
                if open == 0 {
                    out.last_mut().unwrap().until = offset;
                }
            }
            match scanned {
                Scanned::Stop => {
                    out.push(Stop {
                        offset,
                        until: u64::MAX,
                        frequency_change: false,
                    });
                    open = 3;
                    unconfirmed = true;
                }
                Scanned::FrequencyChanged => {
                    if let Some(s) = out.last_mut() {
                        s.frequency_change = true;
                    }
                }
                _ => {}
            }
        }
    }
    unsafe { pt_pkt_free_decoder(dec) };
    out
}

/// Stops shorter than this are not reported: below it, CYC packets that
/// come late (with the next eligible packet) blur the comparison.
pub const MIN_STOPPED_NS: u64 = 1000;

/// `MIN_STOPPED_NS` in TSC ticks (the TSC runs at the nominal ratio times
/// 100 MHz).
pub fn min_stopped_tsc(p: &Params) -> u64 {
    MIN_STOPPED_NS * p.nom_freq as u64 * 100 / 1000
}

/// Compares, between crystal-clock readings, the time that passed with the
/// time the core's cycles account for (CYC packets, at the frequency of the
/// last CBR). The readings are MTCs, and TMAs, which give the crystal clock
/// at a TSC (PSB+, and wake-ups, which is where a stop usually ends). MTCs
/// carry 8 bits of it, so a stop of 256 MTC ticks or more is measured short
/// by multiples of that (it is still found unless nearly exactly a multiple).
/// Only while tracing is on: with it off (e.g. in the kernel when tracing
/// user code) MTCs and CYCs go on, but the core may be idle. Packets after
/// which time passes without packets (tracing off or back on, an overflow)
/// restart it.
struct StopScan {
    /// TSC ticks per MTC tick: 2^mtc_freq crystal ticks, times TSC/crystal.
    tsc_per_mtc: f64,
    mtc_freq: u8,
    nom_freq: f64,
    min_tsc: f64,
    cbr: Option<u8>,
    /// The last crystal-clock reading, in MTC ticks (8 bits).
    ctc: Option<u8>,
    /// The core's cycles since then, in TSC ticks.
    ran: f64,
    /// The last reading ended a stop, and no reading came since.
    after_stop: bool,
    /// Tracing is on (packets are generated for code): after a TIP.PGE, or
    /// a FUP (one comes in a PSB+, and after an overflow, if it is on).
    on: bool,
}

#[derive(Debug, PartialEq)]
enum Scanned {
    Nothing,
    /// A crystal-clock reading.
    Reading,
    /// A reading that ends a stop.
    Stop,
    /// Tracing went off or on, or packets were lost.
    Restart,
    /// The frequency changed right after the last stop.
    FrequencyChanged,
}

impl StopScan {
    fn new(p: &Params) -> Option<StopScan> {
        if !p.cyc || p.tsc_ctc_ratio_d == 0 || p.tsc_ctc_ratio_n == 0 || p.nom_freq == 0 {
            return None;
        }
        Some(StopScan {
            tsc_per_mtc: (1u64 << p.mtc_freq) as f64 * p.tsc_ctc_ratio_n as f64
                / p.tsc_ctc_ratio_d as f64,
            mtc_freq: p.mtc_freq,
            nom_freq: p.nom_freq as f64,
            min_tsc: min_stopped_tsc(p) as f64,
            cbr: None,
            ctc: None,
            ran: 0.0,
            after_stop: false,
            on: false,
        })
    }

    /// Feeds one packet (kind, first payload word).
    fn packet(&mut self, kind: u32, payload: u64) -> Scanned {
        match kind {
            PPT_CYC => match self.cbr {
                Some(cbr) => self.ran += payload as f64 * self.nom_freq / cbr as f64,
                // Cycles at an unknown frequency say nothing about time.
                None => self.ctc = None,
            },
            PPT_CBR => {
                let cbr = Some(payload as u8).filter(|&r| r > 0);
                let changed = self.cbr.is_some() && cbr != self.cbr;
                self.cbr = cbr;
                if changed && std::mem::take(&mut self.after_stop) {
                    return Scanned::FrequencyChanged;
                }
            }
            PPT_MTC => return self.reading(payload as u8),
            // TMA: the crystal clock's low 16 bits.
            PPT_TMA => return self.reading((payload as u16 >> self.mtc_freq) as u8),
            PPT_PSB => self.on = false,
            PPT_FUP => self.on = true,
            PPT_OVF | PPT_TIP_PGE | PPT_TIP_PGD | PPT_STOP => {
                self.on = kind == PPT_TIP_PGE;
                self.ctc = None;
                self.after_stop = false;
                return Scanned::Restart;
            }
            _ => {}
        }
        Scanned::Nothing
    }

    fn reading(&mut self, ctc: u8) -> Scanned {
        if !self.on {
            self.ctc = None;
            return Scanned::Reading;
        }
        let stopped = self.ctc.is_some_and(|last| {
            ctc.wrapping_sub(last) as f64 * self.tsc_per_mtc - self.ran >= self.min_tsc
        });
        self.ctc = Some(ctc);
        self.ran = 0.0;
        self.after_stop = stopped;
        if stopped {
            Scanned::Stop
        } else {
            Scanned::Reading
        }
    }
}

/// Human-readable libipt error for a (negative or positive) error code.
pub fn errstr(code: i32) -> String {
    unsafe { CStr::from_ptr(pt_errstr(code.abs())) }
        .to_string_lossy()
        .into_owned()
}

/// CPU and timing parameters for the decoder, from perf.data.
#[derive(Debug, Clone, Copy, Default)]
pub struct Params {
    pub family: u16,
    pub model: u8,
    pub stepping: u8,
    pub tsc_ctc_ratio_n: u32,
    pub tsc_ctc_ratio_d: u32,
    pub mtc_freq: u8,
    pub nom_freq: u8,
    /// The trace has CYC packets.
    pub cyc: bool,
}

/// Safe owner of a libipt block decoder over one trace buffer.
pub struct Decoder<'a> {
    raw: *mut BlockDecoder,
    /// The decoder reads this image; holding it keeps it alive.
    image: Option<Rc<ImageHandle>>,
    _trace: std::marker::PhantomData<&'a [u8]>,
}

/// Result of a decoder step: `Ok(status flags)` or `Err(negative error code)`.
pub type Status = std::result::Result<c_int, i32>;

fn status(code: c_int) -> Status {
    if code < 0 {
        Err(code)
    } else {
        Ok(code)
    }
}

impl<'a> Decoder<'a> {
    pub fn new(trace: &'a [u8], p: &Params) -> Option<Decoder<'a>> {
        let mut config = Config::new(trace);
        config.cpu = Cpu {
            vendor: 1,
            family: p.family,
            model: p.model,
            stepping: p.stepping,
        };
        unsafe { pt_cpu_errata(&mut config.errata, &config.cpu) };
        config.cpuid_0x15_eax = p.tsc_ctc_ratio_d;
        config.cpuid_0x15_ebx = p.tsc_ctc_ratio_n;
        config.mtc_freq = p.mtc_freq;
        config.nom_freq = p.nom_freq;
        config.flags[0] = BLOCK_END_ON_CALL | BLOCK_END_ON_JUMP;
        // libipt copies the config; the trace buffer must outlive the decoder.
        let raw = unsafe { pt_blk_alloc_decoder(&config) };
        (!raw.is_null()).then_some(Decoder {
            raw,
            image: None,
            _trace: std::marker::PhantomData,
        })
    }

    pub fn set_image(&mut self, image: Rc<ImageHandle>) {
        // Fails only on null arguments.
        let r = unsafe { pt_blk_set_image(self.raw, image.raw) };
        debug_assert!(r >= 0);
        self.image = Some(image);
    }

    pub fn sync_forward(&mut self) -> Status {
        status(unsafe { pt_blk_sync_forward(self.raw) })
    }

    pub fn next_block(&mut self, block: &mut Block) -> Status {
        status(unsafe { pt_blk_next(self.raw, block, std::mem::size_of::<Block>()) })
    }

    pub fn event(&mut self, event: &mut Event) -> Status {
        status(unsafe { pt_blk_event(self.raw, event, std::mem::size_of::<Event>()) })
    }

    /// Current time: (tsc, lost_mtc, lost_cyc). `None` before the first timing packet.
    pub fn time(&mut self) -> Option<u64> {
        let (mut tsc, mut lost_mtc, mut lost_cyc) = (0, 0, 0);
        let r = unsafe { pt_blk_time(self.raw, &mut tsc, &mut lost_mtc, &mut lost_cyc) };
        (r >= 0).then_some(tsc)
    }

    /// Offset of the PSB the decoder last synchronized at.
    pub fn sync_offset(&self) -> u64 {
        let mut off = 0;
        unsafe { pt_blk_get_sync_offset(self.raw, &mut off) };
        off
    }

    pub fn offset(&self) -> u64 {
        let mut off = 0;
        unsafe { pt_blk_get_offset(self.raw, &mut off) };
        off
    }
}

impl Drop for Decoder<'_> {
    fn drop(&mut self) {
        unsafe { pt_blk_free_decoder(self.raw) };
    }
}

/// A libipt section cache: binary sections shared by the images built from
/// it. It keeps libipt's decoded-block cache warm across work units, so a
/// worker keeps one. It must outlive those images.
pub struct ImageCache {
    iscache: *mut SectionCache,
}

/// A libipt image: the sections mapped in one address space.
pub struct ImageHandle {
    raw: *mut Image,
}

impl ImageHandle {
    pub fn new() -> ImageHandle {
        let raw = unsafe { pt_image_alloc(std::ptr::null()) };
        assert!(!raw.is_null(), "libipt: out of memory");
        ImageHandle { raw }
    }
}

impl ImageCache {
    pub fn new() -> ImageCache {
        let iscache = unsafe { pt_iscache_alloc(std::ptr::null()) };
        assert!(!iscache.is_null(), "libipt: out of memory");
        ImageCache { iscache }
    }

    /// Adds a file-backed section; returns its id for `add_to`.
    pub fn add_file(
        &mut self,
        path: &std::path::Path,
        offset: u64,
        size: u64,
        vaddr: u64,
    ) -> Option<c_int> {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
        let isid = unsafe { pt_iscache_add_file(self.iscache, c.as_ptr(), offset, size, vaddr) };
        (isid > 0).then_some(isid)
    }

    pub fn add_to(&self, image: &mut ImageHandle, isid: c_int) -> bool {
        unsafe { pt_image_add_cached(image.raw, self.iscache, isid, std::ptr::null()) >= 0 }
    }
}

impl Drop for ImageHandle {
    fn drop(&mut self) {
        unsafe { pt_image_free(self.raw) };
    }
}

impl Drop for ImageCache {
    fn drop(&mut self) {
        unsafe { pt_iscache_free(self.iscache) };
    }
}

// libipt objects are plain heap state owned by one thread at a time.
unsafe impl Send for ImageCache {}
unsafe impl Send for ImageHandle {}

#[cfg(test)]
mod layout {
    use super::*;
    use std::mem::{offset_of, size_of};

    // Values measured from intel-pt.h with gcc on x86_64.
    #[test]
    fn matches_c_abi() {
        assert_eq!(size_of::<Config>(), 280);
        assert_eq!(offset_of!(Config, errata), 48);
        assert_eq!(offset_of!(Config, cpuid_0x15_eax), 112);
        assert_eq!(offset_of!(Config, flags), 124);
        assert_eq!(offset_of!(Config, addr_filter), 144);
        assert_eq!(size_of::<Block>(), 48);
        assert_eq!(size_of::<Event>(), 64);
        assert_eq!(offset_of!(Event, variant), 40);
        assert_eq!(size_of::<Asid>(), 24);
        assert_eq!(size_of::<Packet>(), 24);
        assert_eq!(offset_of!(Packet, payload), 8);
    }

    /// 8 TSC ticks per MTC tick; the core at the nominal ratio runs one cycle
    /// per TSC tick; 1 us is 1000 TSC ticks.
    fn scan() -> StopScan {
        let p = Params {
            tsc_ctc_ratio_n: 1,
            tsc_ctc_ratio_d: 1,
            mtc_freq: 3,
            nom_freq: 10,
            cyc: true,
            ..Default::default()
        };
        let mut s = StopScan::new(&p).unwrap();
        s.packet(PPT_CBR, 10);
        s.packet(PPT_TIP_PGE, 0);
        s
    }

    /// Feeds `cycles` then the timing packet; true if it ends a stop.
    fn after(s: &mut StopScan, cycles: u64, kind: u32, value: u64) -> bool {
        s.packet(PPT_CYC, cycles);
        s.packet(kind, value) == Scanned::Stop
    }

    #[test]
    fn time_without_cycles_is_a_stop() {
        let mut s = scan();
        assert!(!after(&mut s, 0, PPT_MTC, 10)); // first reading
        assert!(!after(&mut s, 8, PPT_MTC, 11)); // one tick, its 8 cycles
        assert!(after(&mut s, 8, PPT_MTC, 211)); // 1600 TSC ticks, 8 run
        assert!(!after(&mut s, 1600, PPT_MTC, 155)); // 200 ticks (wrapped), all run
                                                     // 120 ticks without a cycle is 960 TSC ticks: under 1 us.
        assert!(!after(&mut s, 0, PPT_MTC, 155 + 120));
    }

    #[test]
    fn a_tma_is_a_reading_too() {
        // As at a stop found in a real trace: an MTC, then the core stops,
        // then TSC, TMA (crystal clock 0x7766: MTC tick 0xec), MTC.
        let mut s = scan();
        after(&mut s, 0, PPT_MTC, 0x0f);
        assert!(!after(&mut s, 8, PPT_MTC, 0x10));
        s.packet(PPT_TSC, 123);
        assert!(after(&mut s, 70, PPT_TMA, 0x7766));
        assert_eq!(s.packet(PPT_CBR, 10), Scanned::Nothing, "same ratio");
        assert!(!after(&mut s, 8, PPT_MTC, 0xed));
    }

    #[test]
    fn a_new_ratio_right_after_a_stop_is_a_frequency_change() {
        let mut s = scan();
        after(&mut s, 0, PPT_MTC, 0);
        assert!(after(&mut s, 0, PPT_MTC, 200));
        s.packet(PPT_TSC, 0);
        assert_eq!(s.packet(PPT_CBR, 12), Scanned::FrequencyChanged);
        // Only the first CBR after the stop, and only before the next reading.
        assert_eq!(s.packet(PPT_CBR, 14), Scanned::Nothing);
        assert!(!after(&mut s, 0, PPT_MTC, 210));
        assert_eq!(s.packet(PPT_CBR, 16), Scanned::Nothing);
    }

    #[test]
    fn cycles_count_at_the_frequency_they_ran_at() {
        let mut s = scan();
        after(&mut s, 0, PPT_MTC, 0);
        // 1000 cycles at nominal, then 4000 at 4x: 2000 TSC ticks = 250 MTC ticks.
        s.packet(PPT_CYC, 1000);
        s.packet(PPT_CBR, 40);
        assert!(!after(&mut s, 4000, PPT_MTC, 250));
        // Counted at the new ratio only, 1000 more cycles are 250 TSC ticks.
        assert!(after(&mut s, 1000, PPT_MTC, 250 + 220));
    }

    #[test]
    fn tracing_off_or_lost_packets_restart_the_scan() {
        // (packet, the packet that says tracing is on again)
        for (kind, on) in [
            (PPT_OVF, PPT_FUP),
            (PPT_TIP_PGD, PPT_TIP_PGE),
            (PPT_STOP, PPT_TIP_PGE),
            (PPT_TIP_PGE, PPT_TIP_PGE),
        ] {
            let mut s = scan();
            after(&mut s, 0, PPT_MTC, 0);
            assert_eq!(s.packet(kind, 0), Scanned::Restart);
            // While off, the core may idle: nothing is compared.
            assert!(!after(&mut s, 0, PPT_MTC, 100), "after packet kind {kind}");
            assert!(!after(&mut s, 0, PPT_MTC, 200), "off after kind {kind}");
            s.packet(on, 0);
            assert!(!after(&mut s, 0, PPT_MTC, 300), "first reading after {on}");
            assert!(after(&mut s, 0, PPT_MTC, 500), "compares again after {on}");
        }
    }

    #[test]
    fn a_psb_without_a_fup_means_tracing_is_off() {
        let mut s = scan();
        s.packet(PPT_PSB, 0);
        s.packet(PPT_PSBEND, 0);
        after(&mut s, 0, PPT_MTC, 0);
        assert!(!after(&mut s, 0, PPT_MTC, 200));
        s.packet(PPT_PSB, 0);
        s.packet(PPT_FUP, 0);
        s.packet(PPT_PSBEND, 0);
        after(&mut s, 0, PPT_MTC, 0);
        assert!(after(&mut s, 0, PPT_MTC, 200));
    }

    #[test]
    fn stops_are_found_in_packets_and_held_until_three_readings_or_a_restart() {
        let p = Params {
            tsc_ctc_ratio_n: 1,
            tsc_ctc_ratio_d: 1,
            mtc_freq: 3,
            nom_freq: 10,
            cyc: true,
            ..Default::default()
        };
        let cbr = [0x02, 0x03, 10, 0x00];
        let pge = 0x11; // TIP.PGE, no ip
        let cyc8 = [(8 << 3) | 0b011];
        let mtc = |ctc: u8| [0x59, ctc];
        let mut t = vec![];
        t.extend(cbr);
        t.push(pge);
        t.extend(mtc(0)); // 5
        t.extend(cyc8);
        t.extend(mtc(1)); // 8
        t.extend(mtc(201)); // 10: the stop
        t.extend(mtc(202)); // 12
        t.extend(mtc(203)); // 14
        t.extend(mtc(204)); // 16: its until
        t.extend(mtc(205));
        let stops = stopped(&t, &p);
        let stop = |offset, until| Stop {
            offset,
            until,
            frequency_change: false,
        };
        assert_eq!(stops, vec![stop(10, 16)]);
        // Tracing off right after: the stop's time must be taken by then.
        t.truncate(12);
        t.push(0x01); // TIP.PGD, no ip
        t.extend(mtc(210));
        assert_eq!(stopped(&t, &p), vec![stop(10, 12)]);
        // Nothing comes after it.
        t.truncate(12);
        assert_eq!(stopped(&t, &p), vec![stop(10, u64::MAX)]);
        // Tracing turned on again (it was off without a TIP.PGD): no stop.
        t.push(pge);
        assert_eq!(stopped(&t, &p), vec![]);
        // Code ran after it (a TNT): a stop, ended by a later TIP.PGE.
        t.truncate(12);
        t.extend([0x06, pge]);
        assert_eq!(stopped(&t, &p), vec![stop(10, 13)]);
    }

    #[test]
    fn only_timing_and_padding_carry_no_flow() {
        let cyc = 0x1b << 3 | 0b011;
        assert!(!carries_flow(&[cyc, 0x59, 0x20, 0, 0, 0, 0, 0]));
        assert!(!carries_flow(&[]));
        // TNT: branches were lost.
        assert!(carries_flow(&[cyc, 0x59, 0x20, 0x06]));
        // A packet cut off by the end, or not a packet.
        assert!(carries_flow(&[cyc, 0x59]));
    }

    #[test]
    fn no_scan_without_cyc_or_frequency() {
        let p = Params {
            tsc_ctc_ratio_n: 1,
            tsc_ctc_ratio_d: 1,
            nom_freq: 10,
            ..Default::default()
        };
        assert!(StopScan::new(&p).is_none());
        let mut s = StopScan::new(&Params { cyc: true, ..p }).unwrap();
        s.packet(PPT_TIP_PGE, 0);
        after(&mut s, 0, PPT_MTC, 0);
        assert!(
            !after(&mut s, 0, PPT_MTC, 200),
            "no CBR yet: frequency unknown"
        );
    }
}
