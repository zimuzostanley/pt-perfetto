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

const PPT_PSBEND: u32 = 4;
const PPT_FUP: u32 = 5;
const PPT_TSC: u32 = 15;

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
}
