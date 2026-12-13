//! Function symbol tables from ELF files, and name demangling.

use crate::util::FastMap;
use object::elf::FileHeader64;
use object::read::elf::{FileHeader, SectionHeader};
use object::Endianness;
use object::{
    Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable, RelocationTarget,
    SymbolKind,
};
use std::fmt::Write as _;
use std::ops::Range;
use std::path::{Path, PathBuf};

/// A function's address range, in the ELF's own virtual address space.
#[derive(Debug, Clone)]
pub struct Func {
    pub start: u64,
    pub end: u64,
    /// Start of the function this range belongs to. Differs from `start` for
    /// split-off parts (`foo.cold`, `foo.part.0`), which count as `foo`.
    pub owner: u64,
    /// A `.cold` part: code reached from inside its function, not called.
    pub cold: bool,
    pub name: String,
}

#[derive(Debug, Default)]
pub struct SymbolTable {
    /// Sorted by `start`, non-overlapping.
    funcs: Vec<Func>,
}

impl SymbolTable {
    /// Reads `.symtab` (or, failing that, `.dynsym`) from an ELF image, plus
    /// its PLT stubs. If the image has no `.symtab`, a separate debug file
    /// found by build-id is used instead.
    pub fn from_elf(data: &[u8]) -> SymbolTable {
        let Ok(file) = object::File::parse(data) else {
            return SymbolTable::default();
        };
        let mut syms = functions(&file, file.symbols());
        if syms.is_empty() {
            if let Some(debug) = debug_file(&file).and_then(|p| std::fs::read(p).ok()) {
                if let Ok(debug_file) = object::File::parse(&*debug) {
                    syms = functions(&debug_file, debug_file.symbols());
                }
            }
        }
        if syms.is_empty() {
            syms = functions(&file, file.dynamic_symbols());
        }
        syms.extend(plt_stubs(&file, data));
        Self::build(syms)
    }

    /// Reads a /proc/kallsyms copy: text symbols of the kernel and modules.
    /// Sizes are not given; a function ends where the next symbol starts.
    pub fn from_kallsyms(text: &str) -> SymbolTable {
        let syms = text
            .lines()
            .filter_map(|line| {
                let mut f = line.split_ascii_whitespace();
                let addr = u64::from_str_radix(f.next()?, 16).ok()?;
                let kind = f.next()?;
                let name = f.next()?;
                (addr != 0 && matches!(kind, "t" | "T")).then(|| Sym {
                    start: addr,
                    size: 0,
                    limit: u64::MAX,
                    name: name.to_string(),
                    global: kind == "T",
                })
            })
            .collect();
        Self::build(syms)
    }

    fn build(mut raw: Vec<Sym>) -> SymbolTable {
        // Prefer global names, then sized symbols, for aliases at one address.
        raw.sort_by_key(|s| (s.start, !s.global, s.size == 0));
        raw.dedup_by_key(|s| s.start);

        let mut funcs: Vec<Func> = Vec::with_capacity(raw.len());
        let mut raw = raw.into_iter().peekable();
        while let Some(s) = raw.next() {
            let next = raw.peek().map_or(u64::MAX, |n| n.start);
            let end = if s.size == 0 {
                next.min(s.limit)
            } else {
                (s.start + s.size).min(next)
            };
            funcs.push(Func {
                start: s.start,
                end,
                owner: s.start,
                cold: s.name.contains(".cold"),
                name: s.name,
            });
        }

        // Point split-off parts at their parent function.
        let by_name: std::collections::HashMap<&str, u64> =
            funcs.iter().map(|f| (f.name.as_str(), f.start)).collect();
        let owners: Vec<u64> = funcs
            .iter()
            .map(|f| {
                split_parent(&f.name)
                    .and_then(|p| by_name.get(p).copied())
                    .unwrap_or(f.start)
            })
            .collect();
        for (f, owner) in funcs.iter_mut().zip(owners) {
            f.owner = owner;
        }
        SymbolTable { funcs }
    }

    pub fn lookup(&self, addr: u64) -> Option<&Func> {
        let i = self
            .funcs
            .partition_point(|f| f.start <= addr)
            .checked_sub(1)?;
        let f = &self.funcs[i];
        (addr < f.end).then_some(f)
    }

    /// The addresses around `addr` that no function covers (`addr` itself
    /// not being in one): from the end of the function below to the start of
    /// the one above.
    pub fn gap(&self, addr: u64) -> Range<u64> {
        let i = self.funcs.partition_point(|f| f.start <= addr);
        let lo = i.checked_sub(1).map_or(0, |i| self.funcs[i].end);
        let hi = self.funcs.get(i).map_or(u64::MAX, |f| f.start);
        lo..hi
    }

    /// The name of the function starting at `start` (an `owner` address).
    pub fn name_at(&self, start: u64) -> Option<&str> {
        self.lookup(start)
            .filter(|f| f.start == start)
            .map(|f| f.name.as_str())
    }

    /// Start of the function named `name` (a linear scan; for rare lookups).
    pub fn find(&self, name: &str) -> Option<u64> {
        self.funcs.iter().find(|f| f.name == name).map(|f| f.start)
    }

    pub fn is_empty(&self) -> bool {
        self.funcs.is_empty()
    }
}

/// A function symbol, before its end is known.
struct Sym {
    start: u64,
    /// 0 if not given: the function runs to the next symbol.
    size: u64,
    /// End of the symbol's section: no function runs past it.
    limit: u64,
    name: String,
    global: bool,
}

/// Defined code symbols.
fn functions<'d, S: ObjectSymbol<'d>>(
    file: &object::File<'d>,
    syms: impl Iterator<Item = S>,
) -> Vec<Sym> {
    syms.filter(|s| s.kind() == SymbolKind::Text && s.is_definition() && s.address() != 0)
        .filter_map(|s| {
            let section = s
                .section_index()
                .and_then(|i| file.section_by_index(i).ok());
            Some(Sym {
                start: s.address(),
                size: s.size(),
                limit: section.map_or(u64::MAX, |sec| sec.address() + sec.size()),
                name: s.name().ok()?.to_string(),
                global: s.is_global(),
            })
        })
        .collect()
}

/// `name@plt` for each PLT stub: the 16-byte entries of `.plt`, `.plt.sec`
/// and `.plt.got` that jump through a GOT slot, named by the dynamic
/// relocation that fills the slot. (Lazy-binding entries that only push an
/// index and jump to the PLT's first entry are left unnamed.)
fn plt_stubs(file: &object::File, data: &[u8]) -> Vec<Sym> {
    let (Some(relocs), Some(dynsyms)) = (file.dynamic_relocations(), file.dynamic_symbol_table())
    else {
        return vec![];
    };
    // Section entry sizes are only in the ELF headers.
    let Ok(elf) = FileHeader64::<Endianness>::parse(data) else {
        return vec![];
    };
    let Ok(endian) = elf.endian() else {
        return vec![];
    };
    let Ok(sections) = elf.sections(endian, data) else {
        return vec![];
    };
    // Exported ifuncs by resolver address, for slots filled by calling one.
    let ifuncs: FastMap<u64, &str> = dynsyms
        .symbols()
        .filter(|s| s.kind() == SymbolKind::Text && s.address() != 0)
        .filter_map(|s| Some((s.address(), s.name().ok()?)))
        .collect();
    let slots: FastMap<u64, &str> = relocs
        .filter_map(|(slot, r)| {
            let name = match r.target() {
                RelocationTarget::Symbol(i) => dynsyms.symbol_by_index(i).ok()?.name().ok()?,
                // IRELATIVE: the addend is the ifunc's resolver.
                RelocationTarget::Absolute => *ifuncs.get(&u64::try_from(r.addend()).ok()?)?,
                _ => return None,
            };
            (!name.is_empty()).then_some((slot, name))
        })
        .collect();
    let mut stubs = vec![];
    for section in [".plt", ".plt.sec", ".plt.got"] {
        let Some((_, sec)) = sections.section_by_name(endian, section.as_bytes()) else {
            continue;
        };
        let Ok(code) = sec.data(endian, data) else {
            continue;
        };
        // 16-byte entries, but `.plt.got` has 8-byte ones without IBT.
        let size = match sec.sh_entsize(endian) {
            0 => 16,
            n => n,
        };
        for (i, entry) in code.chunks_exact(size as usize).enumerate() {
            let addr = sec.sh_addr(endian) + size * i as u64;
            let Some(slot) = got_jump(entry, addr) else {
                continue;
            };
            if let Some(name) = slots.get(&slot) {
                stubs.push(Sym {
                    start: addr,
                    size,
                    limit: u64::MAX,
                    name: format!("{name}@plt"),
                    global: true,
                });
            }
        }
    }
    stubs
}

/// The GOT slot that a PLT entry at `addr` jumps through: `jmp *slot(%rip)`,
/// after an optional `endbr64` and `bnd` prefix.
fn got_jump(entry: &[u8], addr: u64) -> Option<u64> {
    const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
    let mut i = if entry.starts_with(&ENDBR64) { 4 } else { 0 };
    if entry.get(i) == Some(&0xf2) {
        i += 1;
    }
    if entry.get(i..i + 2)? != [0xff, 0x25] {
        return None;
    }
    let disp = i32::from_le_bytes(entry.get(i + 2..i + 6)?.try_into().ok()?);
    Some((addr + i as u64 + 6).wrapping_add_signed(disp.into()))
}

/// `foo.cold`, `foo.cold.3`, `foo.part.0`, `foo.part.0.cold` -> `foo`.
fn split_parent(name: &str) -> Option<&str> {
    let i = [".cold", ".part."]
        .iter()
        .filter_map(|m| name.find(m))
        .min()?;
    Some(&name[..i])
}

/// /usr/lib/debug/.build-id/xx/yyyy.debug for the file's build-id.
fn debug_file(file: &object::File) -> Option<PathBuf> {
    let id = file.build_id().ok()??;
    if id.len() < 2 {
        return None;
    }
    let hex: String = id.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    });
    let path = Path::new("/usr/lib/debug/.build-id")
        .join(&hex[..2])
        .join(format!("{}.debug", &hex[2..]));
    path.exists().then_some(path)
}

/// The GNU build-id note of an ELF image.
pub fn build_id(data: &[u8]) -> Option<Vec<u8>> {
    let file = object::File::parse(data).ok()?;
    file.build_id().ok()?.map(|b| b.to_vec())
}

/// PT_LOAD segments: (file offset, file size, virtual address).
pub fn load_segments(data: &[u8]) -> Vec<(u64, u64, u64)> {
    let Ok(file) = object::File::parse(data) else {
        return vec![];
    };
    file.segments()
        .map(|s| (s.file_range().0, s.file_range().1, s.address()))
        .collect()
}

/// Demangles C++ and Rust names; drops Rust hashes. Limits length so
/// pathological template names stay readable and cheap to store.
pub fn display_name(mangled: &str) -> String {
    const MAX: usize = 180;
    if let Some(stub) = mangled.strip_suffix("@plt") {
        return format!("{}@plt", display_name(stub));
    }
    let name = if is_rust(mangled) {
        format!("{:#}", rustc_demangle::demangle(mangled))
    } else if let Ok(sym) = cpp_demangle::Symbol::new(mangled) {
        let opts = cpp_demangle::DemangleOptions::new()
            .no_params()
            .no_return_type();
        sym.demangle_with_options(&opts)
            .unwrap_or_else(|_| mangled.to_string())
    } else {
        mangled.to_string()
    };
    if name.len() <= MAX {
        return name;
    }
    let mut cut = MAX - 3;
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}...", &name[..cut])
}

/// Rust v0 (`_R...`) or legacy (`_ZN...17h<16 hex>E`) mangling. Legacy Rust
/// names are valid Itanium names too, so the hash suffix is what tells them apart.
fn is_rust(name: &str) -> bool {
    if name.starts_with("_R") {
        return true;
    }
    let base = name.split('.').next().unwrap_or(name);
    base.len() > 20 && {
        let tail = &base[base.len() - 20..];
        tail.starts_with("17h")
            && tail.ends_with('E')
            && tail[3..19].bytes().all(|b| b.is_ascii_hexdigit())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table from (start, size, name, is_global), all in one section.
    fn table(syms: &[(u64, u64, &str, bool)]) -> SymbolTable {
        SymbolTable::build(
            syms.iter()
                .map(|&(start, size, name, global)| Sym {
                    start,
                    size,
                    limit: u64::MAX,
                    name: name.to_string(),
                    global,
                })
                .collect(),
        )
    }

    #[test]
    fn an_unsized_symbol_ends_with_its_section() {
        // `_init` (unsized, in .init) must not run on over the PLT after it.
        let t = SymbolTable::build(vec![
            Sym {
                start: 0x1000,
                size: 0,
                limit: 0x101b,
                name: "_init".into(),
                global: true,
            },
            Sym {
                start: 0x1150,
                size: 16,
                limit: u64::MAX,
                name: "puts@plt".into(),
                global: true,
            },
        ]);
        assert_eq!(t.lookup(0x1010).unwrap().name, "_init");
        assert!(t.lookup(0x1020).is_none());
        assert_eq!(t.lookup(0x1158).unwrap().name, "puts@plt");
    }

    #[test]
    fn plt_entries_jump_through_their_got_slot() {
        // .plt.sec: endbr64; bnd jmp *0x2e76(%rip)
        let sec = [
            0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25, 0x76, 0x2e, 0, 0, 0x0f, 0x1f, 0x44, 0, 0,
        ];
        assert_eq!(got_jump(&sec, 0x1150), Some(0x1150 + 11 + 0x2e76));
        // Classic .plt entry: jmp *0x2fe2(%rip); push $0; jmp .plt
        let classic = [
            0xff, 0x25, 0xe2, 0x2f, 0, 0, 0x68, 0, 0, 0, 0, 0xe9, 0xe0, 0xff, 0xff, 0xff,
        ];
        assert_eq!(got_jump(&classic, 0x1030), Some(0x1030 + 6 + 0x2fe2));
        // Negative displacement.
        let back = [
            0xff, 0x25, 0xf0, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(got_jump(&back, 0x1030), Some(0x1030 + 6 - 0x10));
        // Lazy entry with IBT: endbr64; push $0; bnd jmp .plt
        let lazy = [
            0xf3, 0x0f, 0x1e, 0xfa, 0x68, 0, 0, 0, 0, 0xf2, 0xe9, 0xe1, 0xff, 0xff, 0xff, 0x90,
        ];
        assert_eq!(got_jump(&lazy, 0x1030), None);
        // PLT0: push GOT+8(%rip); jmp *GOT+16(%rip)
        let plt0 = [
            0xff, 0x35, 0xca, 0x2f, 0, 0, 0xff, 0x25, 0xcc, 0x2f, 0, 0, 0x0f, 0x1f, 0x40, 0,
        ];
        assert_eq!(got_jump(&plt0, 0x1020), None);
    }

    #[test]
    fn plt_stub_names_are_demangled() {
        assert_eq!(display_name("puts@plt"), "puts@plt");
        assert_eq!(display_name("_ZN3foo3barEi@plt"), "foo::bar@plt");
    }

    #[test]
    fn kallsyms() {
        let t = SymbolTable::from_kallsyms(
            "0000000000000000 A fixed_percpu_data\n\
             ffffffff81000000 T _stext\n\
             ffffffff81000100 t helper\n\
             ffffffff81000200 D some_data\n\
             ffffffffc0001000 t mod_fn\t[mod]\n",
        );
        assert_eq!(
            t.lookup(0xffffffff81000050).map(|f| f.name.as_str()),
            Some("_stext")
        );
        assert_eq!(
            t.lookup(0xffffffff81000150).map(|f| f.end),
            Some(0xffffffffc0001000)
        );
        assert_eq!(
            t.lookup(0xffffffffc0001010).map(|f| f.name.as_str()),
            Some("mod_fn")
        );
    }

    #[test]
    fn lookup_and_split_parts() {
        let t = table(&[
            (0x1000, 0x20, "foo", true),
            (0x1000, 0, "foo_alias", false),
            (0x1040, 0, "bar", true),
            (0x2000, 0x10, "foo.cold", false),
        ]);
        assert_eq!(t.lookup(0x1010).unwrap().name, "foo");
        assert!(t.lookup(0x1030).is_none(), "gap after sized symbol");
        assert_eq!(
            t.lookup(0x1fff).unwrap().name,
            "bar",
            "unsized runs to next symbol"
        );
        let cold = t.lookup(0x2004).unwrap();
        assert_eq!((cold.name.as_str(), cold.owner), ("foo.cold", 0x1000));
        assert!(cold.cold && !t.lookup(0x1010).unwrap().cold);
        assert_eq!(t.name_at(0x1000), Some("foo"));
        assert_eq!(t.gap(0x1030), 0x1020..0x1040);
        assert_eq!(t.gap(0x800), 0..0x1000);
        assert_eq!(t.gap(0x3000), 0x2010..u64::MAX);
    }

    #[test]
    fn demangle() {
        assert_eq!(
            display_name("_ZN8perfetto15trace_processor3FooEv"),
            "perfetto::trace_processor::Foo"
        );
        assert_eq!(
            display_name("_ZN4core3ptr13drop_in_place17h0123456789abcdefE"),
            "core::ptr::drop_in_place"
        );
        assert_eq!(display_name("main"), "main");
        assert!(display_name(&"x".repeat(500)).len() <= 180);
    }

    #[test]
    fn split_parts_name_their_parent() {
        assert_eq!(split_parent("foo.cold"), Some("foo"));
        assert_eq!(split_parent("foo.cold.3"), Some("foo"));
        assert_eq!(split_parent("foo.part.0"), Some("foo"));
        assert_eq!(split_parent("foo"), None);
    }

    #[test]
    fn renamed_and_cloned_functions_are_not_split_parts() {
        assert_eq!(split_parent("foo.llvm.123456"), None);
        assert_eq!(split_parent("foo.constprop.0"), None);
        assert_eq!(split_parent("foo.isra.0"), None);
    }

    #[test]
    fn a_split_part_without_its_parent_owns_itself() {
        let t = table(&[(0x2000, 0x10, "bar.cold", false)]);
        assert_eq!(t.lookup(0x2000).unwrap().owner, 0x2000);
    }

    #[test]
    fn a_cold_part_of_a_partial_function_belongs_to_the_original() {
        let t = table(&[
            (0x1000, 0x10, "foo", true),
            (0x2000, 0x10, "foo.part.0", false),
            (0x3000, 0x10, "foo.part.0.cold", false),
        ]);
        assert_eq!(t.lookup(0x2000).unwrap().owner, 0x1000);
        assert_eq!(t.lookup(0x3000).unwrap().owner, 0x1000);
        // A partial function is called; only its cold part is not.
        assert!(!t.lookup(0x2000).unwrap().cold);
        assert!(t.lookup(0x3000).unwrap().cold);
    }

    #[test]
    fn rust_mangling_is_told_apart_from_cpp() {
        assert!(is_rust("_RNvCs1234_7mycrate4main"));
        assert!(is_rust("_ZN4core3ptr13drop_in_place17h0123456789abcdefE"));
        assert!(is_rust(
            "_ZN4core3ptr13drop_in_place17h0123456789abcdefE.llvm.1234"
        ));
        assert!(!is_rust("_ZN8perfetto15trace_processor3FooEv"));
        // A hash-shaped segment that is not hex.
        assert!(!is_rust("_ZN4core3ptr13drop_in_place17h0123456789abcdegE"));
    }

    #[test]
    fn rust_names_are_demangled_without_hash_or_llvm_suffix() {
        assert_eq!(display_name("_RNvCs1234_7mycrate4main"), "mycrate::main");
        assert_eq!(
            display_name("_ZN4core3ptr13drop_in_place17h0123456789abcdefE.llvm.1234"),
            "core::ptr::drop_in_place"
        );
    }

    #[test]
    fn cpp_names_are_demangled_without_parameters() {
        assert_eq!(display_name("_ZN3foo3barEiPKc"), "foo::bar");
    }

    #[test]
    fn long_names_are_cut_at_a_char_boundary() {
        // Byte 177, where the cut would fall, is inside a two-byte 'é'.
        let name = format!("{}{}", "a".repeat(176), "é".repeat(20));
        assert_eq!(display_name(&name), format!("{}...", "a".repeat(176)));
    }
}
