//! Per-process executable mappings, the binaries behind them, and threads.
//!
//! Built once from perf sideband before decoding and immutable afterwards, so
//! decode workers share it freely.

use crate::perf::{Event, PerfData};
use crate::record;
use crate::symbols::{self, SymbolTable};
use crate::util::{self, Mmap};
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct Generation {
    /// Perf time it started at.
    pub since: u64,
    pub space: SpaceId,
    pub exec: bool,
}

/// How we check that the file now at a path is the one that was mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FileId<'a> {
    BuildId(&'a [u8]),
    Inode(u64),
    Unknown,
}

/// Kernel code lives in the upper half of the address space.
pub fn is_kernel(ip: u64) -> bool {
    ip >= 0xffff_8000_0000_0000
}

/// Identifies a function independently of where it was loaded:
/// (binary, start address in the ELF's own address space).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FuncKey {
    pub bin: u32,
    pub addr: u64,
}

pub struct Binary {
    pub path: String,
    /// File used to read code bytes (differs from `path` for `[vdso]`).
    pub file: PathBuf,
    pub data: Option<Mmap>,
    pub symbols: SymbolTable,
    /// (file offset, file size, vaddr) of PT_LOAD segments.
    segments: Vec<(u64, u64, u64)>,
    /// Why this binary's code is unavailable, if it is.
    problem: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub pgoff: u64,
    pub bin: u32,
}

/// Where a code address resolves to.
pub struct Hit<'a> {
    pub map: &'a Mapping,
    pub bin: &'a Binary,
    /// Address in the ELF's address space.
    pub elf_addr: u64,
}

/// One address space: a process from its start or an exec to its next exec.
pub type SpaceId = u32;

/// The address space of no process: only kernel code is mapped.
pub const NO_SPACE: SpaceId = SpaceId::MAX;

#[derive(Default)]
pub struct AddrSpace {
    pub binaries: Vec<Binary>,
    /// Mappings of each address space, sorted by start, non-overlapping.
    spaces: Vec<Vec<Mapping>>,
    /// pid -> its address spaces, oldest first, with the perf time each
    /// started at and whether an exec started it.
    pid_spaces: HashMap<i32, Vec<Generation>>,
    pub tid_pid: HashMap<i32, i32>,
    pub thread_names: HashMap<i32, String>,
    /// Kernel code (from perf's kcore copy), mapped in every process.
    kernel_maps: Vec<Mapping>,
    /// Problems that make decoding untrustworthy (missing files, build-id
    /// mismatches, conflicting mappings).
    pub problems: Vec<String>,
}

impl AddrSpace {
    pub fn build(perf: &PerfData, record_dir: &Path) -> AddrSpace {
        let mut space = AddrSpace::default();
        // A binary is a path and the identity of the file there: processes
        // in other mount namespaces (containers) map other files at the
        // same paths.
        let mut bin_ids: HashMap<(&str, FileId), u32> = HashMap::new();
        let mut paths: Vec<(&str, FileId)> = vec![];
        // Without build-ids or inodes in mmap records, the header's build-id
        // table (one per path) is the fallback.
        let header_ids: HashMap<&str, &[u8]> = perf
            .build_ids
            .iter()
            .map(|(p, id)| (p.as_str(), id.as_slice()))
            .collect();

        let mut records: Vec<_> = perf.records.iter().collect();
        records.sort_by_key(|r| r.id.time);
        for r in records {
            match &r.event {
                // The legacy vsyscall page is never executed by modern libcs.
                Event::Mmap {
                    pid,
                    start,
                    len,
                    pgoff,
                    path,
                    exec: true,
                    kernel: false,
                    build_id,
                    inode,
                } if path != "[vsyscall]" => {
                    let id = match (build_id.as_slice(), inode) {
                        ([], Some(ino)) => FileId::Inode(*ino),
                        ([], None) => header_ids
                            .get(path.as_str())
                            .map_or(FileId::Unknown, |&id| FileId::BuildId(id)),
                        (id, _) => FileId::BuildId(id),
                    };
                    let bin = *bin_ids.entry((path, id)).or_insert_with(|| {
                        paths.push((path, id));
                        paths.len() as u32 - 1
                    });
                    let map = Mapping {
                        start: *start,
                        end: start + len,
                        pgoff: *pgoff,
                        bin,
                    };
                    let id = space.current(*pid, r.id.time);
                    space.add_mapping(*pid, id, map, &paths);
                }
                Event::Comm {
                    pid,
                    tid,
                    name,
                    exec,
                } => {
                    if *exec {
                        space.new_space(*pid, r.id.time, true, vec![]);
                    }
                    space.tid_pid.insert(*tid, *pid);
                    space.thread_names.insert(*tid, name.clone());
                }
                Event::Fork { pid, ppid, tid } => {
                    space.tid_pid.insert(*tid, *pid);
                    if pid != ppid {
                        let parent = space.current(*ppid, r.id.time);
                        let inherited = space.spaces[parent as usize].clone();
                        space.new_space(*pid, r.id.time, false, inherited);
                    }
                    if let Some(parent) = space.thread_names.get(ppid).cloned() {
                        space.thread_names.entry(*tid).or_insert(parent);
                    }
                }
                Event::ItraceStart { pid, tid } => {
                    space.tid_pid.entry(*tid).or_insert(*pid);
                }
                _ => {}
            }
        }

        let mut mapped = vec![false; paths.len()];
        space
            .spaces
            .iter()
            .flatten()
            .for_each(|m| mapped[m.bin as usize] = true);
        space.binaries = util::par_map(&paths, |i, &(path, id)| {
            if mapped[i] {
                load_binary(path, record_dir, id)
            } else {
                Binary::unused(path)
            }
        });
        space.load_kernel(record_dir);
        let problems: Vec<String> = space
            .binaries
            .iter()
            .filter_map(|b| b.problem.clone())
            .collect();
        space.problems.extend(problems);
        space
    }

    /// Kernel code and symbols, if recorded (`perf record --kcore` keeps a
    /// copy of /proc/kcore's text and of /proc/kallsyms).
    fn load_kernel(&mut self, record_dir: &Path) {
        let dir = record_dir.join("pt.data/kcore_dir");
        if !dir.exists() {
            return;
        }
        let file = dir.join("kcore");
        let data = Mmap::open(&file).ok().filter(|d| !d.is_empty());
        let symbols = std::fs::read_to_string(dir.join("kallsyms"))
            .map(|t| SymbolTable::from_kallsyms(&t))
            .unwrap_or_default();
        let segments = data
            .as_deref()
            .map(symbols::load_segments)
            .unwrap_or_default();
        let problem = if data.is_none() {
            Some(format!(
                "{}: cannot read; kernel code is not decoded",
                file.display()
            ))
        } else if symbols.is_empty() {
            Some(format!(
                "{}: no kernel symbols",
                dir.join("kallsyms").display()
            ))
        } else {
            None
        };
        let bin = self.binaries.len() as u32;
        self.kernel_maps = segments
            .iter()
            .filter(|&&(_, size, vaddr)| is_kernel(vaddr) && size > 0)
            .map(|&(off, size, vaddr)| Mapping {
                start: vaddr,
                end: vaddr + size,
                pgoff: off,
                bin,
            })
            .collect();
        self.kernel_maps.sort_by_key(|m| m.start);
        self.binaries.push(Binary {
            path: "[kernel]".to_string(),
            file,
            data,
            symbols,
            segments,
            problem,
        });
    }

    pub fn is_kernel_bin(&self, bin: u32) -> bool {
        self.kernel_maps.first().is_some_and(|m| m.bin == bin)
    }

    /// Mappings of kernel code, present in every process.
    pub fn kernel_mappings(&self) -> &[Mapping] {
        &self.kernel_maps
    }

    /// The kernel's entry point for `name`, e.g. `__switch_to`.
    pub fn kernel_symbol(&self, name: &str) -> Option<u64> {
        let bin = &self.binaries[self.kernel_maps.first()?.bin as usize];
        bin.symbols.find(name)
    }

    /// What the stack builder needs to know about the kernel.
    pub fn stack_kernel(&self) -> crate::stack::Kernel {
        let Some(map) = self.kernel_maps.first() else {
            return Default::default();
        };
        let sym = |name| self.kernel_symbol(name);
        crate::stack::Kernel {
            schedule: sym("__schedule").map(|addr| FuncKey { bin: map.bin, addr }),
            entry_text: sym("__entry_text_start").unwrap_or(0)
                ..sym("__entry_text_end").unwrap_or(0),
        }
    }

    fn new_space(&mut self, pid: i32, since: u64, exec: bool, maps: Vec<Mapping>) -> SpaceId {
        let space = self.spaces.len() as SpaceId;
        self.spaces.push(maps);
        self.pid_spaces
            .entry(pid)
            .or_default()
            .push(Generation { since, space, exec });
        space
    }

    /// The address space `pid` has at `time`; created if it has none yet.
    fn current(&mut self, pid: i32, time: u64) -> SpaceId {
        match self.pid_spaces.get(&pid) {
            Some(_) => self.space_of(pid, time),
            None => self.new_space(pid, 0, false, vec![]),
        }
    }

    /// The address space of process `pid` at perf time `time` (its first, if
    /// `time` is earlier: e.g. mappings perf found at its start).
    pub fn space_of(&self, pid: i32, time: u64) -> SpaceId {
        let Some(gens) = self.pid_spaces.get(&pid) else {
            return NO_SPACE;
        };
        let i = gens.partition_point(|g| g.since <= time).saturating_sub(1);
        gens[i].space
    }

    /// The exec after `time` in process `pid`, if any.
    pub fn next_exec(&self, pid: i32, time: u64) -> Option<Generation> {
        let gens = self.pid_spaces.get(&pid)?;
        gens[gens.partition_point(|g| g.since <= time)..]
            .iter()
            .find(|g| g.exec)
            .copied()
    }

    /// Perf times of the execs of process `pid`.
    pub fn execs(&self, pid: i32) -> impl Iterator<Item = u64> + '_ {
        self.pid_spaces
            .get(&pid)
            .into_iter()
            .flatten()
            .filter(|g| g.exec)
            .map(|g| g.since)
    }

    /// `paths`: (path, file identity) of each binary id.
    fn add_mapping(&mut self, pid: i32, space: SpaceId, map: Mapping, paths: &[(&str, FileId)]) {
        let maps = &mut self.spaces[space as usize];
        let overlapping: Vec<usize> = (0..maps.len())
            .filter(|&i| maps[i].start < map.end && map.start < maps[i].end)
            .collect();
        for &i in overlapping.iter().rev() {
            let old = maps.remove(i);
            if old.bin != map.bin || old.pgoff != map.pgoff || old.start != map.start {
                self.problems.push(format!(
                    "pid {pid}: {} at {:#x} replaced {} (address reuse; earlier code is decoded with the later mapping)",
                    paths[map.bin as usize].0, map.start, paths[old.bin as usize].0
                ));
            }
        }
        let at = maps.partition_point(|m| m.start < map.start);
        maps.insert(at, map);
    }

    pub fn pid_of(&self, tid: i32) -> i32 {
        self.tid_pid.get(&tid).copied().unwrap_or(tid)
    }

    pub fn mappings(&self, space: SpaceId) -> &[Mapping] {
        self.spaces
            .get(space as usize)
            .map_or(&[], |m| m.as_slice())
    }

    pub fn resolve(&self, space: SpaceId, ip: u64) -> Option<Hit<'_>> {
        let maps = if is_kernel(ip) {
            &self.kernel_maps
        } else {
            self.spaces.get(space as usize)?
        };
        let i = maps.partition_point(|m| m.start <= ip).checked_sub(1)?;
        let map = &maps[i];
        if ip >= map.end {
            return None;
        }
        let bin = &self.binaries[map.bin as usize];
        let file_off = ip - map.start + map.pgoff;
        let elf_addr = bin
            .segments
            .iter()
            .find(|&&(off, size, _)| file_off >= off && file_off < off + size)
            .map_or(file_off, |&(off, _, vaddr)| vaddr + (file_off - off));
        Some(Hit { map, bin, elf_addr })
    }

    /// Code bytes at `ip`, up to `len` (fewer at the end of the mapping).
    pub fn code(&self, space: SpaceId, ip: u64, len: usize) -> Option<&[u8]> {
        let hit = self.resolve(space, ip)?;
        let data = hit.bin.data.as_deref()?;
        let off = (ip - hit.map.start + hit.map.pgoff) as usize;
        let end = (off + len)
            .min(data.len())
            .min((hit.map.end - hit.map.start + hit.map.pgoff) as usize);
        data.get(off..end)
    }

    /// Human-readable name of a function key.
    pub fn func_name(&self, key: FuncKey) -> String {
        let Some(bin) = self.binaries.get(key.bin as usize) else {
            return format!("{:#x}", key.addr);
        };
        match bin.symbols.name_at(key.addr) {
            Some(name) => symbols::display_name(name),
            None => format!("{}+{:#x}", short_path(&bin.path), key.addr),
        }
    }
}

/// Loads a mapped binary. A file that is missing or changed since recording
/// is left without code (`data: None`): decoding it with the wrong bytes would
/// produce wrong call stacks, while missing code shows up as decode errors.
fn load_binary(path: &str, record_dir: &Path, id: FileId) -> Binary {
    // Code with no file: JIT-compiled (perf's //anon) or other special mappings.
    if path.starts_with("//") || (path.starts_with('[') && path != "[vdso]") {
        return Binary::unused(path);
    }
    if path == "[vdso]" {
        let file = record_dir.join("vdso.so");
        let data = Mmap::open(&file).ok().filter(|d| !d.is_empty());
        let problem = data
            .is_none()
            .then(|| format!("[vdso]: cannot read {}", file.display()));
        return Binary::new(path, file, data, problem);
    }
    // The file at the path, unless deleted, then the copies record saved of
    // files not at their path (deleted, or another mount namespace's): the
    // first that is the mapped file.
    let (orig, deleted) = match path.strip_suffix(" (deleted)") {
        Some(orig) => (orig, true),
        None => (path, false),
    };
    let here = (!deleted).then(|| PathBuf::from(orig));
    let copies = saved_copies(&record_dir.join(record::SAVED_DIR), orig);
    let mut readable = None;
    for (file, copy_ino) in here.map(|f| (f, None)).into_iter().chain(copies) {
        let Some(data) = Mmap::open(&file).ok().filter(|d| !d.is_empty()) else {
            continue;
        };
        let same = match id {
            FileId::BuildId(expected) => symbols::build_id(&data).as_deref() == Some(expected),
            FileId::Inode(ino) => match copy_ino {
                Some(copy) => copy == ino,
                None => std::fs::metadata(&file).is_ok_and(|m| m.ino() == ino),
            },
            FileId::Unknown => true,
        };
        if same {
            return Binary::new(path, file, Some(data), None);
        }
        readable.get_or_insert(file);
    }
    // Decoding with other code would follow wrong paths.
    let problem = match readable {
        Some(_) => format!(
            "{path}: not the file that was mapped (changed since recording, or another mount namespace's, not saved); its code is not decoded"
        ),
        None => format!("{path}: cannot read {orig}; its code is not decoded"),
    };
    Binary::new(path, PathBuf::from(orig), None, Some(problem))
}

/// The copies of `path` in `dir` (see `record::save_unreachable`), each with
/// the inode of the file it was copied from, in name order.
fn saved_copies(dir: &Path, path: &str) -> Vec<(PathBuf, Option<u64>)> {
    let suffix = record::saved_suffix(path);
    let mut copies: Vec<(PathBuf, Option<u64>)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let ino = name.strip_suffix(&suffix)?.parse().ok()?;
            Some((e.path(), Some(ino)))
        })
        .collect();
    copies.sort();
    copies
}

impl Binary {
    fn new(path: &str, file: PathBuf, data: Option<Mmap>, problem: Option<String>) -> Binary {
        let (symbols, segments) = match &data {
            Some(d) => (SymbolTable::from_elf(d), symbols::load_segments(d)),
            None => (SymbolTable::default(), vec![]),
        };
        Binary {
            path: path.to_string(),
            file,
            data,
            symbols,
            segments,
            problem,
        }
    }

    /// A binary whose code is not read: one with no file behind it (JIT code,
    /// special mappings) or no longer mapped. Only its name is kept.
    fn unused(path: &str) -> Binary {
        Binary::new(path, PathBuf::from(path), None, None)
    }
}

pub fn short_path(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_not_at_their_path_load_from_their_saved_copy() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("pt-perfetto-saved-{}", std::process::id()));
        let saved = dir.join(record::SAVED_DIR);
        std::fs::create_dir_all(&saved).unwrap();
        let here = dir.join("a.so");
        std::fs::write(&here, b"here").unwrap();
        let here_ino = std::fs::metadata(&here).unwrap().ino();
        let path = here.to_str().unwrap();
        for ino in [7, 8] {
            std::fs::write(saved.join(record::saved_name(ino, path)), b"copy").unwrap();
        }
        let file = |path: &str, id| {
            let b = load_binary(path, &dir, id);
            (b.data.is_some()).then(|| b.file.file_name().unwrap().to_str().unwrap().to_string())
        };
        let copy = |ino| Some(record::saved_name(ino, path));
        // The file at the path, if it is the mapped one; else its saved copy.
        assert_eq!(file(path, FileId::Inode(here_ino)), Some("a.so".into()));
        assert_eq!(
            file(path, FileId::Inode(8)),
            copy(8),
            "another mount namespace's"
        );
        let deleted = format!("{path} (deleted)");
        assert_eq!(
            file(&deleted, FileId::Inode(here_ino)),
            None,
            "not the file here"
        );
        assert_eq!(file(&deleted, FileId::Inode(7)), copy(7));
        assert_eq!(file(&deleted, FileId::Unknown), copy(7));
        assert_eq!(
            file(path, FileId::Inode(9)),
            None,
            "another version of the file"
        );
        let b = load_binary(path, &dir, FileId::Inode(9));
        assert!(b.problem.unwrap().contains("not the file that was mapped"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
