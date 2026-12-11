//! Per-process executable mappings, the binaries behind them, and threads.
//!
//! Built once from perf sideband before decoding and immutable afterwards, so
//! decode workers share it freely.

use crate::perf::{Event, PerfData};
use crate::symbols::{self, SymbolTable};
use crate::util::Mmap;
use rayon::prelude::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Binary id reserved for the kernel (vmlinux + modules).
pub const KERNEL_BIN: u32 = u32::MAX - 1;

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

#[derive(Default)]
pub struct AddrSpace {
    pub binaries: Vec<Binary>,
    /// pid -> mappings sorted by start, non-overlapping.
    procs: HashMap<i32, Vec<Mapping>>,
    pub tid_pid: HashMap<i32, i32>,
    pub thread_names: HashMap<i32, String>,
    /// Problems that make decoding untrustworthy (missing files, build-id
    /// mismatches, conflicting mappings).
    pub problems: Vec<String>,
}

impl AddrSpace {
    pub fn build(perf: &PerfData, record_dir: &Path) -> AddrSpace {
        let mut space = AddrSpace::default();
        let mut bin_ids: HashMap<String, u32> = HashMap::new();
        let mut paths = vec![];

        let mut records: Vec<_> = perf.records.iter().collect();
        records.sort_by_key(|r| r.id.time);
        for r in records {
            match &r.event {
                Event::Mmap { pid, start, len, pgoff, path, exec: true, kernel: false, .. } => {
                    let bin = *bin_ids.entry(path.clone()).or_insert_with(|| {
                        paths.push(path.clone());
                        paths.len() as u32 - 1
                    });
                    let map = Mapping { start: *start, end: start + len, pgoff: *pgoff, bin };
                    space.add_mapping(*pid, map, &paths);
                }
                Event::Comm { pid, tid, name, exec } => {
                    if *exec {
                        space.procs.remove(pid);
                    }
                    space.tid_pid.insert(*tid, *pid);
                    space.thread_names.insert(*tid, name.clone());
                }
                Event::Fork { pid, ppid, tid } => {
                    space.tid_pid.insert(*tid, *pid);
                    if pid != ppid {
                        let inherited = space.procs.get(ppid).cloned().unwrap_or_default();
                        space.procs.insert(*pid, inherited);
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

        space.binaries = paths.par_iter().map(|p| load_binary(p, record_dir, perf)).collect();
        let problems: Vec<String> = space.binaries.iter().filter_map(|b| b.problem.clone()).collect();
        space.problems.extend(problems);
        space
    }

    fn add_mapping(&mut self, pid: i32, map: Mapping, paths: &[String]) {
        let maps = self.procs.entry(pid).or_default();
        let overlapping: Vec<usize> =
            (0..maps.len()).filter(|&i| maps[i].start < map.end && map.start < maps[i].end).collect();
        for &i in overlapping.iter().rev() {
            let old = maps.remove(i);
            if old.bin != map.bin || old.pgoff != map.pgoff || old.start != map.start {
                self.problems.push(format!(
                    "pid {pid}: {} at {:#x} replaced {} (address reuse; earlier code is decoded with the later mapping)",
                    paths[map.bin as usize], map.start, paths[old.bin as usize]
                ));
            }
        }
        let at = maps.partition_point(|m| m.start < map.start);
        maps.insert(at, map);
    }

    pub fn pid_of(&self, tid: i32) -> i32 {
        self.tid_pid.get(&tid).copied().unwrap_or(tid)
    }

    pub fn mappings(&self, pid: i32) -> &[Mapping] {
        self.procs.get(&pid).map_or(&[], |m| m.as_slice())
    }

    pub fn resolve(&self, pid: i32, ip: u64) -> Option<Hit<'_>> {
        let maps = self.procs.get(&pid)?;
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
    pub fn code(&self, pid: i32, ip: u64, len: usize) -> Option<&[u8]> {
        let hit = self.resolve(pid, ip)?;
        let data = hit.bin.data.as_deref()?;
        let off = (ip - hit.map.start + hit.map.pgoff) as usize;
        let end = (off + len).min(data.len()).min((hit.map.end - hit.map.start + hit.map.pgoff) as usize);
        data.get(off..end)
    }

    /// Human-readable name of a function key.
    pub fn func_name(&self, key: FuncKey) -> String {
        let bin = &self.binaries[key.bin as usize];
        match bin.symbols.name_at(key.addr) {
            Some(name) => symbols::display_name(name),
            None => format!("{}+{:#x}", short_path(&bin.path), key.addr),
        }
    }
}

/// Loads a mapped binary. A file that is missing or changed since recording
/// is left without code (`data: None`): decoding it with the wrong bytes would
/// produce wrong call stacks, while missing code shows up as decode errors.
fn load_binary(path: &str, record_dir: &Path, perf: &PerfData) -> Binary {
    let file = if path == "[vdso]" { record_dir.join("vdso.so") } else { PathBuf::from(path) };
    let mut data = Mmap::open(&file).ok().filter(|d| !d.is_empty());
    let mut problem = None;
    match (&data, perf.build_ids.get(path)) {
        (None, _) => problem = Some(format!("{path}: cannot read {}; its code is not decoded", file.display())),
        (Some(d), Some(expected)) if symbols::build_id(d).as_deref() != Some(expected.as_slice()) => {
            problem = Some(format!("{path}: changed since recording (build-id differs); its code is not decoded"));
            data = None;
        }
        _ => {}
    }
    let (symbols, segments) = match &data {
        Some(d) => (SymbolTable::from_elf(d), symbols::load_segments(d)),
        None => (SymbolTable::default(), vec![]),
    };
    Binary { path: path.to_string(), file, data, symbols, segments, problem }
}

pub fn short_path(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}
