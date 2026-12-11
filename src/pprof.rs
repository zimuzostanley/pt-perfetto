//! Exact call counts and self time per call path, as a pprof profile.

use crate::addrspace::{AddrSpace, FuncKey};
use crate::proto::Encoder;
use crate::stack::{Loss, Sink, Slice, Trie};
use crate::util::{Context, Result};
use flate2::{write::GzEncoder, Compression};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

/// Sees every slice (no duration filter), so counts are exact.
#[derive(Default)]
pub struct ProfileSink {
    /// Per trie node: (calls, self ns).
    nodes: Vec<(u64, u64)>,
}

impl Sink for ProfileSink {
    fn begin(&mut self, _tid: i32, _func: FuncKey, _ts: u64) {}

    fn slice(&mut self, s: &Slice) {
        let i = s.node as usize;
        if i >= self.nodes.len() {
            self.nodes.resize(i + 1, (0, 0));
        }
        self.nodes[i].0 += 1;
        self.nodes[i].1 += s.self_ns;
    }

    fn loss(&mut self, _tid: i32, _begin: u64, _end: u64, _loss: Loss) {}
}

#[derive(Default)]
struct Strings {
    table: Vec<String>,
    index: HashMap<String, i64>,
}

impl Strings {
    fn id(&mut self, s: &str) -> i64 {
        if let Some(&i) = self.index.get(s) {
            return i;
        }
        self.table.push(s.to_string());
        self.index
            .insert(s.to_string(), self.table.len() as i64 - 1);
        self.table.len() as i64 - 1
    }
}

impl ProfileSink {
    pub fn write(&self, out: &Path, trie: &Trie, space: &AddrSpace) -> Result<()> {
        let bytes = self.encode(trie, |k| {
            (
                space.func_name(k),
                space.binaries.get(k.bin as usize).map(|b| b.path.clone()),
            )
        });
        let tmp = out.with_extension("tmp");
        let mut gz = GzEncoder::new(
            std::fs::File::create(&tmp).context(|| format!("create {}", tmp.display()))?,
            Compression::default(),
        );
        gz.write_all(&bytes)?;
        gz.finish()?;
        std::fs::rename(&tmp, out).context(|| format!("rename to {}", out.display()))?;
        Ok(())
    }

    /// Encodes perftools.profiles.Profile. `describe` gives (name, binary path).
    fn encode(
        &self,
        trie: &Trie,
        describe: impl Fn(FuncKey) -> (String, Option<String>),
    ) -> Vec<u8> {
        let mut strings = Strings::default();
        strings.id("");
        let mut p = Encoder::new();
        for (kind, unit) in [("calls", "count"), ("self_time", "nanoseconds")] {
            let (kind, unit) = (strings.id(kind), strings.id(unit));
            p.message(1, |v| {
                v.int(1, kind).int(2, unit);
            });
        }

        // One function and one location per FuncKey; ids are 1-based.
        let mut ids: HashMap<FuncKey, u64> = HashMap::new();
        let mut funcs: Vec<FuncKey> = vec![];
        for (node, &(calls, _)) in self.nodes.iter().enumerate() {
            if node == 0 || calls == 0 {
                continue;
            }
            let mut stack = vec![];
            let mut n = node as u32;
            while n != 0 {
                let (parent, func) = trie.nodes[n as usize];
                let id = *ids.entry(func).or_insert_with(|| {
                    funcs.push(func);
                    funcs.len() as u64
                });
                stack.push(id); // leaf first, as pprof expects
                n = parent;
            }
            let (calls, self_ns) = self.nodes[node];
            p.message(2, |s| {
                s.packed(1, &stack).packed(2, &[calls, self_ns]);
            });
        }
        for id in 1..=funcs.len() as u64 {
            p.message(4, |l| {
                l.uint(1, id).message(4, |line| {
                    line.uint(1, id);
                });
            });
        }
        for (i, &func) in funcs.iter().enumerate() {
            let (name, file) = describe(func);
            let (name, file) = (strings.id(&name), strings.id(file.as_deref().unwrap_or("")));
            p.message(5, |f| {
                f.uint(1, i as u64 + 1)
                    .int(2, name)
                    .int(3, name)
                    .int(4, file);
            });
        }
        let default_type = strings.id("self_time");
        for s in &strings.table {
            p.str(6, s);
        }
        p.int(14, default_type);
        p.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::read::{fields, packed_varints};

    #[test]
    fn counts_and_self_time_per_path() {
        let mut trie = Trie::new();
        let (a, b) = (FuncKey { bin: 0, addr: 1 }, FuncKey { bin: 0, addr: 2 });
        let na = trie.child(0, a);
        let nab = trie.child(na, b);
        let mut sink = ProfileSink::default();
        let slice = |node, self_ns| Slice {
            tid: 1,
            func: a,
            begin: 0,
            end: 0,
            depth: 0,
            self_ns,
            node,
        };
        sink.slice(&slice(nab, 5));
        sink.slice(&slice(nab, 7));
        sink.slice(&slice(na, 30));

        let bytes = sink.encode(&trie, |k| (format!("f{}", k.addr), None));
        let samples: Vec<(Vec<u64>, Vec<u64>)> = fields(&bytes)
            .filter(|(f, _)| *f == 2)
            .map(|(_, v)| {
                let mut locs = vec![];
                let mut vals = vec![];
                for (f, v) in fields(v.as_bytes()) {
                    match f {
                        1 => locs = packed_varints(v.as_bytes()).collect(),
                        2 => vals = packed_varints(v.as_bytes()).collect(),
                        _ => {}
                    }
                }
                (locs, vals)
            })
            .collect();
        // Path a: 1 call, 30 ns; path a->b (leaf first): 2 calls, 12 ns.
        assert_eq!(
            samples,
            vec![(vec![1], vec![1, 30]), (vec![2, 1], vec![2, 12])]
        );
    }
}
