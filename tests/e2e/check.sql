-- Prints one row per problem; no rows means the trace matches callgraph.c.
create perfetto table pt_slice as
select s.*, t.tid from slice s join thread_track tt on s.track_id = tt.id join thread t using (utid);

create perfetto table workers as
select tid from pt_slice where name = 'thread_main' group by tid;

-- Per worker thread: 1 thread_main, 50 round_, 100 migrate, 2100 rec, 2100 leaf.
create perfetto table expected as
select 'thread_main' name, 1 n union all select 'round_', 50 union all select 'migrate', 100
union all select 'rec', 2100 union all select 'leaf', 2100;

select 'workers' problem, count(*) detail from workers having count(*) != 4
union all
select 'count ' || e.name || ' tid ' || w.tid, coalesce(
  (select count(*) from pt_slice s where s.tid = w.tid and s.name = e.name), 0) || ' != ' || e.n
from workers w cross join expected e
where coalesce((select count(*) from pt_slice s where s.tid = w.tid and s.name = e.name), 0) != e.n
union all
-- Misnested: rec/leaf/migrate whose parent is not round_/rec.
select 'misnested ' || s.name || ' under ' || coalesce(p.name, '(root)'), count(*)
from slice s left join slice p on s.parent_id = p.id
where s.name in ('rec', 'leaf', 'migrate') and coalesce(p.name, '') not in ('round_', 'rec')
group by s.name, p.name
union all
-- Every round_: 2 migrate + 2 rec direct children, 42 rec and 42 leaf below.
-- Wrong cross-cpu ordering shows up here even when totals match.
select 'bad rounds', count(*) from (
  select r.id,
    (select count(*) from slice c where c.parent_id = r.id and c.name = 'migrate') m,
    (select count(*) from slice c where c.parent_id = r.id and c.name = 'rec') rc,
    (select count(*) from descendant_slice(r.id) d where d.name = 'rec') rd,
    (select count(*) from descendant_slice(r.id) d where d.name = 'leaf') ld,
    (select count(*) from descendant_slice(r.id) d where d.name = 'round_') nested
  from slice r where r.name = 'round_')
where m != 2 or rc != 2 or rd != 42 or ld != 42 or nested != 0
having count(*) > 0
union all
-- Data lost on the program's threads (with -a, other processes may lose
-- some, e.g. in JIT code, which cannot be decoded).
select 'trace loss markers', count(*) from slice s
join track t on s.track_id = t.id
-- Per cause: debug.<cause>.threads. CPU stops lose nothing.
join args a on a.arg_set_id = s.arg_set_id and a.key glob 'debug.*.threads'
  and a.key not in ('debug.smi_or_unknown.threads', 'debug.frequency_change.threads')
where t.name = 'Intel PT trace loss'
  and exists (select 1 from workers w where ', ' || a.string_value || ', ' glob '*, ' || w.tid || ', *')
having count(*) > 0;
