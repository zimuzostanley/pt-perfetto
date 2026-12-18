-- Checks for callgraph.c recorded with --scope kernel: no user code, so the
-- workers are found by their syscalls. Prints one row per problem; no rows
-- means the kernel slices fit what the program does.
create perfetto table k_slice as
select s.*, thread.tid from slice s join thread_track tt on s.track_id = tt.id
join thread using (utid) join process using (upid)
where process.name glob '*callgraph';

-- Each worker migrates 100 times: one sched_setaffinity syscall each.
create perfetto table workers as
select tid, count(*) n from k_slice where name = '__x64_sys_sched_setaffinity' group by tid;

select 'workers with 100 sched_setaffinity syscalls', count(*) from workers
having count(*) != 4 or sum(n) != 400
union all
select 'user code ' || name, count(*) from k_slice where category = 'user' group by name
union all
select 'trace loss markers', count(*) from slice s
join track t on s.track_id = t.id
-- Per cause: debug.<cause>.threads. CPU stops lose nothing.
join args a on a.arg_set_id = s.arg_set_id and a.key glob 'debug.*.threads'
  and a.key not in ('debug.smi_or_unknown.threads', 'debug.frequency_change.threads')
where t.name = 'Intel PT trace loss'
  and exists (select 1 from workers w where ', ' || a.string_value || ', ' glob '*, ' || w.tid || ', *')
having count(*) > 0;
