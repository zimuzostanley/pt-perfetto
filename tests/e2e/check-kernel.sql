-- Kernel checks for callgraph.c recorded with --scope both. Prints one row
-- per problem; no rows means the kernel slices fit what the program does.
create perfetto table k_slice as
select s.*, t.tid from slice s join thread_track tt on s.track_id = tt.id join thread t using (utid)
where t.tid in (select t.tid from slice s join thread_track tt on s.track_id = tt.id
                join thread t using (utid) where s.name = 'thread_main');

-- Each migrate() is one sched_setaffinity syscall.
select 'migrate without exactly one sched_setaffinity syscall', count(*) from (
  select m.id, (select count(*) from descendant_slice(m.id) d
                where d.name = '__x64_sys_sched_setaffinity') n
  from k_slice m where m.name = 'migrate')
where n != 1
having count(*) > 0
union all
-- Kernel code entered from user code comes in through an entry point.
select 'kernel entered at ' || s.name || ' under ' || p.name, count(*)
from k_slice s join slice p on s.parent_id = p.id
where s.category = 'kernel' and p.category = 'user'
  and s.name not glob 'entry_SYSCALL_64*' and s.name not glob 'asm_*'
  and s.name != 'irq_entries_start'
group by s.name, p.name
union all
-- The program installs no signal handlers: user code never runs under kernel code.
select 'user ' || s.name || ' under kernel ' || p.name, count(*)
from k_slice s join slice p on s.parent_id = p.id
where s.category = 'user' and p.category = 'kernel'
group by s.name, p.name
union all
select 'no kernel slices', 0 where not exists (select 1 from k_slice where category = 'kernel');
