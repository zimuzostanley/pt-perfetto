-- Prints one row per problem; no rows means the trace matches gotchas.cc.
create perfetto table t as
select s.id, s.name, p.name parent, thread.tid
from slice s join thread_track tt on s.track_id = tt.id join thread using (utid)
left join slice p on p.id = s.parent_id
where thread.name = 'gotchas';

-- Every slice of these functions, by parent (20 rounds).
create perfetto table expected as
select 'test_tail' name, 'main' parent, 20 n
union all select 'tail_from', 'test_tail', 20
union all select 'tail_to', 'test_tail', 20 -- tail_from jumped to it
union all select 'test_qsort', 'main', 20
union all select 'test_longjmp', 'main', 20
union all select 'lj_deep1', 'test_longjmp', 20
union all select 'lj_deep2', 'lj_deep1', 20
union all select 'test_exception', 'main', 20
union all select 'ex_deep1', 'test_exception', 20
union all select 'ex_deep2', 'ex_deep1', 20
union all select 'test_signal', 'main', 20
union all select 'spin', 'test_signal', 20
union all select 'on_alarm', 'spin', 20 -- the handler, on top of what it interrupted
union all select 'test_coroutine', 'main', 20
union all select 'co_body', 'test_coroutine', 60; -- each resumption, under its resumer

select 'count ' || e.name || ' under ' || e.parent problem,
  (select count(*) from t where t.name = e.name and t.parent = e.parent) || ' != ' || e.n detail
from expected e
where (select count(*) from t where t.name = e.name and t.parent = e.parent) != e.n
union all
select 'misnested ' || name || ' under ' || coalesce(parent, '(root)'), count(*) from t
where name in (select name from expected)
  and not exists (select 1 from expected e where e.name = t.name and e.parent = t.parent)
group by name, parent
union all
-- One main: switches and unwinding never split the stack.
select 'main slices', count(*) from t where name = 'main' having count(*) != 1
union all
select 'cmp_ints not under test_qsort', count(*) from t
where name = 'cmp_ints'
  and not exists (select 1 from ancestor_slice(t.id) a where a.name = 'test_qsort')
having count(*) > 0
union all
-- PLT stubs are named after their target (puts@plt), not the symbol before them.
select 'PLT stubs not named', count(*) from t where name = '_init' and parent glob 'test_*'
having count(*) > 0
union all
select 'no PLT stubs', count(*) from t where name glob '*@plt' having count(*) = 0
union all
select 'trace loss markers', count(*) from slice s
join track tr on s.track_id = tr.id
-- Per cause: debug.<cause>.threads. CPU stops lose nothing.
join args a on a.arg_set_id = s.arg_set_id and a.key glob 'debug.*.threads'
  and a.key not in ('debug.smi_or_unknown.threads', 'debug.frequency_change.threads')
where tr.name = 'Intel PT trace loss'
  and exists (select 1 from t where ', ' || a.string_value || ', ' glob '*, ' || t.tid || ', *')
having count(*) > 0;
