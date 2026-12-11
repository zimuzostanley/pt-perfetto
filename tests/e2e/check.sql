-- Expected per thread: 50 round_, 100 migrate, 2100 rec, 2100 leaf;
-- every rec/leaf nested in round_, max rec depth chain 21.
select t.tid, s.name, count(*) n
from slice s join thread_track tt on s.track_id = tt.id join thread t using (utid)
where s.name in ('round_', 'migrate', 'rec', 'leaf', 'thread_main')
group by 1, 2 order by 1, 2;

-- Misnested: rec/leaf/migrate whose parent is not round_/rec.
select s.name, p.name parent, count(*) n from slice s left join slice p on s.parent_id = p.id
where s.name in ('rec', 'leaf', 'migrate') and coalesce(p.name, '') not in ('round_', 'rec', 'migrate')
group by 1, 2;

select count(*) losses from slice where name glob '*PT*' or name glob '*AUX*' or name glob 'decode error*';

-- Every round_: 2 migrate + 2 rec direct children, 42 rec and 42 leaf below.
-- Wrong cross-cpu ordering shows up here even when totals match.
select count(*) bad_rounds from (
  select r.id,
    (select count(*) from slice c where c.parent_id = r.id and c.name = 'migrate') m,
    (select count(*) from slice c where c.parent_id = r.id and c.name = 'rec') rc,
    (select count(*) from descendant_slice(r.id) d where d.name = 'rec') rd,
    (select count(*) from descendant_slice(r.id) d where d.name = 'leaf') ld,
    (select count(*) from descendant_slice(r.id) d where d.name = 'round_') nested
  from slice r where r.name = 'round_')
where m != 2 or rc != 2 or rd != 42 or ld != 42 or nested != 0;
