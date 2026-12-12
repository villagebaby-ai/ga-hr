-- =====================================================================
-- 채널톡 상담 모니터링 — 조치 기록 v2 「확인 완료」 (2026-12-12)
--   migration_ct_actions.sql(v1) 위에 덧붙인다. v1 파일은 그대로 둔다.
--   · action 6종: done(처리 완료) · forward(담당자 전달 완료) · private(개인톡·전화로 처리 완료)
--                 · hold(보류) · prevent(재발 방지 예정) · false_positive(오탐 · 정상 응대)
--   · section +kakao(카톡 전환)  · 메모 200 → 500자
--   · ct_actions 응답에 ct_judgments 조인 필드 추가(기존 키 유지):
--       owner · assignee · customerMasked · questionText · status · chatUrl · customerAt
--     → 보드에서 빠진 과거 건도 「확인 완료」 탭에서 고객·상담사·문구·현재 상태가 보인다
--   · 권한은 v1 그대로(ct_can_monitor) — revoke/grant 재선언
-- Supabase SQL Editor 에서 한 번 실행. 다시 실행해도 안전(멱등).
-- 마지막 select 한 줄이 기대값 확인용.
-- =====================================================================

-- ① check 제약 교체 — section·action·memo 컬럼에 걸린 check 를 이름과 상관없이 지우고 새로 건다
do $$
declare r record;
begin
  for r in
    select c.conname
      from pg_constraint c
     where c.conrelid = 'public.ct_action_mark'::regclass
       and c.contype = 'c'
       and exists (select 1 from pg_attribute a
                    where a.attrelid = c.conrelid and a.attnum = any(c.conkey)
                      and a.attname in ('section', 'action', 'memo'))
  loop
    execute format('alter table public.ct_action_mark drop constraint %I', r.conname);
  end loop;
end $$;

alter table public.ct_action_mark add constraint ct_action_mark_section_check
  check (section in ('wait','neg','intake','kakao'));
alter table public.ct_action_mark add constraint ct_action_mark_action_check
  check (action in ('done','forward','private','hold','prevent','false_positive'));
alter table public.ct_action_mark add constraint ct_action_mark_memo_check
  check (memo is null or char_length(memo) <= 500);

-- ② 목록 — 키 추가만 (section·chatId·action·memo·refAt·actor·actedAt 그대로)
create or replace function public.ct_actions(p_days int default 45)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  if not coalesce(public.ct_can_monitor(), false) then
    raise exception 'ADMIN_ONLY';
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
             'section', m.section, 'chatId', m.chat_id, 'action', m.action, 'memo', m.memo,
             'refAt', m.ref_at, 'actor', m.actor_email, 'actedAt', m.acted_at,
             'owner', j.owner, 'assignee', j.assignee, 'customerMasked', j.customer_masked,
             'questionText', j.question_text, 'status', j.status, 'chatUrl', j.chat_url,
             'customerAt', j.customer_at)
           order by m.acted_at desc)
      from public.ct_action_mark m
      left join public.ct_judgments j on j.chat_id = m.chat_id
     where m.acted_at > now() - make_interval(days => greatest(1, least(coalesce(p_days, 45), 180)))
  ), '[]'::jsonb);
end;
$$;

-- ③ 남기기/수정 — 검증 목록·메모 길이만 v2 로 (동작은 v1 과 같음)
create or replace function public.ct_action_set(
  p_section text, p_chat_id text, p_action text, p_memo text default null, p_ref_at timestamptz default null)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := lower(coalesce(auth.jwt() ->> 'email', ''));
  v_memo  text := nullif(left(btrim(coalesce(p_memo, '')), 500), '');
  v       jsonb;
begin
  if not coalesce(public.ct_can_monitor(), false) then
    raise exception 'ADMIN_ONLY';
  end if;
  if p_section is null or p_section not in ('wait','neg','intake','kakao') then raise exception 'BAD_SECTION'; end if;
  if p_action  is null or p_action  not in ('done','forward','private','hold','prevent','false_positive') then raise exception 'BAD_ACTION'; end if;
  if p_chat_id is null or char_length(p_chat_id) not between 1 and 100 then raise exception 'BAD_CHAT'; end if;
  if v_email = '' then raise exception 'NO_EMAIL'; end if;

  insert into public.ct_action_mark as m (section, chat_id, action, memo, ref_at, actor_email, acted_at)
  values (p_section, p_chat_id, p_action, v_memo, p_ref_at, v_email, now())
  on conflict (section, chat_id) do update
     set action = excluded.action, memo = excluded.memo, ref_at = excluded.ref_at,
         actor_email = excluded.actor_email, acted_at = excluded.acted_at
  returning jsonb_build_object(
    'section', m.section, 'chatId', m.chat_id, 'action', m.action, 'memo', m.memo,
    'refAt', m.ref_at, 'actor', m.actor_email, 'actedAt', m.acted_at) into v;

  insert into public.ct_action_log (section, chat_id, action, memo, ref_at, actor_email)
  values (p_section, p_chat_id, p_action, v_memo, p_ref_at, v_email);

  return v;
end;
$$;

-- ④ 권한 재선언 (ct_action_clear 는 v1 그대로 — 권한만 다시)
revoke execute on function public.ct_actions(int)                                     from public, anon;
revoke execute on function public.ct_action_set(text, text, text, text, timestamptz)   from public, anon;
revoke execute on function public.ct_action_clear(text, text)                         from public, anon;
grant  execute on function public.ct_actions(int)                                     to authenticated;
grant  execute on function public.ct_action_set(text, text, text, text, timestamptz)   to authenticated;
grant  execute on function public.ct_action_clear(text, text)                         to authenticated;

notify pgrst, 'reload schema';

-- ⑤ 기대값 확인 (한 줄)
--   constraints  : ct_action_mark_action_check=CHECK (... 'done','forward','private','hold','prevent','false_positive' ...)
--                  | ct_action_mark_memo_check=CHECK (... <= 500) | ct_action_mark_section_check=CHECK (... 'kakao' ...)
--                  (+ v1 의 chat_id 길이 check 는 그대로 남아 있음)
--   anon_*       : false, false, false
--   auth_*       : true, true, true
select
  (select string_agg(conname || '=' || pg_get_constraintdef(oid), ' | ' order by conname)
     from pg_constraint where conrelid = 'public.ct_action_mark'::regclass and contype = 'c') as constraints,
  has_function_privilege('anon', 'public.ct_actions(int)', 'execute')                                    as anon_ct_actions,
  has_function_privilege('anon', 'public.ct_action_set(text, text, text, text, timestamptz)', 'execute') as anon_ct_action_set,
  has_function_privilege('anon', 'public.ct_action_clear(text, text)', 'execute')                       as anon_ct_action_clear,
  has_function_privilege('authenticated', 'public.ct_actions(int)', 'execute')                                    as auth_ct_actions,
  has_function_privilege('authenticated', 'public.ct_action_set(text, text, text, text, timestamptz)', 'execute') as auth_ct_action_set,
  has_function_privilege('authenticated', 'public.ct_action_clear(text, text)', 'execute')                       as auth_ct_action_clear;
