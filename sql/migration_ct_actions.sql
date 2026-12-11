-- =====================================================================
-- 채널톡 상담 모니터링 — 조치 기록 (2026-12-11)
--   대기 중 / 방치 확정 / 접수 대기 행에 관리자가 남기는 조치
--   (처리 완료 · 상담사 전달 · 보류) + 한 줄 메모
--   · 한 채팅(구역+chatId)당 현재 조치 1건 (ct_action_mark)
--   · 모든 변경·되돌리기는 이력으로 남김 (ct_action_log)
--   · 권한은 기존 ct_can_monitor() 그대로 사용 — 관리자만 읽기·쓰기
--   · 테이블 직접 접근은 막고 RPC(security definer)로만 다룬다
-- Supabase SQL Editor 에서 한 번 실행하면 됩니다. 다시 실행해도 안전합니다.
-- =====================================================================

create table if not exists public.ct_action_mark (
  section     text        not null check (section in ('wait','neg','intake')),
  chat_id     text        not null check (char_length(chat_id) between 1 and 100),
  action      text        not null check (action in ('done','forward','hold')),
  memo        text                 check (memo is null or char_length(memo) <= 200),
  ref_at      timestamptz,          -- 조치 당시 그 행의 고객 질문(접수) 시각 — 이후 새 질문이 오면 '재발'
  actor_email text        not null,
  acted_at    timestamptz not null default now(),
  primary key (section, chat_id)
);

create table if not exists public.ct_action_log (
  id          bigserial   primary key,
  section     text        not null,
  chat_id     text        not null,
  action      text        not null,  -- done | forward | hold | clear(되돌리기)
  memo        text,
  ref_at      timestamptz,
  actor_email text        not null,
  at          timestamptz not null default now()
);
create index if not exists ct_action_log_chat_idx on public.ct_action_log (section, chat_id, at desc);

alter table public.ct_action_mark enable row level security;
alter table public.ct_action_log  enable row level security;
revoke all on public.ct_action_mark from anon, authenticated;
revoke all on public.ct_action_log  from anon, authenticated;

-- ---------------------------------------------------------------------
-- 목록: 최근 p_days 일 안에 남긴 조치 (기본 45일 · 방치 확정이 30일 창이라 여유)
-- ---------------------------------------------------------------------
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
             'refAt', m.ref_at, 'actor', m.actor_email, 'actedAt', m.acted_at)
           order by m.acted_at desc)
      from public.ct_action_mark m
     where m.acted_at > now() - make_interval(days => greatest(1, least(coalesce(p_days, 45), 180)))
  ), '[]'::jsonb);
end;
$$;

-- ---------------------------------------------------------------------
-- 남기기/수정: 같은 구역+채팅이면 덮어쓴다 (마지막 저장이 현재 조치)
-- ---------------------------------------------------------------------
create or replace function public.ct_action_set(
  p_section text, p_chat_id text, p_action text, p_memo text default null, p_ref_at timestamptz default null)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := lower(coalesce(auth.jwt() ->> 'email', ''));
  v_memo  text := nullif(left(btrim(coalesce(p_memo, '')), 200), '');
  v       jsonb;
begin
  if not coalesce(public.ct_can_monitor(), false) then
    raise exception 'ADMIN_ONLY';
  end if;
  if p_section is null or p_section not in ('wait','neg','intake') then raise exception 'BAD_SECTION'; end if;
  if p_action  is null or p_action  not in ('done','forward','hold')  then raise exception 'BAD_ACTION';  end if;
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

-- ---------------------------------------------------------------------
-- 되돌리기: 현재 조치를 지우고 이력에 clear 로 남긴다
-- ---------------------------------------------------------------------
create or replace function public.ct_action_clear(p_section text, p_chat_id text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := lower(coalesce(auth.jwt() ->> 'email', ''));
  n int;
begin
  if not coalesce(public.ct_can_monitor(), false) then
    raise exception 'ADMIN_ONLY';
  end if;
  delete from public.ct_action_mark where section = p_section and chat_id = p_chat_id;
  get diagnostics n = row_count;
  if n > 0 then
    insert into public.ct_action_log (section, chat_id, action, actor_email)
    values (p_section, p_chat_id, 'clear', coalesce(nullif(v_email, ''), '(unknown)'));
  end if;
  return n > 0;
end;
$$;

revoke execute on function public.ct_actions(int)                                     from public, anon;
revoke execute on function public.ct_action_set(text, text, text, text, timestamptz)   from public, anon;
revoke execute on function public.ct_action_clear(text, text)                         from public, anon;
grant  execute on function public.ct_actions(int)                                     to authenticated;
grant  execute on function public.ct_action_set(text, text, text, text, timestamptz)   to authenticated;
grant  execute on function public.ct_action_clear(text, text)                         to authenticated;

-- PostgREST 스키마 캐시 갱신 (새 함수가 바로 보이도록)
notify pgrst, 'reload schema';
