create table public.guest_ai_usage (
  user_id uuid primary key references auth.users(id) on delete cascade,
  used integer not null check (used between 1 and 5)
);

alter table public.guest_ai_usage enable row level security;
revoke all on public.guest_ai_usage from public, anon, authenticated;

create policy analysis_runs_permanent_users on public.analysis_runs
  as restrictive for all to authenticated
  using ((select auth.jwt()->>'is_anonymous') is distinct from 'true')
  with check ((select auth.jwt()->>'is_anonymous') is distinct from 'true');

create or replace function public.claim_ai_allowance(daily_limit integer)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  today_utc date := (now() at time zone 'utc')::date;
  global_used integer;
  claimed integer;
begin
  if auth.uid() is null or auth.jwt()->>'is_anonymous' = 'true'
      or daily_limit < 1 or daily_limit > 100 then
    return false;
  end if;

  perform pg_catalog.pg_advisory_xact_lock(524021, today_utc - date '2000-01-01');
  select coalesce(sum(used), 0) into global_used
    from public.ai_allowance where day = today_utc;
  if global_used >= 25 then
    return false;
  end if;

  insert into public.ai_allowance (user_id, day, used)
  values (auth.uid(), today_utc, 1)
  on conflict (user_id, day) do update
    set used = public.ai_allowance.used + 1
    where public.ai_allowance.used < daily_limit
  returning used into claimed;
  return claimed is not null;
end;
$$;

create or replace function public.claim_scan_allowance()
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare claimed integer;
begin
  if auth.uid() is null or auth.jwt()->>'is_anonymous' = 'true' then
    return false;
  end if;
  insert into public.daily_scan_allowance (user_id, day, used)
  values (auth.uid(), (now() at time zone 'utc')::date, 1)
  on conflict (user_id, day) do update
    set used = public.daily_scan_allowance.used + 1
    where public.daily_scan_allowance.used < 5
  returning used into claimed;
  return claimed is not null;
end;
$$;

-- A claim returns the remaining lifetime allowance. -1 means today's shared
-- budget is exhausted, and -2 means this guest has used all five requests.
create function public.guest_ai_allowance(claim_use boolean)
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  guest_id uuid := auth.uid();
  today_utc date := (now() at time zone 'utc')::date;
  guest_used integer;
  daily_guest_used integer;
  daily_total integer;
begin
  if guest_id is null or (auth.jwt()->>'is_anonymous') is distinct from 'true' then
    return null;
  end if;
  if claim_use is not true then
    return 5 - coalesce((select used from public.guest_ai_usage where user_id = guest_id), 0);
  end if;

  -- Use the member quota lock so concurrent guest and member claims share
  -- the 25-request ceiling. Guests can use up to 10 of those requests a day.
  perform pg_catalog.pg_advisory_xact_lock(524021, today_utc - date '2000-01-01');
  if (select used from public.guest_ai_usage where user_id = guest_id) >= 5 then
    return -2;
  end if;
  select coalesce(sum(a.used) filter (where g.user_id is not null), 0),
         coalesce(sum(a.used), 0)
    into daily_guest_used, daily_total
    from public.ai_allowance a
    left join public.guest_ai_usage g on g.user_id = a.user_id
    where a.day = today_utc;
  if daily_guest_used >= 10 or daily_total >= 25 then
    return -1;
  end if;

  insert into public.guest_ai_usage (user_id, used)
  values (guest_id, 1)
  on conflict (user_id) do update
    set used = public.guest_ai_usage.used + 1
    where public.guest_ai_usage.used < 5
  returning used into guest_used;
  if guest_used is null then
    return -2;
  end if;

  insert into public.ai_allowance (user_id, day, used)
  values (guest_id, today_utc, 1)
  on conflict (user_id, day) do update
    set used = public.ai_allowance.used + 1;
  return 5 - guest_used;
end;
$$;

revoke all on function public.guest_ai_allowance(boolean) from public, anon;
grant execute on function public.guest_ai_allowance(boolean) to authenticated;
