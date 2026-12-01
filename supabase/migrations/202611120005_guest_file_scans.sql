create function public.claim_guest_scan_allowance()
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  guest_id uuid := auth.uid();
  claimed integer;
begin
  if guest_id is null or (auth.jwt()->>'is_anonymous') is distinct from 'true' then
    return false;
  end if;

  insert into public.daily_scan_allowance (user_id, day, used)
  values (guest_id, (now() at time zone 'utc')::date, 1)
  on conflict (user_id, day) do update
    set used = public.daily_scan_allowance.used + 1
    where public.daily_scan_allowance.used < 5
  returning used into claimed;
  return claimed is not null;
end;
$$;

revoke all on function public.claim_guest_scan_allowance() from public, anon;
grant execute on function public.claim_guest_scan_allowance() to authenticated;
