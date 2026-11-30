-- Add real Supabase Auth ownership to LINA customers and restrict booking reads.
alter table public.bookings
  add column if not exists user_id uuid references auth.users(id) on delete set null;

create index if not exists bookings_user_id_created_at_idx
  on public.bookings (user_id, created_at desc);

alter table public.profiles
  add column if not exists user_id uuid references auth.users(id) on delete cascade;

create unique index if not exists profiles_user_id_unique_idx
  on public.profiles (user_id)
  where user_id is not null;

alter table public.bookings enable row level security;
alter table public.profiles enable row level security;

drop policy if exists "Public can submit valid booking requests" on public.bookings;
drop policy if exists "Customers can read their own bookings" on public.bookings;
drop policy if exists "Admins can read all bookings" on public.bookings;
drop policy if exists "Admins can update bookings" on public.bookings;

revoke all on table public.bookings from public, anon, authenticated;
grant insert on table public.bookings to anon, authenticated;
grant select, update on table public.bookings to authenticated;
grant usage, select on sequence public.bookings_id_seq to anon, authenticated;

create policy "Guests can submit unlinked booking requests"
on public.bookings for insert to anon
with check (
  user_id is null
  and char_length(trim(customer_name)) between 2 and 120
  and phone ~ '^[0-9+ ()-]{7,25}$'
  and event_date ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
  and event_date >= to_char(current_date, 'YYYY-MM-DD')
  and status = 'بانتظار إرسال دليل العربون'
);

create policy "Customers can submit their own booking requests"
on public.bookings for insert to authenticated
with check (
  user_id = (select auth.uid())
  and char_length(trim(customer_name)) between 2 and 120
  and phone ~ '^[0-9+ ()-]{7,25}$'
  and event_date ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
  and event_date >= to_char(current_date, 'YYYY-MM-DD')
  and status = 'بانتظار إرسال دليل العربون'
);

create policy "Customers can read their own bookings"
on public.bookings for select to authenticated
using (user_id = (select auth.uid()));

create policy "Admins can read all bookings"
on public.bookings for select to authenticated
using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

create policy "Admins can update bookings"
on public.bookings for update to authenticated
using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
with check ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

revoke all on table public.profiles from public, anon, authenticated;
grant select, insert, update on table public.profiles to authenticated;

drop policy if exists "Users can read their own profile" on public.profiles;
drop policy if exists "Users can create their own profile" on public.profiles;
drop policy if exists "Users can update their own profile" on public.profiles;
drop policy if exists "Admins can read customer profiles" on public.profiles;

create policy "Users can read their own profile"
on public.profiles for select to authenticated
using (user_id = (select auth.uid()));

create policy "Users can create their own profile"
on public.profiles for insert to authenticated
with check (user_id = (select auth.uid()));

create policy "Users can update their own profile"
on public.profiles for update to authenticated
using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

create policy "Admins can read customer profiles"
on public.profiles for select to authenticated
using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
