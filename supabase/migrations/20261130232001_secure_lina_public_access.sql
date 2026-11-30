-- Applied to Supabase project qxnsmeoyaryfhxggbfpk.
-- Existing tables were already present; this migration secures client access.
alter table public.bookings enable row level security;
alter table public.reviews enable row level security;
alter table public.profiles enable row level security;

drop policy if exists allow_public_bookings_all on public.bookings;
drop policy if exists allow_public_bookings_select_insert on public.bookings;
drop policy if exists "Public can submit booking requests" on public.bookings;
drop policy if exists allow_public_profiles_all on public.profiles;
drop policy if exists allow_public_reviews_all on public.reviews;
drop policy if exists allow_public_reviews_select_insert on public.reviews;
drop policy if exists "Anyone can read reviews" on public.reviews;
drop policy if exists "Visitors can submit unpinned reviews" on public.reviews;

revoke all on table public.bookings from public, anon, authenticated;
revoke all on table public.reviews from public, anon, authenticated;
revoke all on table public.profiles from public, anon, authenticated;

grant insert on table public.bookings to anon, authenticated;
grant select, insert on table public.reviews to anon, authenticated;
grant usage, select on sequence public.bookings_id_seq to anon, authenticated;
grant usage, select on sequence public.reviews_id_seq to anon, authenticated;

create policy "Public can submit valid booking requests"
on public.bookings for insert to anon, authenticated
with check (
  char_length(trim(customer_name)) between 2 and 120
  and phone ~ '^[0-9+ ()-]{7,25}$'
  and event_date >= to_char(current_date, 'YYYY-MM-DD')
  and status = 'بانتظار إرسال دليل العربون'
);

create policy "Anyone can read reviews"
on public.reviews for select to anon, authenticated
using (true);

create policy "Visitors can submit unpinned reviews"
on public.reviews for insert to anon, authenticated
with check (
  pinned = false
  and rating between 1 and 5
  and char_length(trim(reviewer_name)) between 2 and 100
  and char_length(trim(comment)) between 3 and 2000
);
