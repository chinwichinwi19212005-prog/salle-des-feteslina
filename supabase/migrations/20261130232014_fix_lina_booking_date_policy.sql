-- Tighten event_date validation for the existing text-based date column.
drop policy if exists "Public can submit valid booking requests" on public.bookings;
create policy "Public can submit valid booking requests"
on public.bookings for insert to anon, authenticated
with check (
  char_length(trim(customer_name)) between 2 and 120
  and phone ~ '^[0-9+ ()-]{7,25}$'
  and event_date ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
  and event_date >= to_char(current_date, 'YYYY-MM-DD')
  and status = 'بانتظار إرسال دليل العربون'
);
