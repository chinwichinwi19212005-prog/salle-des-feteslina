alter table public.profiles
  add constraint profiles_user_id_key unique (user_id);
