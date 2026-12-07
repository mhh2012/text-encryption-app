create extension if not exists pgcrypto with schema extensions;

create table if not exists public.chat_rooms (
  room_id uuid primary key,
  access_token_hash text not null
    check (access_token_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now()
);

create table if not exists public.chat_messages (
  id bigint generated always as identity primary key,
  room_id uuid not null references public.chat_rooms (room_id),
  ciphertext text not null
    check (char_length(ciphertext) between 1 and 20000),
  created_at timestamptz not null default now()
);

create index if not exists chat_messages_room_id_id_idx
  on public.chat_messages (room_id, id);

alter table public.chat_rooms enable row level security;
alter table public.chat_messages enable row level security;

revoke all on public.chat_rooms from anon, authenticated;
revoke all on public.chat_messages from anon, authenticated;
grant select, insert on public.chat_rooms to anon;
grant select, insert on public.chat_messages to anon;
grant usage, select on sequence public.chat_messages_id_seq to anon;

create or replace function public.current_room_access_hash()
returns text
language sql
stable
security definer
set search_path = pg_catalog, extensions
as $$
  select encode(
    extensions.digest(
      convert_to(
        coalesce(
          current_setting('request.headers', true)::jsonb ->> 'x-room-token',
          ''
        ),
        'UTF8'
      ),
      'sha256'
    ),
    'hex'
  );
$$;

revoke all on function public.current_room_access_hash() from public;
revoke all on function public.current_room_access_hash() from anon, authenticated;
grant execute on function public.current_room_access_hash() to anon;

drop policy if exists "room access by derived token" on public.chat_rooms;
drop policy if exists "room select by derived token" on public.chat_rooms;
drop policy if exists "room insert by derived token" on public.chat_rooms;
create policy "room select by derived token"
  on public.chat_rooms
  for select
  to anon
  using (access_token_hash = public.current_room_access_hash());
create policy "room insert by derived token"
  on public.chat_rooms
  for insert
  to anon
  with check (access_token_hash = public.current_room_access_hash());

drop policy if exists "message access by room token" on public.chat_messages;
drop policy if exists "message select by room token" on public.chat_messages;
drop policy if exists "message insert by room token" on public.chat_messages;
create policy "message select by room token"
  on public.chat_messages
  for select
  to anon
  using (
    exists (
      select 1
      from public.chat_rooms
      where chat_rooms.room_id = chat_messages.room_id
        and chat_rooms.access_token_hash = public.current_room_access_hash()
    )
  );
create policy "message insert by room token"
  on public.chat_messages
  for insert
  to anon
  with check (
    exists (
      select 1
      from public.chat_rooms
      where chat_rooms.room_id = chat_messages.room_id
        and chat_rooms.access_token_hash = public.current_room_access_hash()
    )
  );
