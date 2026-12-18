-- IOE Student Toolkit — Supabase schema
-- Run this once in the Supabase dashboard: SQL Editor → New query → paste → Run.
-- The backend uses the SERVICE ROLE key, which bypasses RLS, so no
-- storage policies are needed. The bucket must be PRIVATE.

create table if not exists public.shares (
    id text primary key,
    salt text not null,          -- hex-encoded 16-byte Argon2id salt
    nonce text not null,         -- hex-encoded 12-byte AES-GCM nonce
    sha256 text not null,        -- integrity hash of the original file
    filename text not null,
    size bigint not null,
    scan_status text not null,   -- clean | infected | unavailable
    expires_at timestamptz not null,
    failed_attempts integer not null default 0,
    created_at timestamptz not null default now()
);

-- Index so the cleanup job finds expired rows fast.
create index if not exists shares_expires_at_idx on public.shares (expires_at);

-- Atomic failed-attempts increment (security audit, finding 3):
-- concurrent wrong-password attempts must not all read the same stale
-- count. The backend calls this via RPC instead of read-modify-write.
create or replace function public.increment_failed_attempts(p_link_id text)
returns integer
language sql
security definer
as $$
  update public.shares
     set failed_attempts = failed_attempts + 1
   where id = p_link_id
  returning failed_attempts;
$$;

grant execute on function public.increment_failed_attempts(text) to service_role;

-- Storage bucket for the encrypted blobs (create in the dashboard:
-- Storage → New bucket → name "blobs", Private). The backend uploads
-- one object per share at "<link-id>.bin".

-- Email sending (TransferNow-style upgrade): sender/receiver/message
-- stored on the share, download_notified tracks the one-time
-- first-download email to the sender. Safe to re-run on a live table.
alter table public.shares add column if not exists sender_email text;
alter table public.shares add column if not exists receiver_emails text;
alter table public.shares add column if not exists message text;
alter table public.shares add column if not exists download_notified boolean not null default false;

-- Email registry: lasting list of sender/receiver emails, separate
-- from the expiring share row. Marketing consent only ever comes
-- from a sender ticking the updates box; receivers are stored with
-- marketing_consent false and must never be marketed to.
-- RLS is enabled with no public policies, so only the backend
-- service-role key (which bypasses RLS) can read or write it.
create table if not exists public.email_registry (
    email text primary key,
    times_sent integer not null default 0,
    times_received integer not null default 0,
    first_seen timestamptz not null default now(),
    last_seen timestamptz not null default now(),
    marketing_consent boolean not null default false,
    consent_at timestamptz,
    unsubscribed boolean not null default false
);

alter table public.email_registry enable row level security;
