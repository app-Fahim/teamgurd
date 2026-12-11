-- Manager-only source workbooks and daily PDF plans, isolated by TeamGuard workspace.
create table if not exists public.teamguard_daily_product_plans (
  workspace_id uuid primary key references public.teamguard_workspaces(id) on delete cascade,
  uploaded_by uuid not null references auth.users(id) on delete cascade,
  source_name text not null,
  source_path text not null,
  store_name text not null default 'TeamGuard Store',
  start_date date not null,
  days jsonb not null default '[]'::jsonb check (jsonb_typeof(days) = 'array'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.teamguard_daily_product_plans
  add column if not exists store_name text not null default 'TeamGuard Store';

alter table public.teamguard_daily_product_plans enable row level security;
revoke all on public.teamguard_daily_product_plans from anon, public;
grant select, insert, update, delete on public.teamguard_daily_product_plans to authenticated;

drop policy if exists "Managers can read daily product plans" on public.teamguard_daily_product_plans;
create policy "Managers can read daily product plans"
  on public.teamguard_daily_product_plans for select to authenticated
  using (public.is_teamguard_manager(workspace_id));

drop policy if exists "Managers can create daily product plans" on public.teamguard_daily_product_plans;
create policy "Managers can create daily product plans"
  on public.teamguard_daily_product_plans for insert to authenticated
  with check (public.is_teamguard_manager(workspace_id) and uploaded_by = (select auth.uid()));

drop policy if exists "Managers can update daily product plans" on public.teamguard_daily_product_plans;
create policy "Managers can update daily product plans"
  on public.teamguard_daily_product_plans for update to authenticated
  using (public.is_teamguard_manager(workspace_id))
  with check (public.is_teamguard_manager(workspace_id) and uploaded_by = (select auth.uid()));

drop policy if exists "Managers can delete daily product plans" on public.teamguard_daily_product_plans;
create policy "Managers can delete daily product plans"
  on public.teamguard_daily_product_plans for delete to authenticated
  using (public.is_teamguard_manager(workspace_id));

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'teamguard-manager-daily-files',
  'teamguard-manager-daily-files',
  false,
  52428800,
  array[
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/pdf'
  ]
)
on conflict (id) do update set
  name = excluded.name,
  public = false,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "TeamGuard managers read daily plan files" on storage.objects;
create policy "TeamGuard managers read daily plan files"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'teamguard-manager-daily-files'
    and public.is_teamguard_manager(((storage.foldername(name))[1])::uuid)
  );

drop policy if exists "TeamGuard managers upload daily plan files" on storage.objects;
create policy "TeamGuard managers upload daily plan files"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'teamguard-manager-daily-files'
    and public.is_teamguard_manager(((storage.foldername(name))[1])::uuid)
  );

drop policy if exists "TeamGuard managers update daily plan files" on storage.objects;
create policy "TeamGuard managers update daily plan files"
  on storage.objects for update to authenticated
  using (
    bucket_id = 'teamguard-manager-daily-files'
    and public.is_teamguard_manager(((storage.foldername(name))[1])::uuid)
  )
  with check (
    bucket_id = 'teamguard-manager-daily-files'
    and public.is_teamguard_manager(((storage.foldername(name))[1])::uuid)
  );

drop policy if exists "TeamGuard managers delete daily plan files" on storage.objects;
create policy "TeamGuard managers delete daily plan files"
  on storage.objects for delete to authenticated
  using (
    bucket_id = 'teamguard-manager-daily-files'
    and public.is_teamguard_manager(((storage.foldername(name))[1])::uuid)
  );

