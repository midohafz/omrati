-- عمرتي: مخطط أولي لـ Supabase / PostgreSQL
-- نفّذ بعد مراجعة قانونية وأمنية. لا تستخدم بيانات حقيقية في بيئة العرض.
create extension if not exists pgcrypto;

create type public.app_role as enum ('admin','company');
create type public.program_status as enum ('draft','pending_review','published','paused','expired','rejected');
create type public.request_status as enum ('new','sent_to_company','company_replied','customer_contacted','closed','cancelled');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  phone text,
  role public.app_role not null default 'company',
  created_at timestamptz not null default now()
);

create table public.companies (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null unique references public.profiles(id) on delete restrict,
  legal_name text not null,
  tourism_license_no text not null,
  verification_status text not null default 'pending' check (verification_status in ('pending','verified','suspended','rejected')),
  verification_notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- بيانات العرض العامة منفصلة حتى لا ينكشف رقم الترخيص أو ملاحظات التحقق أو بيانات المالك.
create table public.company_public_profiles (
  company_id uuid primary key references public.companies(id) on delete cascade,
  brand_name text not null,
  governorate text not null default 'المنيا',
  address text,
  public_phone text,
  website text,
  logo_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.programs (
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.companies(id) on delete cascade,
  title text not null,
  description text,
  price_egp numeric(12,2) not null check (price_egp >= 0),
  price_updated_at timestamptz not null default now(),
  departure_date date,
  return_date date,
  duration_days integer not null check (duration_days > 0),
  hotel_level text check (hotel_level in ('اقتصادي','متوسط','مميز')),
  makkah_hotel text,
  makkah_distance_m integer check (makkah_distance_m is null or makkah_distance_m >= 0),
  madinah_hotel text,
  madinah_distance_m integer check (madinah_distance_m is null or madinah_distance_m >= 0),
  transport_details text,
  included_services text,
  excluded_services text,
  ministry_notification_reference text,
  ministry_notification_checked_at timestamptz,
  status public.program_status not null default 'draft',
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.inquiries (
  id uuid primary key default gen_random_uuid(),
  request_code text not null unique,
  program_id uuid not null references public.programs(id) on delete restrict,
  company_id uuid not null references public.companies(id) on delete restrict,
  customer_name text not null,
  customer_phone text not null,
  preferred_departure_date date,
  consent_at timestamptz not null,
  status public.request_status not null default 'new',
  company_reply text,
  company_replied_at timestamptz,
  created_at timestamptz not null default now(),
  closed_at timestamptz
);

create table public.program_events (
  id uuid primary key default gen_random_uuid(),
  inquiry_id uuid not null references public.inquiries(id) on delete cascade,
  actor_user_id uuid references public.profiles(id) on delete set null,
  old_status public.request_status,
  new_status public.request_status not null,
  note text,
  created_at timestamptz not null default now()
);

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public
as $$ select exists(select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin') $$;

create or replace function public.owned_company_id()
returns uuid language sql stable security definer set search_path = public
as $$ select c.id from public.companies c where c.owner_user_id = auth.uid() limit 1 $$;

alter table public.profiles enable row level security;
alter table public.companies enable row level security;
alter table public.company_public_profiles enable row level security;
alter table public.programs enable row level security;
alter table public.inquiries enable row level security;
alter table public.program_events enable row level security;

-- ملف المستخدم: يرى المستخدم ملفه، والمدير يرى الجميع.
create policy "profiles read own or admin" on public.profiles for select to authenticated using (id = auth.uid() or public.is_admin());
create policy "profiles update own or admin" on public.profiles for update to authenticated using (id = auth.uid() or public.is_admin()) with check (id = auth.uid() or public.is_admin());

-- بيانات الشركة القانونية خاصة بالمالك والمدير فقط.
create policy "company owner or admin read private company" on public.companies for select to authenticated using (owner_user_id = auth.uid() or public.is_admin());
create policy "company owner update private company" on public.companies for update to authenticated using (owner_user_id = auth.uid() or public.is_admin()) with check (owner_user_id = auth.uid() or public.is_admin());
create policy "company owner insert pending company" on public.companies for insert to authenticated with check ((owner_user_id = auth.uid() and verification_status = 'pending') or public.is_admin());

create policy "public read verified company profiles" on public.company_public_profiles for select to anon, authenticated using (exists(select 1 from public.companies c where c.id = company_id and c.verification_status = 'verified'));
create policy "company manage own public profile" on public.company_public_profiles for all to authenticated using (company_id = public.owned_company_id() or public.is_admin()) with check (company_id = public.owned_company_id() or public.is_admin());

-- منع مالك الشركة من تغيير حالة التحقق أو بيانات الترخيص بنفسه.
create or replace function public.protect_company_verification_fields()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if not public.is_admin() then
    new.verification_status := old.verification_status;
    new.tourism_license_no := old.tourism_license_no;
    new.verification_notes := old.verification_notes;
  end if;
  new.updated_at := now();
  return new;
end; $$;
create trigger protect_company_verification_fields before update on public.companies for each row execute function public.protect_company_verification_fields();

-- البرامج المنشورة والتابعة لشركة موثقة فقط تظهر للعامة.
create policy "public read published programs" on public.programs for select to anon, authenticated using (
  (status = 'published' and exists(select 1 from public.companies c where c.id = company_id and c.verification_status = 'verified'))
  or company_id = public.owned_company_id() or public.is_admin()
);
create policy "company manage own programs" on public.programs for all to authenticated using (company_id = public.owned_company_id() or public.is_admin()) with check (company_id = public.owned_company_id() or public.is_admin());

-- لا توجد صلاحية عامة لقراءة الاستفسارات. يجب إنشاء الطلب عبر Edge Function تتحقق من الموافقة
-- وتحدد company_id من البرنامج وتولد request_code؛ لا تضع service role في المتصفح.
create policy "company read own inquiries" on public.inquiries for select to authenticated using (company_id = public.owned_company_id() or public.is_admin());
create policy "company update own inquiries" on public.inquiries for update to authenticated using (company_id = public.owned_company_id() or public.is_admin()) with check (company_id = public.owned_company_id() or public.is_admin());
create policy "company read own inquiry events" on public.program_events for select to authenticated using (
 exists(select 1 from public.inquiries i where i.id = inquiry_id and (i.company_id = public.owned_company_id() or public.is_admin()))
);

-- لا تمنح anon صلاحية SELECT على جدول companies؛ بيانات العرض العامة في company_public_profiles فقط.
-- ملاحظة تنفيذية: أضف Edge Function لإنشاء الاستفسار، وإشعار الشركة، والتحقق من معدل الطلبات.
-- أضف triggers لسجل تغييرات الحالة وتحديث updated_at، واختبارات RLS قبل بيانات الإنتاج.
