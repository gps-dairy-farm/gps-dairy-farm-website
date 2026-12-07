-- GPS DAIRY FARM School Management System
-- Run this script in Supabase SQL Editor only after creating your project.
-- All student-related tables are private and protected by Row Level Security.

create extension if not exists pgcrypto;

do $$ begin
  create type public.school_role as enum ('admin','teacher');
exception when duplicate_object then null; end $$;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  role public.school_role not null default 'teacher',
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  admission_no text not null unique,
  full_name text not null,
  class_name text not null,
  section text,
  roll_no text,
  date_of_birth date,
  gender text,
  guardian_name text,
  guardian_phone text,
  address text,
  photo_path text,
  admission_date date default current_date,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.assessments (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  class_name text not null,
  subject text not null,
  assessment_date date not null default current_date,
  total_marks numeric(7,2) not null check (total_marks > 0),
  term text,
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

create table if not exists public.marks (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.assessments(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  obtained_marks numeric(7,2) not null check (obtained_marks >= 0),
  remarks text,
  entered_by uuid references public.profiles(id),
  created_at timestamptz not null default now(),
  unique (assessment_id, student_id)
);

create table if not exists public.attendance (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  attendance_date date not null default current_date,
  status text not null check (status in ('present','absent','late','leave')),
  marked_by uuid references public.profiles(id),
  created_at timestamptz not null default now(),
  unique (student_id, attendance_date)
);

create or replace function public.current_school_role()
returns public.school_role
language sql stable security definer
set search_path = public
as $$
  select role from public.profiles
  where id = auth.uid() and is_active = true
  limit 1
$$;

grant execute on function public.current_school_role() to authenticated;

alter table public.profiles enable row level security;
alter table public.students enable row level security;
alter table public.assessments enable row level security;
alter table public.marks enable row level security;
alter table public.attendance enable row level security;

-- Profiles: users can read their own profile; admins can manage all profiles.
drop policy if exists "profile self read" on public.profiles;
create policy "profile self read" on public.profiles for select to authenticated
using (id = auth.uid() or public.current_school_role() = 'admin');

drop policy if exists "admin manages profiles" on public.profiles;
create policy "admin manages profiles" on public.profiles for all to authenticated
using (public.current_school_role() = 'admin')
with check (public.current_school_role() = 'admin');

-- Admins have full access. Active teachers may view students and manage academic records.
drop policy if exists "admin full students" on public.students;
create policy "admin full students" on public.students for all to authenticated
using (public.current_school_role() = 'admin')
with check (public.current_school_role() = 'admin');

drop policy if exists "teacher read students" on public.students;
create policy "teacher read students" on public.students for select to authenticated
using (public.current_school_role() = 'teacher');

drop policy if exists "admin full assessments" on public.assessments;
create policy "admin full assessments" on public.assessments for all to authenticated
using (public.current_school_role() = 'admin')
with check (public.current_school_role() = 'admin');

drop policy if exists "teacher manage assessments" on public.assessments;
create policy "teacher manage assessments" on public.assessments for all to authenticated
using (public.current_school_role() = 'teacher')
with check (public.current_school_role() = 'teacher');

drop policy if exists "admin full marks" on public.marks;
create policy "admin full marks" on public.marks for all to authenticated
using (public.current_school_role() = 'admin')
with check (public.current_school_role() = 'admin');

drop policy if exists "teacher manage marks" on public.marks;
create policy "teacher manage marks" on public.marks for all to authenticated
using (public.current_school_role() = 'teacher')
with check (public.current_school_role() = 'teacher');

drop policy if exists "admin full attendance" on public.attendance;
create policy "admin full attendance" on public.attendance for all to authenticated
using (public.current_school_role() = 'admin')
with check (public.current_school_role() = 'admin');

drop policy if exists "teacher manage attendance" on public.attendance;
create policy "teacher manage attendance" on public.attendance for all to authenticated
using (public.current_school_role() = 'teacher')
with check (public.current_school_role() = 'teacher');


-- Allow signed-in staff to use these tables; row-level security above limits each action.
grant usage on schema public to authenticated;
grant select, insert, update, delete on public.profiles, public.students, public.assessments, public.marks, public.attendance to authenticated;
revoke all on public.profiles, public.students, public.assessments, public.marks, public.attendance from anon;
