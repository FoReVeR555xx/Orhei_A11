-- Run once in the Supabase SQL Editor.
-- The existing send-pending-emails-hourly cron job invokes its Edge Function
-- every 30 minutes. The function below creates a reminder only during local
-- midnight (Europe/Chisinau), with a per-act/per-day idempotency marker.

create or replace function public.generate_service_act_daily_reminders()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_settings jsonb;
  v_announcements jsonb;
  v_acts jsonb;
  v_updated_acts jsonb := '[]'::jsonb;
  v_new_announcements jsonb := '[]'::jsonb;
  v_act jsonb;
  v_next_act jsonb;
  v_recipients jsonb;
  v_login text;
  v_recipient_list jsonb;
  v_id text;
  v_today text;
  v_now_ms bigint;
  v_count integer := 0;
  v_status text;
  v_processed boolean;
begin
  -- pg_cron invokes the existing mail function every 30 minutes in UTC.
  -- UTC offsets for Europe/Chisinau are whole hours, so local midnight is
  -- always one of those runs, in both standard and daylight-saving time.
  if extract(hour from (clock_timestamp() at time zone 'Europe/Chisinau')) <> 0 then
    return jsonb_build_object('created', 0, 'reason', 'outside_local_midnight');
  end if;

  v_today := to_char(clock_timestamp() at time zone 'Europe/Chisinau', 'YYYY-MM-DD');
  v_now_ms := floor(extract(epoch from clock_timestamp()) * 1000)::bigint;

  -- Lock sections in the same lexical order used by merge_app_state_sections.
  select payload into v_announcements
    from public.app_state_sections
   where section_key = 'announcements'
   for update;
  select payload into v_settings
    from public.app_state_sections
   where section_key = 'siteSettings'
   for update;

  if v_settings is null then
    return jsonb_build_object('created', 0, 'reason', 'site_settings_missing');
  end if;

  v_acts := case when jsonb_typeof(v_settings->'serviceActs') = 'array'
                 then v_settings->'serviceActs' else '[]'::jsonb end;
  v_announcements := case when jsonb_typeof(v_announcements) = 'array'
                           then v_announcements else '[]'::jsonb end;

  for v_act in select value from jsonb_array_elements(v_acts)
  loop
    v_status := lower(coalesce(v_act->>'status', ''));
    v_processed := coalesce((v_act->>'processed')::boolean, false) or v_status = 'обработано';

    -- Only manually created acts are reminded. Both client and store write-offs
    -- are automatic and intentionally excluded.
    if v_processed
       or coalesce((v_act->>'autoWriteoff')::boolean, false)
       or coalesce((v_act->>'storeAutoWriteoff')::boolean, false)
       or coalesce((v_act->>'lastDailyReminderDate'), '') = v_today then
      v_updated_acts := v_updated_acts || jsonb_build_array(v_act);
      continue;
    end if;

    v_recipients := case
      when jsonb_typeof(v_act->'recipients') = 'array' and jsonb_array_length(v_act->'recipients') > 0 then v_act->'recipients'
      when jsonb_typeof(v_act->'recipientLogins') = 'array' and jsonb_array_length(v_act->'recipientLogins') > 0 then v_act->'recipientLogins'
      when jsonb_typeof(v_act->'assignedTo') = 'array' then v_act->'assignedTo'
      else '[]'::jsonb
    end;

    select coalesce(jsonb_agg(distinct lower(trim(
      case when jsonb_typeof(x.value) = 'object'
           then coalesce(x.value->>'login', x.value->>'username', x.value->>'userLogin', x.value->>'id', '')
           else trim(both '"' from x.value::text)
      end
    ))) filter (where trim(
      case when jsonb_typeof(x.value) = 'object'
           then coalesce(x.value->>'login', x.value->>'username', x.value->>'userLogin', x.value->>'id', '')
           else trim(both '"' from x.value::text)
      end
    ) <> ''), '[]'::jsonb)
      into v_recipient_list
      from jsonb_array_elements(v_recipients) as x(value);

    if jsonb_array_length(v_recipient_list) = 0 then
      v_updated_acts := v_updated_acts || jsonb_build_array(v_act);
      continue;
    end if;

    v_id := 'ann-sa-daily-' || coalesce(v_act->>'id', 'unknown') || '-' || v_today;
    v_next_act := jsonb_set(v_act, '{lastDailyReminderDate}', to_jsonb(v_today), true);
    v_next_act := jsonb_set(v_next_act, '{reminderLastSentAt}', to_jsonb(v_now_ms), true);
    if nullif(v_act->>'reminderSentAt', '') is null then
      v_next_act := jsonb_set(v_next_act, '{reminderSentAt}', to_jsonb(v_now_ms), true);
    end if;
    v_updated_acts := v_updated_acts || jsonb_build_array(v_next_act);

    v_new_announcements := v_new_announcements || jsonb_build_array(jsonb_build_object(
      'id', v_id,
      'message', 'Напоминание: Сервис-Акт «' || coalesce(nullif(v_act->>'comment',''), nullif(v_act->>'description',''), coalesce(v_act->>'id','')) || '» всё ещё ожидает обработки. Пожалуйста, откройте раздел «Сервис-Акт» и обработайте документ.',
      'recipients', v_recipient_list,
      'targetLabel', 'Назначенные пользователи Сервис-Акта',
      'createdAt', v_now_ms,
      'createdBy', 'Система',
      'readBy', '[]'::jsonb,
      'readAt', '{}'::jsonb,
      'serviceActId', coalesce(v_act->>'id',''),
      'serviceActDailyReminder', true
    ));
    v_count := v_count + 1;
  end loop;

  if v_count > 0 then
    v_settings := jsonb_set(v_settings, '{serviceActs}', v_updated_acts, true);
    v_announcements := v_announcements || v_new_announcements;

    update public.app_state_sections
       set payload = v_announcements, updated_at = now(), updated_by = null
     where section_key = 'announcements';
    update public.app_state_sections
       set payload = v_settings, updated_at = now(), updated_by = null
     where section_key = 'siteSettings';

    -- Keep the legacy compatibility snapshot in sync because the existing
    -- email Edge Function reads app_state and the current client still mirrors it.
    perform 1 from public.app_state where id = 'main' for update;
    update public.app_state
       set payload = jsonb_set(
                       jsonb_set(payload, '{siteSettings}', v_settings, true),
                       '{announcements}', v_announcements, true
                     ),
           updated_at = now(), updated_by = null
     where id = 'main';
  end if;

  return jsonb_build_object('created', v_count, 'date', v_today);
end;
$function$;

revoke all on function public.generate_service_act_daily_reminders() from public, anon, authenticated;
grant execute on function public.generate_service_act_daily_reminders() to service_role;
