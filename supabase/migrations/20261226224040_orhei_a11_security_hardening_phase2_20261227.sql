-- Consolidated final state for the Supabase security hardening migrations dated 2026-12-27.
-- The subsequent three version markers are no-ops; this file contains their combined final state.

DROP POLICY IF EXISTS "active users can read permitted app state sections" ON public.app_state_sections;
DROP POLICY IF EXISTS "permission checked app state section inserts" ON public.app_state_sections;
DROP POLICY IF EXISTS "permission checked app state section updates" ON public.app_state_sections;
DROP POLICY IF EXISTS "active users read explicitly permitted sections" ON public.app_state_sections;
DROP POLICY IF EXISTS "active users insert explicitly permitted sections" ON public.app_state_sections;
DROP POLICY IF EXISTS "active users update explicitly permitted sections" ON public.app_state_sections;

CREATE POLICY "active users read explicitly permitted sections"
ON public.app_state_sections FOR SELECT TO authenticated
USING (
  orhei_private.is_active_user()
  AND CASE section_key
    WHEN 'walletRows' THEN orhei_private.has_permission('wallet.view') OR orhei_private.has_permission('wallet.manage')
    WHEN 'walletArchive' THEN orhei_private.has_permission('wallet.view') OR orhei_private.has_permission('wallet.manage') OR orhei_private.has_permission('archive.manage')
    WHEN 'walletLastUpdated' THEN orhei_private.has_permission('wallet.view') OR orhei_private.has_permission('wallet.manage')
    WHEN 'sales' THEN orhei_private.has_permission('sales.view') OR orhei_private.has_permission('sales.view.all') OR orhei_private.has_permission('sales.create') OR orhei_private.has_permission('sales.edit') OR orhei_private.has_permission('sales.delete') OR orhei_private.has_permission('sales.delete.all')
    WHEN 'salesArchive' THEN orhei_private.has_permission('salesArchive.view') OR orhei_private.has_permission('sales.view.all') OR orhei_private.has_permission('sales.delete.all') OR orhei_private.has_permission('archive.view') OR orhei_private.has_permission('archive.manage')
    WHEN 'eventSettings' THEN orhei_private.has_permission('event.view') OR orhei_private.is_site_owner()
    WHEN 'deliveryArchive' THEN orhei_private.has_permission('delivery.archive.view') OR orhei_private.has_permission('delivery.archive.restore') OR orhei_private.has_permission('archive.view') OR orhei_private.has_permission('archive.manage')
    WHEN 'reportBindings' THEN orhei_private.has_permission('reportBinding.view') OR orhei_private.has_permission('reportBinding.manage')
    WHEN 'logs' THEN orhei_private.has_permission('logs.view') OR orhei_private.is_site_owner()
    WHEN 'announcements' THEN true
    WHEN 'siteSettings' THEN true
    WHEN 'deliveryCategories' THEN true
    WHEN 'tabOrders' THEN true
    WHEN 'groups' THEN true
    WHEN 'permissions' THEN true
    ELSE false
  END
);

CREATE POLICY "active users insert explicitly permitted sections"
ON public.app_state_sections FOR INSERT TO authenticated
WITH CHECK (
  orhei_private.is_active_user() AND updated_by=(SELECT auth.uid())
  AND CASE section_key
    WHEN 'groups' THEN orhei_private.is_site_owner() OR orhei_private.has_direct_permission('groups.manage')
    WHEN 'permissions' THEN orhei_private.is_site_owner() OR orhei_private.has_direct_permission('permissions.manage')
    WHEN 'walletRows' THEN orhei_private.has_permission('wallet.manage')
    WHEN 'walletArchive' THEN orhei_private.has_permission('wallet.manage') OR orhei_private.has_permission('archive.manage')
    WHEN 'walletLastUpdated' THEN orhei_private.has_permission('wallet.manage')
    WHEN 'sales' THEN orhei_private.has_permission('sales.create') OR orhei_private.has_permission('sales.edit') OR orhei_private.has_permission('sales.delete') OR orhei_private.has_permission('sales.delete.all')
    WHEN 'salesArchive' THEN orhei_private.has_permission('archive.manage') OR orhei_private.has_permission('sales.delete.all')
    WHEN 'eventSettings' THEN orhei_private.is_site_owner()
    WHEN 'deliveryArchive' THEN orhei_private.has_permission('archive.manage') OR orhei_private.has_permission('delivery.archive.restore')
    WHEN 'reportBindings' THEN orhei_private.has_permission('reportBinding.manage')
    WHEN 'logs' THEN orhei_private.is_site_owner()
    WHEN 'announcements' THEN true
    WHEN 'siteSettings' THEN true
    WHEN 'deliveryCategories' THEN orhei_private.is_site_owner() OR orhei_private.has_permission('delivery.category.create') OR orhei_private.has_permission('delivery.category.manage')
    WHEN 'tabOrders' THEN true
    ELSE false
  END
);

CREATE POLICY "active users update explicitly permitted sections"
ON public.app_state_sections FOR UPDATE TO authenticated
USING (
  orhei_private.is_active_user()
  AND CASE section_key
    WHEN 'groups' THEN orhei_private.is_site_owner() OR orhei_private.has_direct_permission('groups.manage')
    WHEN 'permissions' THEN orhei_private.is_site_owner() OR orhei_private.has_direct_permission('permissions.manage')
    WHEN 'walletRows' THEN orhei_private.has_permission('wallet.manage')
    WHEN 'walletArchive' THEN orhei_private.has_permission('wallet.manage') OR orhei_private.has_permission('archive.manage')
    WHEN 'walletLastUpdated' THEN orhei_private.has_permission('wallet.manage')
    WHEN 'sales' THEN orhei_private.has_permission('sales.create') OR orhei_private.has_permission('sales.edit') OR orhei_private.has_permission('sales.delete') OR orhei_private.has_permission('sales.delete.all')
    WHEN 'salesArchive' THEN orhei_private.has_permission('archive.manage') OR orhei_private.has_permission('sales.delete.all')
    WHEN 'eventSettings' THEN orhei_private.is_site_owner()
    WHEN 'deliveryArchive' THEN orhei_private.has_permission('archive.manage') OR orhei_private.has_permission('delivery.archive.restore')
    WHEN 'reportBindings' THEN orhei_private.has_permission('reportBinding.manage')
    WHEN 'logs' THEN orhei_private.is_site_owner()
    WHEN 'announcements' THEN true
    WHEN 'siteSettings' THEN true
    WHEN 'deliveryCategories' THEN orhei_private.is_site_owner() OR orhei_private.has_permission('delivery.category.create') OR orhei_private.has_permission('delivery.category.manage')
    WHEN 'tabOrders' THEN true
    ELSE false
  END
)
WITH CHECK (
  orhei_private.is_active_user() AND updated_by=(SELECT auth.uid())
  AND CASE section_key
    WHEN 'groups' THEN orhei_private.is_site_owner() OR orhei_private.has_direct_permission('groups.manage')
    WHEN 'permissions' THEN orhei_private.is_site_owner() OR orhei_private.has_direct_permission('permissions.manage')
    WHEN 'walletRows' THEN orhei_private.has_permission('wallet.manage')
    WHEN 'walletArchive' THEN orhei_private.has_permission('wallet.manage') OR orhei_private.has_permission('archive.manage')
    WHEN 'walletLastUpdated' THEN orhei_private.has_permission('wallet.manage')
    WHEN 'sales' THEN orhei_private.has_permission('sales.create') OR orhei_private.has_permission('sales.edit') OR orhei_private.has_permission('sales.delete') OR orhei_private.has_permission('sales.delete.all')
    WHEN 'salesArchive' THEN orhei_private.has_permission('archive.manage') OR orhei_private.has_permission('sales.delete.all')
    WHEN 'eventSettings' THEN orhei_private.is_site_owner()
    WHEN 'deliveryArchive' THEN orhei_private.has_permission('archive.manage') OR orhei_private.has_permission('delivery.archive.restore')
    WHEN 'reportBindings' THEN orhei_private.has_permission('reportBinding.manage')
    WHEN 'logs' THEN orhei_private.is_site_owner()
    WHEN 'announcements' THEN true
    WHEN 'siteSettings' THEN true
    WHEN 'deliveryCategories' THEN orhei_private.is_site_owner() OR orhei_private.has_permission('delivery.category.create') OR orhei_private.has_permission('delivery.category.manage')
    WHEN 'tabOrders' THEN true
    ELSE false
  END
);

CREATE OR REPLACE FUNCTION orhei_private.guard_app_state_section_write()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare
  v_old jsonb := case when tg_op='INSERT' then '{}'::jsonb else coalesce(old.payload,'{}'::jsonb) end;
  v_new jsonb := coalesce(new.payload,'{}'::jsonb);
  v_login text := orhei_private.current_login();
  v_key text;
  v_old_item jsonb;
  v_new_item jsonb;
  v_old_core jsonb;
  v_new_core jsonb;
  v_old_read jsonb;
  v_new_read jsonb;
  v_subkey text;
  v_id text;
  v_creator text;
begin
  if coalesce(auth.role(),'')='service_role' or (current_user='postgres' and auth.uid() is null) then return new; end if;
  if not orhei_private.is_active_user() or v_login is null then
    raise exception 'Active account required';
  end if;

  if new.section_key='siteSettings' then
    for v_key in
      select k from (
        select jsonb_object_keys(case when jsonb_typeof(v_old)='object' then v_old else '{}'::jsonb end) k
        union
        select jsonb_object_keys(case when jsonb_typeof(v_new)='object' then v_new else '{}'::jsonb end) k
      ) keys
      where v_old->k is distinct from v_new->k
    loop
      case v_key
        when 'serviceActs' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('serviceAct.create')
             and not orhei_private.has_permission('serviceAct.process') then
            raise exception 'Недостаточно прав для изменения Сервис-Актов';
          end if;
        when 'serviceActArchive' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('serviceAct.process')
             and not orhei_private.has_permission('archive.manage') then
            raise exception 'Недостаточно прав для изменения архива Сервис-Актов';
          end if;
        when 'productOrders' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('productOrder.create')
             and not orhei_private.has_permission('productOrder.process')
             and not orhei_private.has_permission('productOrder.delete') then
            raise exception 'Недостаточно прав для изменения заказов товара';
          end if;
        when 'notificationMutes' then
          if not orhei_private.is_site_owner() then
            if jsonb_typeof(v_old->'notificationMutes') not in ('object','null')
               or jsonb_typeof(v_new->'notificationMutes') not in ('object','null') then
              raise exception 'Некорректные настройки уведомлений';
            end if;
            for v_subkey in
              select k from (
                select jsonb_object_keys(case when jsonb_typeof(v_old->'notificationMutes')='object' then v_old->'notificationMutes' else '{}'::jsonb end) k
                union
                select jsonb_object_keys(case when jsonb_typeof(v_new->'notificationMutes')='object' then v_new->'notificationMutes' else '{}'::jsonb end) k
              ) keys
              where (v_old->'notificationMutes')->k is distinct from (v_new->'notificationMutes')->k
            loop
              if lower(v_subkey)<>v_login then raise exception 'Можно менять только собственные настройки уведомлений'; end if;
            end loop;
          end if;
        when 'emailNotifications','autoWriteoffRecipients',
             'deliveryArchiveHours','deliveryCleanupCount','deliveryCleanupStatuses',
             'deliveryConsultants','deliveryLimit','deliveryNotificationsEnabled',
             'productOrderCleanupCount','productOrderCleanupStatuses','productOrderLimit',
             'sendQueueDelaySeconds','sendQueueEnabled','sendQueueRetries',
             'serviceActArchiveCleanupCount','serviceActLimit','serviceActLimitBehavior',
             'serviceCleanupCount','serviceCleanupStatuses','serviceLimit' then
          if not orhei_private.is_site_owner() then raise exception 'Эта настройка доступна только владельцу сайта'; end if;
        when 'deliveryTemplateConfig' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('deliveryTemplate.manage') then
            raise exception 'Недостаточно прав для шаблона доставки';
          end if;
        when 'deliveryReportColumns' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('delivery.report') then
            raise exception 'Недостаточно прав для настройки отчёта доставок';
          end if;
        when 'productOrderCategories' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('productOrderCategories.manage') then
            raise exception 'Недостаточно прав для категорий заказов товара';
          end if;
        when 'serviceTemplateConfig','serviceInputFields' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('template.manage') then
            raise exception 'Недостаточно прав для шаблона сервиса';
          end if;
        when 'tableColumnSpacing','tableColumnWidths','tableColumnLayoutVersion' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('tableSpacing.manage') then
            raise exception 'Недостаточно прав для настройки таблиц';
          end if;
        when 'requireDeliveryCategories' then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('delivery.category.manage') then
            raise exception 'Недостаточно прав для настройки категорий доставок';
          end if;
        else
          if not orhei_private.is_site_owner() then
            raise exception 'Изменение настройки "%" доступно только владельцу сайта',v_key;
          end if;
      end case;
    end loop;

    -- New Service Acts must belong to the creating account; processing is separately permission-gated.
    if v_old->'serviceActs' is distinct from v_new->'serviceActs' then
      for v_old_item in select value from jsonb_array_elements(case when jsonb_typeof(v_old->'serviceActs')='array' then v_old->'serviceActs' else '[]'::jsonb end)
      loop
        v_id:=v_old_item->>'id';
        select value into v_new_item from jsonb_array_elements(case when jsonb_typeof(v_new->'serviceActs')='array' then v_new->'serviceActs' else '[]'::jsonb end) where value->>'id'=v_id limit 1;
        if not found then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('archive.manage') then raise exception 'Удалять Сервис-Акты может только владелец или архивный менеджер'; end if;
        elsif v_new_item is distinct from v_old_item then
          if not orhei_private.is_site_owner()
             and not orhei_private.has_permission('serviceAct.process')
             and not (lower(coalesce(v_old_item->>'createdBy',''))=v_login and orhei_private.has_permission('serviceAct.create')) then
            raise exception 'Недостаточно прав для изменения этого Сервис-Акта';
          end if;
          if lower(coalesce(v_new_item->>'createdBy',''))<>lower(coalesce(v_old_item->>'createdBy','')) then
            raise exception 'Нельзя менять автора Сервис-Акта';
          end if;
        end if;
      end loop;
      for v_new_item in select value from jsonb_array_elements(case when jsonb_typeof(v_new->'serviceActs')='array' then v_new->'serviceActs' else '[]'::jsonb end)
      loop
        if not exists(select 1 from jsonb_array_elements(case when jsonb_typeof(v_old->'serviceActs')='array' then v_old->'serviceActs' else '[]'::jsonb end) x where x->>'id'=v_new_item->>'id') then
          if not orhei_private.is_site_owner() and (not orhei_private.has_permission('serviceAct.create') or lower(coalesce(v_new_item->>'createdBy',''))<>v_login) then
            raise exception 'Создавать Сервис-Акты можно только от имени своей учётной записи';
          end if;
        end if;
      end loop;
    end if;

    -- Product orders: creator can create/edit own; processing permission can update workflow; deletion is owner-scoped.
    if v_old->'productOrders' is distinct from v_new->'productOrders' then
      for v_old_item in select value from jsonb_array_elements(case when jsonb_typeof(v_old->'productOrders')='array' then v_old->'productOrders' else '[]'::jsonb end)
      loop
        v_id:=v_old_item->>'id';
        select value into v_new_item from jsonb_array_elements(case when jsonb_typeof(v_new->'productOrders')='array' then v_new->'productOrders' else '[]'::jsonb end) where value->>'id'=v_id limit 1;
        if not found then
          if not orhei_private.is_site_owner() and (not orhei_private.has_permission('productOrder.delete') or lower(coalesce(v_old_item->>'createdBy',''))<>v_login) then
            raise exception 'Удалять можно только собственные заказы товара';
          end if;
        elsif v_new_item is distinct from v_old_item then
          if not orhei_private.is_site_owner()
             and not orhei_private.has_permission('productOrder.process')
             and not (lower(coalesce(v_old_item->>'createdBy',''))=v_login and orhei_private.has_permission('productOrder.create')) then
            raise exception 'Недостаточно прав для изменения этого заказа товара';
          end if;
          if lower(coalesce(v_new_item->>'createdBy',''))<>lower(coalesce(v_old_item->>'createdBy','')) then
            raise exception 'Нельзя менять автора заказа товара';
          end if;
        end if;
      end loop;
      for v_new_item in select value from jsonb_array_elements(case when jsonb_typeof(v_new->'productOrders')='array' then v_new->'productOrders' else '[]'::jsonb end)
      loop
        if not exists(select 1 from jsonb_array_elements(case when jsonb_typeof(v_old->'productOrders')='array' then v_old->'productOrders' else '[]'::jsonb end) x where x->>'id'=v_new_item->>'id') then
          if not orhei_private.is_site_owner() and (not orhei_private.has_permission('productOrder.create') or lower(coalesce(v_new_item->>'createdBy',''))<>v_login) then
            raise exception 'Создавать заказы товара можно только от имени своей учётной записи';
          end if;
        end if;
      end loop;
    end if;

  elsif new.section_key='tabOrders' then
    if not orhei_private.is_site_owner() and not orhei_private.has_permission('tabOrder.manage') then
      for v_key in
        select k from (
          select jsonb_object_keys(case when jsonb_typeof(v_old)='object' then v_old else '{}'::jsonb end) k
          union
          select jsonb_object_keys(case when jsonb_typeof(v_new)='object' then v_new else '{}'::jsonb end) k
        ) keys where v_old->k is distinct from v_new->k
      loop
        if lower(v_key)<>v_login then raise exception 'Можно менять порядок вкладок только собственной учётной записи'; end if;
      end loop;
    end if;

  elsif new.section_key='deliveryCategories' then
    if v_old is distinct from v_new then
      for v_old_item in select value from jsonb_array_elements(case when jsonb_typeof(v_old)='array' then v_old else '[]'::jsonb end)
      loop
        v_id:=v_old_item->>'id';
        select value into v_new_item from jsonb_array_elements(case when jsonb_typeof(v_new)='array' then v_new else '[]'::jsonb end) where value->>'id'=v_id limit 1;
        if not found or v_new_item is distinct from v_old_item then
          if not orhei_private.is_site_owner() and not orhei_private.has_permission('delivery.category.manage') then
            raise exception 'Изменять или удалять категории доставок может только менеджер категорий';
          end if;
        end if;
      end loop;
      for v_new_item in select value from jsonb_array_elements(case when jsonb_typeof(v_new)='array' then v_new else '[]'::jsonb end)
      loop
        if not exists(select 1 from jsonb_array_elements(case when jsonb_typeof(v_old)='array' then v_old else '[]'::jsonb end) x where x->>'id'=v_new_item->>'id') then
          if not orhei_private.is_site_owner() and not (orhei_private.has_permission('delivery.category.create') or orhei_private.has_permission('delivery.category.manage')) then
            raise exception 'Недостаточно прав для создания категории доставки';
          end if;
        end if;
      end loop;
    end if;

  elsif new.section_key='reportBindings' then
    if v_old is distinct from v_new and not orhei_private.is_site_owner() and not orhei_private.has_permission('reportBinding.manage') then
      raise exception 'Недостаточно прав для изменения привязок отчётов';
    end if;

  elsif new.section_key='deliveryArchive' then
    if v_old is distinct from v_new and not orhei_private.is_site_owner()
       and not orhei_private.has_permission('archive.manage')
       and not orhei_private.has_permission('delivery.archive.restore') then
      raise exception 'Недостаточно прав для изменения архива доставок';
    end if;

  elsif new.section_key='sales' then
    if v_old is distinct from v_new then
      for v_old_item in select value from jsonb_array_elements(case when jsonb_typeof(v_old)='array' then v_old else '[]'::jsonb end)
      loop
        v_id:=v_old_item->>'id';
        select value into v_new_item from jsonb_array_elements(case when jsonb_typeof(v_new)='array' then v_new else '[]'::jsonb end) where value->>'id'=v_id limit 1;
        if not found then
          if not orhei_private.is_site_owner() and not (
            (orhei_private.has_permission('sales.delete') and lower(coalesce(v_old_item->>'createdBy',''))=v_login)
            or orhei_private.has_permission('sales.delete.all')
          ) then raise exception 'Удалять можно только собственные продажи'; end if;
        elsif v_new_item is distinct from v_old_item then
          if not orhei_private.is_site_owner() and (not orhei_private.has_permission('sales.edit')
             or (lower(coalesce(v_old_item->>'createdBy',''))<>v_login and not orhei_private.has_permission('sales.view.all'))) then
            raise exception 'Недостаточно прав для изменения этой продажи';
          end if;
          if lower(coalesce(v_new_item->>'createdBy',''))<>lower(coalesce(v_old_item->>'createdBy','')) then
            raise exception 'Нельзя менять автора продажи';
          end if;
        end if;
      end loop;
      for v_new_item in select value from jsonb_array_elements(case when jsonb_typeof(v_new)='array' then v_new else '[]'::jsonb end)
      loop
        if not exists(select 1 from jsonb_array_elements(case when jsonb_typeof(v_old)='array' then v_old else '[]'::jsonb end) x where x->>'id'=v_new_item->>'id') then
          if not orhei_private.is_site_owner() and (not orhei_private.has_permission('sales.create') or lower(coalesce(v_new_item->>'createdBy',''))<>v_login) then
            raise exception 'Создавать продажи можно только от имени своей учётной записи';
          end if;
        end if;
      end loop;
    end if;

  end if;

  return new;
end;
$function$

CREATE OR REPLACE FUNCTION orhei_private.enforce_app_state_section_security()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
DECLARE
  v_uid uuid := auth.uid();
  v_login text;
  v_display text;
  v_headers jsonb;
  v_ip text;
  v_old jsonb := CASE WHEN TG_OP='INSERT' THEN '{}'::jsonb ELSE COALESCE(OLD.payload,'{}'::jsonb) END;
  v_new jsonb := COALESCE(NEW.payload,'{}'::jsonb);
  v_item jsonb;
  v_old_item jsonb;
  v_new_item jsonb;
  v_added jsonb;
  v_final jsonb;
  v_subkey text;
  v_can_type boolean;
  v_old_read_by jsonb;
  v_new_read_by jsonb;
  v_old_read_at jsonb;
  v_new_read_at jsonb;
BEGIN
  IF TG_OP='INSERT' AND EXISTS (SELECT 1 FROM public.app_state_sections s WHERE s.section_key=NEW.section_key) THEN RETURN NEW; END IF;
  IF v_uid IS NULL THEN
    IF current_user IN ('postgres','service_role') OR COALESCE(auth.role(),'')='service_role' THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'Authentication required';
  END IF;

  v_login := orhei_private.current_login();
  IF TG_OP='INSERT' AND NOT orhei_private.is_site_owner() THEN RAISE EXCEPTION 'Only the site owner may initialize a missing app-state section'; END IF;
  IF v_login IS NULL OR NOT orhei_private.is_active_user() THEN
    RAISE EXCEPTION 'Active account required';
  END IF;

  -- Section-level authorization. The original detailed guard below this
  -- continues to enforce ownership and field-level rules within its sections.
  CASE NEW.section_key
    WHEN 'groups' THEN
      IF NOT orhei_private.is_site_owner() AND NOT orhei_private.has_direct_permission('groups.manage') THEN RAISE EXCEPTION 'Недостаточно прав для изменения групп'; END IF;
    WHEN 'permissions' THEN
      IF NOT orhei_private.is_site_owner() AND NOT orhei_private.has_direct_permission('permissions.manage') THEN RAISE EXCEPTION 'Недостаточно прав для изменения каталога прав'; END IF;
    WHEN 'walletRows' THEN
      IF NOT orhei_private.has_permission('wallet.manage') THEN RAISE EXCEPTION 'Недостаточно прав для изменения кошелька'; END IF;
    WHEN 'walletArchive' THEN
      IF NOT (orhei_private.has_permission('wallet.manage') OR orhei_private.has_permission('archive.manage')) THEN RAISE EXCEPTION 'Недостаточно прав для изменения архива кошелька'; END IF;
    WHEN 'walletLastUpdated' THEN
      IF NOT orhei_private.has_permission('wallet.manage') THEN RAISE EXCEPTION 'Недостаточно прав для изменения времени кошелька'; END IF;
    WHEN 'sales' THEN
      IF NOT (orhei_private.has_permission('sales.create') OR orhei_private.has_permission('sales.edit') OR orhei_private.has_permission('sales.delete') OR orhei_private.has_permission('sales.delete.all')) THEN RAISE EXCEPTION 'Недостаточно прав для изменения продаж'; END IF;
    WHEN 'salesArchive' THEN
      IF NOT (orhei_private.has_permission('archive.manage') OR orhei_private.has_permission('sales.delete.all')) THEN RAISE EXCEPTION 'Недостаточно прав для изменения архива продаж'; END IF;
    WHEN 'eventSettings' THEN
      IF NOT orhei_private.is_site_owner() THEN RAISE EXCEPTION 'Настройки мероприятия доступны только владельцу'; END IF;
    WHEN 'deliveryArchive' THEN
      IF NOT (orhei_private.has_permission('archive.manage') OR orhei_private.has_permission('delivery.archive.restore')) THEN RAISE EXCEPTION 'Недостаточно прав для изменения архива доставок'; END IF;
    WHEN 'reportBindings' THEN
      IF NOT orhei_private.has_permission('reportBinding.manage') THEN RAISE EXCEPTION 'Недостаточно прав для изменения привязок отчётов'; END IF;
    WHEN 'deliveryCategories' THEN
      IF NOT orhei_private.is_site_owner() AND NOT (orhei_private.has_permission('delivery.category.create') OR orhei_private.has_permission('delivery.category.manage')) THEN RAISE EXCEPTION 'Недостаточно прав для изменения категорий доставок'; END IF;
    WHEN 'tabOrders' THEN
      NULL; -- The existing detailed guard limits edits to the caller's own order unless tabOrder.manage.
    WHEN 'siteSettings' THEN
      NULL; -- The existing detailed guard checks every changed setting and nested business record.
    WHEN 'announcements' THEN
      NULL; -- Detailed notification ownership checks follow below.
    WHEN 'logs' THEN
      NULL; -- Append-only handling follows below.
    ELSE
      RAISE EXCEPTION 'Unknown or protected app-state section: %', NEW.section_key;
  END CASE;

  IF NEW.section_key='logs' THEN
    IF orhei_private.is_site_owner() THEN
      NEW.updated_by := v_uid;
      NEW.updated_at := clock_timestamp();
      RETURN NEW;
    END IF;
    IF jsonb_typeof(v_new)<>'array' OR jsonb_typeof(v_old) NOT IN ('array','object') THEN
      RAISE EXCEPTION 'Audit log payload must be an array';
    END IF;
    IF jsonb_typeof(v_old)='object' AND v_old<>'{}'::jsonb THEN
      RAISE EXCEPTION 'Invalid existing audit log payload';
    END IF;
    IF EXISTS (
      SELECT 1 FROM jsonb_array_elements(v_new) e
      GROUP BY e->>'id' HAVING e->>'id' IS NULL OR count(*)>1
    ) THEN
      RAISE EXCEPTION 'Audit log entries must have unique IDs';
    END IF;

    SELECT p.display_name INTO v_display FROM public.profiles p WHERE p.id=v_uid;
    v_display := COALESCE(NULLIF(v_display,''),v_login);
    v_headers := COALESCE(NULLIF(current_setting('request.headers',true),''),'{}')::jsonb;
    v_ip := split_part(COALESCE(v_headers->>'cf-connecting-ip',v_headers->>'x-forwarded-for',''),',',1);

    -- Every existing log entry must remain byte-for-byte identical. A regular
    -- user may append records but may not alter or remove earlier records.
    IF jsonb_typeof(v_old)='array' AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(v_old) oldrow
      WHERE NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(v_new) newrow
        WHERE newrow->>'id'=oldrow->>'id' AND newrow=oldrow
      )
    ) THEN
      RAISE EXCEPTION 'Audit log is append-only; existing records cannot be changed or removed';
    END IF;

    SELECT COALESCE(
      jsonb_agg(
        CASE
          WHEN EXISTS (
            SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_old)='array' THEN v_old ELSE '[]'::jsonb END) oldrow
            WHERE oldrow->>'id'=newrow.value->>'id'
          ) THEN newrow.value
          ELSE jsonb_build_object(
            'id', left(COALESCE(newrow.value->>'id',''),120),
            'user', v_display,
            'action', left(COALESCE(newrow.value->>'action',''),200),
            'object', left(COALESCE(newrow.value->>'object',''),250),
            'service', left(COALESCE(newrow.value->>'service',''),200),
            'details', left(COALESCE(newrow.value->>'details',''),2000),
            'date', to_char(clock_timestamp() AT TIME ZONE 'Europe/Chisinau','DD.MM.YYYY HH24:MI:SS'),
            'ip', left(COALESCE(v_ip,''),80),
            'deviceId', left(COALESCE(newrow.value->>'deviceId',''),200),
            'browser', left(COALESCE(newrow.value->>'browser',''),200),
            'deviceType', left(COALESCE(newrow.value->>'deviceType',''),100),
            'deviceName', left(COALESCE(newrow.value->>'deviceName',''),200)
          )
        END
        ORDER BY newrow.ordinality
      ), '[]'::jsonb
    )
    INTO v_added
    FROM jsonb_array_elements(v_new) WITH ORDINALITY newrow(value,ordinality);

    SELECT COALESCE(jsonb_agg(value ORDER BY ordinality),'[]'::jsonb)
    INTO v_final
    FROM jsonb_array_elements(v_added)
         WITH ORDINALITY
    WHERE ordinality<=1200;

    NEW.payload := v_final;
    NEW.updated_by := v_uid;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
  END IF;

  IF NEW.section_key='announcements' AND NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('announcements.manage')) THEN
    IF jsonb_typeof(v_new)<>'array' OR jsonb_typeof(v_old) NOT IN ('array','object') THEN
      RAISE EXCEPTION 'Announcements payload must be an array';
    END IF;
    IF jsonb_typeof(v_old)='object' AND v_old<>'{}'::jsonb THEN
      RAISE EXCEPTION 'Invalid existing announcements payload';
    END IF;

    -- Existing notifications may only be marked as read by their recipients,
    -- or deleted by their own creator with the corresponding workflow permission.
    FOR v_old_item IN
      SELECT value FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_old)='array' THEN v_old ELSE '[]'::jsonb END)
    LOOP
      SELECT value INTO v_new_item
      FROM jsonb_array_elements(v_new)
      WHERE value->>'id'=v_old_item->>'id'
      LIMIT 1;

      IF NOT FOUND THEN
        v_can_type :=
          ((v_old_item->>'orderNotification')='true'
            AND (orhei_private.has_permission('productOrder.create') OR orhei_private.has_permission('productOrder.process') OR orhei_private.has_permission('productOrder.delete')))
          OR ((v_old_item ? 'serviceActId' OR COALESCE(v_old_item->>'id','') LIKE 'ann-sa-%')
            AND (orhei_private.has_permission('serviceAct.create') OR orhei_private.has_permission('serviceAct.process')));
        IF lower(COALESCE(v_old_item->>'createdBy',''))<>v_login OR NOT v_can_type THEN
          RAISE EXCEPTION 'Нельзя удалять чужие уведомления';
        END IF;
      ELSIF v_new_item IS DISTINCT FROM v_old_item THEN
        IF (v_old_item-'readBy'-'readAt')=(v_new_item-'readBy'-'readAt')
           AND EXISTS (
             SELECT 1 FROM jsonb_array_elements_text(
               CASE WHEN jsonb_typeof(v_old_item->'recipients')='array' THEN v_old_item->'recipients' ELSE '[]'::jsonb END
             ) recipient WHERE lower(btrim(recipient))=v_login
           ) THEN
          v_old_read_by := CASE WHEN jsonb_typeof(v_old_item->'readBy')='array' THEN v_old_item->'readBy' ELSE '[]'::jsonb END;
          v_new_read_by := CASE WHEN jsonb_typeof(v_new_item->'readBy')='array' THEN v_new_item->'readBy' ELSE '[]'::jsonb END;
          IF EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(v_old_read_by) oldread
            WHERE NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(v_new_read_by) newread WHERE lower(newread)=lower(oldread))
          ) OR EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(v_new_read_by) newread
            WHERE lower(newread)<>v_login
              AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(v_old_read_by) oldread WHERE lower(oldread)=lower(newread))
          ) THEN
            RAISE EXCEPTION 'Можно изменять только собственную отметку прочтения';
          END IF;

          v_old_read_at := CASE WHEN jsonb_typeof(v_old_item->'readAt')='object' THEN v_old_item->'readAt' ELSE '{}'::jsonb END;
          v_new_read_at := CASE WHEN jsonb_typeof(v_new_item->'readAt')='object' THEN v_new_item->'readAt' ELSE '{}'::jsonb END;
          FOR v_subkey IN SELECT jsonb_object_keys(v_old_read_at)
          LOOP
            IF lower(v_subkey)<>v_login AND (v_new_read_at->v_subkey) IS DISTINCT FROM (v_old_read_at->v_subkey) THEN
              RAISE EXCEPTION 'Нельзя менять отметки прочтения других пользователей';
            END IF;
            IF lower(v_subkey)=v_login AND NOT (v_new_read_at ? v_subkey) THEN
              RAISE EXCEPTION 'Нельзя удалять собственную отметку прочтения';
            END IF;
          END LOOP;
          FOR v_subkey IN SELECT jsonb_object_keys(v_new_read_at)
          LOOP
            IF lower(v_subkey)<>v_login AND (v_old_read_at->v_subkey) IS DISTINCT FROM (v_new_read_at->v_subkey) THEN
              RAISE EXCEPTION 'Нельзя менять отметки прочтения других пользователей';
            END IF;
          END LOOP;
        ELSE
          RAISE EXCEPTION 'Можно менять только отметку прочтения собственного уведомления';
        END IF;
      END IF;
    END LOOP;

    -- New system notifications must be attributable to the caller and backed
    -- by the corresponding application permission.
    FOR v_new_item IN
      SELECT value FROM jsonb_array_elements(v_new)
    LOOP
      IF NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_old)='array' THEN v_old ELSE '[]'::jsonb END) oldrow
        WHERE oldrow->>'id'=v_new_item->>'id'
      ) THEN
        v_can_type :=
          ((v_new_item->>'orderNotification')='true'
            AND COALESCE(v_new_item->>'id','') LIKE 'ann-po-%'
            AND (orhei_private.has_permission('productOrder.create') OR orhei_private.has_permission('productOrder.process') OR orhei_private.has_permission('productOrder.delete')))
          OR (((v_new_item ? 'serviceActId') OR COALESCE(v_new_item->>'id','') LIKE 'ann-sa-%')
            AND (orhei_private.has_permission('serviceAct.create') OR orhei_private.has_permission('serviceAct.process')));
        IF NOT v_can_type OR lower(COALESCE(v_new_item->>'createdBy','')) NOT IN (v_login,'система') THEN
          RAISE EXCEPTION 'Недостаточно прав для создания такого уведомления';
        END IF;
        IF lower(COALESCE(v_new_item->>'createdBy',''))='система'
           AND NOT (COALESCE((v_new_item->>'serviceActLimitNotice')::boolean,false) AND orhei_private.has_permission('serviceAct.create')) THEN
          RAISE EXCEPTION 'Системное уведомление может создавать только разрешённый серверный процесс';
        END IF;
      END IF;
    END LOOP;
  END IF;

  NEW.updated_by := v_uid;
  NEW.updated_at := clock_timestamp();
  RETURN NEW;
END;
$function$

DROP TRIGGER IF EXISTS a10_enforce_app_state_section_security ON public.app_state_sections;
CREATE TRIGGER a10_enforce_app_state_section_security BEFORE INSERT OR UPDATE ON public.app_state_sections
FOR EACH ROW EXECUTE FUNCTION orhei_private.enforce_app_state_section_security();
DROP TRIGGER IF EXISTS guard_app_state_section_write ON public.app_state_sections;
CREATE TRIGGER guard_app_state_section_write BEFORE UPDATE ON public.app_state_sections
FOR EACH ROW EXECUTE FUNCTION orhei_private.guard_app_state_section_write();
CREATE OR REPLACE FUNCTION orhei_private.merge_app_state_sections_impl(p_base jsonb, p_incoming jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
DECLARE
  item record;
  base_value jsonb;
  current_value jsonb;
  merged_value jsonb;
  result_value jsonb;
  new_log_items jsonb;
BEGIN
  IF auth.uid() IS NULL OR NOT orhei_private.is_active_user() THEN
    RAISE EXCEPTION 'Active account required';
  END IF;
  IF jsonb_typeof(COALESCE(p_incoming,'{}'::jsonb))<>'object'
     OR jsonb_typeof(COALESCE(p_base,'{}'::jsonb))<>'object' THEN
    RAISE EXCEPTION 'Invalid app-state payload';
  END IF;

  FOR item IN
    SELECT key,value FROM jsonb_each(COALESCE(p_incoming,'{}'::jsonb))
    WHERE (COALESCE(p_base,'{}'::jsonb)->key) IS DISTINCT FROM value
    ORDER BY key
  LOOP
    base_value := COALESCE(p_base,'{}'::jsonb)->item.key;
    IF base_value IS NULL THEN base_value := '{}'::jsonb; END IF;

    SELECT payload INTO current_value
    FROM public.app_state_sections
    WHERE section_key=item.key
    FOR UPDATE;
    IF NOT FOUND THEN current_value := '{}'::jsonb; END IF;

    IF item.key='logs' AND NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('logs.view')) THEN
      IF jsonb_typeof(item.value)<>'array' OR jsonb_typeof(current_value) NOT IN ('array','object') THEN
        RAISE EXCEPTION 'Invalid audit log append payload';
      END IF;
      IF jsonb_typeof(current_value)='object' AND current_value<>'{}'::jsonb THEN
        RAISE EXCEPTION 'Invalid existing audit log payload';
      END IF;
      IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(item.value) incoming
        JOIN jsonb_array_elements(CASE WHEN jsonb_typeof(current_value)='array' THEN current_value ELSE '[]'::jsonb END) existing
          ON existing->>'id'=incoming->>'id'
        WHERE incoming IS DISTINCT FROM existing
      ) THEN
        RAISE EXCEPTION 'Audit log is append-only; existing records cannot be changed';
      END IF;
      SELECT COALESCE(jsonb_agg(incoming.value ORDER BY incoming.ordinality),'[]'::jsonb)
      INTO new_log_items
      FROM jsonb_array_elements(item.value) WITH ORDINALITY incoming(value,ordinality)
      WHERE NOT EXISTS (
        SELECT 1
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(current_value)='array' THEN current_value ELSE '[]'::jsonb END) existing
        WHERE existing->>'id'=incoming.value->>'id'
      );
      merged_value := new_log_items || CASE WHEN jsonb_typeof(current_value)='array' THEN current_value ELSE '[]'::jsonb END;
    ELSE
      merged_value := public._bomba_merge_jsonb(base_value,current_value,item.value);
    END IF;

    IF merged_value IS DISTINCT FROM current_value THEN
      INSERT INTO public.app_state_sections(section_key,payload,updated_at,updated_by)
      VALUES(item.key,merged_value,clock_timestamp(),auth.uid())
      ON CONFLICT(section_key) DO UPDATE
        SET payload=excluded.payload,updated_at=excluded.updated_at,updated_by=excluded.updated_by
        WHERE public.app_state_sections.payload IS DISTINCT FROM excluded.payload;
    END IF;
  END LOOP;

  SELECT COALESCE(jsonb_object_agg(section_key,payload),'{}'::jsonb)
  INTO result_value
  FROM public.app_state_sections
  WHERE CASE section_key
    WHEN 'walletRows' THEN orhei_private.has_permission('wallet.view') OR orhei_private.has_permission('wallet.manage')
    WHEN 'walletArchive' THEN orhei_private.has_permission('wallet.view') OR orhei_private.has_permission('wallet.manage') OR orhei_private.has_permission('archive.manage')
    WHEN 'walletLastUpdated' THEN orhei_private.has_permission('wallet.view') OR orhei_private.has_permission('wallet.manage')
    WHEN 'sales' THEN orhei_private.has_permission('sales.view') OR orhei_private.has_permission('sales.view.all')
      OR orhei_private.has_permission('sales.create') OR orhei_private.has_permission('sales.edit')
      OR orhei_private.has_permission('sales.delete') OR orhei_private.has_permission('sales.delete.all')
    WHEN 'salesArchive' THEN orhei_private.has_permission('salesArchive.view') OR orhei_private.has_permission('sales.view.all')
      OR orhei_private.has_permission('sales.delete.all') OR orhei_private.has_permission('archive.view')
      OR orhei_private.has_permission('archive.manage')
    WHEN 'eventSettings' THEN orhei_private.has_permission('event.view') OR orhei_private.is_site_owner()
    WHEN 'deliveryArchive' THEN orhei_private.has_permission('delivery.archive.view') OR orhei_private.has_permission('delivery.archive.restore')
      OR orhei_private.has_permission('archive.view') OR orhei_private.has_permission('archive.manage')
    WHEN 'reportBindings' THEN orhei_private.has_permission('reportBinding.view') OR orhei_private.has_permission('reportBinding.manage')
    WHEN 'logs' THEN orhei_private.has_permission('logs.view') OR orhei_private.is_site_owner()
    WHEN 'announcements' THEN true
    WHEN 'siteSettings' THEN true
    WHEN 'deliveryCategories' THEN true
    WHEN 'tabOrders' THEN true
    WHEN 'groups' THEN true
    WHEN 'permissions' THEN true
    ELSE false
  END;

  IF NOT orhei_private.has_permission('logs.view') AND NOT orhei_private.is_site_owner() THEN
    result_value := result_value || jsonb_build_object(
      'logs',COALESCE(p_incoming->'logs',p_base->'logs','[]'::jsonb)
    );
  END IF;

  RETURN result_value;
END;
$function$

CREATE OR REPLACE FUNCTION public.merge_app_state_sections(p_base jsonb, p_incoming jsonb)
 RETURNS jsonb
 LANGUAGE sql
 SET search_path TO ''
AS $function$
  SELECT orhei_private.merge_app_state_sections_impl(p_base,p_incoming);
$function$


REVOKE ALL ON FUNCTION public.merge_app_state_payload(text,jsonb,jsonb) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.merge_app_state(jsonb,jsonb) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.merge_app_state_sections(jsonb,jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.merge_app_state_sections(jsonb,jsonb) TO authenticated;
REVOKE ALL ON FUNCTION orhei_private.merge_app_state_sections_impl(jsonb,jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION orhei_private.merge_app_state_sections_impl(jsonb,jsonb) TO authenticated;

REVOKE ALL ON TABLE public.profiles FROM anon, authenticated;
GRANT SELECT ON TABLE public.profiles TO authenticated;
REVOKE TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public FROM anon, authenticated;
REVOKE ALL ON TABLE public.deliveries, public.route_deliveries, public.route_locations, public.routes FROM anon, authenticated;
REVOKE DELETE ON TABLE public.service_template_assets FROM authenticated;

DO $cleanup$
DECLARE s record; p record;
BEGIN
  FOR s IN SELECT nspname FROM pg_namespace WHERE nspname LIKE 'backup%'
  LOOP
    FOR p IN SELECT tablename,policyname FROM pg_policies WHERE schemaname=s.nspname
    LOOP EXECUTE format('DROP POLICY %I ON %I.%I',p.policyname,s.nspname,p.tablename); END LOOP;
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM anon, authenticated',s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I FROM anon, authenticated',s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I FROM anon, authenticated',s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA %I FROM PUBLIC, anon, authenticated',s.nspname);
  END LOOP;
END
$cleanup$;
