create or replace function orhei_private.guard_app_state_section_write()
returns trigger
language plpgsql
security definer
set search_path=''
as $function$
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
  if coalesce(auth.role(),'')='service_role' or current_user='postgres' then return new; end if;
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
$function$;

revoke all on function orhei_private.guard_app_state_section_write() from public,anon,authenticated;
drop trigger if exists guard_app_state_section_write on public.app_state_sections;
create trigger guard_app_state_section_write
before insert or update on public.app_state_sections
for each row execute function orhei_private.guard_app_state_section_write();
