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

  -- Announcement images are rendered in HTML attributes. Reject untrusted
  -- URLs and attribute-breaking content, including from announcement managers.
  IF NEW.section_key='announcements' THEN
    IF EXISTS (
      SELECT 1
      FROM jsonb_array_elements(v_new) AS entries(item)
      WHERE COALESCE(item->>'image','') <> ''
        AND item->>'image' <> 'assets/product-order-notice.png'
        AND NOT (item->>'image' ~ '^data:image/jpeg;base64,[A-Za-z0-9+/]+={0,2}$')
    ) THEN
      RAISE EXCEPTION 'Недопустимый источник изображения объявления';
    END IF;
  END IF;

  NEW.updated_by := v_uid;
  NEW.updated_at := clock_timestamp();
  RETURN NEW;
END;
$function$
;
