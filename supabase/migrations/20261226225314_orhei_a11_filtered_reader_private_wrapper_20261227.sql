CREATE OR REPLACE FUNCTION orhei_private.load_app_state_sections_impl(p_keys text[] DEFAULT NULL::text[])
 RETURNS TABLE(section_key text, payload jsonb)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
DECLARE
  v_login text := orhei_private.current_login();
  v_row record;
  v_payload jsonb;
  v_visible boolean;
  v_settings jsonb;
  v_service_acts jsonb;
  v_service_act_archive jsonb;
  v_product_orders jsonb;
BEGIN
  IF auth.uid() IS NULL OR v_login IS NULL OR NOT orhei_private.is_active_user() THEN
    RAISE EXCEPTION 'Active account required';
  END IF;

  FOR v_row IN
    SELECT s.section_key,s.payload
    FROM public.app_state_sections s
    WHERE p_keys IS NULL OR s.section_key=ANY(p_keys)
    ORDER BY s.section_key
  LOOP
    v_payload := v_row.payload;
    v_visible := true;

    CASE v_row.section_key
      WHEN 'logs' THEN
        IF NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('logs.view')) THEN
          v_payload := '[]'::jsonb;
        END IF;

      WHEN 'sales' THEN
        v_visible := orhei_private.is_site_owner()
          OR orhei_private.has_permission('sales.view')
          OR orhei_private.has_permission('sales.view.all')
          OR orhei_private.has_permission('sales.create')
          OR orhei_private.has_permission('sales.edit')
          OR orhei_private.has_permission('sales.delete')
          OR orhei_private.has_permission('sales.delete.all');
        IF v_visible AND NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('sales.view.all')) THEN
          SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ordinality),'[]'::jsonb)
          INTO v_payload
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_payload)='array' THEN v_payload ELSE '[]'::jsonb END)
               WITH ORDINALITY e(value,ordinality)
          WHERE lower(btrim(COALESCE(e.value->>'createdBy',e.value->>'account','')))=v_login;
        END IF;

      WHEN 'salesArchive' THEN
        v_visible := orhei_private.is_site_owner()
          OR orhei_private.has_permission('salesArchive.view')
          OR orhei_private.has_permission('sales.view.all')
          OR orhei_private.has_permission('sales.delete.all')
          OR orhei_private.has_permission('archive.view')
          OR orhei_private.has_permission('archive.manage');
        IF v_visible AND NOT (
          orhei_private.is_site_owner()
          OR orhei_private.has_permission('salesArchive.view')
          OR orhei_private.has_permission('sales.view.all')
          OR orhei_private.has_permission('sales.delete.all')
          OR orhei_private.has_permission('archive.view')
          OR orhei_private.has_permission('archive.manage')
        ) THEN
          SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ordinality),'[]'::jsonb)
          INTO v_payload
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_payload)='array' THEN v_payload ELSE '[]'::jsonb END)
               WITH ORDINALITY e(value,ordinality)
          WHERE lower(btrim(COALESCE(e.value->>'createdBy',e.value->>'account','')))=v_login;
        END IF;

      WHEN 'walletRows' THEN
        v_visible := orhei_private.is_site_owner()
          OR orhei_private.has_permission('wallet.view')
          OR orhei_private.has_permission('wallet.manage');
        IF v_visible AND NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('wallet.manage')) THEN
          SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ordinality),'[]'::jsonb)
          INTO v_payload
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_payload)='array' THEN v_payload ELSE '[]'::jsonb END)
               WITH ORDINALITY e(value,ordinality)
          WHERE lower(btrim(COALESCE(e.value->>'account',e.value->>'createdBy','')))=v_login;
        END IF;

      WHEN 'walletArchive' THEN
        v_visible := orhei_private.is_site_owner()
          OR orhei_private.has_permission('wallet.view')
          OR orhei_private.has_permission('wallet.manage')
          OR orhei_private.has_permission('archive.manage');
        IF v_visible AND NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('wallet.manage') OR orhei_private.has_permission('archive.manage')) THEN
          SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ordinality),'[]'::jsonb)
          INTO v_payload
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_payload)='array' THEN v_payload ELSE '[]'::jsonb END)
               WITH ORDINALITY e(value,ordinality)
          WHERE lower(btrim(COALESCE(e.value->>'account',e.value->>'createdBy','')))=v_login;
        END IF;

      WHEN 'eventSettings' THEN
        v_visible := orhei_private.is_site_owner() OR orhei_private.has_permission('event.view');

      WHEN 'deliveryArchive' THEN
        v_visible := orhei_private.is_site_owner()
          OR orhei_private.has_permission('delivery.archive.view')
          OR orhei_private.has_permission('delivery.archive.restore')
          OR orhei_private.has_permission('archive.view')
          OR orhei_private.has_permission('archive.manage');
        IF v_visible AND NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('archive.view') OR orhei_private.has_permission('archive.manage')) THEN
          SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ordinality),'[]'::jsonb)
          INTO v_payload
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_payload)='array' THEN v_payload ELSE '[]'::jsonb END)
               WITH ORDINALITY e(value,ordinality)
          WHERE lower(btrim(COALESCE(e.value->>'createdBy',e.value->>'account','')))=v_login;
        END IF;

      WHEN 'reportBindings' THEN
        v_visible := orhei_private.is_site_owner()
          OR orhei_private.has_permission('reportBinding.view')
          OR orhei_private.has_permission('reportBinding.manage');

      WHEN 'announcements' THEN
        IF NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('announcements.manage')) THEN
          SELECT COALESCE(jsonb_agg(
            jsonb_set(
              jsonb_set(
                jsonb_set(
                  e.value,
                  '{recipients}',
                  COALESCE((
                    SELECT jsonb_agg(r.value)
                    FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.value->'recipients')='array' THEN e.value->'recipients' ELSE '[]'::jsonb END) r(value)
                    WHERE lower(btrim(r.value #>> '{}'))=v_login
                  ),'[]'::jsonb),
                  true
                ),
                '{readBy}',
                COALESCE((
                  SELECT jsonb_agg(rb.value)
                  FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.value->'readBy')='array' THEN e.value->'readBy' ELSE '[]'::jsonb END) rb(value)
                  WHERE lower(btrim(rb.value #>> '{}'))=v_login
                ),'[]'::jsonb),
                true
              ),
              '{readAt}',
              CASE
                WHEN jsonb_typeof(e.value->'readAt')='object' AND (e.value->'readAt') ? v_login
                THEN jsonb_build_object(v_login,e.value->'readAt'->v_login)
                ELSE '{}'::jsonb
              END,
              true
            )
            ORDER BY e.ordinality
          ),'[]'::jsonb)
          INTO v_payload
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_payload)='array' THEN v_payload ELSE '[]'::jsonb END)
               WITH ORDINALITY e(value,ordinality)
          WHERE lower(btrim(COALESCE(e.value->>'createdBy','')))=v_login
             OR EXISTS (
               SELECT 1
               FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.value->'recipients')='array' THEN e.value->'recipients' ELSE '[]'::jsonb END) r(value)
               WHERE lower(btrim(r.value #>> '{}'))=v_login
             );
        END IF;

      WHEN 'siteSettings' THEN
        IF NOT orhei_private.is_site_owner() THEN
          v_settings := v_payload - 'emailNotifications' - 'autoWriteoffRecipients';

          IF jsonb_typeof(v_settings->'notificationMutes')='object' THEN
            v_settings := jsonb_set(
              v_settings,
              '{notificationMutes}',
              CASE WHEN (v_settings->'notificationMutes') ? v_login
                THEN jsonb_build_object(v_login,v_settings->'notificationMutes'->v_login)
                ELSE '{}'::jsonb END,
              true
            );
          END IF;

          IF orhei_private.has_permission('serviceAct.view.all') OR orhei_private.has_permission('serviceAct.process') THEN
            v_service_acts := COALESCE(v_settings->'serviceActs','[]'::jsonb);
            v_service_act_archive := COALESCE(v_settings->'serviceActArchive','[]'::jsonb);
          ELSIF orhei_private.has_permission('serviceAct.view') OR orhei_private.has_permission('serviceAct.create') THEN
            SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ordinality),'[]'::jsonb)
            INTO v_service_acts
            FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_settings->'serviceActs')='array' THEN v_settings->'serviceActs' ELSE '[]'::jsonb END)
                 WITH ORDINALITY e(value,ordinality)
            WHERE lower(btrim(COALESCE(e.value->>'createdBy','')))=v_login
               OR EXISTS (
                 SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.value->'recipients')='array' THEN e.value->'recipients' ELSE '[]'::jsonb END) r(value)
                 WHERE lower(btrim(r.value #>> '{}'))=v_login
               );
            SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ordinality),'[]'::jsonb)
            INTO v_service_act_archive
            FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_settings->'serviceActArchive')='array' THEN v_settings->'serviceActArchive' ELSE '[]'::jsonb END)
                 WITH ORDINALITY e(value,ordinality)
            WHERE lower(btrim(COALESCE(e.value->>'createdBy','')))=v_login
               OR EXISTS (
                 SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.value->'recipients')='array' THEN e.value->'recipients' ELSE '[]'::jsonb END) r(value)
                 WHERE lower(btrim(r.value #>> '{}'))=v_login
               );
          ELSE
            v_service_acts := '[]'::jsonb;
            v_service_act_archive := '[]'::jsonb;
          END IF;

          IF orhei_private.has_permission('productOrder.process') THEN
            v_product_orders := COALESCE(v_settings->'productOrders','[]'::jsonb);
          ELSIF orhei_private.has_permission('productOrder.view') OR orhei_private.has_permission('productOrder.create') THEN
            SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ordinality),'[]'::jsonb)
            INTO v_product_orders
            FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v_settings->'productOrders')='array' THEN v_settings->'productOrders' ELSE '[]'::jsonb END)
                 WITH ORDINALITY e(value,ordinality)
            WHERE lower(btrim(COALESCE(e.value->>'createdBy','')))=v_login;
          ELSE
            v_product_orders := '[]'::jsonb;
          END IF;

          v_payload := jsonb_set(v_settings,'{serviceActs}',COALESCE(v_service_acts,'[]'::jsonb),true);
          v_payload := jsonb_set(v_payload,'{serviceActArchive}',COALESCE(v_service_act_archive,'[]'::jsonb),true);
          v_payload := jsonb_set(v_payload,'{productOrders}',COALESCE(v_product_orders,'[]'::jsonb),true);
        END IF;

      WHEN 'tabOrders' THEN
        IF NOT (orhei_private.is_site_owner() OR orhei_private.has_permission('tabOrder.manage')) THEN
          v_payload := CASE WHEN jsonb_typeof(v_payload)='object' AND (v_payload ? v_login)
            THEN jsonb_build_object(v_login,v_payload->v_login)
            ELSE '{}'::jsonb END;
        END IF;

      WHEN 'groups' THEN NULL;
      WHEN 'permissions' THEN NULL;
      WHEN 'deliveryCategories' THEN NULL;

      ELSE
        v_visible := false;
    END CASE;

    IF v_visible THEN
      section_key := v_row.section_key;
      payload := COALESCE(v_payload,'null'::jsonb);
      RETURN NEXT;
    END IF;
  END LOOP;
END;
$function$
;
REVOKE ALL ON FUNCTION orhei_private.load_app_state_sections_impl(text[]) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION orhei_private.load_app_state_sections_impl(text[]) TO authenticated;
CREATE OR REPLACE FUNCTION public.load_app_state_sections(p_keys text[] DEFAULT NULL::text[])
 RETURNS TABLE(section_key text, payload jsonb)
 LANGUAGE sql
 SET search_path TO ''
AS $function$
  SELECT * FROM orhei_private.load_app_state_sections_impl(p_keys);
$function$
;
REVOKE ALL ON FUNCTION public.load_app_state_sections(text[]) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.load_app_state_sections(text[]) TO authenticated;
