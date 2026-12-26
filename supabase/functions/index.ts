import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import nodemailer from 'npm:nodemailer@6.9.16';

const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type' };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { ...cors, 'Content-Type': 'application/json' } });
const str = (v: unknown) => String(v ?? '');
const safe = (v: string) => v.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]!));
function fill(template: string, values: Record<string,string>) { return template.replace(/\{(account|section|message)\}/g, (_, k) => values[k] ?? ''); }
function kindOf(n: any) { return n?.orderNotification ? 'productOrder' : (n?.serviceActId || str(n?.id).startsWith('ann-sa-')) ? 'serviceAct' : 'other'; }
function sectionOf(kind: string) { return kind === 'productOrder' ? 'Заказ товара' : kind === 'serviceAct' ? 'Сервис-Акт' : 'Уведомления'; }
function isOrderProcessor(user: any, groups: any[]) {
  const direct = Array.isArray(user?.permissions) ? user.permissions : [];
  const groupName = str(user?.group || user?.group_name).trim().toLocaleLowerCase('ru-RU');
  const group = groups.find((g: any) => str(g?.name).trim().toLocaleLowerCase('ru-RU') === groupName);
  const gp = Array.isArray(group?.permissions) ? group.permissions : [];
  return direct.includes('productOrder.process') || gp.includes('productOrder.process');
}
function fmtTime(value: unknown) {
  const n = typeof value === 'number' ? value : Date.parse(str(value));
  return n && Number.isFinite(n) ? new Date(n).toLocaleString('ru-RU', { timeZone: 'Europe/Chisinau' }) : 'неизвестно';
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });
  const expected = Deno.env.get('EMAIL_CRON_SECRET');
  if (!expected || req.headers.get('x-cron-secret') !== expected) return json({ error: 'Unauthorized' }, 401);
  const url = Deno.env.get('SUPABASE_URL')!, serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  const gmailUser = Deno.env.get('GMAIL_SMTP_USER'), gmailPass = Deno.env.get('GMAIL_APP_PASSWORD');
  if (!url || !serviceKey || !gmailUser || !gmailPass) return json({ error: 'Missing server secrets' }, 500);
  const supabase = createClient(url, serviceKey, { auth: { persistSession: false } });
  // Create one daily in-app reminder at local midnight for each still-pending,
  // manually created Service Act. The database function is idempotent per act/day.
  const { data: reminderResult, error: reminderError } = await supabase.rpc('generate_service_act_daily_reminders');
  if (reminderError) {
    console.error('Daily Service Act reminder generation failed:', reminderError);
    return json({ error: `Daily Service Act reminder generation failed: ${reminderError.message}` }, 500);
  }
  if (reminderResult?.created) console.log('Daily Service Act reminders created:', reminderResult.created);
  const { data: row, error } = await supabase.from('app_state').select('payload').eq('id','main').maybeSingle();
  if (error) return json({ error: error.message }, 500);
  const payload = row?.payload ?? {}, settings = payload.siteSettings ?? {}, emailCfg = settings.emailNotifications ?? {};
  if (!emailCfg.enabled) return json({ ok: true, sent: 0, skipped: 0, errors: 0, reason: 'disabled' });

  // Keep the existing delay/read-state rules. Once notifications pass the delay and
  // remain unread, collect them per recipient and send one digest email per run.
  const delayMs = Math.max(1, Math.min(10080, Number(emailCfg.delayMinutes) || 60)) * 60000;
  const recipients: Record<string,string> = emailCfg.recipients ?? {};
  const templates = emailCfg.templates ?? {};
  const announcements = Array.isArray(payload.announcements) ? payload.announcements : [];
  const now = Date.now();
  const pendingByLogin = new Map<string, any[]>();
  let skipped = 0, errors = 0, sent = 0;
  // Fetch existing log/sent markers in batches once per run instead of issuing
  // multiple SELECTs for every notification-recipient pair.
  const notificationIds = [...new Set(announcements.map((n: any) => str(n?.id)).filter(Boolean))];
  const logKeys = new Set<string>();
  const sentKeys = new Set<string>();
  const keyOf = (login: string, notificationId: string) => `${login}::${notificationId}`;
  if (notificationIds.length) {
    const [{ data: existingLogs, error: logsError }, { data: existingSent, error: sentError }] = await Promise.all([
      supabase.from('email_send_logs').select('recipient_login,notification_id,status').in('notification_id', notificationIds),
      supabase.from('email_notification_sent').select('recipient_login,notification_id').in('notification_id', notificationIds)
    ]);
    if (logsError) return json({ error: `Could not load existing email logs: ${logsError.message}` }, 500);
    if (sentError) return json({ error: `Could not load sent notification markers: ${sentError.message}` }, 500);
    for (const row of existingLogs ?? []) logKeys.add(`${keyOf(str(row.recipient_login), str(row.notification_id))}::${str(row.status)}`);
    for (const row of existingSent ?? []) sentKeys.add(keyOf(str(row.recipient_login), str(row.notification_id)));
  }

  // Collect only notifications that individually satisfy the existing delay rule.
  // All eligible unread notifications are grouped into one digest per recipient.
  for (const n of announcements) {
    const created = Number(n?.createdAt) || Date.parse(n?.createdAt || '') || 0;
    if (!n?.id || !created) continue;
    const logins = [...new Set((Array.isArray(n.recipients) ? n.recipients : []).map((x: unknown) => str(x).trim().toLowerCase()).filter(Boolean))];
    for (const login of logins) {
      const email = str(recipients[login]).trim();
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        const reason = !email ? 'Письмо не отправлено: для аккаунта не указан адрес электронной почты в настройках рассылки.' : `Письмо не отправлено: некорректный адрес электронной почты «${email}».`;
        const logKey = keyOf(login, str(n.id));
        if (!logKeys.has(`${logKey}::failed`) && !logKeys.has(`${logKey}::skipped`)) {
          const { error: logError } = await supabase.from('email_send_logs').insert({ recipient_login: login, recipient_email: email || null, notification_id: str(n.id), email_type: 'notification', subject: `Письмо не отправлено: ${str(n.message).slice(0,160) || 'уведомление'}`, body: reason + `\n\nТекст уведомления: ${str(n.message).trim()}`, status: 'failed', error_message: reason });
          if (logError) errors++; else logKeys.add(`${logKey}::failed`);
        }
        skipped++; continue;
      }
      const readBy = Array.isArray(n.readBy) ? n.readBy.map((x: unknown) => str(x).toLowerCase()) : [];
      if (readBy.includes(login)) {
        const reason = 'Письмо не отправлено: внутреннее уведомление было прочитано до окончания задержки.';
        const logKey = keyOf(login, str(n.id));
        if (!logKeys.has(`${logKey}::skipped`)) {
          const { error: logError } = await supabase.from('email_send_logs').insert({ recipient_login: login, recipient_email: email, notification_id: str(n.id), email_type: 'notification', subject: `Не отправлено (прочитано): ${str(n.message).slice(0,150)}`, body: reason + `\n\nТекст уведомления: ${str(n.message).trim()}`, status: 'skipped', error_message: reason });
          if (logError) errors++; else logKeys.add(`${logKey}::skipped`);
        }
        skipped++; continue;
      }
      if (!n?.serviceActDailyReminder && now - created < delayMs) continue;
      if (!pendingByLogin.has(login)) pendingByLogin.set(login, []);
      pendingByLogin.get(login)!.push({ notification: n, login, email });
    }
  }
  // Record every unread notification as scheduled immediately, even while its delay is still counting down.
  // The log therefore shows upcoming emails before they become eligible for sending.
  for (const n of announcements) {
    const created = Number(n?.createdAt) || Date.parse(n?.createdAt || '') || 0;
    if (!n?.id || !created) continue;
    const notificationId = str(n.id);
    const logins = [...new Set((Array.isArray(n.recipients) ? n.recipients : []).map((x: unknown) => str(x).trim().toLowerCase()).filter(Boolean))];
    for (const login of logins) {
      const email = str(recipients[login]).trim();
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) continue;
      const readBy = Array.isArray(n.readBy) ? n.readBy.map((x: unknown) => str(x).toLowerCase()) : [];
      const logKey = keyOf(login, notificationId);
      const hasScheduled = logKeys.has(`${logKey}::scheduled`);
      if (readBy.includes(login)) {
        if (hasScheduled) await supabase.from('email_send_logs').update({ status: 'skipped', error_message: 'Пропущено: уведомление прочитано до отправки.' }).eq('recipient_login', login).eq('notification_id', notificationId).eq('status', 'scheduled');
        continue;
      }
      if (sentKeys.has(logKey)) {
        if (hasScheduled) await supabase.from('email_send_logs').update({ status: 'sent', error_message: null }).eq('recipient_login', login).eq('notification_id', notificationId).eq('status', 'scheduled');
        continue;
      }
      const sendAt = n?.serviceActDailyReminder ? created : created + delayMs;
      const scheduleText = `Запланировано к отправке не ранее ${fmtTime(sendAt)}. Уведомление создано: ${fmtTime(created)}. Статус: ${now >= sendAt ? 'ожидает ближайшего запуска рассылки' : 'ожидает окончания задержки'}.`;
      if (!hasScheduled) {
        const { error: insertScheduledError } = await supabase.from('email_send_logs').insert({ recipient_login: login, recipient_email: email, notification_id: notificationId, email_type: 'notification', subject: `Запланировано: ${str(n.message).slice(0, 180) || 'уведомление'}`, body: `${scheduleText}\n\nТекст уведомления: ${str(n.message).trim()}`, error_message: scheduleText, status: 'scheduled' });
        if (insertScheduledError) errors++; else logKeys.add(`${logKey}::scheduled`);
      } else {
        await supabase.from('email_send_logs').update({ recipient_email: email, body: `${scheduleText}\n\nТекст уведомления: ${str(n.message).trim()}`, error_message: scheduleText }).eq('recipient_login', login).eq('notification_id', notificationId).eq('status', 'scheduled');
      }
    }
  }

  // Remove already-sent items, then send one digest for each recipient's remaining
  // eligible notifications in this run.
  for (const login of pendingByLogin.keys()) {
    const candidates = pendingByLogin.get(login) ?? [];
    const fresh: any[] = [];
    for (const item of candidates) {
      if (sentKeys.has(keyOf(login, str(item.notification.id)))) { skipped++; continue; }
      fresh.push(item);
    }
    pendingByLogin.set(login, fresh);
  }

  // For users who can process product orders, pause email delivery after 3 emails
  // since their most recent successful login. A new login resets the count.
  const users = Array.isArray(payload.users) ? payload.users : [];
  const groups = Array.isArray(payload.groups) ? payload.groups : [];
  const userByLogin = new Map(users.map((u: any) => [str(u?.login).trim().toLowerCase(), u]));
  for (const [login, candidates] of pendingByLogin) {
    if (!candidates.length) continue;
    const user: any = userByLogin.get(login);
    if (!user || !isOrderProcessor(user, groups) || candidates.every(item => item.notification?.serviceActDailyReminder)) continue;
    const lastLogin = Date.parse(str(user.lastLoginAt || user.last_login_at || '')) || 0;
    let countQuery = supabase.from('email_delivery_events').select('id', { count: 'exact', head: true }).eq('recipient_login', login).gte('sent_at', lastLogin ? new Date(lastLogin).toISOString() : '1970-01-01T00:00:00.000Z');
    const { count: sentSinceLogin, error: countError } = await countQuery;
    if (countError) {
      const reason = `Письмо не отправлено: не удалось проверить лимит рассылки. Причина Supabase: ${countError.message}`;
      await supabase.from('email_send_logs').insert({ recipient_login: login, recipient_email: candidates[0]?.email || str(recipients[login]), email_type: 'digest', subject: 'Ошибка проверки лимита рассылки', body: reason, status: 'failed', error_message: reason });
      errors++; continue;
    }
    if ((sentSinceLogin || 0) >= 3) {
      const dailyReminders = candidates.filter(item => item.notification?.serviceActDailyReminder);
      const regularNotifications = candidates.filter(item => !item.notification?.serviceActDailyReminder);
      if (regularNotifications.length) {
        const email = regularNotifications[0]?.email || str(recipients[login]);
        const reason = `Обычная рассылка пропущена: пользователь уже получил ${sentSinceLogin} письма после последнего входа. Ежедневные напоминания о необработанных Сервис-Актов не ограничиваются этим лимитом.`;
        await supabase.from('email_send_logs').insert({ recipient_login: login, recipient_email: email, email_type: 'digest', subject: 'Письмо не отправлено: лимит обычной рассылки', body: reason, status: 'skipped', error_message: reason });
        skipped += regularNotifications.length;
      }
      pendingByLogin.set(login, dailyReminders);
    }
  }

  const transporter = nodemailer.createTransport({ host: 'smtp.gmail.com', port: 465, secure: true, auth: { user: gmailUser, pass: gmailPass } });
  for (const [login, candidates] of pendingByLogin) {
    // Claim every item first; the primary key prevents concurrent cron invocations
    // from including the same notification in multiple emails.
    const claimed: typeof candidates = [];
    for (const item of candidates) {
      const { error: claimError } = await supabase.from('email_notification_sent').insert({ notification_id: str(item.notification.id), recipient_login: login, recipient_email: item.email });
      if (claimError) {
        const reason = `Письмо не отправлено: не удалось зарезервировать уведомление для рассылки. Причина: ${claimError.message}`;
        await supabase.from('email_send_logs').insert({ recipient_login: login, recipient_email: item.email, notification_id: str(item.notification.id), email_type: 'notification', subject: 'Ошибка подготовки письма', body: reason, status: 'failed', error_message: reason });
        skipped++; continue;
      }
      claimed.push(item);
    }
    if (!claimed.length) continue;

    const kinds = [...new Set(claimed.map(item => kindOf(item.notification)))];
    const section = kinds.map(sectionOf).join(', ');
    const count = claimed.length;
    const lines = claimed.map((item, index) => {
      const n = item.notification, kind = kindOf(n), created = Number(n.createdAt) || Date.parse(n.createdAt || '') || 0;
      const when = created ? new Date(created).toLocaleString('ru-RU', { timeZone: 'Europe/Chisinau' }) : '';
      const values = { account: login, section: sectionOf(kind), message: str(n.message).trim() };
      const t = templates[kind] ?? {};
      const itemTemplate = str(t.body || 'Уведомление в разделе «{section}»:\n{message}');
      const itemBody = fill(itemTemplate, values);
      return `${index + 1}. ${sectionOf(kind)}${when ? ` — ${when}` : ''}\n${itemBody}`;
    });
    const values = { account: login, section, message: `${count} новых уведомлений` };
    // One email per recipient, while each item still uses its own configured template.
    const genericTemplate = templates.other ?? {};
    const subjectTemplate = str(genericTemplate.subject || '{account}, сводка уведомлений: {message}');
    const subject = fill(subjectTemplate, values).slice(0, 240);
    const body = `Здравствуйте, ${login}!\n\nЗа время вашего отсутствия накопились непрочитанные уведомления (${section}):\n\n${lines.join('\n\n')}\n\nОткройте Orhei A11, чтобы ознакомиться с ними.`;
    const { data: logRow } = await supabase.from('email_send_logs').insert({ recipient_login: login, recipient_email: claimed[0].email, email_type: 'digest', subject, body, status: 'attempt' }).select('id').maybeSingle();
    try {
      await transporter.sendMail({ from: `Orhei A11 <${gmailUser}>`, to: claimed[0].email, subject, text: body, html: `<div style="font-family:Arial,sans-serif;white-space:pre-wrap;line-height:1.6">${safe(body)}</div>` });
      if (logRow?.id) await supabase.from('email_send_logs').update({ status: 'sent' }).eq('id', logRow.id);
      const claimedIds = claimed.map(item => str(item.notification.id));
      await supabase.from('email_send_logs').update({ status: 'sent', error_message: null }).eq('recipient_login', login).in('notification_id', claimedIds).eq('status', 'scheduled');
      for (const id of claimedIds) sentKeys.add(keyOf(login, id));
      sent++;
    } catch (e) {
      const message = e instanceof Error ? e.message : str(e);
      if (logRow?.id) await supabase.from('email_send_logs').update({ status: 'failed', error_message: message.slice(0, 2000) }).eq('id', logRow.id);
      const claimedIds = claimed.map(item => str(item.notification.id));
      await supabase.from('email_send_logs').update({ status: 'failed', error_message: message.slice(0, 2000) }).eq('recipient_login', login).in('notification_id', claimedIds).eq('status', 'scheduled');
      // Roll back all claims in this digest so the next scheduled run can retry.
      await supabase.from('email_notification_sent').delete().eq('recipient_login', login).in('notification_id', claimedIds);
      errors++;
    }
  }
  return json({ ok: errors === 0, sent, skipped, errors, recipientsWithPending: pendingByLogin.size });
});
