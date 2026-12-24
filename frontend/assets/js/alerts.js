/* Email alerts: the main switch, status cards, the three set-up steps, when emails are sent,
   the attacks being reported and the emails sent for this account. */

mountShell();

const form = document.getElementById('alerts-form');
const byId = (id) => document.getElementById(id);
const fields = {
  enabled: byId('alerts-enabled'),
  recipientInput: byId('recipient-input'),
  simulated: byId('alerts-simulated'),
  apiKey: byId('alerts-api-key'),
  senderName: byId('alerts-sender-name'),
  provider: byId('alerts-provider'),
  host: byId('alerts-host'),
  port: byId('alerts-port'),
  security: byId('alerts-security'),
  username: byId('alerts-username'),
  password: byId('alerts-password'),
  sender: byId('alerts-sender'),
};
const PROVIDERS = { gmail: { host: 'smtp.gmail.com', port: '587', security: 'starttls' } };
const STATUS_WORDS = { sent: 'Sent', failed: 'Not delivered', pending: 'Waiting', cancelled: 'Cancelled' };
// The same rule as the server, loose on purpose: the server has the last word.
const ADDRESS = /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/;
const DEFAULT_SENDER_NAME = 'IIoT Intrusion Detection';
const EMPTY_ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">'
    + '<path d="M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>',
  pause: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">'
    + '<circle cx="12" cy="12" r="9"/><path d="M10 9v6M14 9v6"/></svg>',
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">'
    + '<rect x="3" y="5" width="18" height="14" rx="1"/><path d="M3.5 6l8.5 7 8.5-7"/></svg>',
};
let busy = false;
let latest = null; // the last answer of GET /api/alerts
let recipients = []; // the addresses in the list, saved or not

function duration(seconds) {
  if (seconds < 90) return `${seconds} seconds`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60 || minutes % 60) return `${minutes} minutes`;
  return minutes === 60 ? '1 hour' : `${minutes / 60} hours`;
}

/* "every hour", "every 30 minutes", "every 4 hours". */
function every(minutes) {
  return minutes === 60 ? 'every hour' : `every ${duration(minutes * 60)}`;
}

function shortDuration(seconds) {
  if (seconds < 90) return `${seconds} s`;
  const minutes = Math.round(seconds / 60);
  return minutes < 90 ? `${minutes} min` : `${Math.round(minutes / 60)} h`;
}

function radioValue(name) {
  const checked = form.querySelector(`input[name="${name}"]:checked`);
  return checked ? checked.value : null;
}

function setRadio(name, value) {
  for (const input of form.querySelectorAll(`input[name="${name}"]`)) {
    input.checked = input.value === String(value);
  }
}

const delivery = () => radioValue('delivery') || 'brevo';
const reminderMinutes = () => Number(radioValue('reminder_minutes') ?? 60);
const splitAddresses = (text) => String(text || '').split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);
const maxRecipients = () => (latest ? latest.rules.max_recipients : 5);
const savedRecipients = () => (latest ? splitAddresses(latest.settings.recipients) : []);

function showMessage(text, kind = 'info') {
  const box = byId('alerts-form-message');
  box.className = `alert ${kind}`;
  box.textContent = text;
  box.classList.toggle('hidden', !text);
}

function setKpi(id, value, sub, tone) {
  const card = byId(id);
  card.querySelector('.ea-kpi-value').innerHTML = value;
  card.querySelector('.ea-kpi-sub').textContent = sub;
  card.querySelector('.ea-kpi-sub').title = sub;
  if (tone) card.dataset.tone = tone;
  else delete card.dataset.tone;
}

/* ------------------------------------------------------------------ the form */
/* Only the fields of the chosen sending service are shown. */
function showDelivery() {
  const brevo = delivery() === 'brevo';
  byId('brevo-fields').classList.toggle('hidden', !brevo);
  byId('smtp-fields').classList.toggle('hidden', brevo);
  byId('sender-hint').textContent = brevo
    ? 'The address you added and confirmed under Senders in Brevo.'
    : 'Usually the address of the mail account. Empty uses the user name.';
}

function secretHint(has, readable, encrypted, what) {
  const article = /^[aeiou]/i.test(what) ? 'An' : 'A';
  if (has && !readable) {
    return `The saved ${what} cannot be read on this computer (it was saved by another Windows account or computer). `
      + 'Enter it again.';
  }
  if (has) {
    return encrypted
      ? `${article} ${what} is saved, encrypted for the Windows account that runs the server. Leave empty to keep it.`
      : `${article} ${what} is saved on this computer. Leave empty to keep it.`;
  }
  return 'Stored on this computer only and never shown again.';
}

/* The form is filled once and after a save, never by the periodic refresh, so typing is kept. */
function fillForm(settings) {
  setRadio('delivery', settings.delivery);
  setRadio('reminder_minutes', settings.reminder_minutes);
  recipients = splitAddresses(settings.recipients);
  fields.recipientInput.value = '';
  setRecipientError('');
  fields.simulated.checked = settings.include_simulated;
  fields.apiKey.value = '';
  fields.apiKey.placeholder = settings.has_api_key ? 'Saved · leave empty to keep' : 'xkeysib-...';
  byId('api-key-hint').textContent = secretHint(settings.has_api_key, settings.api_key_readable,
    settings.api_key_encrypted, 'API key');
  fields.senderName.value = settings.sender_name;
  fields.sender.value = settings.sender;
  fields.host.value = settings.smtp_host;
  fields.port.value = String(settings.smtp_port);
  fields.security.value = settings.smtp_security;
  fields.username.value = settings.smtp_username;
  fields.password.value = '';
  fields.password.placeholder = settings.has_password ? 'Saved · leave empty to keep' : '';
  byId('password-hint').textContent = secretHint(settings.has_password, settings.password_readable,
    settings.password_encrypted, 'password');
  fields.provider.value = !settings.smtp_host || settings.smtp_host === PROVIDERS.gmail.host ? 'gmail' : 'other';
  if (!settings.smtp_host) applyProvider();
  showDelivery();
}

function applyProvider() {
  const preset = PROVIDERS[fields.provider.value];
  if (!preset) return;
  fields.host.value = preset.host;
  fields.port.value = preset.port;
  fields.security.value = preset.security;
}

function payload(enabled = fields.enabled.checked) {
  return {
    enabled,
    delivery: delivery(),
    api_key: fields.apiKey.value,
    sender_name: fields.senderName.value,
    recipients: recipients.join(', '),
    reminder_minutes: reminderMinutes(),
    include_simulated: fields.simulated.checked,
    smtp_host: fields.host.value,
    smtp_port: Number(fields.port.value),
    smtp_security: fields.security.value,
    smtp_username: fields.username.value,
    smtp_password: fields.password.value,
    sender: fields.sender.value,
  };
}

/* ---------------------------------------------------------------- recipients */
const REMOVE_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true">'
  + '<path d="M6 6l12 12M18 6L6 18"/></svg>';
const NOBODY_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">'
  + '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c.8-3.8 3.6-6 7-6s6.2 2.2 7 6"/></svg>';

function hueOf(address) {
  let sum = 0;
  for (const character of address) sum += character.charCodeAt(0);
  return sum % 4;
}

function setRecipientError(text) {
  const hint = byId('recipients-hint');
  hint.dataset.tone = text ? 'bad' : '';
  fields.recipientInput.setAttribute('aria-invalid', String(Boolean(text)));
  if (text) hint.textContent = text;
}

/* Add what is typed in the field (one address or several pasted at once). Returns false when
   something could not be added; what could not be added stays in the field. */
function addRecipients() {
  const typed = splitAddresses(fields.recipientInput.value);
  if (!typed.length) return true;
  const max = maxRecipients();
  const rejected = [];
  let problem = '';
  let duplicate = '';
  for (const address of typed) {
    if (!ADDRESS.test(address)) {
      rejected.push(address);
      problem = problem || `"${address}" is not a valid email address.`;
    } else if (recipients.some((item) => item.toLowerCase() === address.toLowerCase())) {
      duplicate = duplicate || address; // already listed: nothing to add, nothing wrong
    } else if (recipients.length >= max) {
      rejected.push(address);
      problem = problem || `At most ${max} recipients. Remove one to add another.`;
    } else {
      recipients.push(address);
    }
  }
  fields.recipientInput.value = rejected.join(', ');
  setRecipientError('');
  renderAll();
  if (problem) setRecipientError(problem);
  else if (duplicate) byId('recipients-hint').textContent = `${duplicate} is already in the list.`;
  return !problem;
}

function removeRecipient(index) {
  recipients.splice(index, 1);
  setRecipientError('');
  renderAll();
  fields.recipientInput.focus();
}

function renderRecipients() {
  const max = maxRecipients();
  const saved = savedRecipients().map((item) => item.toLowerCase());
  const count = byId('recipient-count');
  count.textContent = `${recipients.length} of ${max}`;
  count.dataset.full = String(recipients.length >= max);
  byId('recipient-list').innerHTML = recipients.length ? recipients.map((address, index) => {
    const isSaved = saved.includes(address.toLowerCase());
    let state = '<span class="ea-new">Not saved yet</span>';
    if (isSaved) state = latest.settings.enabled ? '<span class="ea-live">Receives alerts</span>' : '<span>Saved</span>';
    return `<li class="ea-recipient">
      <span class="ea-avatar" data-hue="${hueOf(address)}" aria-hidden="true">${escapeHtml(address[0])}</span>
      <span class="ea-recipient-main">
        <span class="ea-recipient-address" title="${escapeHtml(address)}">${escapeHtml(address)}</span>
        <span class="ea-recipient-meta">${state}</span>
      </span>
      <button type="button" class="ea-remove" data-remove="${index}" aria-label="Remove ${escapeHtml(address)}"
              title="Remove">${REMOVE_ICON}</button>
    </li>`;
  }).join('') : `<li class="ea-recipient-empty">${NOBODY_ICON}<span>No recipient yet. Add the address that should `
    + 'receive the alerts, for example the security team.</span></li>';
  const full = recipients.length >= max;
  fields.recipientInput.disabled = full;
  byId('recipient-add').disabled = full;
  fields.recipientInput.placeholder = full ? `The list is full (${max})` : 'name@company.com';
  const hint = byId('recipients-hint');
  if (hint.dataset.tone !== 'bad') {
    hint.textContent = full ? `The list is full. Remove an address to add another.`
      : 'Press Enter or Add. Several addresses can be pasted at once.';
  }
}

/* A step is done when what it needs is entered (typed or saved); the test step when the last
   test email was accepted. */
function stepState() {
  const settings = latest ? latest.settings : {};
  const recipientsDone = recipients.length > 0 && recipients.length <= maxRecipients();
  const sender = fields.sender.value.trim();
  let serviceDone;
  if (delivery() === 'brevo') {
    const key = fields.apiKey.value.trim().startsWith('xkeysib-') || (settings.has_api_key && settings.api_key_readable);
    serviceDone = ADDRESS.test(sender) && Boolean(key);
  } else {
    const username = fields.username.value.trim();
    const senderOk = ADDRESS.test(sender) || (!sender && ADDRESS.test(username));
    const password = !username || Boolean(fields.password.value) || (settings.has_password && settings.password_readable);
    serviceDone = senderOk && Boolean(fields.host.value.trim()) && Boolean(password);
  }
  const test = latest && latest.summary.last_test;
  return { recipientsDone, serviceDone, testDone: Boolean(test && test.status === 'sent') };
}

function renderSteps() {
  const state = stepState();
  const allDone = state.recipientsDone && state.serviceDone && state.testDone;
  byId('setup-note').textContent = allDone
    ? 'All three steps are done. Change anything and save again; send a new test after changing the service.'
    : 'Three steps. Nothing is emailed until alerts are switched on above.';
  byId('step-recipients').dataset.done = String(state.recipientsDone);
  byId('step-service').dataset.done = String(state.serviceDone);
  byId('step-test').dataset.done = String(state.testDone);

  const test = latest && latest.summary.last_test;
  const line = byId('test-text');
  const service = latest && latest.settings.delivery === 'smtp' ? 'the mail server' : 'Brevo';
  if (!test) {
    line.dataset.tone = '';
    line.textContent = 'Send a test email to the recipients. When it arrives, switch alerts on at the top of the page.';
  } else if (test.status === 'sent') {
    line.dataset.tone = 'ok';
    line.textContent = `The last test email was accepted by ${service} ${formatTime(test.sent_at || test.created_at)}. `
      + 'Check the inbox, and the spam folder the first time.';
  } else if (test.status === 'failed' || test.error) {
    line.dataset.tone = 'bad';
    line.textContent = `The last test email was not delivered: ${test.error || 'unknown error'}`;
  } else {
    line.dataset.tone = '';
    line.textContent = 'The test email is being sent…';
  }
  return state;
}

function renderPreview() {
  byId('preview-from').textContent = fields.senderName.value.trim() || DEFAULT_SENDER_NAME;
}

/* ------------------------------------------------------- status of the page */
function renderHero(steps) {
  const hero = byId('ea-hero');
  const { settings, summary, emails } = latest;
  if (!busy) fields.enabled.checked = settings.enabled;
  byId('alerts-enabled-label').textContent = fields.enabled.checked ? 'On' : 'Off';
  const title = byId('ea-hero-title');
  const sub = byId('ea-hero-sub');
  const lastAlert = emails.find((email) => email.kind === 'incident');
  const service = settings.delivery === 'brevo' ? 'Brevo' : (settings.smtp_host || 'the mail server');
  if (!settings.enabled) {
    const ready = steps.recipientsDone && steps.serviceDone;
    hero.dataset.state = ready ? 'ready' : 'off';
    title.textContent = 'Email alerts are off';
    sub.textContent = ready
      ? (steps.testDone
        ? 'Everything is set up and the test email was accepted. Switch alerts on to receive suspected attacks by email.'
        : 'Everything is entered. Send a test email below, then switch alerts on here.')
      : 'Complete the three steps below and send a test email, then switch alerts on here.';
  } else if (lastAlert && lastAlert.status === 'failed') {
    hero.dataset.state = 'warn';
    title.textContent = 'Email alerts are on, but the last alert was not delivered';
    sub.textContent = lastAlert.error || 'The sending service did not accept it. Check the settings and send a test email.';
  } else if (lastAlert && lastAlert.status === 'pending' && lastAlert.error) {
    hero.dataset.state = 'warn';
    title.textContent = 'Email alerts are on, but the last alert is not delivered yet';
    sub.textContent = `${lastAlert.error} It is tried again at ${formatClock(lastAlert.next_attempt_at, { zone: true })}.`;
  } else {
    hero.dataset.state = 'on';
    title.textContent = 'Email alerts are on';
    const count = settings.recipients.split(/[\s,;]+/).filter(Boolean).length;
    sub.textContent = `Suspected attacks found by live monitoring are emailed to ${count === 1 ? settings.recipients
      : `${count} recipients`} through ${service}. `
      + (summary.last_alert_at ? `Last alert email ${formatTime(summary.last_alert_at)}.` : 'No alert email has been needed yet.');
  }
}

function renderKpis() {
  const { settings, summary, rules } = latest;
  const saved = settings.recipients.split(/[\s,;]+/).filter(Boolean);
  setKpi('kpi-recipients',
    `${saved.length}<span class="ea-kpi-unit">of ${rules.max_recipients}</span>`,
    saved.length ? saved[0] + (saved.length > 1 ? ` and ${saved.length - 1} more` : '') : 'No address saved yet',
    saved.length ? '' : 'todo');

  const brevo = settings.delivery === 'brevo';
  let serviceSub;
  let serviceTone = '';
  if (brevo) {
    serviceSub = settings.has_api_key ? (settings.api_key_readable ? 'API key saved' : 'API key must be entered again')
      : 'No API key yet';
    if (!settings.has_api_key || !settings.api_key_readable) serviceTone = 'todo';
  } else {
    serviceSub = settings.smtp_host ? `${settings.smtp_host}:${settings.smtp_port}` : 'No mail server yet';
    if (!settings.smtp_host) serviceTone = 'todo';
  }
  setKpi('kpi-service', brevo ? 'Brevo' : 'SMTP', serviceSub, serviceTone);

  const failed = summary.failed_24h;
  setKpi('kpi-hour',
    `${summary.alerts_last_hour}<span class="ea-kpi-unit">of ${rules.max_per_hour}</span>`,
    `${formatNumber(summary.alerts_sent_24h)} sent in 24 h` + (failed ? ` · ${failed} not delivered` : '')
      + (summary.waiting ? ` · ${summary.waiting} waiting` : ''),
    failed ? 'warn' : '');

  const open = latest.open_incidents;
  setKpi('kpi-open', String(open.length),
    open.length ? `Since ${formatTime(open[0].started_at)}` : (settings.enabled ? 'No suspected attack going on' : 'Alerts are off'),
    open.length ? 'attack' : '');
}

function renderRules() {
  const { rules } = latest;
  const reminder = reminderMinutes();
  byId('reminder-hint').textContent = reminder
    ? `One reminder ${every(reminder)} while the attack traffic is still seen.`
    : 'No reminder: one email when an attack starts and one when it ends.';
  const items = [
    ['start', 'Attack starts', `Email after ${shortDuration(rules.gather_seconds)}`,
      'Sent once its first batches are confirmed, so devices that start together share one email.'],
    ['going', 'Still going on', reminder ? `Reminder ${every(reminder)}` : 'No reminder',
      reminder ? 'Only while its traffic is still seen. Nothing else while it continues.'
        : 'Nothing while it continues (your choice above).'],
    ['end', 'Attack stops', `Email after ${duration(rules.quiet_seconds)} of quiet`,
      'Or when monitoring is stopped; the email then says the end is not known. A shorter pause is the same attack.'],
  ];
  byId('alert-rules').innerHTML = items.map(([tone, title, when, text]) => `<li>
      <span class="ea-dot ${tone}" aria-hidden="true"></span>
      <div><strong>${title}</strong><span class="ea-timeline-when">${escapeHtml(when)}</span><p>${escapeHtml(text)}</p></div>
    </li>`).join('');
  const limits = [
    [String(rules.max_per_hour), 'emails an hour at most'],
    [shortDuration(rules.min_gap_seconds), 'between two emails at least'],
    [String(rules.max_incidents_listed), 'attacks listed per email'],
    [rules.retry_seconds.map((value) => Math.round(value / 60)).join(' · ') + ' min', 'retries if not delivered'],
  ];
  byId('alert-limits').innerHTML = limits.map(([value, label]) => `<li><b>${escapeHtml(value)}</b>`
    + `<span>${escapeHtml(label)}</span></li>`).join('');
  byId('alert-never').textContent = 'Never emailed: single unusual batches (isolated anomalies), the learning period '
    + 'of a capture and uploaded files. Whatever has to wait for the limit goes into the next email.';
}

function renderIncidents() {
  const open = latest.open_incidents;
  const count = byId('open-count');
  count.textContent = String(open.length);
  count.className = `badge ${open.length ? 'bad' : 'muted'}`;
  if (!open.length) {
    const enabled = latest.settings.enabled;
    byId('open-incidents').innerHTML = `<div class="ea-empty${enabled ? '' : ' off'}">${enabled ? EMPTY_ICONS.shield : EMPTY_ICONS.pause}`
      + `<span>${enabled ? 'No suspected attack is going on.' : 'Alerts are off. Attacks are reported here once they '
        + 'are switched on.'}</span></div>`;
    return;
  }
  byId('open-incidents').innerHTML = `<ul class="ea-incidents">${open.map((incident) => {
    const kinds = Object.entries(incident.categories).sort((a, b) => b[1] - a[1]).map(([name]) => name).join(', ');
    const role = incident.role === 'target' ? 'receives suspected attack traffic' : 'sends suspected attack traffic';
    const state = incident.start_notified_at ? '<span class="badge muted">Emailed</span>'
      : '<span class="badge warn">Email being prepared</span>';
    return `<li class="ea-incident">
      <div class="ea-incident-top"><strong>${escapeHtml(incident.subject)} ${role}</strong>${state}</div>
      <p>${escapeHtml(kinds || 'attack')} · ${formatNumber(incident.batches)} batches since `
      + `${escapeHtml(formatTime(incident.started_at))}${incident.origin === 'simulated' ? ' · test environment' : ''}</p>
    </li>`;
  }).join('')}</ul>`;
}

function renderEmails() {
  const { emails } = latest;
  byId('email-count').textContent = String(emails.length);
  if (!emails.length) {
    byId('email-body').innerHTML = `<tr><td colspan="5"><div class="ea-empty">${EMPTY_ICONS.mail}`
      + '<span>No email has been sent yet. Send a test email to check the settings.</span></div></td></tr>';
    return;
  }
  byId('email-body').innerHTML = emails.map((email) => {
    const retrying = email.status === 'pending' && email.attempts > 0;
    // "Sent" would overclaim: the service accepted the email; the mailbox is a later step.
    const accepted = { brevo: 'Accepted by Brevo', smtp: 'Accepted by mail server' }[email.provider] || 'Sent';
    const word = retrying ? `Retrying at ${formatClock(email.next_attempt_at)}`
      : email.status === 'sent' ? accepted : STATUS_WORDS[email.status] || email.status;
    const acceptedTitle = email.status === 'sent' && email.provider === 'brevo'
      ? ` title="Brevo accepted this email${email.provider_id ? ` (message ${escapeHtml(email.provider_id)})` : ''}. `
        + `Whether the mailbox received it is shown in Brevo: Transactional, Logs."` : '';
    const test = email.kind === 'test';
    return `<tr>
      <td class="mono">${escapeHtml(formatTime(email.created_at, { zone: false }))}</td>
      <td><span class="ea-type${test ? '' : ' alert'}">${test ? 'Test' : 'Alert'}</span></td>
      <td class="ea-subject">${escapeHtml(email.subject)}</td>
      <td class="ea-recipients">${email.recipients.split(/,\s*/).map((item) => escapeHtml(item)).join('<br>')}</td>
      <td><span class="ea-status" data-status="${escapeHtml(email.status)}"${acceptedTitle}>${escapeHtml(word)}</span>`
      + `${email.error ? `<div class="ea-error">${escapeHtml(email.error)}</div>` : ''}</td>
    </tr>`;
  }).join('');
}

/* Everything that depends on the server and on the form, without touching what is typed. */
function renderAll() {
  if (!latest) return;
  renderRecipients();
  const steps = renderSteps();
  renderHero(steps);
  renderKpis();
  renderRules();
  renderIncidents();
  renderEmails();
  renderPreview();
}

function render(described, { refill = false } = {}) {
  latest = described;
  if (refill) fillForm(described.settings);
  renderAll();
}

async function load(refill) {
  try {
    render(await api('/api/alerts'), { refill });
  } catch (error) {
    const hero = byId('ea-hero');
    hero.dataset.state = 'error';
    byId('ea-hero-title').textContent = 'Email alert settings could not be loaded';
    byId('ea-hero-sub').textContent = error.message;
  }
}

function setBusy(value) {
  busy = value;
  for (const control of [byId('alerts-save'), byId('alerts-test'), fields.enabled]) control.disabled = value;
}

/* Save the form. `enabled` comes from the switch; the switch itself saves at once. */
async function save({ test = false, fromSwitch = false } = {}) {
  if (busy) return;
  const wanted = fields.enabled.checked;
  if (!addRecipients()) {
    const problem = byId('recipients-hint').textContent;
    if (fromSwitch) {
      fields.enabled.checked = !wanted;
      byId('alerts-enabled-label').textContent = fields.enabled.checked ? 'On' : 'Off';
      toast(problem, 'error');
    }
    showMessage(problem, 'error');
    fields.recipientInput.focus();
    return;
  }
  setBusy(true);
  if (!fromSwitch) showMessage(test ? 'Saving and sending a test email…' : 'Saving…');
  try {
    const saved = await api('/api/alerts', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload(wanted)),
    });
    busy = false;
    render(saved, { refill: true });
    if (fromSwitch) {
      toast(saved.settings.enabled ? 'Email alerts are on.' : 'Email alerts are off.', 'success');
      return;
    }
    if (!test) {
      showMessage(saved.settings.enabled ? 'Saved. Email alerts are on.' : 'Saved. Email alerts are off.', 'success');
      return;
    }
    busy = true;
    const tested = await api('/api/alerts/test', { method: 'POST' });
    busy = false;
    render(tested);
    showMessage(`Test email sent to ${tested.settings.recipients}. Check the inbox, and the spam folder the `
      + 'first time.', 'success');
  } catch (error) {
    if (fromSwitch) {
      fields.enabled.checked = !wanted;
      byId('alerts-enabled-label').textContent = fields.enabled.checked ? 'On' : 'Off';
      toast(error.message, 'error');
    }
    showMessage(error.message, 'error');
    busy = false;
    load(false);
  } finally {
    setBusy(false);
  }
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  save();
});
byId('alerts-test').addEventListener('click', () => save({ test: true }));
fields.enabled.addEventListener('change', () => {
  byId('alerts-enabled-label').textContent = fields.enabled.checked ? 'On' : 'Off';
  save({ fromSwitch: true });
});
fields.provider.addEventListener('change', () => {
  applyProvider();
  renderAll();
});
fields.port.addEventListener('change', () => {
  if (fields.port.value === '465') fields.security.value = 'ssl';
  else if (fields.port.value === '587') fields.security.value = 'starttls';
});
for (const input of form.querySelectorAll('input[name="delivery"]')) {
  input.addEventListener('change', () => {
    showDelivery();
    renderAll();
  });
}
for (const input of form.querySelectorAll('input[name="reminder_minutes"]')) {
  input.addEventListener('change', renderAll);
}
// Typing updates the step marks and the example email at once.
form.addEventListener('input', (event) => {
  if (event.target === fields.recipientInput) {
    setRecipientError('');
    renderRecipients();
    return;
  }
  renderAll();
});
byId('recipient-add').addEventListener('click', () => {
  addRecipients();
  fields.recipientInput.focus();
});
fields.recipientInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' || event.key === ',' || event.key === ';') {
    event.preventDefault();
    addRecipients();
  }
});
fields.recipientInput.addEventListener('paste', () => setTimeout(() => {
  if (/[\s,;]/.test(fields.recipientInput.value.trim())) addRecipients();
}, 0));
byId('recipient-list').addEventListener('click', (event) => {
  const button = event.target.closest('[data-remove]');
  if (button) removeRecipient(Number(button.dataset.remove));
});
for (const toggle of document.querySelectorAll('[data-toggles]')) {
  toggle.addEventListener('click', () => {
    const input = byId(toggle.dataset.toggles);
    const shown = input.type === 'text';
    input.type = shown ? 'password' : 'text';
    toggle.textContent = shown ? 'Show' : 'Hide';
    toggle.setAttribute('aria-pressed', String(!shown));
  });
}

load(true);
// The status, the emails and the attacks being reported follow the server; the form does not.
setInterval(() => { if (!busy && document.visibilityState === 'visible') load(false); }, 10000);
