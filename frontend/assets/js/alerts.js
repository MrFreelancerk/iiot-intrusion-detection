/* Email alerts: the account's recipients and mail account, the grouping rules and sent emails. */

mountShell();

const form = document.getElementById('alerts-form');
const fields = {
  enabled: document.getElementById('alerts-enabled'),
  recipients: document.getElementById('alerts-recipients'),
  reminder: document.getElementById('alerts-reminder'),
  simulated: document.getElementById('alerts-simulated'),
  delivery: document.getElementById('alerts-delivery'),
  apiKey: document.getElementById('alerts-api-key'),
  senderName: document.getElementById('alerts-sender-name'),
  provider: document.getElementById('alerts-provider'),
  host: document.getElementById('alerts-host'),
  port: document.getElementById('alerts-port'),
  security: document.getElementById('alerts-security'),
  username: document.getElementById('alerts-username'),
  password: document.getElementById('alerts-password'),
  sender: document.getElementById('alerts-sender'),
};
const PROVIDERS = { gmail: { host: 'smtp.gmail.com', port: '587', security: 'starttls' } };
const STATUS_WORDS = { sent: 'Sent', failed: 'Not delivered', pending: 'Waiting', cancelled: 'Cancelled' };
let busy = false;

function duration(seconds) {
  if (seconds < 90) return `${seconds} seconds`;
  const minutes = Math.round(seconds / 60);
  return minutes < 90 ? `${minutes} minutes` : `${Math.round(minutes / 60)} hours`;
}

function showMessage(text, kind = 'info') {
  const box = document.getElementById('alerts-form-message');
  box.className = `alert ${kind}`;
  box.textContent = text;
  box.classList.toggle('hidden', !text);
}

/* The form is filled once and after a save, never by the periodic refresh, so typing is kept. */
/* Only the fields of the chosen sending service are shown. */
function showDelivery() {
  const brevo = fields.delivery.value === 'brevo';
  document.getElementById('brevo-fields').classList.toggle('hidden', !brevo);
  document.getElementById('smtp-fields').classList.toggle('hidden', brevo);
  document.getElementById('sender-hint').textContent = brevo
    ? 'The address you added and confirmed under Senders in Brevo.'
    : 'Usually the address of the mail account. Empty uses the user name.';
}

function secretHint(has, readable, encrypted, what) {
  if (has && !readable) {
    return `The saved ${what} cannot be read on this computer (it was saved by another Windows account or computer). `
      + 'Enter it again.';
  }
  if (has) {
    return encrypted
      ? `A ${what} is saved, encrypted for the Windows account that runs the server. Leave empty to keep it.`
      : `A ${what} is saved on this computer. Leave empty to keep it.`;
  }
  return 'Stored on this computer only and never shown again.';
}

function fillForm(settings) {
  fields.enabled.checked = settings.enabled;
  fields.delivery.value = settings.delivery;
  fields.apiKey.value = '';
  fields.apiKey.placeholder = settings.has_api_key ? 'Saved · leave empty to keep' : 'xkeysib-...';
  fields.senderName.value = settings.sender_name;
  document.getElementById('api-key-hint').textContent = secretHint(settings.has_api_key, settings.api_key_readable,
    settings.api_key_encrypted, 'API key');
  fields.recipients.value = settings.recipients;
  fields.reminder.value = String(settings.reminder_minutes);
  fields.simulated.checked = settings.include_simulated;
  fields.host.value = settings.smtp_host;
  fields.port.value = String(settings.smtp_port);
  fields.security.value = settings.smtp_security;
  fields.username.value = settings.smtp_username;
  fields.sender.value = settings.sender;
  fields.password.value = '';
  fields.provider.value = !settings.smtp_host || settings.smtp_host === PROVIDERS.gmail.host ? 'gmail' : 'other';
  if (!settings.smtp_host) applyProvider();
  fields.password.placeholder = settings.has_password ? 'Saved · leave empty to keep' : '';
  document.getElementById('password-hint').textContent = secretHint(settings.has_password, settings.password_readable,
    settings.password_encrypted, 'password');
  showDelivery();
}

function applyProvider() {
  const preset = PROVIDERS[fields.provider.value];
  if (!preset) return;
  fields.host.value = preset.host;
  fields.port.value = preset.port;
  fields.security.value = preset.security;
}

function payload() {
  return {
    enabled: fields.enabled.checked,
    delivery: fields.delivery.value,
    api_key: fields.apiKey.value,
    sender_name: fields.senderName.value,
    recipients: fields.recipients.value,
    reminder_minutes: Number(fields.reminder.value),
    include_simulated: fields.simulated.checked,
    smtp_host: fields.host.value,
    smtp_port: Number(fields.port.value),
    smtp_security: fields.security.value,
    smtp_username: fields.username.value,
    smtp_password: fields.password.value,
    sender: fields.sender.value,
  };
}

function renderRules(rules, settings) {
  const reminder = settings.reminder_minutes
    ? `If it is still going on after ${duration(settings.reminder_minutes * 60)}, one reminder, then one per `
      + `${duration(settings.reminder_minutes * 60)}.` : 'No reminder while it goes on (your choice above).';
  const items = [
    `<strong>One email when a suspected attack starts</strong>, ${rules.gather_seconds} seconds after its first `
      + 'confirmed batch, so devices that start together share one email.',
    `<strong>Nothing while it continues.</strong> ${reminder}`,
    `<strong>One email when it stops:</strong> ${duration(rules.quiet_seconds)} without suspected attack traffic, `
      + 'or when monitoring is stopped (the email then says that the end is not known). A pause shorter than that '
      + 'belongs to the same attack.',
    `<strong>At most ${rules.max_per_hour} emails an hour</strong> and one every ${duration(rules.min_gap_seconds)}. `
      + `Whatever has to wait goes into the next email, which lists up to ${rules.max_incidents_listed} attacks.`,
    '<strong>Never emailed:</strong> single unusual batches (isolated anomalies), the learning period of a capture '
      + 'and uploaded files.',
    `<strong>Not delivered?</strong> It is tried again after ${rules.retry_seconds.map((value) => duration(value)).join(', ')}, `
      + 'then marked "Not delivered" in the list below.',
  ];
  document.getElementById('alert-rules').innerHTML = items.map((item) => `<li>${item}</li>`).join('');
}

function renderState(described) {
  const { settings } = described;
  const state = document.getElementById('alerts-state');
  state.textContent = settings.enabled ? 'On' : 'Off';
  state.className = `badge ${settings.enabled ? 'ok' : 'muted'}`;
  const status = document.getElementById('alerts-status');
  const last = described.emails.find((email) => email.kind === 'incident');
  if (!settings.enabled) {
    status.className = 'alert warn';
    status.textContent = 'Email alerts are off. Enter the recipients and the sending service, send a test email, '
      + 'then switch them on.';
  } else {
    status.className = 'alert success';
    status.textContent = `Email alerts are on: suspected attacks are emailed to ${settings.recipients}.`
      + (last ? ` Last alert email ${formatTime(last.created_at)}.` : ' No alert email has been needed yet.');
  }

  const open = described.open_incidents;
  document.getElementById('open-count').textContent = String(open.length);
  document.getElementById('open-incidents').innerHTML = open.length
    ? `<ul class="device-list">${open.map((incident) => {
      const kinds = Object.entries(incident.categories).sort((a, b) => b[1] - a[1]).map(([name]) => name).join(', ');
      const role = incident.role === 'target' ? 'receives suspected attack traffic' : 'sends suspected attack traffic';
      return `<li class="device-row plain-row plain-row-static">
        <span class="endpoint"><span class="endpoint-name">${escapeHtml(incident.subject)} ${role}</span>
        <span class="endpoint-address" style="white-space:normal">${escapeHtml(kinds)} · ${formatNumber(incident.batches)} batches since `
        + `${escapeHtml(formatTime(incident.started_at))}${incident.origin === 'simulated' ? ' · test environment' : ''}`
        + ` · ${incident.start_notified_at ? 'emailed' : 'email being prepared'}</span></span>
      </li>`;
    }).join('')}</ul>`
    : `<p class="empty">${settings.enabled ? 'No suspected attack is going on.' : 'Alerts are off.'}</p>`;

  const emails = described.emails;
  document.getElementById('email-count').textContent = String(emails.length);
  document.getElementById('email-body').innerHTML = emails.length ? emails.map((email) => {
    const waiting = email.status === 'pending' && email.attempts > 0;
    const tone = { sent: 'ok', failed: 'bad', cancelled: 'muted' }[email.status] || 'warn';
    const word = waiting ? `Retrying ${formatTime(email.next_attempt_at)}` : STATUS_WORDS[email.status] || email.status;
    return `<tr>
      <td class="mono">${escapeHtml(formatTime(email.created_at, { zone: false }))}</td>
      <td>${email.kind === 'test' ? 'Test' : 'Alert'}</td>
      <td>${escapeHtml(email.subject)}</td>
      <td>${escapeHtml(email.recipients)}</td>
      <td><span class="badge ${tone}">${escapeHtml(word)}</span>${email.error
        ? `<div class="hint">${escapeHtml(email.error)}</div>` : ''}</td>
    </tr>`;
  }).join('') : '<tr><td colspan="5" class="empty">No email has been sent yet.</td></tr>';
}

function render(described, { refill = false } = {}) {
  if (refill) fillForm(described.settings);
  renderRules(described.rules, refill ? described.settings : { ...described.settings, ...payload() });
  renderState(described);
}

async function load(refill) {
  try {
    render(await api('/api/alerts'), { refill });
  } catch (error) {
    const status = document.getElementById('alerts-status');
    status.className = 'alert error';
    status.textContent = error.message;
  }
}

async function save({ test = false } = {}) {
  if (busy) return;
  busy = true;
  const buttons = [document.getElementById('alerts-save'), document.getElementById('alerts-test')];
  buttons.forEach((button) => { button.disabled = true; });
  showMessage(test ? 'Saving and sending a test email…' : 'Saving…');
  try {
    const saved = await api('/api/alerts', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload()),
    });
    render(saved, { refill: true });
    if (!test) {
      showMessage(saved.settings.enabled ? 'Saved. Email alerts are on.' : 'Saved. Email alerts are off.', 'success');
      return;
    }
    const tested = await api('/api/alerts/test', { method: 'POST' });
    render(tested);
    showMessage(`Test email sent to ${tested.settings.recipients}. Check the inbox, and the spam folder the `
      + 'first time.', 'success');
  } catch (error) {
    showMessage(error.message, 'error');
    load(false);
  } finally {
    busy = false;
    buttons.forEach((button) => { button.disabled = false; });
  }
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  save();
});
document.getElementById('alerts-test').addEventListener('click', () => save({ test: true }));
fields.provider.addEventListener('change', applyProvider);
fields.delivery.addEventListener('change', showDelivery);
fields.port.addEventListener('change', () => {
  if (fields.port.value === '465') fields.security.value = 'ssl';
  else if (fields.port.value === '587') fields.security.value = 'starttls';
});
fields.reminder.addEventListener('change', () => load(false));
for (const toggle of document.querySelectorAll('[data-toggles]')) {
  toggle.addEventListener('click', () => {
    const input = document.getElementById(toggle.dataset.toggles);
    const shown = input.type === 'text';
    input.type = shown ? 'password' : 'text';
    toggle.textContent = shown ? 'Show' : 'Hide';
    toggle.setAttribute('aria-pressed', String(!shown));
  });
}

load(true);
// The list of emails and the attacks being reported follow the server; the form does not.
setInterval(() => { if (!busy && document.visibilityState === 'visible') load(false); }, 10000);
