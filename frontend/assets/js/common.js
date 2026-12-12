/* Shared helpers: API access, shell navigation, formatting, theming and chart defaults. */

const THEME_STORAGE_KEY = 'iiot-theme';

/* Every date and time on every page is shown in India Standard Time (UTC+05:30).
   Stored timestamps stay in UTC; only display changes. Keep in step with
   DISPLAY_TIMEZONE in backend/config.py. IST has no daylight saving, so the
   offset used for chart buckets is fixed. en-GB gives day-month order and a
   24-hour clock: "10 Dec 2026, 22:56:38 IST". */
const DISPLAY_TIME_ZONE = 'Asia/Kolkata';
const DISPLAY_TIME_ZONE_LABEL = 'IST';
const DISPLAY_OFFSET_MS = 330 * 60 * 1000;
const DISPLAY_LOCALE = 'en-GB';

function displayTimeFormat(options) {
  return new Intl.DateTimeFormat(DISPLAY_LOCALE, {
    timeZone: DISPLAY_TIME_ZONE, hourCycle: 'h23', ...options,
  });
}

const DATE_TIME_FORMAT = displayTimeFormat({
  day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
});
const CLOCK_FORMAT = displayTimeFormat({ hour: '2-digit', minute: '2-digit', second: '2-digit' });

function toDate(value) {
  if (value === null || value === undefined || value === '') return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/* "10 Dec 2026, 22:56:38 IST". Use { zone: false } where a heading already says IST. */
function formatTime(value, { zone = true } = {}) {
  const date = toDate(value);
  if (!date) return '—';
  const text = DATE_TIME_FORMAT.format(date);
  return zone ? `${text} ${DISPLAY_TIME_ZONE_LABEL}` : text;
}

/* "22:56:38", or "22:56:38 IST" with { zone: true }. */
function formatClock(value, { zone = false } = {}) {
  const date = toDate(value);
  if (!date) return '—';
  const text = CLOCK_FORMAT.format(date);
  return zone ? `${text} ${DISPLAY_TIME_ZONE_LABEL}` : text;
}

/* Start of the IST-aligned interval of `widthMs` that contains `ms`, so an
   hourly bar starts at 22:00 IST rather than at 22:30 (a UTC hour). */
function displayBucketStart(ms, widthMs) {
  return Math.floor((ms + DISPLAY_OFFSET_MS) / widthMs) * widthMs - DISPLAY_OFFSET_MS;
}

function displayDayIndex(ms) {
  return Math.floor((ms + DISPLAY_OFFSET_MS) / 86_400_000);
}

/* Chart colors per theme; the UI tokens live in styles.css. */
const CHART_PALETTES = {
  dark: {
    text: '#8a8a8a', grid: 'rgba(255, 255, 255, 0.08)', fallback: '#9a9a9a',
    normal: '#6fbf8f', anomaly: '#e07a7a',
    series: '#6b87c4', seriesFill: 'rgba(107, 135, 196, 0.16)',
    seriesTop: 'rgba(107, 135, 196, 0.36)', seriesBottom: 'rgba(107, 135, 196, 0.01)',
    tooltipBg: '#161616', tooltipTitle: '#f5f5f5', tooltipBody: '#a3a3a3', tooltipBorder: '#2a2a2a',
    threshold: '#d9b25f',
    sources: ['#5b74a8', '#d98a5c', '#6fbf8f', '#9a86c9', '#c77fa2', '#7d95c9', '#d9b25f', '#e07a7a'],
    categories: {
      BENIGN: '#6fbf8f', RECON: '#5b74a8', DOS: '#e07a7a', DDOS: '#d98a5c',
      MITM: '#d9b25f', MALWARE: '#9a86c9', WEB: '#c77fa2', BRUTEFORCE: '#7d95c9',
    },
  },
  light: {
    text: '#6b6b6b', grid: 'rgba(0, 0, 0, 0.07)', fallback: '#9a9a9a',
    normal: '#2e7d4f', anomaly: '#b33636',
    series: '#3d5180', seriesFill: 'rgba(61, 81, 128, 0.14)',
    seriesTop: 'rgba(61, 81, 128, 0.28)', seriesBottom: 'rgba(61, 81, 128, 0.01)',
    tooltipBg: '#faf8f3', tooltipTitle: '#1a1a1a', tooltipBody: '#5d5d5d', tooltipBorder: '#cfccc4',
    threshold: '#8a6d1f',
    sources: ['#3d5180', '#a05a2c', '#2e7d4f', '#5d4a8f', '#93496b', '#2e6178', '#8a6d1f', '#b33636'],
    categories: {
      BENIGN: '#2e7d4f', RECON: '#3d5180', DOS: '#b33636', DDOS: '#a05a2c',
      MITM: '#8a6d1f', MALWARE: '#5d4a8f', WEB: '#93496b', BRUTEFORCE: '#2e6178',
    },
  },
};

const THEME_ICONS = {
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4 1.4-1.4"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg>',
};

function currentTheme() {
  return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
}

function chartPalette() {
  return CHART_PALETTES[currentTheme()];
}

function applyChartDefaults() {
  if (!window.Chart) return;
  const palette = chartPalette();
  Chart.defaults.color = palette.text;
  Chart.defaults.borderColor = palette.grid;
  Chart.defaults.font.family = '"Segoe UI", system-ui, sans-serif';
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.boxWidth = 7;
  Chart.defaults.plugins.tooltip.backgroundColor = palette.tooltipBg;
  Chart.defaults.plugins.tooltip.titleColor = palette.tooltipTitle;
  Chart.defaults.plugins.tooltip.bodyColor = palette.tooltipBody;
  Chart.defaults.plugins.tooltip.borderColor = palette.tooltipBorder;
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  Chart.defaults.plugins.tooltip.cornerRadius = 0;
  Chart.defaults.plugins.tooltip.padding = 10;
  Chart.defaults.plugins.tooltip.boxWidth = 8;
  Chart.defaults.plugins.tooltip.boxHeight = 8;
  Chart.defaults.plugins.tooltip.boxPadding = 5;
  Chart.defaults.plugins.tooltip.titleMarginBottom = 4;
}

function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem(THEME_STORAGE_KEY, theme);
  applyChartDefaults();
  document.dispatchEvent(new CustomEvent('themechange', { detail: { theme } }));
}

function bootTheme() {
  if (document.documentElement.dataset.theme) return;
  const saved = localStorage.getItem(THEME_STORAGE_KEY);
  document.documentElement.dataset.theme = saved === 'light' || saved === 'dark'
    ? saved
    : (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
}

function makeThemeToggle() {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'theme-toggle';
  const update = () => {
    const dark = currentTheme() === 'dark';
    button.innerHTML = dark ? THEME_ICONS.sun : THEME_ICONS.moon;
    button.title = dark ? 'Switch to light theme' : 'Switch to dark theme';
    button.setAttribute('aria-label', button.title);
  };
  button.addEventListener('click', () => setTheme(currentTheme() === 'dark' ? 'light' : 'dark'));
  document.addEventListener('themechange', update);
  update();
  return button;
}

bootTheme();
applyChartDefaults();

const ICONS = {
  dashboard: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>',
  upload: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 16V4m0 0L7 9m5-5 5 5"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg>',
  evaluation: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 19V5m0 14h16"/><path d="M8 15l3-4 3 2 4-6"/></svg>',
  monitoring: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="2.2"/><path d="M5.5 5.5a9 9 0 0 0 0 13M18.5 5.5a9 9 0 0 1 0 13M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7"/></svg>',
  detection: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3 2.5 20h19L12 3Z"/><path d="M12 9v5m0 3h.01"/></svg>',
  about: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8h.01"/></svg>',
};

const NAV = [
  { page: 'dashboard', href: '/dashboard', label: 'Dashboard' },
  { page: 'monitoring', href: '/monitoring', label: 'Real-Time Monitoring' },
  { page: 'detection', href: '/detection', label: 'Detection & History' },
  { page: 'upload', href: '/upload', label: 'Dataset Upload' },
  { page: 'evaluation', href: '/evaluation', label: 'Model Evaluation' },
  { page: 'about', href: '/about', label: 'About Project' },
];

async function api(path, options = {}) {
  const response = await fetch(path, { credentials: 'same-origin', ...options });
  if (response.status === 401) {
    window.location.href = '/login';
    throw new Error('Your session has expired. Please sign in again.');
  }
  let payload = null;
  const text = await response.text();
  if (text) {
    try { payload = JSON.parse(text); } catch { payload = { error: text }; }
  }
  if (!response.ok) {
    throw new Error((payload && payload.error) || `Request failed (${response.status}).`);
  }
  return payload;
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[character]));
}

/* Sidebar: the topbar toggle collapses the desktop rail to icons and the
   choice is remembered; below 1024px the same control opens an off-canvas
   drawer over a scrim. */
const SIDEBAR_STORAGE_KEY = 'iiot-sidebar';
const DESKTOP_SIDEBAR = window.matchMedia('(min-width: 1024px)');

function sidebarCollapsed() {
  return document.documentElement.dataset.sidebar === 'collapsed';
}

function applySidebarState(collapsed) {
  document.documentElement.dataset.sidebar = collapsed ? 'collapsed' : 'open';
  try {
    localStorage.setItem(SIDEBAR_STORAGE_KEY, collapsed ? 'collapsed' : 'open');
  } catch { /* The page still works when storage is blocked. */ }
  document.dispatchEvent(new CustomEvent('sidebarchange'));
}

function wireSidebarToggle() {
  const button = document.getElementById('sidebar-toggle');
  if (!button) return;
  const scrim = document.createElement('div');
  scrim.className = 'sidebar-scrim';
  scrim.setAttribute('aria-hidden', 'true');
  document.body.appendChild(scrim);

  const closeDrawer = (restoreFocus) => {
    document.body.classList.remove('sidebar-open');
    update();
    if (restoreFocus) button.focus();
  };
  const update = () => {
    if (DESKTOP_SIDEBAR.matches) document.body.classList.remove('sidebar-open');
    const collapsed = DESKTOP_SIDEBAR.matches && sidebarCollapsed();
    const drawerOpen = document.body.classList.contains('sidebar-open');
    const label = DESKTOP_SIDEBAR.matches
      ? (collapsed ? 'Expand sidebar' : 'Collapse sidebar')
      : (drawerOpen ? 'Close navigation' : 'Open navigation');
    button.title = label;
    button.setAttribute('aria-label', label);
    button.setAttribute('aria-expanded', String(DESKTOP_SIDEBAR.matches ? !collapsed : drawerOpen));
    // The collapsed rail keeps only icons: its CSS tooltip reads the label from
    // data-tooltip, and aria-label keeps the link name for screen readers.
    for (const link of document.querySelectorAll('#sidebar .nav a')) {
      const name = link.querySelector('span')?.textContent.trim();
      if (collapsed && name) {
        link.dataset.tooltip = name;
        link.setAttribute('aria-label', name);
      } else {
        delete link.dataset.tooltip;
        link.removeAttribute('aria-label');
      }
    }
  };
  button.addEventListener('click', () => {
    if (DESKTOP_SIDEBAR.matches) applySidebarState(!sidebarCollapsed());
    else document.body.classList.toggle('sidebar-open');
    update();
  });
  document.getElementById('sidebar-close')?.addEventListener('click', () => closeDrawer(true));
  scrim.addEventListener('click', () => closeDrawer(true));
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && document.body.classList.contains('sidebar-open')) closeDrawer(true);
  });
  DESKTOP_SIDEBAR.addEventListener('change', update);
  document.addEventListener('sidebarchange', update);
  update();
}

function mountShell() {
  const page = document.body.dataset.page;
  if (!document.querySelector('.skip-link')) {
    const skip = document.createElement('a');
    skip.className = 'skip-link';
    skip.href = '#page-title';
    skip.textContent = 'Skip to content';
    document.body.prepend(skip);
  }
  const sidebar = document.getElementById('sidebar');
  if (sidebar) {
    const links = NAV.map((item) => `
      <a href="${item.href}" class="${item.page === page ? 'active' : ''}">
        ${ICONS[item.page] || ''}<span>${item.label}</span>
      </a>`).join('');
    sidebar.innerHTML = `
      <div class="sidebar-head">
        <div class="brand">
          <div class="brand-mark">II</div>
          <div class="brand-text">IIoT Intrusion Detection<small>Deep learning monitor</small></div>
        </div>
        <button class="sidebar-close" id="sidebar-close" type="button" aria-label="Close navigation">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M6 6l12 12M18 6 6 18"/></svg>
        </button>
      </div>
      <nav class="nav">
        <div class="nav-label">Workspace</div>
        ${links}
      </nav>
      <nav class="nav">
        <div class="nav-label">Session</div>
        <a href="#" id="logout-link">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M15 4h3a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-3"/><path d="M10 17l5-5-5-5M15 12H3"/></svg>
          <span>Logout</span>
        </a>
      </nav>
      <div class="sidebar-footer">CICIoT2023 · Autoencoder + ANN</div>`;
    document.getElementById('logout-link').addEventListener('click', async (event) => {
      event.preventDefault();
      await api('/api/auth/logout', { method: 'POST' });
      window.location.href = '/login';
    });
  }

  const topbar = document.getElementById('topbar');
  if (topbar) {
    topbar.innerHTML = `
      <div class="topbar-left">
        <button class="btn secondary icon-btn" id="sidebar-toggle" type="button"
                aria-controls="sidebar" aria-expanded="true" aria-label="Toggle sidebar" title="Toggle sidebar">
          <svg class="icon-collapse" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
            <rect x="3" y="4" width="18" height="16" rx="1"/>
            <path d="M9 4v16"/>
            <path d="M15.5 10l-2 2 2 2"/>
          </svg>
          <svg class="icon-expand" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
            <rect x="3" y="4" width="18" height="16" rx="1"/>
            <path d="M9 4v16"/>
            <path d="M12.5 10l2 2-2 2"/>
          </svg>
        </button>
        <div class="topbar-title">
          <h1 id="page-title" tabindex="-1">${escapeHtml(document.body.dataset.title || '')}</h1>
          <div class="subtitle">${escapeHtml(document.body.dataset.subtitle || '')}</div>
        </div>
      </div>
      <div class="topbar-actions">
        <div class="bell" id="bell-wrap">
          <button class="btn secondary" id="bell-btn" type="button"
                  aria-label="Notifications" aria-haspopup="dialog" aria-expanded="false">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
              <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/>
              <path d="M13.7 21a2 2 0 0 1-3.4 0"/>
            </svg>
            <span class="bell-count hidden" id="bell-count"></span>
          </button>
          <div class="bell-panel hidden" id="bell-panel" role="dialog" aria-label="Notifications">
            <div class="bell-head">
              <strong>Notifications</strong>
              <button class="btn small secondary" id="bell-clear" type="button">Mark all read</button>
            </div>
            <ul id="bell-list" tabindex="0" aria-label="Recent notifications"></ul>
          </div>
        </div>
        <span class="topbar-sep" aria-hidden="true"></span>
        <span class="topbar-clock" id="clock"></span>
        <span class="user-chip" title="Signed-in operator">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
            <circle cx="12" cy="8" r="4"/>
            <path d="M5 20a7 7 0 0 1 14 0"/>
          </svg>
          <span id="username">operator</span>
        </span>
      </div>`;
    document.querySelector('.topbar-actions').prepend(makeThemeToggle());
    const clock = document.getElementById('clock');
    clock.title = 'India Standard Time (UTC+05:30)';
    const tick = () => { clock.textContent = formatClock(new Date(), { zone: true }); };
    tick();
    setInterval(tick, 1000);
    wireBell();
    api('/api/auth/session').then((session) => {
      document.getElementById('username').textContent = session.username;
    }).catch(() => {});
    wireSidebarToggle();
  }
}

/* Auth pages have no topbar; give them a floating toggle instead. */
if (document.body.classList.contains('auth')) {
  const toggle = makeThemeToggle();
  toggle.classList.add('floating');
  document.body.appendChild(toggle);
}

function toast(message, kind = 'info') {
  const element = document.createElement('div');
  element.className = `toast ${kind}`;
  element.textContent = message;
  document.body.appendChild(element);
  setTimeout(() => element.remove(), 4500);
}

function categoryClass(category) {
  if (category === 'BENIGN') return 'ok';
  if (category === 'DOS' || category === 'DDOS' || category === 'MALWARE') return 'bad';
  if (category === 'RECON') return 'info';
  return 'warn';
}

function categoryBadge(category) {
  return `<span class="badge ${categoryClass(category)}">${escapeHtml(category)}</span>`;
}

function statusBadge(row) {
  if (row.traffic_status === 'ANOMALY') {
    return `<span class="badge alarm">ANOMALY</span>`;
  }
  return `<span class="badge ok">NORMAL</span>`;
}

function formatNumber(value) {
  return Number(value ?? 0).toLocaleString();
}

function formatPercent(value, digits = 2) {
  return value === null || value === undefined ? '—' : `${(value * 100).toFixed(digits)}%`;
}

function formatMetric(value, digits = 4) {
  if (value === null || value === undefined) return '—';
  return typeof value === 'number' ? value.toFixed(digits) : String(value);
}

function fillTable(tbody, rows, render, colspan) {
  if (!rows || !rows.length) {
    tbody.innerHTML = `<tr><td colspan="${colspan}" class="empty">No records yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map(render).join('');
}

function destroyChart(chart) {
  if (chart) chart.destroy();
  return null;
}

/* Anomaly alert: raise a banner and a toast when a poll brings in detections
   that are newer than anything seen before. The first poll on a page only
   sets the baseline, so opening the dashboard never raises a stale alert.
   Each alert also enters the notification store behind the topbar bell. */
const ALERTS_KEY = 'iiot-alerts';
const ALERTS_UNREAD_KEY = 'iiot-alerts-unread';
let anomalySeenId = null;

function storedAlerts() {
  try { return JSON.parse(localStorage.getItem(ALERTS_KEY)) || []; } catch { return []; }
}

function unreadAlertCount() {
  return Math.max(0, Number(localStorage.getItem(ALERTS_UNREAD_KEY)) || 0);
}

function updateBell() {
  const count = document.getElementById('bell-count');
  const button = document.getElementById('bell-btn');
  if (!count) return;
  const unread = unreadAlertCount();
  count.textContent = unread > 99 ? '99+' : String(unread);
  count.classList.toggle('hidden', unread === 0);
  if (button) {
    button.setAttribute('aria-label', unread > 0 ? `Notifications (${unread} unread)` : 'Notifications');
  }
}

function renderBellPanel() {
  const list = document.getElementById('bell-list');
  if (!list) return;
  const alerts = storedAlerts();
  list.innerHTML = alerts.length
    ? alerts.map((alert) => `
        <li>
          <div>${escapeHtml(alert.summary)}</div>
          <span class="bell-time">${escapeHtml(formatTime(alert.at))}</span>
        </li>`).join('')
    : '<li><div>No notifications yet.</div></li>';
}

function wireBell() {
  const button = document.getElementById('bell-btn');
  const panel = document.getElementById('bell-panel');
  if (!button || !panel) return;
  const setOpen = (open, restoreFocus = false) => {
    panel.classList.toggle('hidden', !open);
    button.setAttribute('aria-expanded', String(open));
    if (open) renderBellPanel();
    else if (restoreFocus) button.focus();
  };
  updateBell();
  renderBellPanel();
  button.addEventListener('click', (event) => {
    event.stopPropagation();
    setOpen(panel.classList.contains('hidden'));
  });
  document.getElementById('bell-clear').addEventListener('click', () => {
    localStorage.setItem(ALERTS_UNREAD_KEY, '0');
    updateBell();
  });
  document.addEventListener('click', (event) => {
    const wrap = document.getElementById('bell-wrap');
    if (wrap && !wrap.contains(event.target) && !panel.classList.contains('hidden')) {
      setOpen(false);
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !panel.classList.contains('hidden')) {
      setOpen(false, true);
    }
  });
}

function raiseAnomalyAlerts(rows) {
  if (!Array.isArray(rows) || !rows.length) return;
  const first = anomalySeenId === null;
  const anomalies = rows.filter((row) => row.id > (anomalySeenId ?? -Infinity)
                                      && row.traffic_status === 'ANOMALY');
  anomalySeenId = Math.max(anomalySeenId ?? 0, ...rows.map((row) => row.id));
  if (first || !anomalies.length) return;

  const attacks = anomalies.filter((row) => row.predicted_category
                                        && row.predicted_category !== 'BENIGN');
  const categories = [...new Set(anomalies.map((row) => row.predicted_category || 'unclassified'))];
  const latest = anomalies[0];
  const summary = `${anomalies.length} anomal${anomalies.length === 1 ? 'y' : 'ies'} · `
    + `${categories.join(', ')}`
    + (attacks.length ? ` · ${attacks.length} suspected attack${attacks.length === 1 ? '' : 's'}` : '');
  const box = document.getElementById('anomaly-alert');
  if (box) {
    box.className = 'alert alarm';
    box.setAttribute('role', 'alert');
    box.innerHTML =
      `<strong>${anomalies.length} new anomal${anomalies.length === 1 ? 'y' : 'ies'} detected</strong> `
      + `· latest ${escapeHtml(formatTime(latest.detected_at))} `
      + `· categor${categories.length === 1 ? 'y' : 'ies'}: ${categories.map(escapeHtml).join(', ')} `
      + (attacks.length ? `· ${attacks.length} suspected attack${attacks.length === 1 ? '' : 's'} ` : '')
      + `<button type="button" class="btn small secondary" id="dismiss-anomaly-alert">Dismiss</button>`;
    box.querySelector('#dismiss-anomaly-alert').addEventListener('click', () => {
      box.className = 'alert alarm hidden';
    });
  }
  const alerts = storedAlerts();
  alerts.unshift({ at: new Date().toISOString(), summary });
  localStorage.setItem(ALERTS_KEY, JSON.stringify(alerts.slice(0, 20)));
  localStorage.setItem(ALERTS_UNREAD_KEY, String(unreadAlertCount() + 1));
  updateBell();
  toast(`New anomalies detected: ${anomalies.length}`, 'error');
}
