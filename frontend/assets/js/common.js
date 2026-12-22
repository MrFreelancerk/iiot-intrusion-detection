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

/* Chart colors per theme; aligned with #101015, #506385, #F1F0E1 palette. */
const CHART_PALETTES = {
  dark: {
    text: '#AEADA4', grid: '#333333', fallback: '#AEADA4',
    normal: '#4cc38a', anomaly: '#f06a6a', isolated: '#59b8c9',
    series: '#6d8ec7', seriesFill: 'rgba(109, 142, 199, 0.24)',
    seriesTop: 'rgba(109, 142, 199, 0.42)', seriesBottom: 'rgba(109, 142, 199, 0.02)',
    tooltipBg: '#1F1F21', tooltipTitle: '#F1F0E1', tooltipBody: '#AEADA4', tooltipBorder: '#333336',
    threshold: '#e5b84b',
    confidence: { high: '#6d8ec7', medium: '#e5b84b', low: '#f06a6a' },
    sources: ['#6d8ec7', '#d98a5c', '#4cc38a', '#9a86c9', '#c77fa2', '#8fa6cf', '#e5b84b', '#f06a6a'],
    categories: {
      BENIGN: '#4cc38a', RECON: '#6d8ec7', DOS: '#f06a6a', DDOS: '#d98a5c',
      MITM: '#e5b84b', MALWARE: '#9a86c9', WEB: '#c77fa2', BRUTEFORCE: '#8fa6cf',
    },
  },
  light: {
    text: '#565864', grid: 'rgba(16, 16, 21, 0.08)', fallback: '#8c8d96',
    normal: '#246c44', anomaly: '#b83232', isolated: '#1f7a8c',
    series: '#3d5180', seriesFill: 'rgba(61, 81, 128, 0.16)',
    seriesTop: 'rgba(61, 81, 128, 0.30)', seriesBottom: 'rgba(61, 81, 128, 0.02)',
    tooltipBg: '#faf9f0', tooltipTitle: '#101015', tooltipBody: '#565864', tooltipBorder: '#b4b19c',
    threshold: '#b7791f',
    confidence: { high: '#3d5180', medium: '#b7791f', low: '#b83232' },
    sources: ['#3d5180', '#a05a2c', '#246c44', '#5d4a8f', '#93496b', '#2e6178', '#b7791f', '#b83232'],
    categories: {
      BENIGN: '#246c44', RECON: '#3d5180', DOS: '#b83232', DDOS: '#a05a2c',
      MITM: '#b7791f', MALWARE: '#5d4a8f', WEB: '#93496b', BRUTEFORCE: '#2e6178',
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
  Chart.defaults.font.family = '"Proto Mono", "Chakra Petch", "Segoe UI", system-ui, sans-serif';
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.boxWidth = 7;
  Chart.defaults.plugins.tooltip.backgroundColor = palette.tooltipBg;
  Chart.defaults.plugins.tooltip.titleColor = palette.tooltipTitle;
  Chart.defaults.plugins.tooltip.bodyColor = palette.tooltipBody;
  Chart.defaults.plugins.tooltip.borderColor = palette.tooltipBorder;
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  Chart.defaults.plugins.tooltip.cornerRadius = 0;
  Chart.defaults.plugins.tooltip.padding = 11;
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
  alerts: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="5" width="18" height="14"/><path d="m3 7 9 6 9-6"/></svg>',
};

const NAV = [
  { page: 'dashboard', href: '/dashboard', label: 'Dashboard' },
  { page: 'monitoring', href: '/monitoring', label: 'Real-Time Monitoring' },
  { page: 'detection', href: '/detection', label: 'Detection & History' },
  { page: 'upload', href: '/upload', label: 'Dataset Upload' },
  { page: 'evaluation', href: '/evaluation', label: 'Model Evaluation' },
  { page: 'alerts', href: '/alerts', label: 'Email Alerts' },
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

  /* Skip tooltip delay & animation when moving between adjacent collapsed-rail items. */
  const sidebar = document.getElementById('sidebar');
  if (sidebar) {
    let tooltipWarmTimer = null;
    let tooltipCoolTimer = null;
    sidebar.addEventListener('pointerenter', (event) => {
      if (!DESKTOP_SIDEBAR.matches || !sidebarCollapsed()) return;
      if (!event.target.closest('.nav a[data-tooltip]')) return;
      clearTimeout(tooltipCoolTimer);
      if (!sidebar.dataset.tooltipInstant) {
        clearTimeout(tooltipWarmTimer);
        tooltipWarmTimer = setTimeout(() => {
          sidebar.dataset.tooltipInstant = 'true';
        }, 160);
      }
    }, true);
    sidebar.addEventListener('pointerleave', (event) => {
      if (!event.target.closest('.nav a[data-tooltip]')) return;
      clearTimeout(tooltipWarmTimer);
      tooltipCoolTimer = setTimeout(() => {
        delete sidebar.dataset.tooltipInstant;
      }, 220);
    }, true);
  }
}

/* Segmented controls: slide a clip-path highlight pill smoothly between active buttons
   without mutating layout properties. Re-syncs instantaneously on resize or count updates.
   The clip has the rounded corners of a small control (--radius-control-sm). */
function syncSegmented(container, instant = false) {
  if (!container) return;
  let highlight = container.querySelector(':scope > .seg-highlight');
  if (!highlight) {
    highlight = document.createElement('span');
    highlight.className = 'seg-highlight';
    highlight.setAttribute('aria-hidden', 'true');
    container.prepend(highlight);
  }
  const active = container.querySelector('button[aria-pressed="true"]');
  if (!active || active.offsetWidth === 0 || container.clientWidth === 0) {
    highlight.style.clipPath = 'inset(0 100% 0 0)';
    return;
  }
  const top = active.offsetTop;
  const left = active.offsetLeft;
  const right = Math.max(0, container.clientWidth - (left + active.offsetWidth));
  const bottom = Math.max(0, container.clientHeight - (top + active.offsetHeight));
  if (instant || container.dataset.ready !== 'true') {
    container.dataset.instant = 'true';
  }
  highlight.style.clipPath = `inset(${top}px ${right}px ${bottom}px ${left}px round var(--radius-control-sm, 0px))`;
  container.dataset.ready = 'true';
  if (container.dataset.instant === 'true') {
    requestAnimationFrame(() => { delete container.dataset.instant; });
  }
}

function initSegmentedControls(root = document) {
  for (const container of root.querySelectorAll('.segmented')) {
    if (container.dataset.segmentedWired === 'true') {
      syncSegmented(container, true);
      continue;
    }
    container.dataset.segmentedWired = 'true';
    syncSegmented(container, true);
    if (window.ResizeObserver) {
      const observer = new ResizeObserver(() => syncSegmented(container, true));
      observer.observe(container);
    }
    container.addEventListener('click', (event) => {
      const button = event.target.closest('button');
      if (!button) return;
      requestAnimationFrame(() => syncSegmented(container, false));
    });
  }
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
      <nav class="nav nav-session">
        <div class="nav-label">Session</div>
        <a href="#" id="logout-link" class="nav-logout">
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
          <div class="bell-panel" id="bell-panel" data-open="false" role="dialog" aria-label="Notifications">
            <div class="bell-head">
              <strong>Notifications</strong>
              <button class="btn small secondary" id="bell-clear" type="button">Mark all read</button>
            </div>
            <ul id="bell-list" tabindex="0" aria-label="Recent notifications"></ul>
          </div>
        </div>
        <span class="topbar-sep" aria-hidden="true"></span>
        <span class="topbar-clock" id="clock"></span>
        <span class="user-chip" id="user-chip" title="Signed-in operator">
          <span class="user-avatar" id="user-avatar" aria-hidden="true">O</span>
          <span class="user-name" id="username">operator</span>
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
      const name = String(session?.username || 'operator').trim() || 'operator';
      const usernameEl = document.getElementById('username');
      const avatarEl = document.getElementById('user-avatar');
      const chipEl = document.getElementById('user-chip');
      if (usernameEl) usernameEl.textContent = name;
      if (avatarEl) avatarEl.textContent = name.charAt(0).toUpperCase();
      if (chipEl) chipEl.title = `Signed in as ${name}`;
      useAlertAccount(session?.username ? name : null);
    }).catch(() => {});
    wireSidebarToggle();
    initSegmentedControls();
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
  requestAnimationFrame(() => {
    requestAnimationFrame(() => { element.dataset.visible = 'true'; });
  });
  let remaining = 4500;
  let startedAt = Date.now();
  let timer = null;
  const dismiss = () => {
    element.dataset.visible = 'false';
    const cleanup = () => element.remove();
    element.addEventListener('transitionend', cleanup, { once: true });
    setTimeout(cleanup, 450);
  };
  const startTimer = () => {
    startedAt = Date.now();
    timer = setTimeout(dismiss, remaining);
  };
  element.addEventListener('mouseenter', () => {
    clearTimeout(timer);
    remaining = Math.max(400, remaining - (Date.now() - startedAt));
  });
  element.addEventListener('mouseleave', startTimer);
  startTimer();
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
/* Alerts belong to the signed-in account: each account has its own store in this
   browser, so signing in as a new account starts with an empty bell. The account is
   known once /api/auth/session has answered (useAlertAccount). */
let alertAccount = null;
let anomalySeenId = null;
// The store of the time before alerts were kept per account; it belonged to nobody in particular.
localStorage.removeItem('iiot-alerts');
localStorage.removeItem('iiot-alerts-unread');

function alertsKey() {
  return `iiot-alerts:${alertAccount}`;
}

function unreadKey() {
  return `iiot-alerts-unread:${alertAccount}`;
}

function useAlertAccount(account) {
  alertAccount = account || null;
  updateBell();
  renderBellPanel();
}

function storedAlerts() {
  if (!alertAccount) return [];
  try { return JSON.parse(localStorage.getItem(alertsKey())) || []; } catch { return []; }
}

function unreadAlertCount() {
  if (!alertAccount) return 0;
  return Math.max(0, Number(localStorage.getItem(unreadKey())) || 0);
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
  const isOpen = () => panel.dataset.open === 'true';
  const setOpen = (open, restoreFocus = false) => {
    panel.dataset.open = open ? 'true' : 'false';
    panel.setAttribute('aria-hidden', String(!open));
    button.setAttribute('aria-expanded', String(open));
    if (open) renderBellPanel();
    else if (restoreFocus) button.focus();
  };
  panel.setAttribute('aria-hidden', String(!isOpen()));
  updateBell();
  renderBellPanel();
  button.addEventListener('click', (event) => {
    event.stopPropagation();
    setOpen(!isOpen());
  });
  document.getElementById('bell-clear').addEventListener('click', () => {
    if (alertAccount) localStorage.setItem(unreadKey(), '0');
    updateBell();
  });
  document.addEventListener('click', (event) => {
    const wrap = document.getElementById('bell-wrap');
    if (wrap && !wrap.contains(event.target) && isOpen()) {
      setOpen(false);
    }
  }, true);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && isOpen()) {
      event.preventDefault();
      setOpen(false, true);
    }
  }, true);
}

/* `quiet` marks the rows as seen without alerting, for example while the monitoring page
   learns normal traffic and every batch is judged by the strict default threshold. */
function raiseAnomalyAlerts(rows, { quiet = false } = {}) {
  if (!Array.isArray(rows) || !rows.length) return;
  const first = anomalySeenId === null;
  // A single unusual batch of a live capture (an isolated anomaly) is no attack: it is
  // shown on the pages but raises no alert. Sustained anomalies do.
  const anomalies = rows.filter((row) => row.id > (anomalySeenId ?? -Infinity)
                                      && row.traffic_status === 'ANOMALY'
                                      && row.detection_status !== 'Isolated anomaly');
  anomalySeenId = Math.max(anomalySeenId ?? 0, ...rows.map((row) => row.id));
  if (first || quiet || !anomalies.length) return;

  const attacks = anomalies.filter((row) => row.predicted_category
                                        && row.predicted_category !== 'BENIGN');
  // An anomaly the classifier called BENIGN is unclassified: it is not benign traffic.
  const categories = [...new Set(anomalies.map((row) =>
    row.predicted_category && row.predicted_category !== 'BENIGN' ? row.predicted_category : 'unclassified'))];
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
  if (alertAccount) {
    const alerts = storedAlerts();
    alerts.unshift({ at: new Date().toISOString(), summary });
    localStorage.setItem(alertsKey(), JSON.stringify(alerts.slice(0, 20)));
    localStorage.setItem(unreadKey(), String(unreadAlertCount() + 1));
  }
  updateBell();
  toast(`New anomalies detected: ${anomalies.length}`, 'error');
}
