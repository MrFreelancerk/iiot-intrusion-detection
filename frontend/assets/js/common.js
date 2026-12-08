/* Shared helpers: API access, shell navigation, formatting, theming and chart defaults. */

const THEME_STORAGE_KEY = 'iiot-theme';

/* Chart colors per theme; the UI tokens live in styles.css. */
const CHART_PALETTES = {
  dark: {
    text: '#8a8a8a', grid: 'rgba(255, 255, 255, 0.10)', fallback: '#9a9a9a',
    normal: '#6fbf8f', anomaly: '#e07a7a',
    series: '#5b74a8', seriesFill: 'rgba(91, 116, 168, 0.15)', threshold: '#d9b25f',
    categories: {
      BENIGN: '#6fbf8f', RECON: '#5b74a8', DOS: '#e07a7a', DDOS: '#d98a5c',
      SPOOFING: '#d9b25f', MIRAI: '#9a86c9', WEB: '#c77fa2', BRUTEFORCE: '#7d95c9',
    },
  },
  light: {
    text: '#6b6b6b', grid: 'rgba(0, 0, 0, 0.10)', fallback: '#9a9a9a',
    normal: '#2e7d4f', anomaly: '#b33636',
    series: '#3d5180', seriesFill: 'rgba(61, 81, 128, 0.12)', threshold: '#8a6d1f',
    categories: {
      BENIGN: '#2e7d4f', RECON: '#3d5180', DOS: '#b33636', DDOS: '#a05a2c',
      SPOOFING: '#8a6d1f', MIRAI: '#5d4a8f', WEB: '#93496b', BRUTEFORCE: '#2e6178',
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
  history: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 8v5l3.5 2"/><circle cx="12" cy="12" r="8.5"/></svg>',
  about: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8h.01"/></svg>',
};

const NAV = [
  { page: 'dashboard', href: '/dashboard', label: 'Dashboard' },
  { page: 'monitoring', href: '/monitoring', label: 'Real-Time Monitoring' },
  { page: 'detection', href: '/detection', label: 'Attack Detection' },
  { page: 'history', href: '/history', label: 'Attack History' },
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

function mountShell() {
  const page = document.body.dataset.page;
  const sidebar = document.getElementById('sidebar');
  if (sidebar) {
    const links = NAV.map((item) => `
      <a href="${item.href}" class="${item.page === page ? 'active' : ''}">
        ${ICONS[item.page] || ''}<span>${item.label}</span>
      </a>`).join('');
    sidebar.innerHTML = `
      <div class="brand">
        <div class="brand-mark">II</div>
        <div class="brand-text">IIoT Intrusion Detection<small>Deep learning monitor</small></div>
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
      <div class="topbar-title">
        <h1>${escapeHtml(document.body.dataset.title || '')}</h1>
        <div class="subtitle">${escapeHtml(document.body.dataset.subtitle || '')}</div>
      </div>
      <div class="topbar-actions">
        <span class="badge muted" id="clock"></span>
        <span class="user-chip"><span class="dot live"></span><span id="username">operator</span></span>
      </div>`;
    document.querySelector('.topbar-actions').prepend(makeThemeToggle());
    const clock = document.getElementById('clock');
    const tick = () => { clock.textContent = new Date().toLocaleTimeString(); };
    tick();
    setInterval(tick, 1000);
    api('/api/auth/session').then((session) => {
      document.getElementById('username').textContent = session.username;
    }).catch(() => {});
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
  if (category === 'DOS' || category === 'DDOS' || category === 'MIRAI') return 'bad';
  if (category === 'RECON') return 'info';
  return 'warn';
}

function categoryBadge(category) {
  return `<span class="badge ${categoryClass(category)}">${escapeHtml(category)}</span>`;
}

function statusBadge(row) {
  if (row.traffic_status === 'ANOMALY') {
    return `<span class="badge warn">ANOMALY</span>`;
  }
  return `<span class="badge ok">NORMAL</span>`;
}

function formatNumber(value) {
  return Number(value ?? 0).toLocaleString();
}

function formatTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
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
