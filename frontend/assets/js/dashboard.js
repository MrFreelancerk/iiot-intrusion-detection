/* Dashboard: scope-aware counters, activity charts, recent detection alerts,
   and an offline CICIoT2023 evaluation summary linking to /evaluation. */

mountShell();

/* One Chart instance per canvas, reused across polls: ordinary updates replace
   labels and datasets in place and repaint without animation; only a theme
   switch (which changes every color) rebuilds a chart. */
const charts = {};
let lastDashboard = null;   // the last successful answer, redrawn on theme switches
let lastRefreshAt = null;   // when that answer arrived, for the freshness badge
let suspiciousRows = [];
let suspiciousKey = null;
const suspiciousFilters = document.getElementById('suspicious-filters');
const suspiciousList = document.getElementById('suspicious-list');
/* Overview scope: every stored-data widget on the page covers the same source and period. */
const scope = { source: 'all', range: 'all' };
const scopeControls = document.getElementById('scope-controls');
const kpiGrid = document.getElementById('kpi-grid');
const SOURCE_NAMES = { all: 'all sources', csv: 'CSV uploads', live: 'live capture', simulated: 'simulated devices (test)' };
const RANGE_NAMES = { '1h': 'last hour', '24h': 'last 24 hours', all: 'all time' };
let scopeVersion = 0;   // increases with every change of the selector
let requestsInFlight = 0;
const attackExplanations = {
  DDOS: 'Traffic pattern matches a multi-source flood aimed at overwhelming a service.',
  DOS: 'Traffic pattern matches a single-source flood that can disrupt a service.',
  RECON: 'Traffic pattern matches network scanning or probing for open services.',
  MITM: 'Possible address spoofing (ARP/DNS) between two communicating hosts.',
  MALWARE: 'Traffic resembles Mirai-like botnet activity from an infected device.',
  WEB: 'Traffic pattern matches repeated attempts to exploit a web endpoint.',
  BRUTEFORCE: 'Traffic pattern matches repeated automated login or credential guesses.',
};
/* Label of one activity bucket width, used in the chart note. */
const BUCKET_NAMES = { 300: '5 minutes', 3600: 'hour', 86400: 'day', 604800: 'week' };

function setText(id, text) {
  document.getElementById(id).textContent = text;
}

function destroyCharts() {
  for (const chart of Object.values(charts)) chart.destroy();
  for (const id of Object.keys(charts)) delete charts[id];
}

const PREFERS_REDUCED_MOTION = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)');
let skipNextChartAnimation = false;

function initialChartAnimation() {
  if (skipNextChartAnimation || (PREFERS_REDUCED_MOTION && PREFERS_REDUCED_MOTION.matches)) {
    return false;
  }
  return { duration: 320, easing: 'easeOutQuart' };
}

/* Draw into one canvas without recreating the chart on ordinary polls: an
   existing chart of the same type has its labels and datasets replaced in place
   and is repainted with chart.update('none'). A different type, or a theme
   switch after destroyCharts(), creates the chart fresh. */
function drawChart(canvasId, type, configuration) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || !window.Chart) return;
  const existing = charts[canvasId];
  if (existing && existing.config.type === type) {
    existing.data.labels = configuration.data.labels;
    existing.data.datasets.forEach((dataset, index) => {
      Object.assign(dataset, configuration.data.datasets[index]);
    });
    existing.update('none');
  } else {
    if (existing) existing.destroy();
    configuration.options = configuration.options || {};
    configuration.options.animation = initialChartAnimation();
    charts[canvasId] = new Chart(canvas, configuration);
  }
}

function statusPill(available, okText, badText) {
  return available
    ? `<span class="badge ok"><span class="dot ok"></span>${escapeHtml(okText)}</span>`
    : `<span class="badge bad">${escapeHtml(badText)}</span>`;
}

function setCardTone(id, tone) {
  const card = document.getElementById(id);
  if (!card) return;
  if (tone) card.dataset.tone = tone;
  else delete card.dataset.tone;
}

/* The counting cards of the overview. Every figure covers the selected source
   and period; the card label names the unit (records, events or devices) and
   the card tooltip carries the definition, so the cards stay one line tall. */
function renderKpis(summary, kpis, applied) {
  const total = summary.total;
  const count = (value) => (Number.isFinite(value) ? formatNumber(value) : '—');

  // No device registry exists: a device is a local-network address in the scoped records.
  setText('kpi-devices', kpis.devices || !total ? count(kpis.devices) : '—');
  const attackSources = kpis.attack_source_devices || 0;
  setText('kpi-devices-sub', !total
    ? 'No traffic in scope'
    : !kpis.devices ? 'No local addresses in records'
    : attackSources ? `${formatNumber(attackSources)} sent suspected attacks` : 'No attack sources');

  setText('kpi-records', formatNumber(total));
  setText('kpi-records-sub', total
    ? `${formatNumber(summary.normal)} normal · ${formatNumber(summary.anomalous)} flagged`
    : 'Run capture or upload CSV');

  // Many records can belong to one attack, so they are grouped into events on the server.
  setText('kpi-events', count(kpis.attack_events));
  setText('kpi-events-sub', !total
    ? 'No events in scope'
    : summary.attacks ? `From ${formatNumber(summary.attacks)} attack records` : 'No classified attacks');
  setCardTone('kpi-events-card', kpis.attack_events > 0 ? 'attack' : '');
  if (kpis.attack_event_gap_seconds) {
    document.getElementById('kpi-events-card').title = 'One attack event: attack records of one attack type from one device '
      + `(or one CSV upload) that follow each other within ${kpis.attack_event_gap_seconds} seconds.`;
  }

  // Unclassified anomalies are records, not events.
  setText('kpi-unclassified', formatNumber(summary.unclassified));
  setText('kpi-unclassified-sub', !total
    ? 'No records in scope'
    : summary.unclassified ? 'Flagged · needs manual review'
    : summary.anomalous ? 'All flagged records classified' : 'None flagged');
  setCardTone('kpi-unclassified-card', summary.unclassified > 0 ? 'warn' : '');

  // Affected devices: local addresses seen in flagged records. Association is
  // appearance in flagged traffic, never a confirmed role or compromise.
  const affected = kpis.affected_device_count;
  setText('kpi-affected', Number.isFinite(affected) && (affected > 0 || !total)
    ? formatNumber(affected) : '—');
  setText('kpi-affected-sub', !total
    ? 'No devices in scope'
    : Number.isFinite(affected) && affected > 0
      ? `${formatNumber(affected)} of ${formatNumber(kpis.devices || affected)} observed in flagged traffic`
      : summary.anomalous ? 'No local addresses in flagged records' : 'No devices in flagged traffic');
  setCardTone('kpi-affected-card', Number.isFinite(affected) && affected > 0 ? 'attack' : '');

  // Anomaly rate = (attack records + unclassified anomaly records) / analyzed records.
  // Both outcomes are anomalies and mutually exclusive, which is what summary.anomaly_rate holds.
  setText('kpi-rate', summary.anomaly_rate == null ? 'N/A' : formatPercent(summary.anomaly_rate, 2));
  setText('kpi-rate-sub', summary.anomaly_rate == null
    ? 'No records to compute share'
    : `${formatNumber(summary.anomalous)} of ${formatNumber(total)} records`);
  setCardTone('kpi-rate-card', summary.anomaly_rate > 0 ? 'accent' : '');

  // Record counts on the source buttons cover the selected period.
  const bySource = kpis.records_by_source || {};
  for (const button of scopeControls.querySelectorAll('[data-scope="source"]')) {
    const records = button.dataset.value === 'all'
      ? Object.values(bySource).reduce((sum, value) => sum + value, 0)
      : bySource[button.dataset.value];
    button.querySelector('span').textContent = count(records);
  }
  const sourceGroup = scopeControls.querySelector('[data-scope="source"]')?.parentElement;
  if (typeof syncSegmented === 'function' && sourceGroup) syncSegmented(sourceGroup, true);
  setText('scope-summary', `Showing ${SOURCE_NAMES[applied.source]} · ${RANGE_NAMES[applied.range]}`
    + (applied.since ? ` (since ${formatTime(applied.since)})` : '')
    + (applied.source === 'all' && bySource.simulated ? ' · includes simulated test traffic' : ''));
}

scopeControls.addEventListener('click', ({ target }) => {
  const button = target.closest('button[data-scope]');
  if (!button || button.getAttribute('aria-pressed') === 'true') return;
  scope[button.dataset.scope] = button.dataset.value;
  for (const option of button.parentElement.querySelectorAll('button')) {
    option.setAttribute('aria-pressed', String(option === button));
  }
  scopeVersion += 1;
  kpiGrid.setAttribute('aria-busy', 'true');
  refresh();
});

/* Bucket labels follow the width: times for sub-day buckets, dates for the rest. */
function bucketLabel(startMs, widthMs) {
  const options = widthMs < 86_400_000
    ? { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }
    : { month: 'short', day: 'numeric', year: 'numeric' };
  return displayTimeFormat(options).format(new Date(startMs));
}

function areaGradient(context, palette) {
  const { ctx, chartArea } = context.chart;
  if (!chartArea) return palette.seriesFill;
  const gradient = ctx.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
  gradient.addColorStop(0, palette.seriesTop);
  gradient.addColorStop(1, palette.seriesBottom);
  return gradient;
}

const hoverCrosshairPlugin = {
  id: 'hoverCrosshair',
  beforeDatasetsDraw(chart) {
    const active = chart.tooltip?.getActiveElements();
    if (!active || !active.length) return;
    const { ctx, chartArea } = chart;
    const x = active[0].element.x;
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(x, chartArea.top);
    ctx.lineTo(x, chartArea.bottom);
    ctx.lineWidth = 1;
    ctx.strokeStyle = chartPalette().grid;
    ctx.stroke();
    ctx.restore();
  },
};

function formatCompactTick(value) {
  if (value >= 1000) {
    return value % 1000 === 0 ? `${value / 1000}k` : `${(value / 1000).toFixed(1)}k`;
  }
  return formatNumber(value);
}

function drawActivity(activity, summary) {
  const buckets = Array.isArray(activity?.buckets) ? activity.buckets : [];
  const widthMs = (activity?.bucket_seconds || 3600) * 1000;
  const canvas = document.getElementById('traffic-chart');
  const empty = document.getElementById('traffic-empty');
  const hasRecords = summary.total > 0 && buckets.length > 0;
  canvas.classList.toggle('hidden', !hasRecords);
  empty.classList.toggle('hidden', hasRecords);
  empty.textContent = summary.total ? 'The chart could not be loaded.' : 'No analyzed records in this selection.';
  if (!hasRecords) {
    setText('activity-note', 'Records analyzed over the selected time, by processing time (IST).');
    return;
  }

  const starts = buckets.map((row) => Date.parse(row.start));
  const labels = starts.map((ms) => bucketLabel(ms, widthMs));
  const totals = buckets.map(({ normal, unclassified, attacks }) => normal + unclassified + attacks);
  const bucketName = BUCKET_NAMES[widthMs / 1000] || 'bucket';
  setText('activity-note', `Per ${bucketName} · Processing time (IST)`);

  const palette = chartPalette();
  drawChart('traffic-chart', 'line', {
    type: 'line',
    plugins: [hoverCrosshairPlugin],
    data: {
      labels,
      datasets: [{
        label: 'Records analyzed',
        data: totals,
        borderColor: palette.series,
        backgroundColor: (context) => areaGradient(context, palette),
        borderWidth: 2,
        tension: 0,
        pointRadius: buckets.length <= 24 ? 3 : 0,
        pointBackgroundColor: palette.series,
        pointHitRadius: 14,
        pointHoverRadius: 5,
        pointHoverBackgroundColor: palette.series,
        pointHoverBorderColor: palette.tooltipBg,
        pointHoverBorderWidth: 2,
        fill: true,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      layout: { padding: { top: 8 } },
      interaction: { mode: 'index', intersect: false },
      scales: {
        x: {
          border: { display: false },
          grid: { display: false },
          ticks: { maxTicksLimit: 8, maxRotation: 0, padding: 8 },
        },
        y: {
          beginAtZero: true,
          grace: '10%',
          border: { display: false },
          grid: { tickLength: 0 },
          ticks: { precision: 0, padding: 8, callback: formatCompactTick },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          caretPadding: 10,
          callbacks: {
            label: ({ dataIndex }) => {
              const row = buckets[dataIndex];
              const rowTotal = row.normal + row.unclassified + row.attacks;
              return `${formatNumber(rowTotal)} records analyzed · `
                + `${formatNumber(row.normal)} normal, ${formatNumber(row.unclassified)} unclassified, ${formatNumber(row.attacks)} attacks`;
            },
          },
        },
      },
    },
  });
}

/* When flagged activity happened, and whether the classifier named it. Normal
   records are excluded so smaller suspicious counts stay readable. */
function drawSuspiciousTrend(activity, summary) {
  const buckets = Array.isArray(activity?.buckets) ? activity.buckets : [];
  const canvas = document.getElementById('suspicious-trend-chart');
  const empty = document.getElementById('suspicious-trend-empty');
  const flagged = summary.attacks + summary.unclassified;
  const hasRecords = summary.total > 0 && buckets.length > 0;
  const canDraw = hasRecords && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = !summary.total
    ? 'No analyzed records in this selection.'
    : flagged ? 'The chart could not be loaded.' : 'No flagged records in this selection.';
  if (!canDraw) {
    charts['suspicious-trend-chart']?.destroy();
    delete charts['suspicious-trend-chart'];
    return;
  }
  const widthMs = (activity?.bucket_seconds || 3600) * 1000;
  setText('suspicious-trend-note', `Per ${BUCKET_NAMES[widthMs / 1000] || 'bucket'} · Flagged records (IST)`);

  const starts = buckets.map((row) => Date.parse(row.start));
  const palette = chartPalette();
  drawChart('suspicious-trend-chart', 'bar', {
    type: 'bar',
    data: {
      labels: starts.map((ms) => bucketLabel(ms, widthMs)),
      datasets: [
        { label: 'Classified attacks', data: buckets.map((row) => row.attacks), backgroundColor: palette.anomaly, borderRadius: 0 },
        { label: 'Unclassified anomalies', data: buckets.map((row) => row.unclassified), backgroundColor: palette.threshold, borderRadius: 0 },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      onClick: (event, elements) => {
        if (!elements.length) return;
        focusSuspiciousOutcome(elements[0].datasetIndex === 1 ? 'unclassified' : 'attack');
      },
      onHover: (event, elements) => {
        if (event.native?.target) event.native.target.style.cursor = elements.length ? 'pointer' : 'default';
      },
      scales: {
        x: { stacked: true, border: { display: false }, ticks: { maxTicksLimit: 8, maxRotation: 0, padding: 8 }, grid: { display: false } },
        y: { stacked: true, beginAtZero: true, border: { display: false }, grid: { tickLength: 0 }, ticks: { precision: 0, padding: 8, callback: formatCompactTick } },
      },
      plugins: {
        legend: { position: 'bottom' },
        tooltip: { callbacks: { footer: () => 'Click bar to filter Recent detection alerts' } },
      },
    },
  });
}

function focusSuspiciousOutcome(outcome) {
  if (!suspiciousRows.length && !outcome) return;
  renderSuspiciousActivity(suspiciousRows, outcome);
  document.getElementById('suspicious-title')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function openDetectionFilter(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => { if (value) query.set(key, value); });
  const qs = query.toString();
  window.location.href = `/detection${qs ? `?${qs}` : ''}`;
}

function handleOutcomeSelect(outcomeKey) {
  if (outcomeKey === 'normal') {
    openDetectionFilter({ status: 'NORMAL' });
  } else {
    focusSuspiciousOutcome(outcomeKey);
  }
}

/* A doughnut hides almost everything when one outcome dominates (with live
   traffic, attacks are 99.9% of records and the other outcomes become
   sub-pixel slivers). Horizontal bars on a linear axis keep the dominant
   value's length truthful, while minBarLength leaves the small outcomes a
   visible anchor; the exact counts and shares beside them carry the truth. */
function renderOutcomes(summary) {
  const outcomes = [
    ['normal', 'Normal', summary.normal],
    ['unclassified', 'Unclassified', summary.unclassified],
    ['attack', 'Attack', summary.attacks],
  ];
  const total = summary.total;
  const canvas = document.getElementById('outcome-chart');
  const body = document.getElementById('outcomes');
  const empty = document.getElementById('outcome-empty');
  body.classList.toggle('hidden', !total);
  empty.classList.toggle('hidden', Boolean(total));
  if (!total) {
    canvas.classList.add('hidden');
    return;
  }

  const outcomeList = document.getElementById('outcome-list');
  outcomeList.innerHTML = outcomes.map(([style, name, count]) => `
    <li class="${style}" data-outcome="${style}" role="button" tabindex="0"
        title="${style === 'normal' ? 'View normal records in Detection & History' : 'Filter Recent detection alerts'}">
      <strong>${name}</strong>
      <span class="outcome-value">${formatNumber(count)} · ${formatPercent(count / total, 1)}</span>
    </li>`).join('');

  canvas.classList.toggle('hidden', !window.Chart);
  if (!window.Chart) return;
  const palette = chartPalette();
  const colors = { normal: palette.normal, unclassified: palette.threshold, attack: palette.anomaly };
  drawChart('outcome-chart', 'bar', {
    type: 'bar',
    data: {
      labels: ['Normal', 'Unclassified anomaly', 'Attack'],
      datasets: [{
        data: outcomes.map(([, , count]) => count),
        backgroundColor: outcomes.map(([style]) => colors[style]),
        borderRadius: 0,
        maxBarThickness: 28,
        minBarLength: 3,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      onClick: (event, elements) => {
        if (!elements.length) return;
        const selectedOutcome = outcomes[elements[0].index]?.[0];
        if (selectedOutcome) handleOutcomeSelect(selectedOutcome);
      },
      onHover: (event, elements) => {
        if (event.native?.target) event.native.target.style.cursor = elements.length ? 'pointer' : 'default';
      },
      scales: {
        x: { beginAtZero: true, border: { display: false }, grid: { tickLength: 0 }, ticks: { precision: 0, maxTicksLimit: 6, padding: 8, callback: formatCompactTick } },
        y: { border: { display: false }, grid: { display: false }, ticks: { padding: 8 } },
      },
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: {
          label: (item) => `${formatNumber(item.parsed.x)} records · ${formatPercent(item.parsed.x / total, 1)}`,
          footer: ([item]) => (item?.dataIndex === 0
            ? 'Click to view Normal records in Detection & History'
            : 'Click to filter Recent detection alerts'),
        } },
      },
    },
  });
}

function renderCategories(categories) {
  const sorted = [...categories].sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));
  const total = sorted.reduce((sum, { count }) => sum + count, 0);
  const canvas = document.getElementById('category-chart');
  const empty = document.getElementById('category-empty');
  const canDraw = total > 0 && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  document.getElementById('category-chart-box').classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  // Unclassified anomalies are excluded: they have no attack class.
  empty.textContent = 'No classified attacks in this selection; unclassified anomalies are not attack classes.';
  setText('category-note', total
    ? `${formatNumber(total)} classified attack records`
    : 'Classified attack records');
  if (!canDraw) return;

  const palette = chartPalette();
  drawChart('category-chart', 'bar', {
    type: 'bar',
    data: {
      labels: sorted.map(({ category }) => category),
      datasets: [{
        label: 'Attack records',
        data: sorted.map(({ count }) => count),
        backgroundColor: sorted.map(({ category }) => palette.categories[category] || palette.fallback),
        borderRadius: 0,
        maxBarThickness: 26,
        minBarLength: 4,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      onClick: (event, elements) => {
        if (!elements.length) return;
        const category = sorted[elements[0].index]?.category;
        if (category) openDetectionFilter({ status: 'ANOMALY', category });
      },
      onHover: (event, elements) => {
        if (event.native?.target) event.native.target.style.cursor = elements.length ? 'pointer' : 'default';
      },
      scales: {
        x: { beginAtZero: true, border: { display: false }, grid: { tickLength: 0 }, ticks: { precision: 0, padding: 8, callback: formatCompactTick } },
        y: { border: { display: false }, grid: { display: false }, ticks: { padding: 8 } },
      },
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: {
          label: (item) => `${formatNumber(item.parsed.x)} attack records · `
            + `${formatPercent(item.parsed.x / total, 1)} of ${formatNumber(total)} classified attack records`,
          footer: () => 'Click bar to open filtered records in Detection & History',
        } },
      },
    },
  });
}

/* Which identifiable devices appear in the most flagged records. Addresses are
   the available identifier; appearance is association, not attack origin,
   victim status or compromise. */
function drawDevices(kpis, summary) {
  const rows = Array.isArray(kpis.affected_devices) ? kpis.affected_devices : [];
  const affected = kpis.affected_device_count || 0;
  const canvas = document.getElementById('devices-chart');
  const empty = document.getElementById('devices-empty');
  const canDraw = rows.length > 0 && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  document.getElementById('devices-chart-box').classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = !summary.total
    ? 'No analyzed records in this selection.'
    : summary.anomalous ? 'The flagged records carry no local device addresses, so no device can be associated.'
    : 'No flagged records in this selection.';
  setText('devices-note', affected
    ? `Top ${rows.length} of ${formatNumber(affected)} local IPs · Association only`
    : 'Local IPs in flagged traffic');
  if (!canDraw) return;

  const palette = chartPalette();
  drawChart('devices-chart', 'bar', {
    type: 'bar',
    data: {
      labels: rows.map(({ address }) => address),
      datasets: [{
        label: 'Flagged records',
        data: rows.map(({ flagged }) => flagged),
        backgroundColor: palette.anomaly,
        borderRadius: 0,
        maxBarThickness: 26,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      scales: {
        x: { beginAtZero: true, border: { display: false }, grid: { tickLength: 0 }, ticks: { precision: 0, padding: 8, callback: formatCompactTick } },
        y: { border: { display: false }, grid: { display: false }, ticks: { padding: 8 } },
      },
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: {
          label: (item) => `${formatNumber(item.parsed.x)} flagged records name this address`,
        } },
      },
    },
  });
}

function formatConfidence(value) {
  const score = formatPercent(value, 1);
  return score === '100.0%' && value < 1 ? '>99.9%' : score;
}

function summarizeAlertAction(category, sourceMode) {
  const summary = category === 'BENIGN'
    ? 'Unusual traffic pattern, but no known attack class matched.'
    : (attackExplanations[category] || 'Flagged as a suspected attack by the classifier.');
  const check = sourceMode === 'csv'
    ? 'Compare with the original CSV labels if available.'
    : 'Verify if this traffic was expected; never auto-block or restart equipment.';
  return `${summary} ${check}`;
}

function renderSuspiciousActivity(rows, outcome) {
  const key = JSON.stringify([currentTheme(), outcome, rows]);
  if (key === suspiciousKey) return;
  suspiciousKey = key;

  const list = suspiciousList;
  const openGroups = new Set([...list.querySelectorAll('details[data-group][open]')].map((group) => group.dataset.group));
  const focusedGroup = document.activeElement?.closest('#suspicious-list details[data-group]')?.dataset.group;
  const unclassified = rows.filter((row) => row.predicted_category === 'BENIGN').length;
  const counts = { all: rows.length, attack: rows.length - unclassified, unclassified };
  const previousOutcome = suspiciousFilters.querySelector('[aria-pressed="true"]')?.dataset.outcome;
  for (const button of suspiciousFilters.querySelectorAll('button[data-outcome]')) {
    button.disabled = false;
    button.setAttribute('aria-pressed', String(button.dataset.outcome === outcome));
    button.querySelector('span').textContent = formatNumber(counts[button.dataset.outcome]);
  }
  if (typeof syncSegmented === 'function') {
    syncSegmented(suspiciousFilters, previousOutcome === outcome);
  }

  // Group consecutive records from the same batch, second, and class to keep the feed scannable.
  const groups = new Map();
  for (const row of rows) {
    const rowOutcome = row.predicted_category === 'BENIGN' ? 'unclassified' : 'attack';
    if (outcome !== 'all' && outcome !== rowOutcome) continue;
    const groupId = `${row.batch_id}:${row.detected_at.slice(0, 19)}:${row.predicted_category}`;
    if (!groups.has(groupId)) groups.set(groupId, []);
    groups.get(groupId).push(row);
  }

  const sourceLabels = {
    csv: 'CSV upload',
    live: 'Live capture',
    simulated: 'Simulated',
  };

  list.innerHTML = [...groups].map(([groupId, records]) => {
    const first = records[0];
    const category = first.predicted_category;
    const isUnclassified = category === 'BENIGN';
    const title = isUnclassified ? 'Unclassified anomaly' : category;
    const hasFlow = records.some((row) => row.source_ip || row.destination_ip);
    const flowText = hasFlow
      ? `${escapeHtml(first.source_ip || '—')} → ${escapeHtml(first.destination_ip || '—')}`
      : '';
    const timestamp = formatTime(first.detected_at, { zone: false });
    const mseText = Number.isFinite(first.reconstruction_error)
      ? `MSE ${formatMetric(first.reconstruction_error, 4)}`
      : '';
    const metaParts = [
      escapeHtml(timestamp),
      first.protocol ? escapeHtml(first.protocol) : '',
      mseText ? escapeHtml(mseText) : '',
      records.length > 1 ? `${formatNumber(records.length)} records` : '',
      first.source_mode !== 'live' && sourceLabels[first.source_mode] ? escapeHtml(sourceLabels[first.source_mode]) : '',
    ].filter(Boolean);

    const hasConfidence = !isUnclassified && Number.isFinite(first.confidence);
    const sideValue = hasConfidence ? formatConfidence(first.confidence) : 'Review';
    const sideLabel = hasConfidence ? 'Confidence' : 'Needs review';

    const recordRange = records.length === 1
      ? `#${escapeHtml(first.id)}`
      : `#${escapeHtml(first.id)} (+${formatNumber(records.length - 1)} more)`;
    const aePair = Number.isFinite(first.reconstruction_error)
      ? `${formatMetric(first.reconstruction_error, 4)} / ${formatMetric(first.threshold, 4)}`
      : '—';

    return `<details class="alert-row" data-group="${escapeHtml(groupId)}"
                     data-outcome="${isUnclassified ? 'unclassified' : 'attack'}"${openGroups.has(groupId) ? ' open' : ''}>
      <summary class="alert-row-summary">
        <span class="alert-dot" aria-hidden="true"></span>
        <span class="alert-row-body">
          <span class="alert-row-main">
            <strong class="alert-title">${escapeHtml(title)}</strong>
            ${flowText ? `<span class="alert-sep" aria-hidden="true">·</span><span class="alert-flow mono">${flowText}</span>` : ''}
          </span>
          <span class="alert-row-meta mono">${metaParts.join(' · ')}</span>
        </span>
        <span class="alert-row-side">
          <strong class="alert-score">${escapeHtml(sideValue)}</strong>
          <span class="alert-score-label">${escapeHtml(sideLabel)}</span>
        </span>
      </summary>
      <div class="alert-inspector">
        <div class="alert-inspector-inner">
          <p class="alert-summary-text">${escapeHtml(summarizeAlertAction(category, first.source_mode))}</p>
          <div class="alert-facts">
            <span><strong>Record</strong> ${recordRange}</span>
            <span><strong>Batch</strong> #${escapeHtml(first.batch_id)}</span>
            ${hasConfidence ? `<span><strong>Confidence</strong> ${escapeHtml(formatConfidence(first.confidence))}</span>` : ''}
            <span><strong>AE error / cutoff</strong> ${escapeHtml(aePair)}</span>
            <a class="alert-link" href="/detection">Inspect in Detection &amp; History →</a>
          </div>
        </div>
      </div>
    </details>`;
  }).join('') || '<p class="empty">No recent records match this outcome.</p>';

  wireAlertAccordions(list);

  if (focusedGroup) {
    const group = [...list.querySelectorAll('details[data-group]')].find((item) => item.dataset.group === focusedGroup);
    const summary = group?.querySelector(':scope > summary');
    (summary || suspiciousFilters.querySelector('[aria-pressed="true"]')).focus();
  }
  list.setAttribute('aria-busy', 'false');
}

/* Interruptible accordion transitions for <details class="alert-row"> rows.
   Measures inner height so CSS transitions remain crisp and reversible,
   while keeping keyboard Enter/Space toggles instant. */
function wireAlertAccordions(container) {
  for (const details of container.querySelectorAll('details.alert-row')) {
    const summary = details.querySelector(':scope > summary');
    const panel = details.querySelector(':scope > .alert-inspector');
    if (!summary || !panel) continue;
    let phase = null; // 'opening' | 'closing' | null
    let finishTimer = null;

    const cleanup = () => {
      clearTimeout(finishTimer);
      phase = null;
      panel.style.height = '';
      panel.style.opacity = '';
    };

    summary.addEventListener('click', (event) => {
      if (event.detail === 0 || (PREFERS_REDUCED_MOTION && PREFERS_REDUCED_MOTION.matches)) {
        cleanup();
        return;
      }
      event.preventDefault();
      clearTimeout(finishTimer);

      const opening = phase === 'closing' || (phase === null && !details.open);
      if (opening) {
        const startHeight = phase === 'closing' ? panel.getBoundingClientRect().height : 0;
        const startOpacity = phase === 'closing' ? parseFloat(getComputedStyle(panel).opacity) || 0 : 0;
        details.open = true;
        const targetHeight = panel.scrollHeight;
        panel.style.height = `${startHeight}px`;
        panel.style.opacity = String(startOpacity);
        panel.getBoundingClientRect();
        phase = 'opening';
        panel.style.height = `${targetHeight}px`;
        panel.style.opacity = '1';
        finishTimer = setTimeout(cleanup, 220);
      } else {
        const startHeight = panel.getBoundingClientRect().height;
        panel.style.height = `${startHeight}px`;
        panel.style.opacity = '1';
        panel.getBoundingClientRect();
        phase = 'closing';
        panel.style.height = '0px';
        panel.style.opacity = '0';
        finishTimer = setTimeout(() => {
          details.open = false;
          cleanup();
        }, 220);
      }
    });
  }
}

document.getElementById('outcome-list')?.addEventListener('click', ({ target }) => {
  const item = target.closest('li[data-outcome]');
  if (item) handleOutcomeSelect(item.dataset.outcome);
});
document.getElementById('outcome-list')?.addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' && event.key !== ' ') return;
  const item = event.target.closest('li[data-outcome]');
  if (!item) return;
  event.preventDefault();
  handleOutcomeSelect(item.dataset.outcome);
});

suspiciousFilters.addEventListener('click', ({ target }) => {
  const button = target.closest('button[data-outcome]');
  if (button) renderSuspiciousActivity(suspiciousRows, button.dataset.outcome);
});

async function refreshSuspiciousActivity(rows) {
  const status = document.getElementById('suspicious-status');
  const version = scopeVersion;
  try {
    if (!Array.isArray(rows)) {
      // A backend process started before the scoped feed existed still serves
      // detection history. That answer covers every source and period, so it
      // is labelled as such and dropped if the scope changed while it loaded.
      const history = await api('/api/detections?status=ANOMALY&limit=10');
      if (version !== scopeVersion) return;
      rows = history.items.slice().sort((left, right) =>
        right.detected_at.localeCompare(left.detected_at) || right.id - left.id);
      status.textContent = 'Legacy backend answer: these alerts cover every source and period.';
      status.classList.remove('hidden');
    } else {
      status.classList.add('hidden');
    }
    suspiciousRows = rows;
    const selected = suspiciousFilters.querySelector('[aria-pressed="true"]');
    renderSuspiciousActivity(rows, selected.dataset.outcome);
  } catch {
    if (suspiciousKey === null) {
      const list = document.getElementById('suspicious-list');
      list.innerHTML = '<p class="empty">Recent detection alerts are unavailable.</p>';
      list.setAttribute('aria-busy', 'false');
    } else {
      status.textContent = 'Could not refresh the alerts. Showing the last loaded results.';
      status.classList.remove('hidden');
    }
  }
}

/* Operational states only. A loaded model does not prove successful inference
   or live capture, and no state says the network is safe. */
function renderStatus(data) {
  const model = data.model || {};
  const monitor = data.monitor || {};
  const element = document.getElementById('model-status');
  if (model.available) {
    element.innerHTML = statusPill(true, 'Bundle loaded', 'Unavailable');
  } else {
    element.innerHTML = statusPill(false, 'Loaded', 'Model bundle missing');
    const box = document.getElementById('alert-box');
    box.className = 'alert warn';
    box.innerHTML = `Model inference is unavailable, so upload and live monitoring are
      disabled. ${escapeHtml(model.message)} <button class="btn small secondary" id="reload-model">Retry loading</button>`;
    document.getElementById('reload-model')?.addEventListener('click', async () => {
      const status = await api('/api/model/reload', { method: 'POST' }).catch((error) => ({
        available: false, message: error.message,
      }));
      if (status.available) {
        box.className = 'alert success';
        box.textContent = 'Model bundle loaded successfully.';
        toast('Model bundle loaded');
      }
    });
  }

  const monitorStatus = document.getElementById('monitor-status');
  if (monitor.running) {
    const simulated = monitor.origin === 'simulated' ? ' · simulated (test)' : '';
    monitorStatus.innerHTML = `<span class="badge ok"><span class="dot live"></span>Capturing on ${escapeHtml(monitor.interface || '')}${simulated}</span>`;
  } else if (monitor.last_error) {
    monitorStatus.innerHTML = `<span class="badge bad" title="Last capture error">${escapeHtml(monitor.last_error)}</span>`;
  } else {
    monitorStatus.innerHTML = '<span class="badge muted">Stopped</span>';
  }
  setText('last-inference', data.summary.last_detection
    ? formatTime(data.summary.last_detection) : '—');
}

function renderDashboard(data) {
  const summary = data.summary;
  const kpis = data.kpis || {};
  renderKpis(summary, kpis, data.scope || { source: 'all', range: 'all' });
  renderStatus(data);
  renderOutcomes(summary);
  const activity = Array.isArray(data.activity) ? { bucket_seconds: 3600, buckets: [] } : data.activity;
  drawActivity(activity, summary);
  drawSuspiciousTrend(activity, summary);
  renderCategories(data.attack_categories || []);
  drawDevices(kpis, summary);
}

async function refresh() {
  const version = scopeVersion;
  requestsInFlight += 1;
  const updateBadge = document.getElementById('last-update');
  try {
    const data = await api(`/api/dashboard?source=${scope.source}&range=${scope.range}`);
    // The selection changed while this was loading; the newer request shows its own answer.
    if (version !== scopeVersion) return;
    raiseAnomalyAlerts(data.recent);
    lastDashboard = data;
    lastRefreshAt = new Date();
    renderDashboard(data);
    kpiGrid.setAttribute('aria-busy', 'false');
    updateBadge.className = 'chart-freshness';
    updateBadge.textContent = `Updated ${formatClock(lastRefreshAt, { zone: true })}`;
    await refreshSuspiciousActivity(data.recent_suspicious);
  } catch (error) {
    if (version !== scopeVersion) return;
    kpiGrid.setAttribute('aria-busy', 'false');
    const list = document.getElementById('suspicious-list');
    if (list.getAttribute('aria-busy') === 'true') {
      list.innerHTML = '<p class="empty">Recent detection alerts are unavailable.</p>';
      list.setAttribute('aria-busy', 'false');
    }
    updateBadge.className = 'badge bad';
    if (lastDashboard) {
      // Keep the last valid data on screen, clearly marked as stale.
      updateBadge.textContent = `last update ${formatClock(lastRefreshAt, { zone: true })} · refresh failed`;
    } else {
      updateBadge.textContent = 'refresh failed';
    }
    toast(error.message, 'error');
  } finally {
    requestsInFlight -= 1;
  }
}

function renderModelSummary(report) {
  const card = document.getElementById('model-summary-card');
  if (!card) return;
  const hybrid = report?.metrics?.hybrid;
  const binary = hybrid?.binary;
  if (!binary) {
    card.classList.add('hidden');
    return;
  }

  const classCount = Object.keys(hybrid.test_class_counts || {}).length || (hybrid.multiclass?.classes?.length ?? 0);
  const rowsText = Number.isFinite(hybrid.test_rows) ? `${formatNumber(hybrid.test_rows)} held-out flows` : 'held-out flows';
  const classesText = classCount ? ` across all ${formatNumber(classCount)} classes` : '';
  const runText = hybrid.run_id ? ` · Offline run ${hybrid.run_id}` : ' · Offline evaluation';
  setText('model-summary-sub', `Benchmarked on ${rowsText}${classesText}${runText}`);

  const graphCount = Array.isArray(report.graphs) ? report.graphs.length : 0;
  setText('model-summary-link', graphCount ? `All ${formatNumber(graphCount)} Evaluation Graphs ↗` : 'Model Evaluation ↗');

  setText('eval-sum-accuracy', formatPercent(binary.accuracy, 2));
  setText('eval-sum-precision', formatPercent(binary.macro_precision, 2));
  setText('eval-sum-recall', formatPercent(binary.macro_recall, 2));
  setText('eval-sum-f1', formatPercent(binary.macro_f1, 2));
  setText('eval-sum-auc', formatMetric(binary.roc_auc, 4));
  setText('eval-sum-fpr', formatPercent(binary.false_positive_rate, 2));

  const localMeasurements = Array.isArray(report.local_cpu_latency?.measurements)
    ? report.local_cpu_latency.measurements.filter((item) => item.model === 'hybrid')
    : [];
  const evalMeasurements = Array.isArray(hybrid.latency)
    ? hybrid.latency.filter((item) => item.model === 'hybrid')
    : [];
  const sourceList = localMeasurements.length ? localMeasurements : evalMeasurements;
  const batched = sourceList.filter((item) => item.batch_size > 1).sort((a, b) => a.batch_size - b.batch_size)[0];
  const single = sourceList.find((item) => item.batch_size === 1);
  const chosen = batched || single || sourceList[0];
  const latencyItem = document.getElementById('eval-sum-latency-item');
  if (chosen && Number.isFinite(chosen.median_batch_ms_per_row)) {
    const label = localMeasurements.length
      ? (chosen.batch_size > 1 ? `Median CPU Latency (batch ${chosen.batch_size})` : 'Median CPU Latency')
      : `Median Latency (batch ${chosen.batch_size})`;
    setText('eval-sum-latency-label', label);
    setText('eval-sum-latency', chosen.batch_size > 1
      ? `${chosen.median_batch_ms_per_row.toFixed(2)} ms / row`
      : `${chosen.median_batch_ms_per_row.toFixed(2)} ms`);
    if (latencyItem) {
      latencyItem.title = single && Number.isFinite(single.median_batch_ms)
        ? `Single-flow median: ${single.median_batch_ms.toFixed(2)} ms · Two-stage hybrid inference`
        : 'Two-stage hybrid inference median latency';
    }
  } else {
    setText('eval-sum-latency-label', 'Median CPU Latency');
    setText('eval-sum-latency', '—');
  }

  card.classList.remove('hidden');
}

async function loadEvaluationSummary() {
  try {
    const report = await api('/api/evaluation');
    renderModelSummary(report);
  } catch { /* Keep the offline benchmark card hidden when evaluation artifacts cannot be read. */ }
}

refresh();
loadEvaluationSummary();
// A slow answer is waited for; polls never pile up behind it.
setInterval(() => { if (!requestsInFlight) refresh(); }, 5000);
// Chart colors live inside each dataset, so a theme switch rebuilds every chart
// from the last successful answer instead of refetching it.
document.addEventListener('themechange', () => {
  destroyCharts();
  skipNextChartAnimation = true;
  if (lastDashboard) renderDashboard(lastDashboard);
  skipNextChartAnimation = false;
  if (suspiciousRows.length) {
    const selected = suspiciousFilters.querySelector('[aria-pressed="true"]');
    renderSuspiciousActivity(suspiciousRows, selected.dataset.outcome);
  }
});
