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
const connectionScope = { outcome: 'all', order: 'volume', page: 1, size: 6 };
const scopeControls = document.getElementById('scope-controls');
const sourceSelect = document.getElementById('source-select');
const kpiGrid = document.getElementById('kpi-grid');
const SOURCE_NAMES = { all: 'all sources', csv: 'CSV uploads', live: 'live capture', simulated: 'simulated devices (test)' };
const RANGE_NAMES = { '1h': 'last hour', '24h': 'last 24 hours', '7d': 'last 7 days',
                      '30d': 'last 30 days', all: 'all time' };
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
const BUCKET_NAMES = { 300: '5 minutes', 3600: 'hour', 21600: '6 hours', 86400: 'day', 604800: 'week' };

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
    ? 'No traffic'
    : !kpis.devices ? 'No local IPs'
    : attackSources ? `${formatNumber(attackSources)} attack sources` : '0 attack sources');

  setText('kpi-records', formatNumber(total));
  setText('kpi-records-sub', total
    ? `${formatNumber(summary.normal)} normal · ${formatNumber(summary.anomalous)} flagged`
    : 'Upload CSV or capture');

  // Many records can belong to one attack, so they are grouped into events on the server.
  setText('kpi-events', count(kpis.attack_events));
  setText('kpi-events-sub', !total
    ? 'No events'
    : summary.attacks ? `${formatNumber(summary.attacks)} records · Filter ↓` : '0 attack records');
  setCardTone('kpi-events-card', kpis.attack_events > 0 ? 'attack' : '');
  if (kpis.attack_event_gap_seconds) {
    document.getElementById('kpi-events-card').title = 'One attack event: attack records of one attack type from one device '
      + `(or one CSV upload) that follow each other within ${kpis.attack_event_gap_seconds} seconds. Click to view recently flagged traffic.`;
  }

  // Anomalies without a reported attack are records, not events: isolated anomalies of a live
  // capture (single unusual batches) and anomalies the classifier matched to no attack type.
  setText('kpi-unclassified', formatNumber(summary.unclassified));
  setText('kpi-unclassified-sub', !total
    ? 'No records'
    : summary.unclassified
      ? (summary.isolated ? `${formatNumber(summary.isolated)} isolated · Filter ↓` : 'Anomalies · Filter ↓')
    : summary.anomalous ? 'Flagged records matched an attack type' : '0 flagged');
  setCardTone('kpi-unclassified-card', summary.unclassified > 0 ? 'warn' : '');

  // Affected devices: local addresses seen in flagged records. Association is
  // appearance in flagged traffic, never a confirmed role or compromise.
  const affected = kpis.affected_device_count;
  setText('kpi-affected', Number.isFinite(affected) && (affected > 0 || !total)
    ? formatNumber(affected) : '—');
  setText('kpi-affected-sub', !total
    ? 'No devices'
    : Number.isFinite(affected) && affected > 0
      ? `${formatNumber(affected)} / ${formatNumber(kpis.devices || affected)} observed ↓`
      : '0 in alerts');
  setCardTone('kpi-affected-card', '');

  // Anomaly rate = (attack records + unclassified anomaly records) / analyzed records.
  // Both outcomes are anomalies and mutually exclusive, which is what summary.anomaly_rate holds.
  setText('kpi-rate', summary.anomaly_rate == null ? 'N/A' : formatPercent(summary.anomaly_rate, 2));
  setText('kpi-rate-sub', summary.anomaly_rate == null
    ? 'No records'
    : `${formatNumber(summary.anomalous)} / ${formatNumber(total)}`);
  setCardTone('kpi-rate-card', '');

  // Record counts in the source dropdown cover the selected period.
  const bySource = kpis.records_by_source || {};
  sourceSelect.value = scope.source;
  for (const option of sourceSelect.options) {
    const records = option.value === 'all'
      ? Object.values(bySource).reduce((sum, value) => sum + value, 0)
      : bySource[option.value];
    option.textContent = `${option.dataset.label} ${count(records)}`;
  }
  // Records judged while the live monitor learned normal traffic have no verdict and are
  // left out of every figure; the scope line says how many, so the totals stay explainable.
  const learning = summary.judged_while_learning || 0;
  setText('scope-summary', `Showing ${SOURCE_NAMES[applied.source]} · ${RANGE_NAMES[applied.range]}`
    + (applied.since ? ` (since ${formatTime(applied.since)})` : '')
    + (applied.source === 'all' && bySource.simulated ? ' · includes simulated test traffic' : '')
    + (learning ? ` · ${formatNumber(learning)} ${learning === 1 ? 'record' : 'records'} checked while learning normal traffic not counted` : ''));
}

function handleKpiAction(action) {
  if (action === 'attack' || action === 'unclassified') {
    focusSuspiciousOutcome(action);
  } else if (action === 'devices') {
    document.getElementById('devices-chart-box')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
}

kpiGrid.addEventListener('click', ({ target }) => {
  const tile = target.closest('[data-kpi-action]');
  if (tile) handleKpiAction(tile.dataset.kpiAction);
});
kpiGrid.addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' && event.key !== ' ') return;
  const tile = event.target.closest('[data-kpi-action]');
  if (!tile) return;
  event.preventDefault();
  handleKpiAction(tile.dataset.kpiAction);
});

scopeControls.addEventListener('click', ({ target }) => {
  const button = target.closest('button[data-scope]');
  if (!button || button.getAttribute('aria-pressed') === 'true') return;
  scope[button.dataset.scope] = button.dataset.value;
  connectionScope.page = 1;
  for (const option of button.parentElement.querySelectorAll('button')) {
    option.setAttribute('aria-pressed', String(option === button));
  }
  scopeVersion += 1;
  kpiGrid.setAttribute('aria-busy', 'true');
  refresh();
});

sourceSelect.addEventListener('change', () => {
  scope.source = sourceSelect.value;
  connectionScope.page = 1;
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
  const hasRecords = summary.total > 0 && buckets.length > 0 && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !hasRecords);
  empty.classList.toggle('hidden', hasRecords);
  empty.textContent = summary.total ? 'The chart could not be loaded.' : 'No analyzed records in this selection.';
  if (!hasRecords) {
    setText('activity-note', 'Records grouped by processing time (IST)');
    charts['traffic-chart']?.destroy();
    delete charts['traffic-chart'];
    return;
  }

  const starts = buckets.map((row) => Date.parse(row.start));
  const labels = starts.map((ms) => bucketLabel(ms, widthMs));
  const totals = buckets.map(({ normal, unclassified, attacks }) => normal + unclassified + attacks);
  const flagged = buckets.map(({ unclassified, attacks }) => unclassified + attacks);
  const bucketName = BUCKET_NAMES[widthMs / 1000] || 'bucket';
  setText('activity-note', `Records per ${bucketName} · By processing time (IST)`);

  const palette = chartPalette();
  // One or two time buckets make no line (the first minutes of a capture, one uploaded file):
  // the values are then drawn as points, set in from the edges of the chart.
  const sparse = buckets.length < 3;
  drawChart('traffic-chart', 'line', {
    type: 'line',
    plugins: [hoverCrosshairPlugin],
    data: {
      labels,
      datasets: [
        {
          label: 'Records checked',
          data: totals,
          borderColor: palette.series,
          backgroundColor: (context) => areaGradient(context, palette),
          borderWidth: 2,
          cubicInterpolationMode: 'monotone',
          pointRadius: sparse ? 4 : 0,
          pointBackgroundColor: palette.series,
          pointHitRadius: 14,
          pointHoverRadius: 5,
          pointHoverBackgroundColor: palette.series,
          pointHoverBorderColor: palette.tooltipBg,
          pointHoverBorderWidth: 2,
          fill: true,
        },
        {
          label: 'Flagged records',
          data: flagged,
          borderColor: palette.anomaly,
          backgroundColor: 'transparent',
          borderWidth: 2,
          cubicInterpolationMode: 'monotone',
          pointRadius: sparse ? 4 : 0,
          pointBackgroundColor: palette.anomaly,
          pointHitRadius: 14,
          pointHoverRadius: 5,
          pointHoverBackgroundColor: palette.anomaly,
          pointHoverBorderColor: palette.tooltipBg,
          pointHoverBorderWidth: 2,
          fill: false,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      layout: { padding: { top: 8 } },
      interaction: { mode: 'index', intersect: false },
      onClick: (event, elements) => {
        if (!elements.length) return;
        const flaggedItem = elements.find((el) => el.datasetIndex === 1);
        if (flaggedItem) focusSuspiciousOutcome('all');
      },
      onHover: (event, elements) => {
        if (event.native?.target) event.native.target.style.cursor = elements.length ? 'pointer' : 'default';
      },
      scales: {
        x: { offset: sparse, border: { display: false }, grid: { display: false }, ticks: { maxTicksLimit: 8, maxRotation: 0, padding: 8 } },
        y: { beginAtZero: true, grace: '10%', border: { display: false }, grid: { tickLength: 0 }, ticks: { precision: 0, padding: 8, callback: formatCompactTick } },
      },
      plugins: {
        legend: { position: 'bottom' },
        tooltip: {
          caretPadding: 10,
          callbacks: {
            footer: (items) => {
              const row = items[0] ? buckets[items[0].dataIndex] : null;
              if (!row) return '';
              return `${formatNumber(row.normal)} normal · ${formatNumber(row.attacks)} suspected attacks · ${formatNumber(row.unclassified)} unconfirmed`;
            },
          },
        },
      },
    },
  });
}

/* The three mutually exclusive outcomes for the selected source and period. */
function renderTrafficOutcomes(summary, breakdown = [], events = [], gapSeconds = 60, protocolMatrix = {}) {
  const container = document.getElementById('traffic-outcomes');
  const empty = document.getElementById('outcome-empty');
  const note = document.getElementById('outcome-note');
  const overview = document.getElementById('outcome-summary');
  const total = summary.total || 0;
  container.classList.toggle('hidden', !total);
  empty.classList.toggle('hidden', Boolean(total));
  overview.classList.toggle('hidden', !total);
  if (!total) {
    container.innerHTML = '';
    overview.innerHTML = '';
    note.textContent = 'Waiting for analyzed traffic';
    return;
  }

  const pct = (value) => (value > 0 && value / total < 0.001 ? '<0.1%' : formatPercent(value / total, 1));
  const flagged = summary.anomalous || 0;
  note.innerHTML = `<span>${formatNumber(total)} records analyzed</span>
    <span class="outcome-flagged${flagged ? ' has-flags' : ''}"><strong>${escapeHtml(pct(flagged))} flagged</strong> · ${formatNumber(flagged)} records</span>`;

  const rows = [
    {
      action: 'normal',
      tone: 'normal',
      label: 'Normal traffic',
      summaryLabel: 'Normal',
      desc: 'No anomaly detected by the model',
      count: summary.normal || 0,
      title: 'View normal records in Detection & History',
      detailAction: 'View normal records',
      arrow: '↗',
    },
    {
      action: 'attack',
      tone: 'attack',
      label: 'Suspected attacks',
      summaryLabel: 'Suspected attacks',
      desc: 'Flagged and matched to an attack type',
      count: summary.attacks || 0,
      title: 'View recent suspected attack alerts',
      detailAction: 'View recent suspected attacks',
      arrow: '↓',
    },
    {
      action: 'unclassified',
      tone: 'unclassified',
      label: 'Unconfirmed anomalies',
      summaryLabel: 'Unconfirmed',
      desc: 'Unusual traffic without a reported attack',
      count: summary.unclassified || 0,
      title: 'View recent unconfirmed anomalies',
      arrow: '↓',
    },
  ];

  overview.innerHTML = rows.map((row) => `<li class="outcome-summary-item">
    <span class="outcome-summary-label"><i class="outcome-summary-dot ${row.tone}" aria-hidden="true"></i>${row.summaryLabel}</span>
    <span class="outcome-summary-value"><strong>${formatNumber(row.count)}</strong><span>(${escapeHtml(pct(row.count))})</span></span>
  </li>`).join('');

  const panels = {
    normal: normalProtocolTable(protocolMatrix, summary.normal || 0),
    attack: attackTypeTable(breakdown, events, summary.attacks || 0, gapSeconds),
  };
  container.innerHTML = `
    <div class="outcome-proportion-bar" role="group" aria-label="Share of traffic by detection result">
      ${rows.filter((row) => row.count > 0).map((row) => `
        <button type="button" class="outcome-seg ${row.tone}"
                data-outcome-action="${row.action}"
                style="flex:${row.count} 1 0%"
                aria-label="${row.label}: ${formatNumber(row.count)} (${escapeHtml(pct(row.count))})"
                title="${row.label}: ${formatNumber(row.count)} (${escapeHtml(pct(row.count))})"></button>
      `).join('')}
    </div>
    <div class="outcome-rows">
      ${rows.map((row) => {
        const content = `
          <span class="outcome-meta">
            <span class="outcome-name">${row.label}</span>
            <span class="outcome-desc">${row.desc}</span>
          </span>
          <span class="outcome-row-right">
            <span class="outcome-count">${formatNumber(row.count)}</span>
            <span class="outcome-share">${escapeHtml(pct(row.count))}</span>
          </span>`;
        if (panels[row.action]) {
          // Retain disclosure state when the dashboard polls for new records.
          const expanded = container.querySelector(`details.outcome-detail.${row.tone}`)?.open ?? (row.action === 'attack');
          return `<details class="outcome-detail ${row.tone}"${expanded ? ' open' : ''}>
            <summary class="outcome-row ${row.tone}">
              ${content}<span class="outcome-chevron" aria-hidden="true"></span>
            </summary>
            ${panels[row.action]}
            <button type="button" class="outcome-detail-link" data-outcome-action="${row.action}">${row.detailAction} <span aria-hidden="true">${row.arrow}</span></button>
          </details>`;
        }
        return `<button type="button" class="outcome-row ${row.tone}" data-outcome-action="${row.action}" title="${row.title}">
          ${content}<span class="outcome-arrow" aria-hidden="true">${row.arrow}</span>
        </button>`;
      }).join('')}
    </div>`;
}

/* Normal records grouped by the protocols already reported in the verdict matrix. */
function normalProtocolTable(matrix, normalTotal) {
  if (!normalTotal) return '';
  const normal = (Array.isArray(matrix?.rows) ? matrix.rows : []).find((row) => row.kind === 'normal');
  const protocols = Object.entries(normal?.counts || {})
    .filter(([, count]) => count > 0)
    .sort(([firstName, firstCount], [secondName, secondCount]) => secondCount - firstCount || firstName.localeCompare(secondName));
  if (!protocols.length) return '<p class="outcome-protocol-empty">Protocol breakdown unavailable for this selection.</p>';

  return `<div class="outcome-table-wrap">
    <table class="outcome-protocols" aria-label="Normal traffic by protocol">
      <thead><tr>
        <th scope="col">Protocol</th>
        <th scope="col">Records</th>
        <th scope="col">Share of normal records</th>
      </tr></thead>
      <tbody>${protocols.map(([protocol, count]) => {
        const share = count / normalTotal;
        const shareLabel = share < 0.001 ? '<0.1%' : formatPercent(share, 1);
        return `<tr>
          <th scope="row"${protocol === 'OTHER' ? ' title="Other protocols or records stored without a protocol"' : ''}>${escapeHtml(protocol)}</th>
          <td>${formatNumber(count)}</td>
          <td><span class="outcome-share-cell">
            <span class="outcome-type-track" aria-hidden="true"><span style="width:${Math.min(100, share * 100).toFixed(2)}%"></span></span>
            <span class="outcome-share">${escapeHtml(shareLabel)}</span>
          </span></td>
        </tr>`;
      }).join('')}</tbody>
    </table>
  </div>`;
}

/* Breakdown of suspected attack records; percentages use the attack total. */
function attackTypeTable(breakdown, events, attacks, gapSeconds) {
  const types = (Array.isArray(breakdown) ? breakdown : []).filter((row) => row.count > 0);
  if (!types.length || !attacks) return '';
  const incidents = new Map((Array.isArray(events) ? events : []).map((row) => [row.category, row.count]));
  const palette = chartPalette();
  return `<div class="outcome-table-wrap" role="region" aria-label="Suspected attack breakdown" tabindex="0">
    <table role="table" class="outcome-types" aria-label="Suspected attacks by type">
      <thead role="rowgroup"><tr role="row">
        <th role="columnheader" scope="col">Attack type</th>
        <th role="columnheader" scope="col">Records</th>
        <th role="columnheader" scope="col" title="A burst of records of one type from one device with no pause of ${gapSeconds} seconds">Incidents</th>
        <th role="columnheader" scope="col">Avg. confidence</th>
        <th role="columnheader" scope="col" title="Share of suspected attack records">Attack record share</th>
      </tr></thead>
      <tbody role="rowgroup">${types.map((row) => {
        const bursts = incidents.get(row.category);
        const share = row.count / attacks;
        const category = escapeHtml(row.category);
        const confidence = Number.isFinite(row.avg_confidence) ? formatConfidence(row.avg_confidence) : '—';
        const shareLabel = share < 0.001 ? '<0.1%' : formatPercent(share, 1);
        return `<tr role="row" data-category="${category}">
          <th role="rowheader" scope="row"><button type="button" class="outcome-type" data-category="${category}" title="Inspect ${category} records">
            <i class="outcome-type-swatch" aria-hidden="true" style="background-color:${palette.categories[row.category] || palette.fallback}"></i>
            <span class="outcome-type-name">${category}</span>
          </button></th>
          <td role="cell" data-label="Records">${formatNumber(row.count)}</td>
          <td role="cell" data-label="Incidents">${Number.isFinite(bursts) ? formatNumber(bursts) : '—'}</td>
          <td role="cell" data-label="Avg. confidence">${escapeHtml(confidence)}</td>
          <td role="cell" data-label="Record share"><span class="outcome-share-cell">
            <span class="outcome-type-track" aria-hidden="true"><span style="width:${Math.min(100, share * 100).toFixed(2)}%"></span></span>
            <span class="outcome-share">${escapeHtml(shareLabel)}</span>
          </span></td>
        </tr>`;
      }).join('')}</tbody>
    </table>
  </div>`;
}

/* Every record of the selection by verdict (rows) and protocol (columns). The first two rows,
   normal traffic and unconfirmed anomalies, are there on any network; each attack type adds a
   row. A row is shaded in its own colour, darker for more records on a logarithmic scale, so
   a few attack records stay visible beside thousands of normal ones. */
const MATRIX_ROWS = {
  normal: { label: 'Normal', tone: 'normal', noun: 'normal records' },
  unclassified: { label: 'Unconfirmed', tone: 'unclassified', noun: 'unconfirmed anomalies' },
};

function drawProtocolHeatmap(matrix, summary) {
  const container = document.getElementById('protocol-heatmap');
  const empty = document.getElementById('heatmap-empty');
  const protocols = Array.isArray(matrix?.protocols) ? matrix.protocols : [];
  const rows = Array.isArray(matrix?.rows) ? matrix.rows : [];
  const hasData = protocols.length > 0 && rows.length > 0 && Boolean(summary.total);
  container.classList.toggle('hidden', !hasData);
  empty.classList.toggle('hidden', hasData);
  if (!hasData) {
    container.innerHTML = '';
    setText('heatmap-note', 'Normal and flagged records by protocol · Select a cell to inspect');
    return;
  }

  const attackRows = rows.filter((row) => row.kind === 'attack');
  const shown = rows.filter((row) => row.kind !== 'attack').map((row) => ({ ...row, ...MATRIX_ROWS[row.kind] }));
  if (attackRows.length) {
    attackRows.forEach((row) => shown.push({
      ...row, label: row.category, tone: 'attack', noun: `${row.category} suspected attack records`,
    }));
  } else {
    // No attack is information too: the row says so for every protocol.
    shown.push({
      kind: 'attack', category: null, label: 'Suspected attacks', tone: 'attack', noun: 'suspected attack records',
      total: 0, counts: {},
    });
  }

  const maxCell = Math.max(1, ...shown.flatMap((row) => protocols.map((proto) => row.counts?.[proto] || 0)));
  const logMax = Math.log10(maxCell + 1);
  const tierOf = (count) => {
    if (!count) return 'tier-0';
    const norm = Math.log10(count + 1) / (logMax || 1);
    if (norm < 0.28) return 'tier-1';
    if (norm < 0.55) return 'tier-2';
    if (norm < 0.80) return 'tier-3';
    return 'tier-4';
  };
  const unnamed = protocols.includes('OTHER') ? ' · OTHER = another protocol or none stored' : '';
  setText('heatmap-note', attackRows.length
    ? `${formatNumber(summary.total)} records · ${attackRows.length} suspected attack ${attackRows.length === 1 ? 'type' : 'types'} across ${protocols.length} network ${protocols.length === 1 ? 'protocol' : 'protocols'} · darker cells contain more records${unnamed}`
    : `${formatNumber(summary.total)} records across ${protocols.length} network ${protocols.length === 1 ? 'protocol' : 'protocols'} · no suspected attacks · darker cells contain more records${unnamed}`);

  const target = (row) => `data-kind="${row.kind}"${row.category ? ` data-category="${escapeHtml(row.category)}"` : ''}`;
  container.innerHTML = `
    <div class="heatmap-grid" role="grid" aria-label="Detection results by network protocol"
         style="grid-template-columns: minmax(104px, auto) repeat(${protocols.length}, minmax(48px, 1fr)) minmax(56px, auto)">
      <div class="heatmap-corner" role="columnheader">Detection result</div>
      ${protocols.map((proto) => `<div class="heatmap-col-head" role="columnheader">${escapeHtml(proto)}</div>`).join('')}
      <div class="heatmap-col-head heatmap-total-head" role="columnheader">Total</div>
      ${shown.map((row) => `
        <button type="button" class="heatmap-row-head tone-${row.tone}" ${target(row)}
                title="${escapeHtml(row.label)}: ${formatNumber(row.total)} ${escapeHtml(row.noun)}. Click to inspect.">
          <i class="heatmap-row-dot" aria-hidden="true"></i>${escapeHtml(row.label)}
        </button>
        ${protocols.map((proto) => {
          const count = row.counts?.[proto] || 0;
          return `<button type="button" class="heatmap-cell tone-${row.tone} ${tierOf(count)}" ${target(row)}
                          aria-label="${escapeHtml(row.label)} on ${escapeHtml(proto)}: ${formatNumber(count)} records"
                          title="${escapeHtml(row.label)} · ${escapeHtml(proto)}: ${formatNumber(count)} ${escapeHtml(row.noun)}">
                    ${count ? escapeHtml(formatCompactTick(count)) : '—'}
                  </button>`;
        }).join('')}
        <div class="heatmap-total" role="gridcell">${formatNumber(row.total)}</div>
      `).join('')}
    </div>`;
}

/* What a click in the matrix opens: the records of that verdict. */
function inspectMatrixCell(kind, category) {
  if (kind === 'normal') openDetectionFilter({ status: 'NORMAL' });
  else if (kind === 'unclassified') focusSuspiciousOutcome('unclassified');
  else inspectAttackCategory(category);
}

function inspectAttackCategory(category) {
  if (!category || category === 'Other') {
    focusSuspiciousOutcome('attack');
  } else {
    openDetectionFilter({ status: 'ANOMALY', category });
  }
}

/* ------------------------------------------------------------------------------------------
   Three panels written for someone who has never seen an intrusion detector. Each asks one
   plain question in its title, answers it in one sentence (the takeaway), names devices by
   what they are instead of by address alone, and puts a word beside every number.
   ------------------------------------------------------------------------------------------ */

/* What each address on the page is, as the server describes it (`addresses` of the answer). */
let addressBook = {};
// "This computer" is only true where the browser runs on the computer that monitors.
const BROWSER_ON_MONITOR = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname);

/* Icon for one end of a connection, by what the server says it is. */
const ENDPOINT_ICONS = {
  monitor: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg>',
  router: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 17h.01M11 17h.01"/><path d="M8 10a6 6 0 0 1 8 0M10.5 12.2a2.5 2.5 0 0 1 3 0"/></svg>',
  file: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 2h9l5 5v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z"/><path d="M14 2v6h6"/></svg>',
};

function endpointIcon(address) {
  const info = addressBook[address] || {};
  if (info.role === 'gateway') return ENDPOINT_ICONS.router;
  if (info.kind === 'internet') return ENDPOINT_ICONS.globe;
  return ENDPOINT_ICONS.monitor;
}

/* What one end of a connection is called, as the server describes it (`addresses` of the answer). */
function endpointName(address) {
  const info = addressBook[address] || {};
  const simulated = String(address).startsWith('127.');
  let name = simulated ? 'Simulated device' : 'Device';
  if (info.name) name = info.name;
  else if (info.role === 'self') name = BROWSER_ON_MONITOR ? 'This computer' : 'Monitoring computer';
  else if (info.role === 'gateway') name = 'Router';
  else if (info.kind === 'internet') name = 'Internet host';
  else if (info.kind === 'group') name = 'Everyone on the network';
  else if (info.kind === 'local' && !simulated) name = 'Local device';
  return `${escapeHtml(name)}${simulated ? '<span class="device-sim-tag">sim</span>' : ''}`;
}

/* One end of a connection as an icon + name over address block. */
function endpointBlock(address) {
  return `<span class="x-end">
    <span class="x-icon" aria-hidden="true">${endpointIcon(address)}</span>
    <span class="x-who">
      <span class="x-name">${endpointName(address)}</span>
      <span class="x-addr">${escapeHtml(address)}</span>
    </span>
  </span>`;
}

const recordsWord = (count) => `${formatNumber(count)} ${count === 1 ? 'record' : 'records'}`;

/* Score levels are relative to the threshold stored with each record. */
const SCORE_BANDS = {
  '<=0.5x': { name: 'Well within limit', range: '≤ 0.5× threshold', level: 'Low', tone: 'low', above: false },
  '0.5-1x': { name: 'Approaching limit', range: '> 0.5× – 1× threshold', level: 'Near limit', tone: 'near', above: false },
  '1-2x': { name: 'Slightly above limit', range: '> 1× – 2× threshold', level: 'Elevated', tone: 'elevated', above: true },
  '2-10x': { name: 'Clearly above limit', range: '> 2× – 10× threshold', level: 'High', tone: 'high', above: true },
  '>10x': { name: 'Far above limit', range: '> 10× threshold', level: 'Very high', tone: 'very-high', above: true },
};

function renderScoreBands(bands, summary, applied = {}) {
  const panel = document.getElementById('score-distribution');
  const note = document.getElementById('score-distribution-note');
  const empty = document.getElementById('score-empty');
  const filter = document.getElementById('score-band-filter');
  const inspect = document.getElementById('score-inspect-alerts');
  const rows = (Array.isArray(bands) ? bands : [])
    .filter((band) => Object.hasOwn(SCORE_BANDS, band.key))
    .map((band) => ({ ...band, ...SCORE_BANDS[band.key], total: band.normal + band.unclassified + band.attacks }));
  rows.sort((first, second) => Object.keys(SCORE_BANDS).indexOf(first.key) - Object.keys(SCORE_BANDS).indexOf(second.key));
  const total = rows.reduce((sum, band) => sum + band.total, 0);
  const hasData = total > 0;
  panel.classList.toggle('hidden', !hasData);
  empty.classList.toggle('hidden', hasData);
  filter.disabled = !hasData;
  inspect.disabled = !summary.anomalous;
  note.textContent = total ? `${recordsWord(total)} compared with their saved detection limits`
    : 'Anomaly scores relative to their detection thresholds';
  empty.textContent = !summary.total ? 'No analyzed records in this selection.' : 'No records with a usable threshold in this selection.';
  if (!hasData) {
    panel.innerHTML = '';
    return;
  }

  const sum = (group, key = 'total') => group.reduce((count, band) => count + band[key], 0);
  const within = sum(rows.filter((band) => !band.above));
  const above = total - within;
  const pct = (count) => (count > 0 && count / total < 0.001 ? '<0.1%' : formatPercent(count / total, 1));
  const metrics = [
    { label: 'Normal traffic', count: sum(rows, 'normal'), tone: 'normal' },
    { label: 'Suspected attacks', count: sum(rows, 'attacks'), tone: 'attack' },
    { label: 'Unconfirmed anomalies', count: sum(rows, 'unclassified'), tone: 'unclassified' },
  ];
  const visible = rows.filter((band) => filter.value === 'all' || (filter.value === 'above' ? band.above : !band.above)).reverse();
  const missing = Math.max(0, (summary.total || 0) - total);
  const historyUrl = (band) => {
    const params = new URLSearchParams({ score_band: band.key });
    if (applied.source && applied.source !== 'all') params.set('source', applied.source);
    if (applied.since) params.set('since', applied.since);
    return `/detection?${params}`;
  };
  panel.innerHTML = `
    <dl class="score-metrics" aria-label="Detection results for records with saved detection limits">
      ${metrics.map((metric) => `<div class="score-metric ${metric.tone}">
        <dt><span class="score-metric-dot" aria-hidden="true"></span>${metric.label}</dt>
        <dd><strong>${formatNumber(metric.count)}</strong> <span class="score-metric-unit">records</span><span class="score-metric-pct">${escapeHtml(pct(metric.count))}</span></dd>
      </div>`).join('')}
    </dl>
    <div class="score-axis">
      <div class="score-axis-graphic" style="--threshold-position:${(within / total * 100).toFixed(4)}%"
           role="img" aria-label="${escapeHtml(pct(within))} at or below the threshold, ${escapeHtml(pct(above))} above it">
        <span class="score-threshold-label">Detection limit (1×)</span>
        <div class="score-axis-track">
          ${rows.filter((band) => band.total > 0).map((band) => `<span class="score-band-tone tone-${band.tone}" style="flex:${band.total} 1 0%" title="${band.name}: ${formatNumber(band.total)} records (${escapeHtml(pct(band.total))})"></span>`).join('')}
        </div>
        <span class="score-threshold-marker" aria-hidden="true"></span>
      </div>
      <div class="score-axis-labels">
        <span><strong>At or below limit</strong><span>${escapeHtml(pct(within))} · ${formatNumber(within)} records</span></span>
        <span><strong>Above limit</strong><span>${escapeHtml(pct(above))} · ${formatNumber(above)} records</span></span>
      </div>
    </div>
    <div class="score-table-wrap">
      <table class="score-table" aria-label="Traffic grouped by score compared with its detection limit" role="table">
        <thead role="rowgroup"><tr role="row">
          <th scope="col" role="columnheader">Traffic score range</th><th scope="col" role="columnheader">Records</th><th scope="col" role="columnheader">% of traffic</th><th scope="col" role="columnheader">Score level</th><th scope="col" role="columnheader">Action</th>
        </tr></thead>
        <tbody role="rowgroup">${visible.map((band) => `<tr role="row" class="score-band-tone tone-${band.tone}">
          <th scope="row" role="rowheader"><span class="score-band-name"><i aria-hidden="true"></i>${band.name}</span><span class="score-band-range">${band.range}</span></th>
          <td role="cell" data-label="Records" class="score-number">${formatNumber(band.total)}</td>
          <td role="cell" data-label="% of traffic" class="score-number">${escapeHtml(pct(band.total))}</td>
          <td role="cell" data-label="Score level"><span class="score-level">${band.level}</span></td>
          <td role="cell" class="score-action-cell">${band.total ? `<a class="btn small secondary score-record-link" href="${escapeHtml(historyUrl(band))}">View records <span aria-hidden="true">↗</span></a>` : '<span class="score-no-records">—</span>'}</td>
        </tr>`).join('')}</tbody>
      </table>
    </div>
    <p class="score-distribution-footnote">A score above 1× the detection limit indicates unusual traffic.${missing ? ` ${recordsWord(missing)} without a usable threshold ${missing === 1 ? 'is' : 'are'} excluded.` : ''}</p>`;
}

/* Directional connections and CSV uploads ranked within the active dashboard scope. */
function renderConversations(conversations, uploads, summary, table) {
  const list = document.getElementById('conversations-ranked');
  const empty = document.getElementById('conversations-empty');
  const note = document.getElementById('conversations-note');
  const notice = document.getElementById('conversations-takeaway');
  const footer = document.getElementById('connections-footer');
  const filter = document.getElementById('connections-filter');
  const sort = document.getElementById('connections-sort');
  const browse = document.getElementById('connections-browse');
  const prev = document.getElementById('connections-prev');
  const next = document.getElementById('connections-next');
  const pairCount = conversations?.count || 0;
  const fileCount = uploads?.count || 0;
  const count = pairCount + fileCount;
  const noun = pairCount && fileCount ? 'entries' : fileCount ? 'files' : 'connections';
  const pairAttacks = conversations?.with_attacks ?? 0;
  const fileAttacks = uploads?.with_attacks ?? 0;
  const withAttacks = pairAttacks + fileAttacks;
  const volume = (row) => row.normal + row.unclassified + row.attacks;
  // Earlier servers still provide the overview's six-row preview.
  const rows = table?.items ?? [
    ...(conversations?.items || []).map((row) => ({ ...row, kind: 'connection', total: volume(row) })),
    ...(uploads?.items || []).map((row) => ({ ...row, kind: 'file', total: volume(row) })),
  ].sort((first, second) => second.total - first.total || second.attacks - first.attacks).slice(0, 6);
  const filteredCount = table?.total ?? count;
  const page = table?.page ?? 1;
  const pages = table?.pages ?? 1;
  const pageSize = table?.page_size ?? 6;
  const order = table?.order || 'volume';
  const hasData = rows.length > 0;
  const hasScopeData = count > 0;
  const entities = [pairCount ? `${formatNumber(pairCount)} ${pairCount === 1 ? 'connection' : 'connections'}` : '',
    fileCount ? `${formatNumber(fileCount)} uploaded ${fileCount === 1 ? 'file' : 'files'}` : ''].filter(Boolean).join(' · ');
  const orderLabels = { volume: 'total records checked', attacks: 'suspected attack records', attack_share: 'suspected attack share' };

  setText('conversations-title', pairCount && fileCount ? 'Network and Uploaded File Activity' : fileCount ? 'Uploaded File Analysis' : 'Network Connection Activity');
  note.textContent = hasScopeData ? `${entities} · Sorted by ${orderLabels[order]}` : 'No connections or uploaded files in this selection';
  notice.className = `connection-notice${withAttacks ? ' has-attacks' : ''}${hasScopeData ? '' : ' hidden'}`;
  const attackFacts = [pairCount ? `${formatNumber(pairAttacks)} of ${formatNumber(pairCount)} ${pairCount === 1 ? 'connection' : 'connections'}` : '',
    fileCount ? `${formatNumber(fileAttacks)} of ${formatNumber(fileCount)} uploaded ${fileCount === 1 ? 'file' : 'files'}` : ''].filter(Boolean).join(' and ');
  notice.innerHTML = withAttacks ? `<span><strong>${escapeHtml(attackFacts)}</strong> ${withAttacks === 1 ? 'contains' : 'contain'} suspected attack records.</span>`
    : '<span>No suspected attack records in the selected connections or files.</span>';
  list.classList.toggle('hidden', !hasData);
  empty.classList.toggle('hidden', hasData);
  footer.classList.toggle('hidden', !hasScopeData);
  empty.textContent = !summary.total ? 'No analyzed records in this selection.'
    : hasScopeData ? 'No connections or files match this outcome filter.' : 'No paired addresses or uploaded files in this selection.';
  const browsing = Boolean(table && pageSize > 6);
  filter.classList.toggle('hidden', !browsing);
  sort.classList.toggle('hidden', !browsing);
  filter.disabled = !browsing || !hasScopeData;
  sort.disabled = !browsing || !hasScopeData;
  browse.classList.toggle('hidden', !table || (!browsing && count <= 6));
  browse.disabled = !table;
  browse.textContent = browsing ? 'Back to overview' : `Browse all ${formatNumber(count)} ${noun} →`;
  prev.disabled = !table || page <= 1;
  next.disabled = !table || page >= pages;
  setText('connections-page-summary', hasData ? `Showing ${formatNumber((page - 1) * pageSize + 1)}–${formatNumber((page - 1) * pageSize + rows.length)} of ${formatNumber(filteredCount)} ${noun}` : `0 matching ${noun}`);
  setText('connections-freshness', lastRefreshAt ? `Updated ${formatClock(lastRefreshAt, { zone: true })}` : '');
  setText('connections-page-indicator', table ? `Page ${page} of ${pages}` : 'Overview preview');
  list.setAttribute('aria-busy', 'false');
  if (!hasData) {
    list.innerHTML = '';
    return;
  }
  list.innerHTML = `<table class="connections-table" aria-label="Connection and file outcomes" role="table">
    <thead role="rowgroup"><tr role="row">
      <th scope="col" role="columnheader">${fileCount ? 'Source / uploaded file' : 'Source device'}</th>
      <th scope="col" role="columnheader" class="connection-arrow-col" aria-label="Direction">→</th>
      <th scope="col" role="columnheader">Destination</th>
      <th scope="col" role="columnheader">Records checked</th>
      <th scope="col" role="columnheader">Suspected attacks (% of records)</th>
    </tr></thead>
    <tbody role="rowgroup">${rows.map((row) => {
      const rowTotal = row.total || volume(row);
      const attackShare = rowTotal ? row.attacks / rowTotal : 0;
      const pct = attackShare > 0 && attackShare < 0.001 ? '<0.1%' : formatPercent(attackShare, 1);
      const source = row.kind === 'file'
        ? `<span class="x-end"><span class="x-icon" aria-hidden="true">${ENDPOINT_ICONS.file}</span><span class="x-who"><span class="x-name">Uploaded file</span><span class="x-addr">${escapeHtml(row.filename || `Upload ${row.batch_id}`)}</span></span></span>`
        : endpointBlock(row.source_ip);
      const destination = row.kind === 'file' ? '<span class="connection-no-destination">—</span>' : endpointBlock(row.destination_ip);
      const finding = row.attacks ? `<span class="connection-finding attack">${formatNumber(row.attacks)} suspected</span>`
        : row.unclassified ? `<span class="connection-finding unclassified">${formatNumber(row.unclassified)} unconfirmed</span>`
        : '<span class="connection-finding normal">All normal</span>';
      return `<tr role="row" title="${formatNumber(row.normal)} normal · ${formatNumber(row.unclassified)} unconfirmed · ${formatNumber(row.attacks)} suspected attack records">
        <th scope="row" role="rowheader" class="connection-source">${source}</th>
        <td role="cell" class="connection-arrow-col" aria-label="${row.kind === 'file' ? 'No destination' : 'Sent to'}">${row.kind === 'file' ? '—' : '→'}</td>
        <td role="cell" class="connection-destination">${destination}</td>
        <td role="cell" class="connection-volume" data-label="Records checked"><strong>${formatNumber(rowTotal)}</strong><span>records</span></td>
        <td role="cell" class="connection-share" data-label="Suspected attack share">
          <div class="connection-share-heading"><div class="connection-findings">${finding}${row.attacks && row.unclassified ? `<span class="connection-other">${formatNumber(row.unclassified)} unconfirmed</span>` : ''}</div><strong>${escapeHtml(pct)}</strong></div>
          <div class="connection-track" aria-hidden="true"><span style="width:${(attackShare * 100).toFixed(2)}%"></span></div>
        </td>
      </tr>`;
    }).join('')}</tbody></table>`;
}

function refreshConnectionTable() {
  scopeVersion += 1;
  document.getElementById('conversations-ranked').setAttribute('aria-busy', 'true');
  refresh();
}

document.getElementById('connections-filter').addEventListener('change', (event) => {
  connectionScope.outcome = event.target.value;
  connectionScope.page = 1;
  refreshConnectionTable();
});
document.getElementById('connections-sort').addEventListener('change', (event) => {
  connectionScope.order = event.target.value;
  connectionScope.page = 1;
  refreshConnectionTable();
});
document.getElementById('connections-browse').addEventListener('click', () => {
  connectionScope.size = connectionScope.size === 6 ? 25 : 6;
  connectionScope.page = 1;
  connectionScope.outcome = 'all';
  connectionScope.order = 'volume';
  document.getElementById('connections-filter').value = 'all';
  document.getElementById('connections-sort').value = 'volume';
  refreshConnectionTable();
});
document.getElementById('connections-prev').addEventListener('click', () => {
  connectionScope.page = Math.max(1, connectionScope.page - 1);
  refreshConnectionTable();
});
document.getElementById('connections-next').addEventListener('click', () => {
  connectionScope.page += 1;
  refreshConnectionTable();
});

/* "Devices on the network" is hidden; the connections card takes the whole row width. */
function renderDeviceList() {
  document.getElementById('devices-card').classList.add('hidden');
  document.getElementById('evidence-row').classList.remove('two-up');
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
  for (const button of suspiciousFilters.querySelectorAll('button[data-outcome]')) {
    button.disabled = false;
    button.setAttribute('aria-pressed', String(button.dataset.outcome === outcome));
    button.querySelector('span').textContent = formatNumber(counts[button.dataset.outcome]);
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
    const title = isUnclassified ? 'Unconfirmed anomaly' : category;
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

document.getElementById('score-inspect-alerts')?.addEventListener('click', () => focusSuspiciousOutcome('all'));
document.getElementById('score-band-filter')?.addEventListener('change', () => {
  if (lastDashboard) renderScoreBands(lastDashboard.error_ratio_buckets || [], lastDashboard.summary, lastDashboard.scope || {});
});

document.getElementById('traffic-outcomes')?.addEventListener('click', ({ target }) => {
  const type = target.closest('[data-category]');
  if (type) {
    inspectAttackCategory(type.dataset.category);
    return;
  }
  const trigger = target.closest('[data-outcome-action]');
  if (trigger) handleOutcomeSelect(trigger.dataset.outcomeAction);
});
document.getElementById('protocol-heatmap')?.addEventListener('click', ({ target }) => {
  const cell = target.closest('[data-kind]');
  if (cell) inspectMatrixCell(cell.dataset.kind, cell.dataset.category);
});
document.getElementById('devices-ranked')?.addEventListener('click', ({ target }) => {
  const row = target.closest('li[data-device]');
  if (row) focusSuspiciousOutcome('all');
});
document.getElementById('devices-ranked')?.addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' && event.key !== ' ') return;
  const row = event.target.closest('li[data-device]');
  if (!row) return;
  event.preventDefault();
  focusSuspiciousOutcome('all');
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
      list.innerHTML = '<p class="empty">Recently flagged traffic is unavailable.</p>';
      list.setAttribute('aria-busy', 'false');
    } else {
      status.textContent = 'Could not refresh the alerts. Showing the last loaded results.';
      status.classList.remove('hidden');
    }
  }
}

function renderModelWarning(model) {
  const box = document.getElementById('alert-box');
  if (model.available) {
    box.className = 'hidden';
    box.textContent = '';
  } else {
    box.className = 'alert warn';
    box.innerHTML = `Model inference is unavailable, so upload and live monitoring are
      disabled. ${escapeHtml(model.message)} <button class="btn small secondary" id="reload-model">Retry loading</button>`;
    document.getElementById('reload-model')?.addEventListener('click', async () => {
      const status = await api('/api/model/reload', { method: 'POST' }).catch((error) => ({
        available: false, message: error.message,
      }));
      if (status.available) {
        box.className = 'hidden';
        box.textContent = '';
        toast('Model available', 'success');
      }
    });
  }
}

function renderDashboard(data) {
  const summary = data.summary;
  const kpis = data.kpis || {};
  renderKpis(summary, kpis, data.scope || { source: 'all', range: 'all' });
  renderModelWarning(data.model || {});
  const activity = Array.isArray(data.activity) ? { bucket_seconds: 3600, buckets: [] } : data.activity;
  drawActivity(activity, summary);
  addressBook = data.addresses || {};
  renderTrafficOutcomes(summary, data.attack_category_breakdown || [], kpis.attack_events_by_type || [],
    kpis.attack_event_gap_seconds, data.verdict_protocol_matrix || {});
  drawProtocolHeatmap(data.verdict_protocol_matrix || {}, summary);
  renderScoreBands(data.error_ratio_buckets || [], summary, data.scope || {});
  renderConversations(data.conversations, data.uploads, summary, data.connection_table);
  renderDeviceList(kpis, summary);
}

async function refresh() {
  const version = scopeVersion;
  requestsInFlight += 1;
  const updateBadge = document.getElementById('last-update');
  try {
    const params = new URLSearchParams({ ...scope, connection_outcome: connectionScope.outcome,
      connection_order: connectionScope.order, connection_page: connectionScope.page, connection_size: connectionScope.size });
    const data = await api(`/api/dashboard?${params}`);
    // The selection changed while this was loading; the newer request shows its own answer.
    if (version !== scopeVersion) return;
    if (data.connection_table) connectionScope.page = data.connection_table.page;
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
    document.getElementById('conversations-ranked').setAttribute('aria-busy', 'false');
    const list = document.getElementById('suspicious-list');
    if (list.getAttribute('aria-busy') === 'true') {
      list.innerHTML = '<p class="empty">Recently flagged traffic is unavailable.</p>';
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
  const rowsText = Number.isFinite(hybrid.test_rows) ? `${formatNumber(hybrid.test_rows)} records` : 'records';
  const classesText = classCount ? ` across all ${formatNumber(classCount)} classes` : '';
  const runText = hybrid.run_id ? ` · Offline run ${hybrid.run_id}` : ' · Offline evaluation';
  setText('model-summary-sub', `CICIoT2023 test set · ${rowsText}${classesText}${runText}`);

  const graphCount = Array.isArray(report.graphs) ? report.graphs.length : 0;
  setText('model-summary-link', graphCount ? `View all ${formatNumber(graphCount)} evaluation graphs ↗` : 'View model evaluation ↗');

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
