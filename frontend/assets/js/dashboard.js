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
      + `(or one CSV upload) that follow each other within ${kpis.attack_event_gap_seconds} seconds. Click to filter Recent detection alerts.`;
  }

  // Anomalies without a reported attack are records, not events: isolated anomalies of a live
  // capture (single unusual batches) and anomalies the classifier matched to no attack type.
  setText('kpi-unclassified', formatNumber(summary.unclassified));
  setText('kpi-unclassified-sub', !total
    ? 'No records'
    : summary.unclassified
      ? (summary.isolated ? `${formatNumber(summary.isolated)} isolated · Filter ↓` : 'Anomalies · Filter ↓')
    : summary.anomalous ? 'All confirmed' : '0 flagged');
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
  const hasRecords = summary.total > 0 && buckets.length > 0 && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !hasRecords);
  empty.classList.toggle('hidden', hasRecords);
  empty.textContent = summary.total ? 'The chart could not be loaded.' : 'No analyzed records in this selection.';
  if (!hasRecords) {
    setText('activity-note', 'Processing time (IST) · Total volume vs. flagged anomalies');
    charts['traffic-chart']?.destroy();
    delete charts['traffic-chart'];
    return;
  }

  const starts = buckets.map((row) => Date.parse(row.start));
  const labels = starts.map((ms) => bucketLabel(ms, widthMs));
  const totals = buckets.map(({ normal, unclassified, attacks }) => normal + unclassified + attacks);
  const flagged = buckets.map(({ unclassified, attacks }) => unclassified + attacks);
  const bucketName = BUCKET_NAMES[widthMs / 1000] || 'bucket';
  setText('activity-note', `Per ${bucketName} · Processing time (IST) · Total volume vs. flagged threats`);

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
          label: 'Total analyzed',
          data: totals,
          borderColor: palette.series,
          backgroundColor: (context) => areaGradient(context, palette),
          borderWidth: 2,
          tension: 0,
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
          label: 'Flagged threats',
          data: flagged,
          borderColor: palette.anomaly,
          backgroundColor: 'transparent',
          borderWidth: 2,
          tension: 0,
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
              return `${formatNumber(row.normal)} normal · ${formatNumber(row.attacks)} attacks · ${formatNumber(row.unclassified)} unconfirmed`;
            },
          },
        },
      },
    },
  });
}

/* The three outcomes of the selection. When there are suspected attacks, their types follow
   the "Suspected attacks" row with records, separate incidents and the classifier's mean
   confidence; without attacks the panel is the same three rows. */
function renderTrafficOutcomes(summary, breakdown = [], events = [], gapSeconds = 60) {
  const container = document.getElementById('traffic-outcomes');
  const empty = document.getElementById('outcome-empty');
  const total = summary.total || 0;
  container.classList.toggle('hidden', !total);
  empty.classList.toggle('hidden', Boolean(total));
  if (!total) {
    container.innerHTML = '';
    setText('outcome-note', 'How analyzed traffic was categorized');
    return;
  }

  const pct = (value) => (value > 0 && value / total < 0.001 ? '<0.1%' : formatPercent(value / total, 1));
  const flaggedRate = pct(summary.anomalous);
  setText('outcome-note', `${formatNumber(total)} records analyzed · ${flaggedRate} flagged`);

  const rows = [
    {
      action: 'normal',
      tone: 'normal',
      label: 'Normal traffic',
      desc: 'Safe — no threat detected',
      count: summary.normal || 0,
      title: 'View Normal records in Detection & History',
    },
    {
      action: 'attack',
      tone: 'attack',
      label: 'Suspected attacks',
      desc: 'Flagged and matched to an attack type',
      count: summary.attacks || 0,
      title: 'Filter Suspected attack alerts below',
    },
    {
      action: 'unclassified',
      tone: 'unclassified',
      label: 'Unconfirmed anomalies',
      desc: 'Unusual, but no attack reported: isolated batches or no attack type matched',
      count: summary.unclassified || 0,
      title: 'Filter Unconfirmed anomalies below',
    },
  ];

  container.innerHTML = `
    <div class="outcome-proportion-bar" role="group" aria-label="Traffic outcomes split">
      ${rows.filter((row) => row.count > 0).map((row) => `
        <button type="button" class="outcome-seg ${row.tone}"
                data-outcome-action="${row.action}"
                style="flex:${row.count} 1 0%"
                aria-label="${row.label}: ${formatNumber(row.count)} (${pct(row.count)})"
                title="${row.label}: ${formatNumber(row.count)} (${pct(row.count)})"></button>
      `).join('')}
    </div>
    <div class="outcome-rows">
      ${rows.map((row) => `
        <button type="button" class="outcome-row" data-outcome-action="${row.action}" title="${row.title}">
          <span class="outcome-row-left">
            <span class="outcome-dot ${row.tone}" aria-hidden="true"></span>
            <span class="outcome-meta">
              <span class="outcome-name">${row.label}</span>
              <span class="outcome-desc">${row.desc}</span>
            </span>
          </span>
          <span class="outcome-row-right">
            <span class="outcome-count">${formatNumber(row.count)}</span>
            <span class="outcome-share">${pct(row.count)}</span>
          </span>
        </button>
        ${row.action === 'attack' ? attackTypeRows(breakdown, events, summary.attacks || 0, gapSeconds) : ''}
      `).join('')}
    </div>`;
}

/* One line per attack type under "Suspected attacks", most records first. */
function attackTypeRows(breakdown, events, attacks, gapSeconds) {
  const types = (Array.isArray(breakdown) ? breakdown : []).filter((row) => row.count > 0);
  if (!types.length || !attacks) return '';
  const incidents = new Map((Array.isArray(events) ? events : []).map((row) => [row.category, row.count]));
  const palette = chartPalette();
  return `<ul class="outcome-types" aria-label="Suspected attacks by type">${types.map((row) => {
    const bursts = incidents.get(row.category) || 0;
    const share = row.count / attacks;
    const details = [
      `${formatNumber(row.count)} ${row.count === 1 ? 'record' : 'records'}`,
      bursts ? `${formatNumber(bursts)} ${bursts === 1 ? 'incident' : 'incidents'}` : null,
      Number.isFinite(row.avg_confidence) ? `${formatConfidence(row.avg_confidence)} confidence` : null,
    ].filter(Boolean).join(' · ');
    return `<li>
      <button type="button" class="outcome-type" data-category="${escapeHtml(row.category)}"
              title="${escapeHtml(row.category)}: ${escapeHtml(details)}. An incident is a burst of records of one type from one device with no pause of ${gapSeconds} seconds. Click to inspect the records.">
        <i class="outcome-type-swatch" aria-hidden="true" style="background-color:${palette.categories[row.category] || palette.fallback}"></i>
        <span class="outcome-type-name">${escapeHtml(row.category)}</span>
        <span class="outcome-type-details">${escapeHtml(details)}</span>
        <span class="outcome-type-track" aria-hidden="true"><span style="width:${Math.max(2, share * 100).toFixed(1)}%"></span></span>
        <span class="outcome-share">${share < 0.001 ? '<0.1%' : formatPercent(share, 1)}</span>
      </button>
    </li>`;
  }).join('')}</ul>`;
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
    setText('heatmap-note', 'Every analyzed record by verdict and protocol · Click a cell to inspect');
    return;
  }

  const attackRows = rows.filter((row) => row.kind === 'attack');
  const shown = rows.filter((row) => row.kind !== 'attack').map((row) => ({ ...row, ...MATRIX_ROWS[row.kind] }));
  if (attackRows.length) {
    attackRows.forEach((row) => shown.push({
      ...row, label: row.category, tone: 'attack', noun: `${row.category} attack records`,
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
    ? `${formatNumber(summary.total)} records · ${attackRows.length} attack ${attackRows.length === 1 ? 'type' : 'types'} × ${protocols.length} ${protocols.length === 1 ? 'protocol' : 'protocols'} · darker = more records${unnamed}`
    : `${formatNumber(summary.total)} records × ${protocols.length} ${protocols.length === 1 ? 'protocol' : 'protocols'} · no suspected attack on any of them · darker = more records${unnamed}`);

  const target = (row) => `data-kind="${row.kind}"${row.category ? ` data-category="${escapeHtml(row.category)}"` : ''}`;
  container.innerHTML = `
    <div class="heatmap-grid" role="grid" aria-label="Records by verdict and protocol"
         style="grid-template-columns: minmax(104px, auto) repeat(${protocols.length}, minmax(48px, 1fr)) minmax(56px, auto)">
      <div class="heatmap-corner" role="columnheader">Verdict</div>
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

/* The name and the address of one end of a connection: "This computer · 192.168.1.20". */
function endpoint(address) {
  const info = addressBook[address] || {};
  const simulated = String(address).startsWith('127.');
  let name = simulated ? 'Simulated device' : 'Device';
  if (info.name) name = info.name;
  else if (info.role === 'self') name = BROWSER_ON_MONITOR ? 'This computer' : 'Monitoring computer';
  else if (info.role === 'gateway') name = 'Router';
  else if (info.kind === 'internet') name = 'Internet host';
  else if (info.kind === 'group') name = 'Everyone on the network';
  else if (info.kind === 'local' && !simulated) name = 'Local device';
  return `<span class="endpoint">
    <span class="endpoint-name">${escapeHtml(name)}${simulated ? '<span class="device-sim-tag">sim</span>' : ''}</span>
    <span class="endpoint-address">${escapeHtml(address)}</span>
  </span>`;
}

/* The finding for one row in words: all normal, some unusual records, or suspected attacks.
   A device says whether it sent the suspected attack records or received them. */
function resultChip(row) {
  if (row.attacks) {
    const sent = row.attacks_sent || 0;
    const received = row.attacks_received || 0;
    let words = `${formatNumber(row.attacks)} suspected attack ${row.attacks === 1 ? 'record' : 'records'}`;
    if (sent && received) words = `Sent ${formatNumber(sent)} and received ${formatNumber(received)} suspected attack records`;
    else if (sent) words = `Suspected attacker · sent ${formatNumber(sent)} attack ${sent === 1 ? 'record' : 'records'}`;
    else if (received) words = `Suspected target · received ${formatNumber(received)} attack ${received === 1 ? 'record' : 'records'}`;
    return `<span class="result-chip high">${words}</span>`;
  }
  if (row.unclassified) {
    return `<span class="result-chip mid">${formatNumber(row.unclassified)} unusual · no attack</span>`;
  }
  return '<span class="result-chip ok">All normal</span>';
}

/* The second line of a row: the finding, then how many records it rests on. */
function findingLine(row, total, verb) {
  const flagged = row.attacks || row.unclassified;
  return `<p class="plain-row-finding">${resultChip(row)}<span class="plain-row-count">${flagged ? 'of ' : ''}${recordsWord(total)} ${verb}</span></p>`;
}

/* The bar of one row: its records by outcome, as long as the row's share of the busiest row. */
function outcomeBar(row, maxVolume) {
  return [
    { cls: 'seg-normal', count: row.normal },
    { cls: 'seg-unclassified', count: row.unclassified },
    { cls: 'seg-attack', count: row.attacks },
  ].filter((segment) => segment.count > 0)
    .map((segment) => `<span class="${segment.cls}" style="width:${Math.max(1, (segment.count / maxVolume) * 100).toFixed(1)}%"></span>`)
    .join('');
}

/* The sentence at the top of a panel. `tone` is ok, mid or high and colours its dot. */
function setTakeaway(id, tone, sentence) {
  const element = document.getElementById(id);
  element.classList.toggle('hidden', !sentence);
  if (!sentence) return;
  element.className = `panel-takeaway ${tone}`;
  if (element.textContent !== sentence) element.textContent = sentence;
}

const recordsWord = (count) => `${formatNumber(count)} ${count === 1 ? 'record' : 'records'}`;
const shareOf = (value, total) => (value > 0 && value / total < 0.001 ? 'under 0.1%' : formatPercent(value / total, 1));

/* "How unusual was the traffic?" Every record has a score (the autoencoder's reconstruction
   error) and was judged against a limit. The five bands say in words how far the score was
   from that limit: two bands inside the normal range, the limit, three bands above it. */
const SCORE_BANDS = {
  '<=0.5x': { name: 'Well within it', detail: 'score under half of the limit' },
  '0.5-1x': { name: 'Close to the limit', detail: 'score between half of the limit and the limit' },
  '1-2x': { name: 'Slightly above', detail: 'score up to twice the limit' },
  '2-10x': { name: 'Clearly above', detail: 'score 2 to 10 times the limit' },
  '>10x': { name: 'Far above', detail: 'score more than 10 times the limit' },
};

function renderScoreBands(bands, summary) {
  const list = document.getElementById('score-bands');
  const empty = document.getElementById('score-empty');
  const rows = (Array.isArray(bands) ? bands : [])
    .map((band) => ({ ...band, total: band.normal + band.unclassified + band.attacks }));
  const total = rows.reduce((sum, band) => sum + band.total, 0);
  const hasData = total > 0;
  list.classList.toggle('hidden', !hasData);
  empty.classList.toggle('hidden', hasData);
  empty.textContent = !summary.total ? 'No analyzed records in this selection.'
    : 'The records of this selection were stored without a limit.';
  if (!hasData) {
    list.innerHTML = '';
    setTakeaway('score-takeaway', 'ok', '');
    return;
  }

  const within = rows.filter((band) => ['<=0.5x', '0.5-1x'].includes(band.key));
  const above = rows.filter((band) => !['<=0.5x', '0.5-1x'].includes(band.key));
  const sum = (group, key = 'total') => group.reduce((count, band) => count + band[key], 0);
  const withinTotal = sum(within);
  const aboveTotal = sum(above);
  const attacksAbove = sum(above, 'attacks');
  if (!aboveTotal) {
    setTakeaway('score-takeaway', 'ok', `All ${recordsWord(total)} stayed within their normal range.`);
  } else if (!attacksAbove) {
    setTakeaway('score-takeaway', 'ok', `${shareOf(withinTotal, total)} of the records stayed within their normal range. `
      + `${formatNumber(aboveTotal)} went above it, none as part of an attack.`);
  } else {
    setTakeaway('score-takeaway', 'high', `${shareOf(aboveTotal, total)} of the records went above their normal range, `
      + `${formatNumber(attacksAbove)} of them as suspected attacks.`);
  }

  const maxBand = Math.max(1, ...rows.map((band) => band.total));
  const bandRow = (band) => {
    const words = SCORE_BANDS[band.key] || { name: band.label, detail: '' };
    return `<li class="score-band" title="${escapeHtml(words.name)} (${escapeHtml(words.detail)}): ${formatNumber(band.normal)} normal · ${formatNumber(band.unclassified)} unusual without an attack · ${formatNumber(band.attacks)} suspected attack records">
      <div class="score-band-top">
        <span class="score-band-words">
          <span class="score-band-label">${escapeHtml(words.name)}</span>
          <span class="score-band-detail">${escapeHtml(words.detail)}</span>
        </span>
        <span class="score-band-count">${formatNumber(band.total)}</span>
      </div>
      <div class="device-track">${outcomeBar(band, maxBand)}</div>
    </li>`;
  };
  const groupHead = (title, count, tone) => `<li class="score-group ${tone}" role="presentation">
      <span>${title}</span>
      <span class="score-group-count">${recordsWord(count)} · ${shareOf(count, total)}</span>
    </li>`;
  list.innerHTML = groupHead('Within the normal range', withinTotal, 'ok')
    + within.map(bandRow).join('')
    + '<li class="score-limit" role="presentation"><span>the limit · records above it are flagged</span></li>'
    + groupHead('Above the normal range', aboveTotal, aboveTotal ? (attacksAbove ? 'high' : 'mid') : 'ok')
    + above.map(bandRow).join('');
}

/* "Busiest connections": who sent traffic to whom (one direction of a pair of addresses) and,
   for uploaded files, the files. Those with suspected attacks come first, then the busiest, so
   the list shows the main flows of a quiet network and moves an attacker and its target to the
   top when there is one. */
function renderConversations(conversations, uploads, summary) {
  const list = document.getElementById('conversations-ranked');
  const empty = document.getElementById('conversations-empty');
  const legend = document.getElementById('conversations-legend');
  const pairs = (conversations?.items || []).map((row) => ({ ...row, pair: true }));
  const files = (uploads?.items || []).map((row) => ({ ...row, file: true }));
  const volume = (row) => row.normal + row.unclassified + row.attacks;
  const rows = [...pairs, ...files]
    .sort((left, right) => right.attacks - left.attacks || volume(right) - volume(left))
    .slice(0, 6);
  const hasData = rows.length > 0;
  list.classList.toggle('hidden', !hasData);
  legend.classList.toggle('hidden', !hasData);
  empty.classList.toggle('hidden', hasData);
  empty.textContent = !summary.total ? 'No analyzed records in this selection.'
    : 'The records of this selection carry no addresses and no file name.';
  const pairCount = conversations?.count || 0;
  const fileCount = uploads?.count || 0;
  setText('conversations-title', pairCount && fileCount ? 'Busiest connections and files'
    : fileCount ? 'Uploaded files' : 'Busiest connections');
  setText('conversations-note', fileCount && !pairCount
    ? 'The files you uploaded and what was found in their records. A file with suspected attacks is listed first.'
    : 'Which device sent traffic to which. A connection with a suspected attack is listed first.');
  if (!hasData) {
    list.innerHTML = '';
    setTakeaway('conversations-takeaway', 'ok', '');
    return;
  }

  const things = [
    pairCount ? `${formatNumber(pairCount)} ${pairCount === 1 ? 'connection' : 'connections'}` : null,
    fileCount ? `${formatNumber(fileCount)} uploaded ${fileCount === 1 ? 'file' : 'files'}` : null,
  ].filter(Boolean).join(' and ');
  // An older server does not count them; the rows on the page then stand in.
  const withAttacks = (conversations?.with_attacks ?? pairs.filter((row) => row.attacks).length)
    + (uploads?.with_attacks ?? files.filter((row) => row.attacks).length);
  const more = pairCount + fileCount > rows.length ? ` The ${rows.length} busiest are shown.` : '';
  setTakeaway('conversations-takeaway', withAttacks ? 'high' : 'ok', withAttacks
    ? `${formatNumber(withAttacks)} of ${things} ${withAttacks === 1 ? 'holds' : 'hold'} suspected attacks.${more}`
    : `${things} seen, none with a suspected attack.${more}`);
  const maxVolume = Math.max(1, ...rows.map(volume));

  list.innerHTML = rows.map((row) => {
    const rowTotal = volume(row);
    const who = row.file
      ? `<span class="endpoint">
           <span class="endpoint-name">Uploaded file</span>
           <span class="endpoint-address">${escapeHtml(row.filename || `Upload ${row.batch_id}`)}</span>
         </span>`
      : `${endpoint(row.source_ip)}<span class="flow-arrow" aria-label="sent to">→</span>${endpoint(row.destination_ip)}`;
    const plain = row.file ? (row.filename || `Upload ${row.batch_id}`) : `${row.source_ip} to ${row.destination_ip}`;
    return `<li class="device-row plain-row"
                title="${escapeHtml(plain)}: ${formatNumber(row.normal)} normal · ${formatNumber(row.unclassified)} unusual without an attack · ${formatNumber(row.attacks)} suspected attack records">
      <div class="flow">${who}</div>
      ${findingLine(row, rowTotal, 'checked')}
      <div class="device-track">${outcomeBar(row, maxVolume)}</div>
    </li>`;
  }).join('');
}

/* "Devices on the network": each local device with what was found in the traffic it sent or
   received. A selection of uploaded files only has no devices; the panel then steps aside. */
function renderDeviceList(kpis, summary) {
  const deviceRows = Array.isArray(kpis.device_outcomes) && kpis.device_outcomes.length
    ? kpis.device_outcomes
    : (Array.isArray(kpis.affected_devices) ? kpis.affected_devices.map(({ address, flagged }) => ({
      address, normal: 0, unclassified: 0, attacks: flagged,
    })) : []);
  const box = document.getElementById('devices-chart-box');
  const list = document.getElementById('devices-ranked');
  const empty = document.getElementById('devices-empty');
  const hasData = deviceRows.length > 0;
  // Uploaded files carry no addresses. A selection of files only has no devices to show, so
  // the panel steps aside and the other two share the row.
  const notApplicable = !hasData && Boolean(summary.total);
  document.getElementById('devices-card').classList.toggle('hidden', notApplicable);
  document.getElementById('evidence-row').classList.toggle('two-up', notApplicable);
  box.classList.toggle('hidden', !hasData);
  list.classList.toggle('hidden', !hasData);
  empty.classList.toggle('hidden', hasData);
  empty.textContent = !summary.total ? 'No analyzed records in this selection.' : 'No local devices in this selection.';
  if (!hasData) {
    list.innerHTML = '';
    setTakeaway('devices-takeaway', 'ok', '');
    return;
  }

  const totalDevices = kpis.devices || deviceRows.length;
  const devicesWord = `${formatNumber(totalDevices)} local ${totalDevices === 1 ? 'device' : 'devices'}`;
  const attackers = kpis.attack_source_devices || 0;
  // Targets among the devices listed; a device that both sent and received counts as an attacker.
  const targets = deviceRows.filter((row) => row.attacks_received > 0 && !row.attacks_sent).length;
  const more = totalDevices > deviceRows.length ? ` The ${deviceRows.length} with the most flagged records are shown.` : '';
  setTakeaway('devices-takeaway', attackers || targets ? 'high' : 'ok', attackers || targets
    ? `Of ${devicesWord}, ${formatNumber(attackers)} sent suspected attack traffic`
      + `${targets ? ` and ${formatNumber(targets)} received it` : ''}.${more}`
    : `${devicesWord} seen, none sent suspected attack traffic.${more}`);
  const volume = (row) => row.normal + row.unclassified + row.attacks;
  const maxVolume = Math.max(1, ...deviceRows.map(volume));

  list.innerHTML = deviceRows.map((row) => {
    const rowTotal = volume(row);
    const flagged = row.unclassified + row.attacks;
    // Only a device with flagged records has something to show in the alerts below.
    const opens = flagged > 0
      ? ` data-device="${escapeHtml(row.address)}" role="button" tabindex="0"` : '';
    return `<li class="device-row plain-row${flagged ? '' : ' plain-row-static'}"${opens}
                title="${escapeHtml(row.address)}: ${formatNumber(row.normal)} normal · ${formatNumber(row.unclassified)} unusual without an attack · ${formatNumber(row.attacks)} suspected attack records.${flagged ? ' Click to see the flagged records.' : ''}">
      ${endpoint(row.address)}
      ${findingLine(row, rowTotal, 'sent or received')}
      <div class="device-track">${outcomeBar(row, maxVolume)}</div>
    </li>`;
  }).join('');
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
  if (monitor.in_use_by_other) {
    // The server runs one capture at a time; another account's is not this account's data.
    monitorStatus.innerHTML = '<span class="badge muted" title="Another account is capturing on this server">In use by another account</span>';
  } else if (monitor.running) {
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
  const activity = Array.isArray(data.activity) ? { bucket_seconds: 3600, buckets: [] } : data.activity;
  drawActivity(activity, summary);
  addressBook = data.addresses || {};
  renderTrafficOutcomes(summary, data.attack_category_breakdown || [], kpis.attack_events_by_type || [],
    kpis.attack_event_gap_seconds);
  drawProtocolHeatmap(data.verdict_protocol_matrix || {}, summary);
  renderScoreBands(data.error_ratio_buckets || [], summary);
  renderConversations(data.conversations, data.uploads, summary);
  renderDeviceList(kpis, summary);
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
