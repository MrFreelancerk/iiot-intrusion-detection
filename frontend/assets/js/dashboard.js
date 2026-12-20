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
          pointRadius: 0,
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
          pointRadius: 0,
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
        x: { border: { display: false }, grid: { display: false }, ticks: { maxTicksLimit: 8, maxRotation: 0, padding: 8 } },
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

function renderTrafficOutcomes(summary) {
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
      `).join('')}
    </div>`;
}

function drawProtocolHeatmap(matrix, summary) {
  const container = document.getElementById('protocol-heatmap');
  const empty = document.getElementById('heatmap-empty');
  const protocols = Array.isArray(matrix?.protocols) ? matrix.protocols : [];
  const rows = Array.isArray(matrix?.rows) ? matrix.rows : [];
  const hasData = protocols.length > 0 && rows.length > 0;
  container.classList.toggle('hidden', !hasData);
  empty.classList.toggle('hidden', hasData);
  empty.textContent = !summary.total ? 'No analyzed records in this selection.' : 'No classified attack records in this selection.';
  if (!hasData) {
    container.innerHTML = '';
    setText('heatmap-note', 'Classified attack volume across protocols · Click any cell to inspect');
    return;
  }

  let maxCell = 1;
  for (const row of rows) {
    for (const proto of protocols) {
      maxCell = Math.max(maxCell, row.counts?.[proto] || 0);
    }
  }
  const logMax = Math.log10(maxCell + 1);
  const tierOf = (count) => {
    if (!count) return 'tier-0';
    const norm = Math.log10(count + 1) / (logMax || 1);
    if (norm < 0.28) return 'tier-1';
    if (norm < 0.55) return 'tier-2';
    if (norm < 0.80) return 'tier-3';
    return 'tier-4';
  };

  setText('heatmap-note', `${rows.length} attack classes × ${protocols.length} protocols · Log-scaled intensity`);
  container.innerHTML = `
    <div class="heatmap-grid" role="grid" aria-label="Attack category by protocol matrix"
         style="grid-template-columns: minmax(92px, auto) repeat(${protocols.length}, minmax(48px, 1fr))">
      <div class="heatmap-corner" role="columnheader">Attack</div>
      ${protocols.map((proto) => `<div class="heatmap-col-head" role="columnheader">${escapeHtml(proto)}</div>`).join('')}
      ${rows.map((row) => `
        <button type="button" class="heatmap-row-head" data-category="${escapeHtml(row.category)}"
                title="Inspect all ${escapeHtml(row.category)} records (${formatNumber(row.total)})">
          ${escapeHtml(row.category)}
        </button>
        ${protocols.map((proto) => {
          const count = row.counts?.[proto] || 0;
          const tier = tierOf(count);
          return `<button type="button" class="heatmap-cell ${tier}" data-category="${escapeHtml(row.category)}"
                          aria-label="${escapeHtml(row.category)} on ${escapeHtml(proto)}: ${formatNumber(count)} attacks"
                          title="${escapeHtml(row.category)} · ${escapeHtml(proto)}: ${formatNumber(count)} attack records">
                    ${count ? escapeHtml(formatCompactTick(count)) : '—'}
                  </button>`;
        }).join('')}
      `).join('')}
    </div>`;
}

/* Group small tail categories beyond top 5 into "Other" so the donut stays clean. */
function compactAttackSlices(rows, maxSlices = 5) {
  if (rows.length <= maxSlices) return rows;
  const head = rows.slice(0, maxSlices);
  const restCount = rows.slice(maxSlices).reduce((sum, item) => sum + item.count, 0);
  return [...head, { category: 'Other', count: restCount, isOther: true }];
}

function inspectAttackCategory(category) {
  if (!category || category === 'Other') {
    focusSuspiciousOutcome('attack');
  } else {
    openDetectionFilter({ status: 'ANOMALY', category });
  }
}

function drawCategoryDonut(breakdown, categories, summary) {
  const raw = Array.isArray(breakdown) && breakdown.length
    ? breakdown
    : [...(categories || [])].map(({ category, count }) => ({ category, count }));
  const sorted = [...raw].filter((row) => row.count > 0)
    .sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));
  const total = sorted.reduce((sum, { count }) => sum + count, 0);

  const wrap = document.getElementById('category-donut-wrap');
  const list = document.getElementById('category-donut-list');
  const empty = document.getElementById('category-empty');
  wrap.classList.toggle('hidden', total === 0);
  empty.classList.toggle('hidden', total > 0);
  empty.textContent = !summary.total
    ? 'No analyzed records in this selection.'
    : 'No suspected attacks in this selection; unconfirmed anomalies have no reported attack class.';

  if (!total) {
    charts['category-donut-chart']?.destroy();
    delete charts['category-donut-chart'];
    list.innerHTML = '';
    setText('category-top-pct', '—');
    setText('category-top-name', '');
    setText('category-note', 'Share of classified attacks · Click slice or row to inspect');
    return;
  }

  const slices = compactAttackSlices(sorted);
  const palette = chartPalette();
  const colorOf = (name) => palette.categories[name] || palette.fallback;
  const top = slices[0];
  setText('category-top-pct', formatPercent(top.count / total, 1));
  setText('category-top-name', top.category);
  setText('category-note', `${formatNumber(total)} attacks · Click slice or row to inspect`);

  list.innerHTML = slices.map((row) => {
    const share = row.count / total;
    const shareText = share < 0.001 ? '<0.1%' : formatPercent(share, 1);
    const title = row.isOther
      ? `${formatNumber(row.count)} records across smaller categories. Click to view alerts.`
      : `${row.category}: ${formatNumber(row.count)} records (${shareText}). Click to inspect.`;
    return `<li>
      <button type="button" class="attack-donut-row" data-category="${escapeHtml(row.category)}" title="${escapeHtml(title)}">
        <span class="attack-donut-row-top">
          <i class="attack-donut-swatch" aria-hidden="true" style="background-color:${colorOf(row.category)}"></i>
          <span class="attack-donut-name">${escapeHtml(row.category)}</span>
          <span class="attack-donut-pct">${escapeHtml(shareText)}</span>
        </span>
        <span class="attack-donut-count">${formatNumber(row.count)} records</span>
      </button>
    </li>`;
  }).join('');

  drawChart('category-donut-chart', 'doughnut', {
    type: 'doughnut',
    data: {
      labels: slices.map((row) => row.category),
      datasets: [{
        data: slices.map((row) => row.count),
        backgroundColor: slices.map((row) => colorOf(row.category)),
        borderColor: currentTheme() === 'dark' ? '#1F1F21' : '#faf9f0',
        borderWidth: slices.length > 1 ? 2 : 0,
        hoverOffset: 3,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      cutout: '75%',
      onClick: (event, elements, chart) => {
        if (!elements.length) return;
        const label = chart?.data?.labels?.[elements[0].index];
        inspectAttackCategory(label);
      },
      onHover: (event, elements) => {
        if (event.native?.target) event.native.target.style.cursor = elements.length ? 'pointer' : 'default';
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: (item) => {
              const count = Number(item.parsed) || 0;
              const sum = (item.dataset.data || []).reduce((acc, val) => acc + (Number(val) || 0), 0) || 1;
              return `${item.label}: ${formatNumber(count)} (${formatPercent(count / sum, 1)})`;
            },
          },
        },
      },
    },
  });
}

const incidentCountLabelsPlugin = {
  id: 'incidentCountLabels',
  afterDatasetsDraw(chart) {
    const dataset = chart.data.datasets?.[0];
    const meta = chart.getDatasetMeta?.(0);
    if (!dataset || !meta?.data?.length) return;
    const values = dataset.data || [];
    const { ctx, chartArea } = chart;
    ctx.save();
    ctx.fillStyle = chartPalette().text;
    ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    meta.data.forEach((bar, index) => {
      const value = Number(values[index]) || 0;
      const x = Math.min(bar.x + 8, chartArea.right + 4);
      ctx.fillText(formatNumber(value), x, bar.y);
    });
    ctx.restore();
  },
};

function drawAttackIncidentsChart(events, summary, gapSeconds) {
  const rows = (Array.isArray(events) ? events : [])
    .filter((row) => (row.count || 0) > 0)
    .sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));
  const totalIncidents = rows.reduce((sum, row) => sum + row.count, 0);

  const canvas = document.getElementById('incidents-chart');
  const box = document.getElementById('incidents-box');
  const empty = document.getElementById('incidents-empty');
  const canDraw = totalIncidents > 0 && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  box.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = !summary.total ? 'No analyzed records in this selection.' : 'No attack incidents recorded in this selection.';
  const gapLabel = Number.isFinite(gapSeconds) ? `${gapSeconds}s+ apart` : '60s+ apart';
  if (!canDraw) {
    charts['incidents-chart']?.destroy();
    delete charts['incidents-chart'];
    setText('incidents-note', `Separate attack bursts (${gapLabel}) · Click bar to inspect`);
    return;
  }

  setText('incidents-note', `${formatNumber(totalIncidents)} separate attack bursts (${gapLabel}) · Click bar to inspect`);
  const palette = chartPalette();

  drawChart('incidents-chart', 'bar', {
    type: 'bar',
    plugins: [incidentCountLabelsPlugin],
    data: {
      labels: rows.map((row) => row.category),
      datasets: [{
        label: 'Attack incidents',
        data: rows.map((row) => row.count),
        backgroundColor: rows.map((row) => palette.categories[row.category] || palette.fallback),
        borderRadius: 0,
        maxBarThickness: 22,
        minBarLength: 4,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      layout: { padding: { right: 48 } },
      onClick: (event, elements, chart) => {
        if (!elements.length) return;
        const category = chart?.data?.labels?.[elements[0].index];
        if (category) openDetectionFilter({ status: 'ANOMALY', category });
      },
      onHover: (event, elements) => {
        if (event.native?.target) event.native.target.style.cursor = elements.length ? 'pointer' : 'default';
      },
      scales: {
        x: {
          beginAtZero: true,
          border: { display: false },
          grid: { tickLength: 0 },
          ticks: { precision: 0, maxTicksLimit: 5, padding: 6, callback: formatCompactTick },
        },
        y: {
          border: { display: false },
          grid: { display: false },
          ticks: { padding: 8 },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: (item) => {
              const count = Number(item.parsed.x) || 0;
              return `${formatNumber(count)} separate ${count === 1 ? 'incident' : 'incidents'}`;
            },
          },
        },
      },
    },
  });
}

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
  box.classList.toggle('hidden', !hasData);
  list.classList.toggle('hidden', !hasData);
  empty.classList.toggle('hidden', hasData);
  empty.textContent = !summary.total ? 'No analyzed records in this selection.' : 'No local device addresses in this selection.';
  if (!hasData) {
    list.innerHTML = '';
    setText('devices-note', 'Top local IPs · Normal vs. flagged');
    return;
  }

  const totalDevices = kpis.devices || deviceRows.length;
  const affected = kpis.affected_device_count || 0;
  setText('devices-note', `Top ${deviceRows.length} of ${formatNumber(totalDevices)} local IPs (${formatNumber(affected)} flagged) · Click row to filter`);
  const maxVolume = Math.max(1, ...deviceRows.map((row) => row.normal + row.unclassified + row.attacks));

  list.innerHTML = deviceRows.map((row) => {
    const rowTotal = row.normal + row.unclassified + row.attacks;
    const flagged = row.unclassified + row.attacks;
    const flagRatio = rowTotal ? flagged / rowTotal : 0;
    const rateTone = flagRatio >= 0.5 ? 'high' : flagRatio > 0 ? 'mid' : 'ok';
    const isSim = row.address.startsWith('127.');
    const segs = [
      { cls: 'seg-normal', count: row.normal },
      { cls: 'seg-unclassified', count: row.unclassified },
      { cls: 'seg-attack', count: row.attacks },
    ].filter((seg) => seg.count > 0)
      .map((seg) => `<span class="${seg.cls}" style="width:${Math.max(1, (seg.count / maxVolume) * 100).toFixed(1)}%"></span>`)
      .join('');
    const totalSuffix = rowTotal > flagged ? ` <span class="device-total">/ ${escapeHtml(formatCompactTick(rowTotal))}</span>` : '';
    return `<li class="device-row" data-device="${escapeHtml(row.address)}" role="button" tabindex="0"
                title="${escapeHtml(row.address)}: ${formatNumber(row.normal)} normal · ${formatNumber(row.unclassified)} unconfirmed · ${formatNumber(row.attacks)} attacks (${formatNumber(rowTotal)} total). Click to filter alerts.">
      <div class="device-row-top">
        <span class="device-addr">${escapeHtml(row.address)}${isSim ? '<span class="device-sim-tag">sim</span>' : ''}</span>
        <span class="device-stats">
          <span class="device-flagged">${formatNumber(flagged)}${totalSuffix}</span>
          <span class="device-rate ${rateTone}">${formatPercent(flagRatio, 0)} flagged</span>
        </span>
      </div>
      <div class="device-track">${segs}</div>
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
  const trigger = target.closest('[data-outcome-action]');
  if (trigger) handleOutcomeSelect(trigger.dataset.outcomeAction);
});
document.getElementById('protocol-heatmap')?.addEventListener('click', ({ target }) => {
  const cell = target.closest('[data-category]');
  if (cell) openDetectionFilter({ status: 'ANOMALY', category: cell.dataset.category });
});
document.getElementById('category-donut-list')?.addEventListener('click', ({ target }) => {
  const row = target.closest('[data-category]');
  if (row) inspectAttackCategory(row.dataset.category);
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
  renderTrafficOutcomes(summary);
  drawProtocolHeatmap(data.attack_protocol_matrix || {}, summary);
  drawCategoryDonut(data.attack_category_breakdown || [], data.attack_categories || [], summary);
  drawAttackIncidentsChart(kpis.attack_events_by_type || [], summary, kpis.attack_event_gap_seconds);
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
