/* Attack detection and history: one filtered, paginated list of every stored
   prediction, with the model evidence (reconstruction error against the detection
   threshold and the class probabilities) behind each record. */

mountShell();

const PAGE_SIZE = 25;
const REFRESH_MS = 6000;
let offset = 0;
let total = 0;
let items = [];
let selected = null;
let errorChart = null;
let chartKey = null;
let chartRows = [];
let loadVersion = 0;

/* Traffic status is the autoencoder's result (stage 1); the name tells the two kinds of anomaly apart. */
const OUTCOMES = {
  normal: { status: 'Normal', name: 'Normal', badge: 'ok' },
  attack: { status: 'Anomaly', name: 'Attack', badge: 'alarm' },
  isolated: { status: 'Isolated anomaly', name: 'Isolated anomaly', badge: 'muted' },
  review: { status: 'Anomaly', name: 'Unclassified anomaly', badge: 'warn' },
  learning: { status: 'While learning', name: 'Checked while learning', badge: 'muted' },
};
const OUTCOME_REASONS = {
  normal: 'The reconstruction error is at or below the detection threshold, so the autoencoder treats the record as normal traffic. It is reported as BENIGN and the ANN classifier is not run.',
  attack: 'The reconstruction error is above the detection threshold, so the record is an anomaly. The ANN classifier assigned it this attack category.',
  isolated: 'The reconstruction error is above the detection threshold, so this captured batch is unusual. It is not part of a sustained run of unusual batches of one device, so no attack is reported and no alert was raised. A single unusual batch is common in ordinary traffic, for example the first packets of a connection to a new server.',
  review: 'The reconstruction error is above the detection threshold, so the record is an anomaly. The ANN classifier found no known attack category, so a person should review it.',
  learning: 'This batch was checked while the live monitor was learning the normal traffic of the network. It was compared with the model\'s strict default threshold only, so it carries no verdict and the dashboard does not count it.',
};
// Records stored while the classifier still ran on every record can be attacks below the threshold.
const EARLIER_RULE_REASON = 'This record was stored under the earlier decision rule, in which the ANN classifier ran on every record: it was reported although its reconstruction error is at or below the detection threshold.';

/* The autoencoder decides normal or anomaly; the ANN classifier names the anomalies. */
function outcomeOf(row) {
  if (row.judged_while_learning) return 'learning';
  if (row.traffic_status !== 'ANOMALY') return 'normal';
  // A single unusual batch of a live capture: no attack is reported (decided by the server).
  if (row.detection_status === 'Isolated anomaly') return 'isolated';
  return row.predicted_category === 'BENIGN' ? 'review' : 'attack';
}

function outcomeBadge(row) {
  const outcome = OUTCOMES[outcomeOf(row)];
  return `<span class="badge ${outcome.badge}">${outcome.status}</span>`;
}

function categoryCell(row) {
  if (outcomeOf(row) === 'learning') return '<span class="hint">no verdict</span>';
  if (outcomeOf(row) === 'isolated') {
    // The classifier's answer for this one batch is a suggestion, not a reported attack.
    const candidate = row.detail && row.detail.candidate_category;
    return candidate && candidate !== 'BENIGN'
      ? `<span class="hint">none reported · classifier suggested ${escapeHtml(candidate)}`
        + `${Number.isFinite(row.detail.candidate_confidence) ? ` (${formatConfidence(row.detail.candidate_confidence)})` : ''}</span>`
      : '<span class="hint">none reported</span>';
  }
  const note = outcomeOf(row) === 'review' ? ' <span class="hint">unclassified</span>' : '';
  return `${categoryBadge(row.predicted_category)}${note}`;
}

function formatScore(value) {
  const number = Number(value);
  if (value === null || value === undefined || !Number.isFinite(number)) return '—';
  if (number === 0) return '0';
  return number >= 0.01 && number < 100000 ? number.toFixed(4) : number.toExponential(2);
}

function formatConfidence(value) {
  if (value === null || value === undefined) return '—';
  const text = formatPercent(value, 1);
  return text === '100.0%' && value < 1 ? '>99.9%' : text;
}

/* ------------------------------------------------------------------ filters */
let historyScope = { source: '', since: '' };

function filters() {
  return {
    status: document.getElementById('filter-status').value,
    category: document.getElementById('filter-category').value,
    scoreBand: document.getElementById('filter-score-band').value,
  };
}

function filterParams() {
  const { status, category, scoreBand } = filters();
  const params = new URLSearchParams();
  if (status) params.set('status', status);
  if (category) params.set('category', category);
  if (scoreBand) params.set('score_band', scoreBand);
  if (historyScope.source) params.set('source', historyScope.source);
  if (historyScope.since) params.set('since', historyScope.since);
  return params;
}

function syncExportLink() {
  const query = filterParams().toString();
  document.getElementById('export-link').href = `/api/detections/export.csv${query ? `?${query}` : ''}`;
}

/* ------------------------------------------------------------ selected record */
function renderDetail(item) {
  const evidence = document.getElementById('evidence');
  const detailCard = document.getElementById('detail-card');
  const panel = document.getElementById('detail-panel');
  const hasItem = Boolean(item);
  evidence.dataset.hasSelection = hasItem ? 'true' : 'false';
  detailCard.classList.toggle('hidden', !hasItem);
  if (!item) {
    panel.innerHTML = '';
    return;
  }
  const outcome = outcomeOf(item);
  const error = Number(item.reconstruction_error);
  const cutoff = Number(item.threshold);
  const ratio = Number.isFinite(error) && Number.isFinite(cutoff) && cutoff > 0 ? error / cutoff : null;
  const comparison = ratio === null ? 'not available'
    : `${ratio >= 100000 ? ratio.toExponential(1) : Number(ratio.toPrecision(3))}× the threshold · ${ratio > 1 ? 'above' : 'at or below'}`;
  let reason = !['normal', 'learning'].includes(outcome) && ratio !== null && ratio <= 1
    ? EARLIER_RULE_REASON : OUTCOME_REASONS[outcome];
  // The counts behind the decision "isolated" or "sustained", as stored with the record.
  const confirmation = item.detail && item.detail.confirmation;
  if (confirmation && ['isolated', 'attack', 'review'].includes(outcome)) {
    reason += ` When it was checked, ${formatNumber(confirmation.flagged)} of the ${formatNumber(confirmation.batches)} `
      + `batches of ${confirmation.basis === 'destination' ? 'the receiving' : 'the sending'} device in the last `
      + `${confirmation.window_seconds} seconds were unusual; a sustained run needs at least `
      + `${confirmation.minimum_flagged} and at least ${Math.round(confirmation.minimum_share * 100)}% of them.`;
    // Without a learned limit "unusual" only says "not learned", so the run must be a flood or a scan.
    if (confirmation.learned === false && confirmation.minimum_flagged_unlearned) {
      reason += ' No learned limit judged this batch: its device, or this pair of local devices, was not there while '
        + 'normal traffic was learned, so the model\'s own threshold was used, which calls nearly all real traffic '
        + `unusual. Such batches count as an attack only from ${formatNumber(confirmation.minimum_flagged_unlearned)} `
        + `within ${confirmation.window_seconds} seconds.`;
    }
  }
  const probabilities = Object.entries((item.detail && item.detail.class_probabilities) || {})
    .sort((left, right) => right[1] - left[1]);
  // Live batches can be judged against a limit learned from the network's own normal traffic.
  const thresholdSource = item.detail && item.detail.threshold_source
    ? `${escapeHtml(item.detail.threshold_source)}, not the model threshold`
    : 'model bundle (set on the training dataset)';
  panel.innerHTML = `
    <dt>Record</dt><dd class="mono">#${escapeHtml(item.id)}</dd>
    <dt>Traffic status</dt><dd>${outcomeBadge(item)}</dd>
    <dt>Predicted category</dt><dd>${categoryCell(item)}</dd>
    <dt>Why</dt><dd>${reason}</dd>
    <dt>Reconstruction error</dt><dd class="mono">${formatScore(item.reconstruction_error)}</dd>
    <dt>Detection threshold</dt><dd class="mono">${formatScore(item.threshold)}</dd>
    <dt>Threshold from</dt><dd>${thresholdSource}</dd>
    <dt>Error vs threshold</dt><dd class="mono">${comparison}</dd>
    <dt>Prediction confidence</dt><dd class="mono">${item.confidence === null || item.confidence === undefined
      ? (outcome === 'isolated' ? 'not applicable (no attack is reported for an isolated anomaly)'
        : 'not applicable (the ANN classifier runs on anomalies only)') : formatConfidence(item.confidence)}</dd>
    <dt>Time</dt><dd class="mono">${escapeHtml(formatTime(item.detected_at))}</dd>
    <dt>Source IP</dt><dd class="mono">${escapeHtml(item.source_ip || 'not provided')}</dd>
    <dt>Destination IP</dt><dd class="mono">${escapeHtml(item.destination_ip || 'not provided')}</dd>
    <dt>Protocol</dt><dd class="mono">${escapeHtml(item.protocol || 'not provided')}</dd>
    <dt>Inference</dt><dd class="mono">${item.inference_ms === null || item.inference_ms === undefined
      ? '—' : `${Number(item.inference_ms).toFixed(3)} ms/row`}</dd>
    ${probabilities.length ? `<dt>Class probabilities</dt><dd>${probabilities.map(([name, value]) => `
      <div style="display:flex;align-items:center;gap:8px;margin:4px 0">
        <span style="width:96px;font-size:0.76rem">${escapeHtml(name)}</span>
        <div class="progress" style="flex:1"><span style="width:${(value * 100).toFixed(1)}%"></span></div>
        <span class="mono" style="font-size:0.76rem">${(value * 100).toFixed(1)}%</span>
      </div>`).join('')}</dd>` : ''}`;
}

function markSelectedRow() {
  document.querySelectorAll('#feed-body tr[data-id]').forEach((row) => {
    const isSelected = selected !== null && Number(row.dataset.id) === selected.id;
    row.classList.toggle('selected-row', isSelected);
    row.setAttribute('aria-selected', String(isSelected));
  });
}

function selectRecord(item, { reveal = false } = {}) {
  selected = item;
  renderDetail(item);
  markSelectedRow();
  drawErrorChart();
  if (errorChart) errorChart.resize();
  if (reveal) document.getElementById('evidence').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function clearSelection() {
  selected = null;
  renderDetail(null);
  markSelectedRow();
  drawErrorChart();
  if (errorChart) errorChart.resize();
}

/* -------------------------------------------------------------------- table */
function buildPageRange(current, pages) {
  if (pages <= 7) return Array.from({ length: pages }, (_, idx) => idx + 1);
  if (current <= 4) return [1, 2, 3, 4, 5, '...', pages];
  if (current >= pages - 3) return [1, '...', pages - 4, pages - 3, pages - 2, pages - 1, pages];
  return [1, '...', current - 1, current, current + 1, '...', pages];
}

function renderPagination() {
  const page = Math.floor(offset / PAGE_SIZE) + 1;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const start = total ? offset + 1 : 0;
  const end = Math.min(offset + items.length, total);

  document.getElementById('page-indicator').textContent = total
    ? `${formatNumber(start)}–${formatNumber(end)} of ${formatNumber(total)} · Page ${formatNumber(page)} / ${formatNumber(pages)}`
    : '0 records';

  const jumpInput = document.getElementById('page-jump-input');
  jumpInput.max = String(pages);
  jumpInput.placeholder = String(page);
  jumpInput.disabled = pages <= 1;

  const controls = document.getElementById('pagination-controls');
  const range = buildPageRange(page, pages);
  const buttons = [
    `<button class="btn small secondary pagination-btn" type="button" data-page="${page - 1}"${page <= 1 ? ' disabled' : ''}>‹ Prev</button>`,
    ...range.map((entry) => (entry === '...'
      ? '<span class="pagination-ellipsis" aria-hidden="true">…</span>'
      : `<button class="btn small ${entry === page ? 'active' : 'secondary'} pagination-btn" type="button" data-page="${entry}"${entry === page ? ' aria-current="page"' : ''}>${formatNumber(entry)}</button>`)),
    `<button class="btn small secondary pagination-btn" type="button" data-page="${page + 1}"${page >= pages ? ' disabled' : ''}>Next ›</button>`,
  ];
  controls.innerHTML = buttons.join('');
}

function goToPage(targetPage) {
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const clamped = Math.min(pages, Math.max(1, Math.trunc(Number(targetPage) || 1)));
  const nextOffset = (clamped - 1) * PAGE_SIZE;
  if (nextOffset === offset) return;
  offset = nextOffset;
  load();
}

function renderTable() {
  const tbody = document.getElementById('feed-body');
  tbody.innerHTML = items.length
    ? items.map((row) => `
      <tr data-id="${escapeHtml(row.id)}" tabindex="0" aria-selected="false">
        <td class="mono">${escapeHtml(row.id)}</td>
        <td class="mono">${escapeHtml(formatTime(row.detected_at, { zone: false }))}</td>
        <td>${outcomeBadge(row)}</td>
        <td>${categoryCell(row)}</td>
        <td class="mono">${formatScore(row.reconstruction_error)}</td>
        <td class="mono">${formatScore(row.threshold)}</td>
        <td class="mono">${formatConfidence(row.confidence)}</td>
        <td class="mono truncate">${escapeHtml(row.source_ip || '—')}</td>
        <td class="mono truncate">${escapeHtml(row.destination_ip || '—')}</td>
        <td class="mono">${escapeHtml(row.protocol || '—')}</td>
      </tr>`).join('')
    : '<tr><td colspan="10" class="empty">No stored detections match these filters.</td></tr>';
  markSelectedRow();

  document.getElementById('result-count').textContent = `${formatNumber(total)} ${total === 1 ? 'record' : 'records'}`;
  renderPagination();
}

function rowFromEvent(event) {
  const row = event.target.closest('tr[data-id]');
  return row ? items.find((item) => item.id === Number(row.dataset.id)) : null;
}

document.getElementById('feed-body').addEventListener('click', (event) => {
  const item = rowFromEvent(event);
  if (item) selectRecord(item, { reveal: true });
});
document.getElementById('feed-body').addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' && event.key !== ' ') return;
  const item = rowFromEvent(event);
  if (!item) return;
  event.preventDefault();
  selectRecord(item, { reveal: true });
});

/* ------------------------------------------------------------ evidence chart */
const SUPERSCRIPT_DIGITS = { '-': '⁻', 0: '⁰', 1: '¹', 2: '²', 3: '³', 4: '⁴', 5: '⁵', 6: '⁶', 7: '⁷', 8: '⁸', 9: '⁹' };

/* Axis labels for the reconstruction-error chart.
   A log axis puts a tick at every 1, 2, 3 … 9 step of each power of ten, and
   labelling all of them makes the labels overlap. Only the 1, 2 and 5 steps
   are labelled (0.1, 0.2, 0.5, 1, 2 …); when the axis spans more than three
   powers of ten, only the powers of ten are. Returning null removes the tick
   and its grid line, so the axis stays evenly readable. */
function formatErrorTick(value, scale) {
  const number = Number(value);
  if (!Number.isFinite(number)) return null;
  if (!scale || scale.type !== 'logarithmic' || number <= 0) return String(Number(number.toPrecision(3)));

  const exponent = Math.floor(Math.log10(number) + 1e-9);
  const mantissa = number / 10 ** exponent;
  const step = Math.round(mantissa);
  if (Math.abs(mantissa - step) > 1e-6) return null;
  const decades = Math.log10(scale.max / scale.min);
  if (!(decades > 3 ? [1] : [1, 2, 5]).includes(step)) return null;

  if (number >= 0.001 && number < 100000) return String(Number(number.toPrecision(1)));
  const power = `10${String(exponent).split('').map((digit) => SUPERSCRIPT_DIGITS[digit]).join('')}`;
  return step === 1 ? power : `${step}×${power}`;
}

/* Reconstruction error of the listed records against the threshold stored with each one.
   The chart follows the list: same filters, same page, oldest record on the left.
   It is created once and then updated in place, so the 6-second refresh neither
   flickers nor closes an open tooltip. */
function drawErrorChart() {
  const canvas = document.getElementById('error-chart');
  const empty = document.getElementById('error-chart-empty');
  const rows = items.slice().reverse().filter((row) => Number.isFinite(Number(row.reconstruction_error)));
  const canDraw = rows.length > 0 && Boolean(window.Chart);
  document.getElementById('error-chart-count').textContent = rows.length
    ? `${formatNumber(rows.length)} listed ${rows.length === 1 ? 'record' : 'records'}` : 'No records';
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = rows.length ? 'The chart could not be loaded.' : 'No records to chart for these filters.';
  if (!canDraw) {
    errorChart = destroyChart(errorChart);
    chartKey = null;
    return;
  }

  const key = JSON.stringify([selected ? selected.id : null, rows.map((row) =>
    [row.id, row.reconstruction_error, row.threshold, row.traffic_status, row.predicted_category])]);
  if (key === chartKey) return;
  chartKey = key;
  chartRows = rows;

  const palette = chartPalette();
  const outcomeColors = { normal: palette.normal, isolated: palette.isolated, review: palette.threshold,
                          attack: palette.anomaly, learning: palette.fallback };
  const errors = rows.map((row) => Number(row.reconstruction_error));
  const cutoffs = rows.map((row) =>
    (row.threshold === null || row.threshold === undefined ? null : Number(row.threshold)));
  const isSelected = (row) => selected !== null && row.id === selected.id;
  // Errors span many orders of magnitude between normal and attack traffic, so
  // a log axis keeps both the threshold and the outliers readable.
  const scaleType = [...errors, ...cutoffs].filter(Number.isFinite).every((value) => value > 0)
    ? 'logarithmic' : 'linear';
  const data = {
    labels: rows.map((row) => `#${row.id}`),
    datasets: [
      {
        label: 'Reconstruction error',
        data: errors,
        borderColor: palette.series,
        backgroundColor: palette.seriesFill,
        borderWidth: 1.5,
        pointBackgroundColor: rows.map((row) => outcomeColors[outcomeOf(row)]),
        pointBorderColor: rows.map((row) => (isSelected(row) ? palette.series : outcomeColors[outcomeOf(row)])),
        pointBorderWidth: rows.map((row) => (isSelected(row) ? 3 : 1)),
        pointRadius: rows.map((row) => (isSelected(row) ? 7 : 3)),
        pointHoverRadius: 6,
        fill: true,
        cubicInterpolationMode: 'monotone',
      },
      {
        label: 'Detection threshold',
        data: cutoffs,
        borderColor: palette.threshold,
        borderWidth: 1.5,
        borderDash: [5, 4],
        pointRadius: 0,
        pointHoverRadius: 0,
        fill: false,
      },
    ],
  };

  if (errorChart && errorChart.options.scales.y.type === scaleType) {
    errorChart.data = data;
    errorChart.update('none');
    return;
  }
  errorChart = destroyChart(errorChart);
  errorChart = new Chart(canvas, {
    type: 'line',
    data,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: 'index', intersect: false },
      onClick: (event, elements) => {
        if (elements.length && chartRows[elements[0].index]) selectRecord(chartRows[elements[0].index]);
      },
      onHover: (event, elements) => {
        event.native.target.style.cursor = elements.length ? 'pointer' : 'default';
      },
      scales: {
        x: {
          title: { display: true, text: 'Record ID (oldest to newest in the list)' },
          ticks: { maxTicksLimit: 10, maxRotation: 0 },
          grid: { display: false },
        },
        y: {
          type: scaleType,
          beginAtZero: scaleType === 'linear',
          title: { display: true, text: scaleType === 'logarithmic' ? 'Reconstruction error (log scale)' : 'Reconstruction error' },
          ticks: { callback(value) { return formatErrorTick(value, this); } },
        },
      },
      plugins: {
        legend: { position: 'bottom' },
        tooltip: { callbacks: {
          title: ([item]) => {
            const row = item ? chartRows[item.dataIndex] : null;
            return row ? `Record #${row.id} · ${formatTime(row.detected_at)}` : '';
          },
          label: (item) => `${item.dataset.label}: ${formatScore(item.parsed.y)}`,
          afterBody: ([item]) => {
            const row = item ? chartRows[item.dataIndex] : null;
            if (!row) return '';
            const outcome = outcomeOf(row);
            return outcome === 'attack' ? `Attack · ${row.predicted_category}` : OUTCOMES[outcome].name;
          },
        } },
      },
    },
  });
}

/* --------------------------------------------------------------------- data */
/* Requests can overlap (two quick filter changes, or a filter change during the
   6-second refresh). Only the newest request may update the page; an older
   response that arrives late is dropped. */
async function load({ background = false } = {}) {
  const version = ++loadVersion;
  try {
    const params = filterParams();
    params.set('limit', PAGE_SIZE);
    params.set('offset', offset);
    const data = await api(`/api/detections?${params}`);
    if (version !== loadVersion) return undefined;
    items = data.items;
    total = data.total;
    if (offset >= total && offset > 0) {
      offset = Math.max(0, Math.floor((total - 1) / PAGE_SIZE) * PAGE_SIZE);
      return load({ background });
    }
    // Keep the selection across refreshes; use the fresh copy when it is still listed.
    if (selected) selected = items.find((item) => item.id === selected.id) || selected;
    renderTable();
    drawErrorChart();
    syncExportLink();
  } catch (error) {
    if (version !== loadVersion) return undefined;
    if (!background) toast(error.message, 'error');
    document.getElementById('result-count').textContent = 'refresh failed';
  }
  return undefined;
}

function reloadFromFirstPage() {
  offset = 0;
  load();
}

document.getElementById('filter-status').addEventListener('change', reloadFromFirstPage);
document.getElementById('filter-category').addEventListener('change', reloadFromFirstPage);
document.getElementById('filter-score-band').addEventListener('change', reloadFromFirstPage);
document.getElementById('clear-history-scope').addEventListener('click', () => {
  historyScope = { source: '', since: '' };
  document.getElementById('history-scope').classList.add('hidden');
  reloadFromFirstPage();
});
document.getElementById('feed-refresh').addEventListener('click', () => load());
document.getElementById('detail-close').addEventListener('click', () => clearSelection());
document.getElementById('pagination-controls').addEventListener('click', (event) => {
  const button = event.target.closest('button[data-page]');
  if (button && !button.disabled) goToPage(button.dataset.page);
});
document.getElementById('pagination-jump').addEventListener('submit', (event) => {
  event.preventDefault();
  const input = document.getElementById('page-jump-input');
  if (input.value) {
    goToPage(input.value);
    input.value = '';
  }
});
document.addEventListener('themechange', () => {
  // Axis and grid colours come from the theme, so rebuild rather than update.
  errorChart = destroyChart(errorChart);
  chartKey = null;
  drawErrorChart();
});

function applyInitialFiltersFromUrl() {
  const query = new URLSearchParams(window.location.search);
  const statusSelect = document.getElementById('filter-status');
  const categorySelect = document.getElementById('filter-category');
  const statusParam = query.get('status');
  const categoryParam = query.get('category');
  const scoreBand = query.get('score_band');
  const scoreSelect = document.getElementById('filter-score-band');
  if ([...scoreSelect.options].some((option) => option.value === scoreBand)) scoreSelect.value = scoreBand;
  const sourceLabels = { csv: 'CSV upload', live: 'Live capture', simulated: 'Simulated', all: 'All sources' };
  const sourceParam = query.get('source');
  const sinceParam = query.get('since');
  if (Object.hasOwn(sourceLabels, sourceParam) && sourceParam !== 'all') historyScope.source = sourceParam;
  if (sinceParam && toDate(sinceParam)) historyScope.since = sinceParam;
  if (historyScope.source || historyScope.since) {
    const label = sourceLabels[historyScope.source || 'all'] + (historyScope.since ? ` · since ${formatTime(historyScope.since)}` : ' · All time');
    document.getElementById('history-scope-label').textContent = `Dashboard scope: ${label}`;
    document.getElementById('history-scope').classList.remove('hidden');
  }
  if (statusParam && [...(statusSelect?.options || [])].some((opt) => opt.value === statusParam)) {
    statusSelect.value = statusParam;
  }
  if (categoryParam && [...(categorySelect?.options || [])].some((opt) => opt.value === categoryParam)) {
    categorySelect.value = categoryParam;
  }
}

applyInitialFiltersFromUrl();
load();
setInterval(() => load({ background: true }), REFRESH_MS);
