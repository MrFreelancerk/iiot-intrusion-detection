/* Live monitoring: start/stop capture and poll detection windows. */

mountShell();

let liveChart = null;
let timelineChart = null;
let throughputChart = null;
let timelineKey = null;
let timer = null;
let captureCommandPending = false;
let captureAuthorized = null;
let captureStatus = null;
let refreshVersion = 0;

function showCaptureMessage(message = '', kind = 'error') {
  const box = document.getElementById('mon-alert');
  box.className = `capture-message ${kind}`;
  if (box.textContent !== message) box.textContent = message;
  box.hidden = !message;
}

function updateCaptureControls() {
  const running = Boolean(captureStatus?.running);
  const start = document.getElementById('start-btn');
  const stop = document.getElementById('stop-btn');
  start.classList.toggle('hidden', running);
  stop.classList.toggle('hidden', !running);
  start.disabled = captureCommandPending || !captureStatus || captureAuthorized === false;
  stop.disabled = captureCommandPending || !running;
  document.getElementById('interface').disabled = running || captureCommandPending;
}

function renderCaptureOverview(status) {
  const badge = document.getElementById('mon-status');
  const state = status.running ? (status.last_error ? 'Capturing with errors' : 'Capturing')
    : status.last_error ? 'Capture stopped with an error' : 'Idle';
  badge.className = `badge ${status.last_error ? 'warn' : status.running ? 'ok' : 'muted'}`;
  if (badge.textContent !== state) badge.textContent = state;

  const latest = Date.parse(status.last_window_at);
  const context = [
    status.interface ? `${status.running ? 'Active' : 'Last'} interface: ${status.interface}` : null,
    Number.isFinite(latest) ? `Last successful detection: ${errorFullTime.format(latest)} UTC` : 'No successful detection in this capture',
  ].filter(Boolean);
  document.getElementById('capture-context').textContent = context.join(' · ');
  document.getElementById('capture-details').hidden = !status.last_error;
  document.getElementById('capture-error').textContent = status.last_error || '';
  updateCaptureControls();
}

const errorScaleControl = document.getElementById('live-error-scale');
const modelEvidence = document.getElementById('model-evidence');
const errorTime = new Intl.DateTimeFormat(undefined, { timeStyle: 'medium', timeZone: 'UTC' });
const errorFullTime = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC',
});
const compactError = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
const preciseError = new Intl.NumberFormat(undefined, { maximumSignificantDigits: 5 });
const packetRate = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
let currentLiveRows = [];
let liveCaptureRunning = false;
let preferredErrorScale = errorScaleControl.value;
let liveChartKey = null;

function formatError(value, compact = false) {
  if (value !== 0 && (value < 0.0001 || value >= 1e15)) return value.toExponential(compact ? 1 : 4);
  if (compact && value >= 1000) return compactError.format(value);
  return preciseError.format(value);
}

function liveErrorOutcome(row) {
  if (row.traffic_status === 'NORMAL') return 'Normal';
  return row.predicted_category === 'BENIGN' ? 'Unclassified anomaly' : 'Suspected intrusion';
}

function liveErrorTicks(maximum, relative) {
  if (maximum <= 2) {
    return relative ? [0, 0.5, 1, 2] : Array.from({ length: 5 }, (_, index) => maximum * index / 4);
  }
  const ticks = relative ? [0, 0.5, 1] : [0, 1];
  const top = Math.ceil(Math.log10(maximum));
  const interval = Math.max(1, Math.ceil(top / 4));
  for (let exponent = interval; exponent < top; exponent += interval) ticks.push(10 ** exponent);
  ticks.push(Math.min(10 ** top, Number.MAX_VALUE));
  return ticks;
}

function drawLive(rows, running) {
  const element = document.getElementById('live-chart');
  const empty = document.getElementById('live-error-empty');
  const scaleNote = document.getElementById('live-error-scale-note');
  const reading = document.getElementById('live-error-reading');
  const points = rows.map((row) => ({
    x: Date.parse(row.detected_at), error: row.reconstruction_error, cutoff: row.threshold, row,
    ratio: Number.isFinite(row.threshold) && row.threshold > 0 ? row.reconstruction_error / row.threshold : null,
  })).filter(({ x, error }) => Number.isFinite(x) && Number.isFinite(error) && error >= 0)
    .sort((left, right) => left.x - right.x || left.row.id - right.row.id);

  const canNormalize = points.length > 0 && points.every(({ ratio }) => Number.isFinite(ratio));
  errorScaleControl.options[0].disabled = !canNormalize;
  errorScaleControl.disabled = !points.length;
  const relative = canNormalize && preferredErrorScale === 'relative';
  errorScaleControl.value = relative ? 'relative' : 'raw';
  const mode = relative ? 'relative' : 'raw';
  document.getElementById('live-error-window').textContent = points.length
    ? `Last ${points.length} processed ${points.length === 1 ? 'window' : 'windows'}${running ? '' : ' · Capture idle'}`
    : 'No processed windows';

  const key = JSON.stringify([mode, currentTheme(), rows]);
  if (key === liveChartKey) return;
  liveChartKey = key;
  liveChart = destroyChart(liveChart);
  const canPlot = points.length > 0 && Boolean(window.Chart);
  element.classList.toggle('hidden', !canPlot);
  empty.classList.toggle('hidden', canPlot);
  empty.textContent = points.length ? 'The chart could not be loaded.' : 'No plottable live windows yet.';
  const omitted = rows.length - points.length;
  const omissionNote = omitted ? ` ${omitted} windows had unavailable errors or processing times.` : '';
  if (!points.length) {
    scaleNote.textContent = `Each point represents one processed window.${omissionNote}`;
    reading.textContent = '';
    return;
  }

  scaleNote.textContent = relative
    ? `Each point compares the error with that window’s cutoff. Above 1× was flagged. The scale compresses large values.${omissionNote}`
    : `Raw reconstruction error in scaled MSE. The dashed line shows the stored cutoff; the scale compresses large values.${canNormalize ? '' : ' Relative view needs a positive, usable cutoff for every plotted window.'}${omissionNote}`;
  const latest = points[points.length - 1];
  const latestValue = relative ? `${formatError(latest.ratio, true)}× the cutoff` : `${formatError(latest.error)} MSE`;
  reading.textContent = `Latest window: ${liveErrorOutcome(latest.row)} · ${latestValue}`;
  if (!canPlot) return;

  // A linear band up to 1× keeps the normal range visible. Above 1× each
  // order of magnitude takes equal vertical space. Raw mode uses log1p to keep zero.
  const transform = relative
    ? (value) => value <= 1 ? 2 * (value - 1) : Math.log10(value)
    : (value) => Math.log1p(value) / Math.LN10;
  const validCutoff = (point) => Number.isFinite(point.cutoff) && point.cutoff >= 0;
  const valueOf = (point) => relative ? point.ratio : point.error;
  const maximum = Math.max(relative ? 1 : 0, ...points.map(valueOf),
    ...(relative ? [] : points.filter(validCutoff).map(({ cutoff }) => cutoff)));
  const ticks = liveErrorTicks(maximum || 1, relative);
  const yMax = transform(ticks[ticks.length - 1]);
  const yMin = transform(0);
  const xFrom = points[0].x, xTo = latest.x;
  const padding = Math.max((xTo - xFrom) * 0.025, xFrom === xTo ? 1000 : 1);
  const palette = chartPalette();
  const markerStyles = {
    Normal: { point: 'circle', color: palette.normal },
    'Unclassified anomaly': { point: 'rectRot', color: palette.threshold },
    'Suspected intrusion': { point: 'rect', color: palette.anomaly },
  };
  const markers = points.map(({ row }) => markerStyles[liveErrorOutcome(row)]);
  const cutoffPoints = relative
    ? [{ x: xFrom - padding, y: transform(1) }, { x: xTo + padding, y: transform(1) }]
    : points.map((point) => ({ x: point.x, y: validCutoff(point) ? transform(point.cutoff) : null }));

  liveChart = new Chart(element, {
    type: 'scatter',
    data: {
      datasets: [
        {
          label: 'Processed windows',
          data: points.map((point) => ({ ...point, y: transform(valueOf(point)) })),
          pointStyle: markers.map(({ point }) => point),
          pointBackgroundColor: markers.map(({ color }) => color),
          pointBorderWidth: 0,
          pointRadius: 4,
          pointHitRadius: 7,
        },
        {
          type: 'line',
          label: 'Model cutoff',
          data: cutoffPoints,
          borderColor: palette.threshold,
          borderDash: [5, 4],
          borderWidth: 1.5,
          // Each raw threshold applies to its own window. A single raw point
          // gets a small marker so its cutoff stays visible.
          pointRadius: !relative && points.length === 1 ? 4 : 0,
          stepped: !relative ? 'after' : false,
          spanGaps: false,
          order: 1,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      scales: {
        x: {
          type: 'linear', min: xFrom - padding, max: xTo + padding,
          title: { display: true, text: 'Prediction processing time (UTC)' },
          ticks: {
            maxTicksLimit: 6, maxRotation: 0, includeBounds: false,
            callback: (value) => errorTime.format(new Date(value)),
          },
          grid: { display: false },
        },
        y: {
          type: 'linear', min: yMin, max: yMax + Math.max((yMax - yMin) * 0.04, Number.EPSILON),
          title: { display: true, text: relative ? 'Error ÷ cutoff' : 'Raw reconstruction error (MSE)' },
          afterBuildTicks: (scale) => {
            scale.ticks = ticks.map((value) => ({ value: transform(value), rawValue: value }));
          },
          ticks: { callback: (_, index, entries) => `${formatError(entries[index].rawValue, true)}${relative ? '×' : ''}` },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          filter: ({ datasetIndex }) => datasetIndex === 0,
          callbacks: {
            title: ([item]) => `Processed ${errorFullTime.format(new Date(item.raw.x))} UTC`,
            label: ({ raw }) => {
              const lines = [
                liveErrorOutcome(raw.row),
                `Raw error: ${formatError(raw.error)} MSE`,
                validCutoff(raw) ? `Stored cutoff: ${formatError(raw.cutoff)} MSE` : 'Stored cutoff unavailable',
              ];
              if (Number.isFinite(raw.ratio)) lines.push(`Relative error: ${formatError(raw.ratio, true)}×`);
              return lines;
            },
          },
        },
      },
    },
  });
}

errorScaleControl.addEventListener('change', () => {
  preferredErrorScale = errorScaleControl.value;
  drawLive(currentLiveRows, liveCaptureRunning);
});

modelEvidence.addEventListener('toggle', () => {
  if (modelEvidence.open) drawLive(currentLiveRows, liveCaptureRunning);
});

function drawTimeline(rows) {
  const key = JSON.stringify([currentTheme(), rows]);
  if (key === timelineKey) return;
  timelineKey = key;
  const canvas = document.getElementById('timeline-chart');
  const empty = document.getElementById('timeline-empty');
  const note = document.getElementById('monitoring-outcome-note');
  const summary = document.getElementById('monitoring-outcome-summary');
  const modeLabels = ['Normal', 'Unclassified anomaly', 'Suspected intrusion'];
  const entries = rows.map((row) => ({ time: Date.parse(row.detected_at), outcome: liveErrorOutcome(row) }))
    .filter(({ time }) => Number.isFinite(time));
  const canDraw = entries.length > 0 && Boolean(window.Chart);
  const totals = Object.fromEntries(modeLabels.map((label) => [label, 0]));
  entries.forEach(({ outcome }) => { totals[outcome] += 1; });
  summary.textContent = entries.length
    ? `${formatNumber(totals.Normal)} normal · ${formatNumber(totals['Unclassified anomaly'])} unclassified · ${formatNumber(totals['Suspected intrusion'])} predicted attacks`
    : '';
  timelineChart = destroyChart(timelineChart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = entries.length ? 'The chart could not be loaded.' : 'No captured windows to chart yet.';
  document.getElementById('monitoring-outcome-window').textContent =
    entries.length ? `Latest ${formatNumber(entries.length)} windows` : 'No windows';
  if (!canDraw) {
    note.textContent = 'Counts by prediction processing time (UTC).';
    return;
  }

  const times = entries.map(({ time }) => time);
  const firstTime = Math.min(...times);
  const lastTime = Math.max(...times);
  const targetSeconds = (lastTime - firstTime) / 12_000;
  const bucketSeconds = [1, 5, 10, 15, 30, 60, 120, 300, 600, 1800, 3600]
    .find((seconds) => seconds >= targetSeconds) ?? Math.ceil(targetSeconds / 3600) * 3600;
  const width = bucketSeconds * 1000;
  const bucketLabel = bucketSeconds < 60 ? `${bucketSeconds} s` : `${bucketSeconds / 60} min`;
  const counts = new Map();
  for (const { time, outcome } of entries) {
    const start = Math.floor(time / width) * width;
    if (!counts.has(start)) counts.set(start, Object.fromEntries(modeLabels.map((label) => [label, 0])));
    counts.get(start)[outcome] += 1;
  }
  const buckets = [...counts.keys()].sort((a, b) => a - b);
  note.textContent = buckets.length === 1
    ? `All timed windows were processed in one ${bucketLabel} interval (UTC).`
    : `Windows per ${bucketLabel} of prediction processing time (UTC).`;
  const palette = chartPalette();
  const axisTime = new Intl.DateTimeFormat(undefined, {
    ...(Math.floor(firstTime / 86_400_000) !== Math.floor(lastTime / 86_400_000)
      ? { month: 'short', day: 'numeric' } : {}),
    hour: '2-digit', minute: '2-digit', second: bucketSeconds < 60 ? '2-digit' : undefined,
    timeZone: 'UTC',
  });
  timelineChart = new Chart(canvas, {
    type: 'bar',
    data: {
      datasets: modeLabels.map((label, index) => ({
        label,
        data: buckets.map((start) => ({ x: start + width / 2, y: counts.get(start)[label], start })),
        backgroundColor: [palette.normal, palette.threshold, palette.anomaly][index],
        maxBarThickness: 34,
      })),
    },
    options: {
      responsive: true, maintainAspectRatio: false, animation: false,
      interaction: { mode: 'index', intersect: false },
      scales: {
        x: {
          type: 'linear', stacked: true, offset: false, min: buckets[0], max: buckets.at(-1) + width,
          afterBuildTicks: (scale) => {
            scale.ticks = buckets.map((start) => ({ value: start + width / 2 }));
          },
          ticks: { maxTicksLimit: 6, maxRotation: 0, callback: (value) => axisTime.format(value - width / 2) },
          grid: { display: false },
        },
        y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } },
      },
      plugins: {
        legend: { position: 'bottom' },
        tooltip: { callbacks: {
          title: ([item]) => item ? `${errorFullTime.format(item.raw.start)} UTC · ${bucketLabel} interval` : '',
          afterBody: ([item]) => item
            ? `Total: ${formatNumber(Object.values(counts.get(item.raw.start)).reduce((sum, count) => sum + count, 0))} windows`
            : '',
        } },
      },
    },
  });
}

function renderStatus(status) {
  const running = status.running;
  captureStatus = status;
  renderCaptureOverview(status);
  raiseAnomalyAlerts(status.recent);

  // Live throughput: sampled from packet-counter deltas between polls.
  sampleThroughput(status);
  document.getElementById('mon-packets').textContent = formatNumber(status.packets_captured);
  document.getElementById('mon-windows').textContent =
    `${formatNumber(status.windows_processed)} windows emitted · ${running ? 'current capture' : 'last capture'}`;
  document.getElementById('mon-anomalies').textContent = status.stats.window
    ? `${formatNumber(status.stats.anomalies)} of ${formatNumber(status.stats.window)}` : '—';
  document.getElementById('mon-attacks').textContent = status.stats.window
    ? `${formatNumber(status.stats.attacks)} predicted attacks in recent live windows` : 'No processed live windows';

  const rows = status.recent;
  const tbody = document.getElementById('live-body');
  fillTable(tbody, [...rows].reverse().slice(0, 12), (row) => {
    const outcome = liveErrorOutcome(row);
    const style = outcome === 'Normal' ? 'normal' : row.predicted_category === 'BENIGN' ? 'unclassified' : 'attack';
    const processed = Date.parse(row.detected_at);
    return `<tr>
      <td class="mono">${Number.isFinite(processed) ? escapeHtml(errorFullTime.format(processed)) : '—'}</td>
      <td><span class="window-outcome ${style}">${outcome}</span></td>
      <td>${categoryBadge(row.predicted_category)}</td>
    </tr>`;
  }, 3);
  currentLiveRows = rows;
  liveCaptureRunning = running;
  if (modelEvidence.open) drawLive(rows, running);
  drawTimeline(rows);
  drawThroughput(status);
  drawWindowBreakdowns(rows);
}

/* Rates are sampled in this browser while one capture is running. */
const ppsHistory = [];
let lastPacketSample = null;

function sampleThroughput(status) {
  const count = status.packets_captured;
  if (!status.running || !Number.isFinite(count)) {
    lastPacketSample = null;
    ppsHistory.length = 0;
    return;
  }
  const now = performance.now();
  const session = `${status.interface}:${status.started_at}`;
  const previous = lastPacketSample;
  if (!previous || previous.session !== session || count < previous.count) {
    ppsHistory.length = 0;
  } else {
    const elapsed = now - previous.time;
    if (elapsed < 500) return;
    const at = Date.now();
    ppsHistory.push({ x: at, y: elapsed <= 10_000 ? (count - previous.count) * 1000 / elapsed : null });
    while (ppsHistory.length && ppsHistory[0].x < at - 120_000) ppsHistory.shift();
  }
  lastPacketSample = { count, time: now, session };
}

function drawThroughput(status) {
  const canvas = document.getElementById('throughput-chart');
  const empty = document.getElementById('throughput-empty');
  const latest = ppsHistory.at(-1)?.y ?? null;
  document.getElementById('mon-pps').textContent = latest === null ? '—' : packetRate.format(latest);
  const canDraw = status.running && ppsHistory.some((point) => point.y !== null) && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = !status.running ? 'Start capture to see the packet rate.'
    : !window.Chart ? 'The chart could not be loaded.' : 'Waiting for two fresh packet-counter samples.';
  document.getElementById('throughput-note').textContent = 'Accepted packets per second sampled by this browser · Up to 2 minutes (UTC).';
  throughputChart = destroyChart(throughputChart);
  if (!canDraw) return;

  const palette = chartPalette();
  const sampleFrom = ppsHistory[0].x, sampleTo = ppsHistory.at(-1).x;
  const padding = Math.max((sampleTo - sampleFrom) * 0.04, 1000);
  throughputChart = new Chart(canvas, {
    type: 'line',
    data: {
      datasets: [{
        label: 'Accepted packets/s', data: ppsHistory,
        borderColor: palette.series, backgroundColor: palette.series, borderWidth: 2,
        pointRadius: ppsHistory.length === 1 ? 4 : 2, spanGaps: false,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false, animation: false,
      scales: {
        x: {
          type: 'linear', min: sampleFrom - padding, max: sampleTo + padding,
          ticks: { maxTicksLimit: 5, maxRotation: 0, callback: (value) => errorTime.format(value) },
          grid: { display: false },
        },
        y: { beginAtZero: true },
      },
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: {
          title: ([item]) => item ? `${errorFullTime.format(item.raw.x)} UTC` : '',
          label: (item) => `${packetRate.format(item.parsed.y)} accepted packets/s`,
        } },
      },
    },
  });
}

function countWindowLabels(rows, field, normalize = (value) => value) {
  const counts = new Map();
  for (const row of rows) {
    if (row[field] == null) continue;
    const value = normalize(String(row[field]).trim());
    if (value) counts.set(value, (counts.get(value) || 0) + 1);
  }
  return [...counts].sort(([leftName, left], [rightName, right]) => right - left || leftName.localeCompare(rightName));
}

function renderWindowRanking(id, counts, total, color, emptyMessage) {
  const list = document.getElementById(id);
  if (!counts.length) {
    list.innerHTML = `<li class="empty">${emptyMessage}</li>`;
    return;
  }
  list.innerHTML = counts.map(([name, count]) => `
    <li class="monitoring-rank-item">
      <strong>${escapeHtml(name)}</strong><span>${formatNumber(count)} · ${formatPercent(count / total, 1)}</span>
      <div class="monitoring-rank-track" aria-hidden="true"><i style="width:${100 * count / total}%;background-color:${color(name)}"></i></div>
    </li>`).join('');
}

function drawWindowBreakdowns(rows) {
  const palette = chartPalette();
  const attacks = rows.filter((row) => liveErrorOutcome(row) === 'Suspected intrusion');
  const flagged = rows.filter((row) => row.traffic_status === 'ANOMALY');
  const categories = countWindowLabels(attacks, 'predicted_category');
  const protocols = countWindowLabels(rows, 'protocol', (value) => value.toUpperCase());
  const sources = countWindowLabels(flagged, 'source_ip');
  const coverage = (counts) => counts.reduce((sum, [, count]) => sum + count, 0);

  document.getElementById('live-categories-note').textContent =
    `Share of ${formatNumber(attacks.length)} predicted-attack windows in the recent sample.`;
  document.getElementById('protocol-note').textContent =
    `First-packet protocol recorded for ${formatNumber(coverage(protocols))} of ${formatNumber(rows.length)} recent windows.`;
  document.getElementById('talkers-note').textContent =
    `Top 5 source IPs from first packets. Coverage: ${formatNumber(coverage(sources))} of ${formatNumber(flagged.length)} flagged windows. A window can include other devices.`;

  renderWindowRanking('live-categories-list', categories, attacks.length,
    (name) => palette.categories[name] || palette.fallback, 'No predicted attacks in the recent sample.');
  renderWindowRanking('protocol-list', protocols, rows.length,
    (name) => ({ TCP: palette.series, UDP: palette.normal, ARP: palette.threshold }[name] || palette.fallback),
    'No protocol labels are available for these windows.');
  renderWindowRanking('talkers-list', sources.slice(0, 5), flagged.length, () => palette.series,
    'No source IPs are available for flagged windows.');
}

async function refresh() {
  if (captureCommandPending) return;
  const version = ++refreshVersion;
  try {
    const status = await api('/api/monitoring/status');
    if (version === refreshVersion) renderStatus(status);
  } catch (error) {
    if (version !== refreshVersion) return;
    const badge = document.getElementById('mon-status');
    badge.textContent = 'Status unavailable';
    badge.className = 'badge warn';
    document.getElementById('capture-context').textContent = 'Showing the last available capture metrics.';
    document.getElementById('live-error-window').textContent = 'Refresh failed';
    document.getElementById('throughput-note').textContent = 'Capture status could not be refreshed. Any plotted samples are from the last successful poll.';
    document.getElementById('mon-pps').textContent = '—';
  }
}

async function detectAuthorization() {
  try {
    const health = await api('/api/health');
    captureAuthorized = health.capture_authorized;
    const input = document.getElementById('interface');
    if (health.capture_interface && !input.value) input.value = health.capture_interface;
    if (!captureAuthorized) {
      showCaptureMessage('Live capture is disabled on this server.', 'warn');
    } else if (!health.models_available) {
      showCaptureMessage('The model bundle is unavailable. Load it to classify captured windows.', 'warn');
    }
  } catch (error) {
    showCaptureMessage('Could not check capture authorization.', 'warn');
  }
  updateCaptureControls();
}

async function sendCaptureCommand(action) {
  const input = document.getElementById('interface');
  const starting = action === 'start';
  const interfaceName = input.value.trim();
  if (starting && !interfaceName) {
    showCaptureMessage('Enter a network interface to start capture.');
    input.focus();
    return;
  }

  captureCommandPending = true;
  refreshVersion += 1;
  showCaptureMessage();
  updateCaptureControls();
  try {
    const options = { method: 'POST' };
    if (starting) {
      options.headers = { 'Content-Type': 'application/json' };
      options.body = JSON.stringify({ interface: interfaceName });
    }
    captureStatus = await api(`/api/monitoring/${action}`, options);
    renderCaptureOverview(captureStatus);
  } catch (error) {
    showCaptureMessage(`Could not ${action} capture. ${error.message}`);
  } finally {
    captureCommandPending = false;
    updateCaptureControls();
    await refresh();
  }
}

document.getElementById('start-btn').addEventListener('click', () => sendCaptureCommand('start'));
document.getElementById('stop-btn').addEventListener('click', () => sendCaptureCommand('stop'));
document.getElementById('refresh-btn').addEventListener('click', refresh);

detectAuthorization();
refresh();
timer = setInterval(refresh, 2000);
document.addEventListener('themechange', refresh);
window.addEventListener('beforeunload', () => clearInterval(timer));
