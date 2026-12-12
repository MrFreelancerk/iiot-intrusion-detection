/* Live monitoring: start/stop capture and poll detection windows. */

mountShell();

let liveChart = null;
let timelineChart = null;
let deviceRateChart = null;
let protocolMixChart = null;
let deviceAttackChart = null;
let timelineKey = null;
let timer = null;
let captureCommandPending = false;
let captureAuthorized = null;
let captureStatus = null;
let refreshVersion = 0;
let selectedDevices = new Set();
let deviceFilterKey = null;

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
    Number.isFinite(latest) ? `Last successful detection: ${formatTime(latest)}` : 'No successful detection in this capture',
  ].filter(Boolean);
  document.getElementById('capture-context').textContent = context.join(' · ');
  document.getElementById('capture-details').hidden = !status.last_error;
  document.getElementById('capture-error').textContent = status.last_error || '';
  // A loopback capture can only contain the simulated devices; say so next to the status.
  document.getElementById('mon-origin').classList.toggle('hidden', status.origin !== 'simulated');
  if (status.running && status.interface_id) document.getElementById('interface').value = status.interface_id;
  updateCaptureControls();
}

/* Device selection: a "device" is the source address of a batch's first packet.
   The picker is derived from the current payload, so it needs no extra endpoint. */
function deviceOptions(rows) {
  const counts = new Map();
  for (const row of rows) {
    const ip = row.source_ip;
    if (!ip) continue;
    counts.set(ip, (counts.get(ip) || 0) + 1);
  }
  return [...counts].sort(([leftName, left], [rightName, right]) => right - left || leftName.localeCompare(rightName));
}

function selectedDeviceSeries(rows) {
  if (!selectedDevices.size) return [];
  return deviceOptions(rows).map(([ip]) => ip).filter((ip) => selectedDevices.has(ip));
}

function deviceFiltered(rows) {
  if (!selectedDevices.size) return rows;
  return rows.filter((row) => row.source_ip && selectedDevices.has(row.source_ip));
}

function renderDeviceFilter(rows) {
  const filter = document.getElementById('device-filter');
  const note = document.getElementById('device-filter-note');
  const options = deviceOptions(rows);
  // A selection only persists while at least one of its addresses is still present.
  for (const ip of [...selectedDevices]) {
    if (!options.some(([address]) => address === ip)) selectedDevices.delete(ip);
  }
  note.textContent = selectedDevices.size
    ? `${selectedDevices.size} of ${options.length} ${options.length === 1 ? 'device' : 'devices'} selected`
    : options.length ? 'All devices' : 'No devices yet';
  const key = JSON.stringify([options, [...selectedDevices].sort()]);
  if (key === deviceFilterKey) return;
  const focused = document.activeElement?.dataset?.device;
  deviceFilterKey = key;
  filter.innerHTML = !options.length ? '' : `
    <button type="button" class="btn small secondary" data-device="*"
            aria-pressed="${!selectedDevices.size}" title="Show every device in the recent batches">
      All devices</button>
    ${options.map(([ip, count]) => `
      <button type="button" class="btn small secondary" data-device="${escapeHtml(ip)}"
              aria-pressed="${selectedDevices.has(ip)}"
              title="Show only batches whose first packet came from ${escapeHtml(ip)}">
        ${escapeHtml(ip)}<small>${formatNumber(count)}</small>
      </button>`).join('')}`;
  if (focused) filter.querySelector(`[data-device="${CSS.escape(focused)}"]`)?.focus();
}

document.getElementById('device-filter').addEventListener('click', ({ target }) => {
  const button = target.closest('button[data-device]');
  if (!button) return;
  const value = button.dataset.device;
  if (value === '*') selectedDevices.clear();
  else if (selectedDevices.has(value)) selectedDevices.delete(value);
  else selectedDevices.add(value);
  if (captureStatus) renderStatus(captureStatus);
});

const errorScaleControl = document.getElementById('live-error-scale');
const modelEvidence = document.getElementById('model-evidence');
const errorTime = displayTimeFormat({ hour: '2-digit', minute: '2-digit', second: '2-digit' });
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

/* Result names match the dashboard. The autoencoder decides normal or anomaly and the
   ANN classifier names the anomalies. A live batch is only ever a *suspected* attack:
   live predictions are experimental, so the wording stays hedged. */
const RESULT = { normal: 'Normal', review: 'Unclassified anomaly', attack: 'Suspected attack' };

function liveErrorOutcome(row) {
  if (row.traffic_status === 'NORMAL') return RESULT.normal;
  return row.predicted_category === 'BENIGN' ? RESULT.review : RESULT.attack;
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
    ? `Last ${points.length} checked ${points.length === 1 ? 'batch' : 'batches'}${running ? '' : ' · Capture idle'}`
    : 'No checked batches';

  const key = JSON.stringify([mode, currentTheme(), rows]);
  if (key === liveChartKey) return;
  liveChartKey = key;
  liveChart = destroyChart(liveChart);
  const canPlot = points.length > 0 && Boolean(window.Chart);
  element.classList.toggle('hidden', !canPlot);
  empty.classList.toggle('hidden', canPlot);
  empty.textContent = points.length ? 'The chart could not be loaded.' : 'No plottable live batches yet.';
  const omitted = rows.length - points.length;
  const omissionNote = omitted ? ` ${omitted} batches had unavailable reconstruction errors or processing times.` : '';
  if (!points.length) {
    scaleNote.textContent = `Each point is one checked batch.${omissionNote}`;
    reading.textContent = '';
    return;
  }

  scaleNote.textContent = relative
    ? `Each point compares a batch’s reconstruction error (how badly the autoencoder rebuilt it) with the detection threshold. Above 1× the batch is an anomaly and is passed to the ANN classifier, which names the attack type. The scale compresses large values.${omissionNote}`
    : `Raw reconstruction error of the autoencoder. A batch above the dashed detection threshold is an anomaly; the scale compresses large values.${canNormalize ? '' : ' The relative view needs a usable threshold for every plotted batch.'}${omissionNote}`;
  const latest = points[points.length - 1];
  const latestValue = relative ? `${formatError(latest.ratio, true)}× the threshold` : `reconstruction error ${formatError(latest.error)}`;
  reading.textContent = `Latest batch: ${liveErrorOutcome(latest.row)} · ${latestValue}`;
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
    [RESULT.normal]: { point: 'circle', color: palette.normal },
    [RESULT.review]: { point: 'rectRot', color: palette.threshold },
    [RESULT.attack]: { point: 'rect', color: palette.anomaly },
  };
  const markers = points.map(({ row }) => markerStyles[liveErrorOutcome(row)]);
  const cutoffPoints = relative
    ? [{ x: xFrom - padding, y: transform(1) }, { x: xTo + padding, y: transform(1) }]
    : points.map((point) => ({ x: point.x, y: validCutoff(point) ? transform(point.cutoff) : null }));
  // A device selection splits the points into one series per device (colour
  // per device, marker shape still per outcome); otherwise one mixed series.
  const deviceSeries = selectedDeviceSeries(rows)
    .filter((ip) => points.some((point) => point.row.source_ip === ip));
  const windowDatasets = deviceSeries.length
    ? deviceSeries.map((ip, index) => {
        const color = palette.sources[index % palette.sources.length];
        const devicePoints = points.filter((point) => point.row.source_ip === ip);
        return {
          label: ip,
          data: devicePoints.map((point) => ({ ...point, y: transform(valueOf(point)) })),
          pointStyle: devicePoints.map(({ row }) => markerStyles[liveErrorOutcome(row)].point),
          pointBackgroundColor: color,
          pointBorderWidth: 0,
          pointRadius: 4,
          pointHitRadius: 7,
        };
      })
    : [{
        label: 'Checked batches',
        data: points.map((point) => ({ ...point, y: transform(valueOf(point)) })),
        pointStyle: markers.map(({ point }) => point),
        pointBackgroundColor: markers.map(({ color }) => color),
        pointBorderWidth: 0,
        pointRadius: 4,
        pointHitRadius: 7,
      }];

  liveChart = new Chart(element, {
    type: 'scatter',
    data: {
      datasets: [
        ...windowDatasets,
        {
          type: 'line',
          label: 'Detection threshold',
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
          title: { display: true, text: 'Processing time (IST)' },
          ticks: {
            maxTicksLimit: 6, maxRotation: 0, includeBounds: false,
            callback: (value) => errorTime.format(new Date(value)),
          },
          grid: { display: false },
        },
        y: {
          type: 'linear', min: yMin, max: yMax + Math.max((yMax - yMin) * 0.04, Number.EPSILON),
          title: { display: true, text: relative ? 'Reconstruction error ÷ threshold' : 'Reconstruction error' },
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
            title: ([item]) => `Processed ${formatTime(item.raw.x)}`,
            label: ({ raw }) => {
              const lines = [
                liveErrorOutcome(raw.row),
                ...(deviceSeries.length ? [`Device: ${raw.row.source_ip}`] : []),
                `Reconstruction error: ${formatError(raw.error)}`,
                validCutoff(raw) ? `Detection threshold: ${formatError(raw.cutoff)}` : 'Detection threshold unavailable',
              ];
              if (Number.isFinite(raw.ratio)) lines.push(`Error ÷ threshold: ${formatError(raw.ratio, true)}×`);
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
  const modeLabels = [RESULT.normal, RESULT.review, RESULT.attack];
  const entries = rows.map((row) => ({
    time: Date.parse(row.detected_at), outcome: liveErrorOutcome(row), device: row.source_ip,
  })).filter(({ time }) => Number.isFinite(time));
  const canDraw = entries.length > 0 && Boolean(window.Chart);
  const totals = Object.fromEntries(modeLabels.map((label) => [label, 0]));
  entries.forEach(({ outcome }) => { totals[outcome] += 1; });
  summary.textContent = entries.length
    ? `${formatNumber(totals[RESULT.normal])} normal · ${formatNumber(totals[RESULT.review])} unclassified · ${formatNumber(totals[RESULT.attack])} suspected attacks`
    : '';
  timelineChart = destroyChart(timelineChart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = entries.length ? 'The chart could not be loaded.' : 'No captured batches to chart yet.';
  document.getElementById('monitoring-outcome-window').textContent =
    entries.length ? `Latest ${formatNumber(entries.length)} batches` : 'No batches';
  if (!canDraw) {
    note.textContent = 'Packet batches checked over time (IST).';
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
  const countBuckets = (subset) => {
    const map = new Map();
    for (const { time, outcome } of subset) {
      const start = displayBucketStart(time, width);
      if (!map.has(start)) map.set(start, Object.fromEntries(modeLabels.map((label) => [label, 0])));
      map.get(start)[outcome] += 1;
    }
    return map;
  };
  const counts = countBuckets(entries);
  // Two or more selected devices switch the chart to one bar group per device.
  const deviceSeries = selectedDeviceSeries(rows)
    .filter((ip) => entries.some(({ device }) => device === ip));
  const multiDevice = deviceSeries.length > 1;
  const perDevice = deviceSeries.map((ip) => [ip, countBuckets(entries.filter(({ device }) => device === ip))]);
  const buckets = [...counts.keys()].sort((a, b) => a - b);
  note.textContent = buckets.length === 1
    ? `All timed batches were checked in one ${bucketLabel} interval (IST), sorted into normal, suspected attack, or unclassified anomaly.`
    : `Packet batches checked per ${bucketLabel} (IST), sorted into normal, suspected attack, or unclassified anomaly.`;
  const palette = chartPalette();
  const outcomeColors = [palette.normal, palette.threshold, palette.anomaly];
  const axisTime = displayTimeFormat({
    ...(displayDayIndex(firstTime) !== displayDayIndex(lastTime) ? { month: 'short', day: 'numeric' } : {}),
    hour: '2-digit', minute: '2-digit', second: bucketSeconds < 60 ? '2-digit' : undefined,
  });
  const timelineData = multiDevice
    ? deviceSeries.flatMap((ip, deviceIndex) => modeLabels.map((label, index) => ({
        label: `${ip} · ${label}`,
        device: ip,
        outcome: label,
        stack: ip,
        data: buckets.map((start) => ({
          x: start + width / 2, y: perDevice[deviceIndex][1].get(start)?.[label] ?? 0, start,
        })),
        backgroundColor: outcomeColors[index],
        maxBarThickness: 14,
      })))
    : modeLabels.map((label, index) => ({
        label,
        data: buckets.map((start) => ({ x: start + width / 2, y: counts.get(start)[label], start })),
        backgroundColor: outcomeColors[index],
        maxBarThickness: 34,
      }));
  timelineChart = new Chart(canvas, {
    type: 'bar',
    data: { datasets: timelineData },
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
        // With per-device groups the raw dataset labels would list every
        // device × outcome pair, so the legend stays on the three outcomes
        // and clicking one toggles it across all selected devices.
        legend: multiDevice ? {
          position: 'bottom',
          labels: {
            generateLabels: (chart) => modeLabels.map((label, index) => {
              const firstDataset = chart.data.datasets.findIndex((dataset) => dataset.outcome === label);
              return {
                text: label,
                fillStyle: outcomeColors[index],
                strokeStyle: outcomeColors[index],
                pointStyle: 'rect',
                datasetIndex: firstDataset,
                hidden: firstDataset >= 0 && !chart.isDatasetVisible(firstDataset),
              };
            }),
          },
          onClick: (event, legendItem, legend) => {
            const chart = legend.chart;
            const firstDataset = chart.data.datasets.findIndex((dataset) => dataset.outcome === legendItem.text);
            const show = firstDataset >= 0 && !chart.isDatasetVisible(firstDataset);
            chart.data.datasets.forEach((dataset, index) => {
              if (dataset.outcome === legendItem.text) chart.setDatasetVisibility(index, show);
            });
            chart.update();
          },
        } : { position: 'bottom' },
        tooltip: { callbacks: {
          title: ([item]) => item ? `${formatTime(item.raw.start)} · ${bucketLabel} interval` : '',
          afterBody: ([item]) => {
            if (!item) return '';
            if (multiDevice) {
              const countsForDevice = perDevice.find(([address]) => address === item.dataset.device)[1].get(item.raw.start);
              const total = countsForDevice
                ? Object.values(countsForDevice).reduce((sum, count) => sum + count, 0) : 0;
              return `${item.dataset.device} total: ${formatNumber(total)} batches`;
            }
            return `Total: ${formatNumber(Object.values(counts.get(item.raw.start)).reduce((sum, count) => sum + count, 0))} batches`;
          },
        } },
      },
    },
  });
}

function renderStatus(status) {
  const running = status.running;
  captureStatus = status;
  renderCaptureOverview(status);
  renderDeviceFilter(status.recent);
  const rows = deviceFiltered(status.recent);
  raiseAnomalyAlerts(rows);

  document.getElementById('mon-packets').textContent = formatNumber(status.packets_captured);
  document.getElementById('mon-windows').textContent =
    `${formatNumber(status.windows_processed)} batches built · ${running ? 'current capture' : 'last capture'}`;
  document.getElementById('mon-anomalies').textContent = status.stats.window
    ? `${formatNumber(status.stats.anomalies)} of ${formatNumber(status.stats.window)}` : '—';
  document.getElementById('mon-attacks').textContent = status.stats.window
    ? `${formatNumber(status.stats.attacks)} suspected attacks in recent live batches` : 'No live batches checked yet';

  const tbody = document.getElementById('live-body');
  fillTable(tbody, [...rows].reverse().slice(0, 12), (row) => {
    const outcome = liveErrorOutcome(row);
    const style = outcome === RESULT.normal ? 'normal' : row.predicted_category === 'BENIGN' ? 'unclassified' : 'attack';
    const processed = Date.parse(row.detected_at);
    return `<tr>
      <td class="mono">${Number.isFinite(processed) ? escapeHtml(formatTime(processed, { zone: false })) : '—'}</td>
      <td><span class="window-outcome ${style}">${outcome}</span></td>
      <td>${categoryBadge(row.predicted_category)}</td>
    </tr>`;
  }, 3);
  currentLiveRows = rows;
  liveCaptureRunning = running;
  if (modelEvidence.open) drawLive(rows, running);
  drawTimeline(rows);
  drawWindowBreakdowns(rows);
  renderSimulator(status.simulator, status);
  renderDeviceTraffic(status.traffic, running);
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
  const attacks = rows.filter((row) => liveErrorOutcome(row) === RESULT.attack);
  const categories = countWindowLabels(attacks, 'predicted_category');

  document.getElementById('live-categories-note').textContent =
    `How the classifier split ${formatNumber(attacks.length)} suspected-attack ${attacks.length === 1 ? 'batch' : 'batches'} by attack type, in the last 60 batches.`;
  renderWindowRanking('live-categories-list', categories, attacks.length,
    (name) => palette.categories[name] || palette.fallback, 'No suspected attacks in the recent batches.');
}

/* ------------------------------------------------- devices in this capture
   Counted by the server from every captured packet (status.traffic), so the
   numbers survive a page reload. Each chart is created once and then updated
   in place: the two-second refresh neither flickers nor closes a tooltip. */
let simulatedNames = new Map();        // address -> name of a simulated device
const deviceColorIndex = new Map();    // address -> palette position, stable while the page is open

function deviceLabel(address) {
  const name = simulatedNames.get(address);
  return name ? `${name} (${address})` : address;
}

function deviceColor(address, palette) {
  if (address === 'Other devices') return palette.fallback;
  if (!deviceColorIndex.has(address)) deviceColorIndex.set(address, deviceColorIndex.size);
  return palette.sources[deviceColorIndex.get(address) % palette.sources.length];
}

/* One line (or stacked area) per series over the server's time buckets. */
function drawTrafficSeries(chart, { canvasId, emptyId, series, traffic, stacked, colorOf, labelOf }) {
  const canvas = document.getElementById(canvasId);
  const empty = document.getElementById(emptyId);
  const names = Object.keys(series);
  const hasTraffic = names.some((name) => series[name].some((value) => value > 0));
  const canDraw = hasTraffic && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = hasTraffic ? 'The chart could not be loaded.' : 'No packets captured in the last 5 minutes.';
  if (!canDraw) return destroyChart(chart);

  const width = traffic.bucket_seconds * 1000;
  const starts = traffic.bucket_starts.map((seconds) => seconds * 1000);
  const from = starts[0];
  const to = starts[starts.length - 1] + width;
  const datasets = names.map((name, index) => {
    const color = colorOf(name);
    return {
      label: labelOf(name),
      data: series[name].map((value, position) => ({ x: starts[position] + width / 2, y: value })),
      borderColor: color,
      backgroundColor: stacked ? `${color}99` : color,
      borderWidth: 1.5,
      pointRadius: 0,
      pointHoverRadius: 3,
      tension: 0,
      fill: stacked ? (index === 0 ? 'origin' : '-1') : false,
    };
  });
  if (chart) {
    chart.data.datasets = datasets;
    chart.options.scales.x.min = from;
    chart.options.scales.x.max = to;
    chart.update('none');
    return chart;
  }
  return new Chart(canvas, {
    type: 'line',
    data: { datasets },
    options: {
      responsive: true, maintainAspectRatio: false, animation: false,
      interaction: { mode: 'index', intersect: false },
      scales: {
        x: {
          type: 'linear', min: from, max: to,
          title: { display: true, text: 'Time (IST)' },
          ticks: { maxTicksLimit: 6, maxRotation: 0, callback: (value) => errorTime.format(value) },
          grid: { display: false },
        },
        y: { stacked, beginAtZero: true, title: { display: true, text: 'Packets per second' } },
      },
      plugins: {
        legend: { position: 'bottom' },
        tooltip: { callbacks: {
          title: ([item]) => item ? formatTime(item.parsed.x) : '',
          label: (item) => `${item.dataset.label}: ${packetRate.format(item.parsed.y)} packets/s`,
        } },
      },
    },
  });
}

/* Suspected-attack batches per sending device, one bar segment per attack type. */
function drawDeviceAttacks(traffic) {
  const canvas = document.getElementById('device-attack-chart');
  const empty = document.getElementById('device-attack-empty');
  const palette = chartPalette();
  const attackers = traffic.devices.filter((device) => device.suspected_attacks > 0)
    .sort((left, right) => right.suspected_attacks - left.suspected_attacks || left.address.localeCompare(right.address));
  const total = attackers.reduce((sum, device) => sum + device.suspected_attacks, 0);
  const shown = attackers.slice(0, 8);
  document.getElementById('device-attack-badge').textContent = total
    ? `${formatNumber(total)} suspected-attack ${total === 1 ? 'batch' : 'batches'} · ${attackers.length} ${attackers.length === 1 ? 'device' : 'devices'}`
    : 'This capture';
  const canDraw = shown.length > 0 && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = shown.length ? 'The chart could not be loaded.' : 'No suspected attacks in this capture.';
  if (!canDraw) {
    deviceAttackChart = destroyChart(deviceAttackChart);
    return;
  }
  const types = [...new Set(shown.flatMap((device) => Object.keys(device.attack_types)))].sort();
  const data = {
    labels: shown.map((device) => deviceLabel(device.address)),
    datasets: types.map((type) => ({
      label: type,
      data: shown.map((device) => device.attack_types[type] || 0),
      backgroundColor: palette.categories[type] || palette.fallback,
      maxBarThickness: 22,
    })),
  };
  if (deviceAttackChart) {
    deviceAttackChart.data = data;
    deviceAttackChart.update('none');
    return;
  }
  deviceAttackChart = new Chart(canvas, {
    type: 'bar',
    data,
    options: {
      indexAxis: 'y', responsive: true, maintainAspectRatio: false, animation: false,
      scales: {
        x: { stacked: true, beginAtZero: true, ticks: { precision: 0 },
             title: { display: true, text: 'Suspected-attack batches' } },
        y: { stacked: true, grid: { display: false } },
      },
      plugins: {
        legend: { position: 'bottom' },
        tooltip: { callbacks: {
          label: (item) => `${item.dataset.label}: ${formatNumber(item.parsed.x)} ${item.parsed.x === 1 ? 'batch' : 'batches'}`,
        } },
      },
    },
  });
}

/* The device's packets per second over the last minute, as a small inline drawing. */
function deviceTrend(values, color) {
  if (!Array.isArray(values) || !values.length) return '';
  const width = 132;
  const height = 30;
  const peak = Math.max(...values);
  const top = Math.max(1, peak);
  const step = width / Math.max(1, values.length - 1);
  const points = values.map((value, index) =>
    `${(index * step).toFixed(1)},${(height - 2 - (value / top) * (height - 4)).toFixed(1)}`).join(' ');
  return `<svg class="device-trend" viewBox="0 0 ${width} ${height}" role="img"
               aria-label="Packets per second over the last minute, peak ${packetRate.format(peak)}">
    <polyline points="${points}" fill="none" stroke="${color}" stroke-width="1.5"/></svg>`;
}

function deviceResult(device) {
  if (device.last_result === 'attack') {
    return `<span class="badge alarm">${RESULT.attack}${device.last_attack_type ? ` · ${escapeHtml(device.last_attack_type)}` : ''}</span>`;
  }
  if (device.last_result === 'review') return `<span class="badge warn">${RESULT.review}</span>`;
  if (device.last_result === 'normal') return `<span class="badge ok">${RESULT.normal}</span>`;
  return '<span class="badge muted">No batch checked yet</span>';
}

function renderDeviceCards(traffic, running, simulated) {
  const palette = chartPalette();
  const local = traffic.devices.filter((device) => device.local);
  const internet = traffic.devices.length - local.length;
  document.getElementById('device-cards-badge').textContent = traffic.devices.length
    ? `${local.length} local ${local.length === 1 ? 'device' : 'devices'}`
      + (internet ? ` · ${internet} internet ${internet === 1 ? 'host' : 'hosts'}` : '')
    : 'No devices yet';
  const empty = document.getElementById('device-cards-empty');
  empty.classList.toggle('hidden', local.length > 0);
  empty.textContent = running ? 'Waiting for the first packets from a local device…'
    : 'Start a capture to see the devices on the network.';
  const shown = local.filter((device) => Array.isArray(device.trend));
  const hidden = local.length - shown.length;
  document.getElementById('device-cards').innerHTML = shown.map((device) => {
    const details = simulated.get(device.address);
    const color = deviceColor(device.address, palette);
    const counts = [
      ['Packets sent', device.packets],
      ['Batches checked', device.batches],
      ['Suspected attacks', device.suspected_attacks],
      ['Unclassified anomalies', device.needs_review],
      ['Times targeted', device.targeted],
    ];
    return `<article class="device-card" style="--device-color:${color}">
      <header>
        <span class="dot${device.active ? ' live' : ''}" title="${device.active ? 'Sent a packet in the last 10 seconds' : 'Quiet for more than 10 seconds'}"></span>
        <strong>${escapeHtml(details ? details.name : device.address)}</strong>
        ${details ? `<span class="mono">${escapeHtml(device.address)}</span>` : ''}
      </header>
      ${details ? `<p class="device-role">${escapeHtml(details.role)} · simulated</p>` : ''}
      ${deviceTrend(device.trend, color)}
      <dl>${counts.map(([label, value]) => `<div><dt>${label}</dt><dd>${formatNumber(value)}</dd></div>`).join('')}</dl>
      <footer>${deviceResult(device)}<span>Last packet ${escapeHtml(formatClock(device.last_seen * 1000))}</span></footer>
    </article>`;
  }).join('') + (hidden > 0 ? `<p class="live-error-note">${hidden} more local ${hidden === 1 ? 'device is' : 'devices are'} not shown.</p>` : '');
}

function renderDeviceTraffic(traffic, running) {
  if (!traffic) return;
  const palette = chartPalette();
  // Register colours in a stable order (local devices first, by first appearance).
  traffic.devices.forEach((device) => deviceColor(device.address, palette));

  const byDevice = traffic.packets_per_second_by_device;
  const complete = traffic.bucket_starts.length - 2;      // the newest bucket is still filling
  const rate = Object.values(byDevice).reduce((sum, values) => sum + (values[complete] || 0), 0);
  document.getElementById('mon-pps').textContent = running ? packetRate.format(rate) : '—';
  const named = Object.keys(byDevice).filter((name) => name !== 'Other devices').length;
  document.getElementById('device-rate-badge').textContent = named
    ? `Last 5 minutes · ${named} ${named === 1 ? 'device' : 'devices'}` : 'Last 5 minutes';

  deviceRateChart = drawTrafficSeries(deviceRateChart, {
    canvasId: 'device-rate-chart', emptyId: 'device-rate-empty', series: byDevice, traffic, stacked: false,
    colorOf: (name) => deviceColor(name, palette), labelOf: deviceLabel,
  });
  const protocolColors = { TCP: palette.sources[0], UDP: palette.sources[1], ICMP: palette.sources[3],
                           ARP: palette.sources[4], Other: palette.fallback };
  protocolMixChart = drawTrafficSeries(protocolMixChart, {
    canvasId: 'protocol-mix-chart', emptyId: 'protocol-mix-empty',
    series: traffic.packets_per_second_by_protocol, traffic, stacked: true,
    colorOf: (name) => protocolColors[name] || palette.fallback, labelOf: (name) => name,
  });
  drawDeviceAttacks(traffic);
  renderDeviceCards(traffic, running, simulatedDevices);
}

/* ------------------------------------------- simulated devices (test environment)
   Shown only when the server enables the simulator (IIOT_SIMULATOR_ENABLED). */
let simulatedDevices = new Map();      // address -> { name, role, description }
let simulatorPending = false;
let simulatorControlsKey = null;

function renderSimulator(simulator, status) {
  const panel = document.getElementById('simulator-panel');
  const enabled = Boolean(simulator && simulator.enabled);
  panel.classList.toggle('hidden', !enabled);
  if (!enabled) {
    simulatedDevices = new Map();
    simulatedNames = new Map();
    return;
  }
  simulatedDevices = new Map(simulator.devices.map((device) => [device.address, device]));
  simulatedNames = new Map(simulator.devices.map((device) => [device.address, device.name]));

  const state = document.getElementById('simulator-state');
  state.textContent = simulator.running ? 'Running' : 'Stopped';
  state.className = `badge ${simulator.running ? 'ok' : 'muted'}`;
  const start = document.getElementById('simulator-start');
  const stop = document.getElementById('simulator-stop');
  start.classList.toggle('hidden', simulator.running);
  stop.classList.toggle('hidden', !simulator.running);
  start.disabled = simulatorPending;
  stop.disabled = simulatorPending;

  // Build the attacker/target pickers and the attack buttons once; rebuilding
  // them on every poll would reset what the operator selected.
  const key = JSON.stringify([simulator.devices.map((device) => device.address), simulator.attacks.map((attack) => attack.kind)]);
  if (key !== simulatorControlsKey) {
    simulatorControlsKey = key;
    const option = (device, chosen) =>
      `<option value="${escapeHtml(device.address)}"${chosen ? ' selected' : ''}>${escapeHtml(device.name)} · ${escapeHtml(device.address)}</option>`;
    document.getElementById('simulator-source').innerHTML = simulator.devices
      .filter((device) => device.role !== 'Gateway').map((device) => option(device, device.role === 'Attacker')).join('');
    document.getElementById('simulator-target').innerHTML = simulator.devices
      .filter((device) => device.role !== 'Attacker').map((device) => option(device, device.role === 'Gateway')).join('');
    document.getElementById('simulator-attacks').innerHTML = simulator.attacks.map((attack) =>
      `<button class="btn small secondary" type="button" data-kind="${escapeHtml(attack.kind)}"
               title="${escapeHtml(attack.description)}">${escapeHtml(attack.label)}</button>`).join('');
  }
  const attacking = Boolean(simulator.attack);
  document.querySelectorAll('#simulator-attacks button').forEach((button) => {
    button.disabled = simulatorPending || !simulator.running || attacking;
  });
  document.getElementById('simulator-source').disabled = !simulator.running || attacking;
  document.getElementById('simulator-target').disabled = !simulator.running || attacking;
  const stopAttack = document.getElementById('simulator-attack-stop');
  stopAttack.classList.toggle('hidden', !attacking);
  stopAttack.disabled = simulatorPending;

  const capturing = status.running && status.origin === 'simulated';
  const lines = [];
  if (attacking) {
    const attack = simulator.attack;
    lines.push(`${attack.label} running from ${deviceLabel(attack.source)} against ${deviceLabel(attack.target)} · ends in ${attack.seconds_left} s. `
      + `The simulator describes this traffic as ${attack.resembles}-like; what the model makes of it is in the charts below.`);
  } else if (simulator.running) {
    lines.push(capturing ? 'The simulated devices are being captured.'
      : 'The devices are sending traffic. Choose the loopback interface above and start capture to see them.');
  }
  if (simulator.errors.length) lines.push(`Simulator problem: ${simulator.errors[simulator.errors.length - 1]}`);
  document.getElementById('simulator-note').textContent = lines.join(' ');
}

async function simulatorCommand(path, body = {}) {
  simulatorPending = true;
  try {
    await api(`/api/simulator/${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    if (path === 'start') selectLoopbackWhenIdle();
  } catch (error) {
    toast(error.message, 'error');
  } finally {
    simulatorPending = false;
    await refresh();
  }
}

document.getElementById('simulator-start').addEventListener('click', () => simulatorCommand('start'));
document.getElementById('simulator-stop').addEventListener('click', () => simulatorCommand('stop'));
document.getElementById('simulator-attack-stop').addEventListener('click', () => simulatorCommand('attack/stop'));
document.getElementById('simulator-attacks').addEventListener('click', ({ target }) => {
  const button = target.closest('button[data-kind]');
  if (!button) return;
  simulatorCommand('attack', {
    kind: button.dataset.kind,
    source: document.getElementById('simulator-source').value,
    target: document.getElementById('simulator-target').value,
  });
});

/* ------------------------------------------------------- interface picker
   The server lists the interfaces it can capture on, with the names a person
   recognises ("Wi-Fi"), so nobody has to type a device path. */
let interfaceOptions = [];

async function loadInterfaces() {
  const select = document.getElementById('interface');
  try {
    const data = await api('/api/monitoring/interfaces');
    interfaceOptions = data.interfaces;
    const wanted = (data.configured || '').toLowerCase();
    select.innerHTML = '<option value="">Choose an interface</option>' + interfaceOptions.map((item) => {
      const details = [item.address || 'no address', item.loopback ? 'test environment' : null].filter(Boolean).join(' · ');
      const configured = wanted && [item.id, item.name, item.description].some((value) => value.toLowerCase() === wanted);
      return `<option value="${escapeHtml(item.id)}" title="${escapeHtml(item.description)}"${configured ? ' selected' : ''}>`
        + `${escapeHtml(item.name)} · ${escapeHtml(details)}</option>`;
    }).join('');
  } catch (error) {
    select.innerHTML = '<option value="">Interfaces unavailable</option>';
    showCaptureMessage(`Could not list the network interfaces. ${error.message}`, 'warn');
  }
  if (captureStatus && captureStatus.running && captureStatus.interface_id) select.value = captureStatus.interface_id;
}

function selectLoopbackWhenIdle() {
  const select = document.getElementById('interface');
  const loopback = interfaceOptions.find((item) => item.loopback);
  if (loopback && !select.value && !(captureStatus && captureStatus.running)) select.value = loopback.id;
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
    document.getElementById('device-rate-badge').textContent = 'Refresh failed · last loaded data';
    document.getElementById('mon-pps').textContent = '—';
  }
}

async function detectAuthorization() {
  try {
    const health = await api('/api/health');
    captureAuthorized = health.capture_authorized;
    if (!captureAuthorized) {
      showCaptureMessage('Live capture is disabled on this server.', 'warn');
    } else if (!health.models_available) {
      showCaptureMessage('The model bundle is unavailable. Load it to classify captured batches.', 'warn');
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
    showCaptureMessage('Choose a network interface to start capture.');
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
loadInterfaces();
refresh();
timer = setInterval(refresh, 2000);
document.addEventListener('themechange', () => {
  // Axis and grid colours come from the theme, so these charts are rebuilt rather than updated.
  deviceRateChart = destroyChart(deviceRateChart);
  protocolMixChart = destroyChart(protocolMixChart);
  deviceAttackChart = destroyChart(deviceAttackChart);
});
document.addEventListener('themechange', refresh);
window.addEventListener('beforeunload', () => clearInterval(timer));
