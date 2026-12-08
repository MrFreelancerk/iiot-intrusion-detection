/* Live monitoring: start/stop capture and poll detection windows. */

mountShell();

let liveChart = null;
let timelineChart = null;
let timer = null;

function showAlert(message, kind = 'error') {
  const box = document.getElementById('mon-alert');
  box.className = `alert ${kind}`;
  box.textContent = message;
}

function drawLive(rows) {
  const element = document.getElementById('live-chart');
  if (!element || !window.Chart) return;
  const labels = rows.map((row) => new Date(row.detected_at).toLocaleTimeString());
  const threshold = rows.length ? rows[rows.length - 1].threshold : null;
  const values = rows.map((row) => row.reconstruction_error);
  const palette = chartPalette();
  const colors = rows.map((row) => (row.traffic_status === 'ANOMALY' ? palette.anomaly : palette.normal));

  liveChart = destroyChart(liveChart);
  liveChart = new Chart(element, {
    type: 'line',
    data: {
      labels,
      datasets: [
        {
          label: 'Reconstruction error',
          data: values,
          borderColor: palette.series,
          backgroundColor: palette.seriesFill,
          fill: true,
          tension: 0.25,
          borderWidth: 2,
          pointBackgroundColor: colors,
          pointBorderColor: colors,
          pointRadius: 3,
        },
        {
          label: 'Threshold',
          data: labels.map(() => threshold),
          borderColor: palette.threshold,
          borderDash: [6, 6],
          borderWidth: 1.5,
          pointRadius: 0,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      scales: {
        x: { ticks: { maxTicksLimit: 8, maxRotation: 0 }, grid: { display: false } },
        y: { beginAtZero: true, title: { display: true, text: 'MSE (scaled space)' } },
      },
      plugins: { legend: { position: 'bottom' } },
    },
  });
}

function drawTimeline(rows) {
  const element = document.getElementById('timeline-chart');
  if (!element || !window.Chart) return;
  const buckets = new Map();
  rows.forEach((row) => {
    const stamp = new Date(row.detected_at);
    if (Number.isNaN(stamp.getTime())) return;
    const key = `${String(stamp.getHours()).padStart(2, '0')}:${String(stamp.getMinutes()).padStart(2, '0')}`;
    const bucket = buckets.get(key) || { normal: 0, anomaly: 0 };
    if (row.traffic_status === 'ANOMALY') bucket.anomaly += 1;
    else bucket.normal += 1;
    buckets.set(key, bucket);
  });
  const labels = [...buckets.keys()];
  const palette = chartPalette();
  timelineChart = destroyChart(timelineChart);
  timelineChart = new Chart(element, {
    type: 'bar',
    data: {
      labels,
      datasets: [
        { label: 'Normal', data: labels.map((key) => buckets.get(key).normal),
          backgroundColor: palette.normal, borderRadius: 0 },
        { label: 'Anomalous', data: labels.map((key) => buckets.get(key).anomaly),
          backgroundColor: palette.anomaly, borderRadius: 0 },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      scales: { x: { stacked: true, grid: { display: false } },
                y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } },
      plugins: { legend: { position: 'bottom' } },
    },
  });
}

function renderStatus(status) {
  const running = status.running;
  document.getElementById('mon-status').innerHTML = running
    ? '<span class="badge ok"><span class="dot live"></span>capturing</span>'
    : '<span class="badge muted">idle</span>';
  document.getElementById('mon-interface').textContent = status.interface || 'No interface selected';
  document.getElementById('mon-packets').textContent = formatNumber(status.packets_captured);
  document.getElementById('mon-windows').textContent =
    `${formatNumber(status.windows_processed)} windows processed`;
  document.getElementById('mon-anomalies').textContent = formatNumber(status.stats.anomalies);
  document.getElementById('mon-attacks').textContent =
    `${formatNumber(status.stats.attacks)} classified as attacks`;
  document.getElementById('start-btn').disabled = running;
  document.getElementById('stop-btn').disabled = !running;

  if (status.last_error) showAlert(status.last_error);
  if (status.last_window_at) {
    document.getElementById('mon-windows').title = `Last window: ${formatTime(status.last_window_at)}`;
  }

  const tbody = document.getElementById('live-body');
  fillTable(tbody, [...status.recent].reverse().slice(0, 12), (row) => `
    <tr>
      <td class="mono">${escapeHtml(formatTime(row.detected_at))}</td>
      <td>${statusBadge(row)}</td>
      <td>${categoryBadge(row.predicted_category)}</td>
      <td class="mono">${formatPercent(row.confidence, 0)}</td>
    </tr>`, 4);
  drawLive(status.recent);
  drawTimeline(status.recent);
}

async function refresh() {
  try {
    renderStatus(await api('/api/monitoring/status'));
  } catch (error) {
    showAlert(error.message);
  }
}

async function detectAuthorization() {
  try {
    const health = await api('/api/health');
    const badge = document.getElementById('auth-badge');
    badge.className = `badge ${health.capture_authorized ? 'ok' : 'warn'}`;
    badge.textContent = health.capture_authorized
      ? 'capture authorized' : 'capture not authorized';
    if (health.capture_interface) {
      document.getElementById('interface').value = health.capture_interface;
    }
    if (!health.capture_authorized) {
      showAlert('Live capture is disabled on this server. Set IIOT_CAPTURE_AUTHORIZED=true '
        + 'only for a network you are authorized to monitor.', 'warn');
    }
    if (!health.models_available) {
      showAlert('The model bundle is not loaded, so captured windows cannot be classified. '
        + 'Copy the exported artifacts into backend/models/', 'warn');
    }
  } catch (error) {
    showAlert(error.message);
  }
}

document.getElementById('start-btn').addEventListener('click', async () => {
  const interfaceName = document.getElementById('interface').value.trim();
  if (!interfaceName) {
    showAlert('Enter the network interface to capture from.');
    return;
  }
  try {
    document.getElementById('start-btn').disabled = true;
    const status = await api('/api/monitoring/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ interface: interfaceName }),
    });
    showAlert(`Capture started on ${status.interface}.`, 'success');
    refresh();
  } catch (error) {
    showAlert(error.message);
    document.getElementById('start-btn').disabled = false;
  }
});

document.getElementById('stop-btn').addEventListener('click', async () => {
  try {
    await api('/api/monitoring/stop', { method: 'POST' });
    showAlert('Capture stopped.', 'info');
    refresh();
  } catch (error) {
    showAlert(error.message);
  }
});

document.getElementById('refresh-btn').addEventListener('click', refresh);

detectAuthorization();
refresh();
timer = setInterval(refresh, 2000);
document.addEventListener('themechange', refresh);
window.addEventListener('beforeunload', () => clearInterval(timer));
