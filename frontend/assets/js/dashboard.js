/* Dashboard: aggregate counters, prediction activity and status cards. */

mountShell();

let trafficChart = null;
let categoryChart = null;

function statusPill(available, okText, badText) {
  return available
    ? `<span class="badge ok"><span class="dot live"></span>${escapeHtml(okText)}</span>`
    : `<span class="badge bad">${escapeHtml(badText)}</span>`;
}

function drawTraffic(rows) {
  const element = document.getElementById('traffic-chart');
  trafficChart = destroyChart(trafficChart);
  element.classList.toggle('hidden', !rows.length);
  document.getElementById('traffic-empty').classList.toggle('hidden', Boolean(rows.length));
  if (!rows.length || !window.Chart) return;

  const formatHour = new Intl.DateTimeFormat(undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', hourCycle: 'h23', timeZone: 'UTC',
  });
  const palette = chartPalette();
  trafficChart = new Chart(element, {
    type: 'bar',
    data: {
      labels: rows.map((row) => formatHour.format(new Date(row.hour))),
      datasets: [
        { label: 'Normal', data: rows.map((row) => row.normal), backgroundColor: palette.normal },
        { label: 'Unclassified anomalies', data: rows.map((row) => row.unclassified), backgroundColor: palette.threshold },
        { label: 'Predicted attacks', data: rows.map((row) => row.attacks), backgroundColor: palette.anomaly },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      scales: {
        x: { stacked: true, ticks: { maxTicksLimit: 8, maxRotation: 0 }, grid: { display: false } },
        y: { stacked: true, beginAtZero: true, ticks: { precision: 0 }, title: { display: true, text: 'Records' } },
      },
      plugins: { legend: { position: 'bottom' } },
    },
  });
}

function drawCategories(categories) {
  const element = document.getElementById('category-chart');
  categoryChart = destroyChart(categoryChart);
  element.classList.toggle('hidden', !categories.length);
  document.getElementById('category-empty').classList.toggle('hidden', Boolean(categories.length));
  if (!categories.length || !window.Chart) return;

  const palette = chartPalette();
  categoryChart = new Chart(element, {
    type: 'doughnut',
    data: {
      labels: categories.map((item) => item.category),
      datasets: [{
        data: categories.map((item) => item.count),
        backgroundColor: categories.map((item) => palette.categories[item.category] || palette.fallback),
        borderWidth: 0,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      cutout: '62%',
      plugins: {
        legend: { position: 'bottom' },
        tooltip: { callbacks: { label: (context) => `${context.label}: ${context.parsed}` } },
      },
    },
  });
}

function renderStatus(model) {
  const element = document.getElementById('model-status');
  if (model.available) {
    element.innerHTML = statusPill(true, `${model.features} features loaded`, 'unavailable');
    document.getElementById('threshold').textContent = Number(model.threshold).toPrecision(5);
    document.getElementById('feature-count').textContent = model.features;
  } else {
    element.innerHTML = statusPill(false, 'loaded', 'model bundle missing');
    document.getElementById('threshold').textContent = '—';
    document.getElementById('feature-count').textContent = '—';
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
}

async function refresh() {
  try {
    const data = await api('/api/dashboard');
    const summary = data.summary;
    document.getElementById('stat-total').textContent = formatNumber(summary.total);
    document.getElementById('stat-normal').textContent = formatNumber(summary.normal);
    document.getElementById('stat-anomaly').textContent = formatNumber(summary.anomalous);
    document.getElementById('stat-attacks').textContent = formatNumber(summary.attacks);
    document.getElementById('stat-anomaly-rate').textContent = formatPercent(summary.anomaly_rate, 1);
    document.getElementById('stat-unclassified').textContent = formatNumber(summary.unclassified);
    document.getElementById('stat-batches').textContent = `${formatNumber(summary.batches)} batches`;
    document.getElementById('last-update').textContent = summary.last_detection
      ? `updated ${formatTime(summary.last_detection)}` : 'no detections yet';

    renderStatus(data.model);
    document.getElementById('monitor-status').innerHTML = data.monitor.running
      ? `<span class="badge ok"><span class="dot live"></span>capturing on ${escapeHtml(data.monitor.interface)}</span>`
      : '<span class="badge muted">idle</span>';

    const tbody = document.getElementById('recent-body');
    fillTable(tbody, data.recent, (row) => `
      <tr>
        <td class="mono">${escapeHtml(formatTime(row.detected_at))}</td>
        <td>${statusBadge(row)}</td>
        <td>${categoryBadge(row.predicted_category)}</td>
        <td class="mono">${Number(row.reconstruction_error).toPrecision(4)}</td>
        <td class="mono">${row.confidence === null ? '—' : formatPercent(row.confidence, 1)}</td>
      </tr>`, 5);

    drawTraffic(data.activity);
    drawCategories(data.attack_categories);
  } catch (error) {
    toast(error.message, 'error');
  }
}

refresh();
setInterval(refresh, 5000);
document.addEventListener('themechange', refresh);
