/* Detection feed with stored per-row details and pagination. */

mountShell();

const PAGE_SIZE = 25;
let offset = 0;
let total = 0;
let items = [];
let selected = null;

function queryString() {
  const params = new URLSearchParams({ limit: PAGE_SIZE, offset });
  const status = document.getElementById('filter-status').value;
  const category = document.getElementById('filter-category').value;
  if (status) params.set('status', status);
  if (category) params.set('category', category);
  return params.toString();
}

function renderDetail(item) {
  const panel = document.getElementById('detail-panel');
  if (!item) {
    panel.innerHTML = '<dt>Status</dt><dd>Select a row to inspect the stored prediction.</dd>';
    return;
  }
  const probabilities = item.detail.class_probabilities || {};
  const entries = Object.entries(probabilities).sort((a, b) => b[1] - a[1]);
  panel.innerHTML = `
    <dt>Traffic status</dt><dd>${statusBadge(item)}</dd>
    <dt>Predicted category</dt><dd>${categoryBadge(item.predicted_category)}</dd>
    <dt>Detection result</dt><dd>${escapeHtml(item.detection_status)}</dd>
    <dt>Reconstruction error</dt><dd class="mono">${Number(item.reconstruction_error).toPrecision(6)}</dd>
    <dt>Threshold</dt><dd class="mono">${Number(item.threshold).toPrecision(6)}</dd>
    <dt>Confidence</dt><dd class="mono">${item.confidence === null ? 'not executed' : formatPercent(item.confidence)}</dd>
    <dt>Timestamp</dt><dd class="mono">${escapeHtml(formatTime(item.detected_at))}</dd>
    <dt>Source IP</dt><dd class="mono">${escapeHtml(item.source_ip || 'not provided')}</dd>
    <dt>Destination IP</dt><dd class="mono">${escapeHtml(item.destination_ip || 'not provided')}</dd>
    <dt>Protocol</dt><dd class="mono">${escapeHtml(item.protocol || 'not provided')}</dd>
    <dt>Inference</dt><dd class="mono">${item.inference_ms === null ? '—' : `${Number(item.inference_ms).toFixed(3)} ms/row`}</dd>
    ${entries.length ? `<dt>Class probabilities</dt><dd>${entries.map(([name, value]) => `
      <div style="display:flex;align-items:center;gap:8px;margin:4px 0">
        <span style="width:96px;font-size:0.76rem">${escapeHtml(name)}</span>
        <div class="progress" style="flex:1"><span style="width:${(value * 100).toFixed(1)}%"></span></div>
        <span class="mono" style="font-size:0.76rem">${(value * 100).toFixed(1)}%</span>
      </div>`).join('')}</dd>` : ''}`;
}

function render() {
  const tbody = document.getElementById('feed-body');
  fillTable(tbody, items, (row, index) => `
    <tr data-index="${index}" style="cursor:pointer">
      <td class="mono">${row.id}</td>
      <td class="mono">${escapeHtml(formatTime(row.detected_at))}</td>
      <td>${statusBadge(row)}</td>
      <td>${categoryBadge(row.predicted_category)}</td>
      <td class="truncate" title="${escapeHtml(row.detection_status)}">${escapeHtml(row.detection_status)}</td>
      <td class="mono">${Number(row.reconstruction_error).toPrecision(4)}</td>
      <td class="mono">${Number(row.threshold).toPrecision(4)}</td>
      <td class="mono">${row.confidence === null ? '—' : formatPercent(row.confidence, 1)}</td>
      <td class="mono truncate">${escapeHtml(row.source_ip || '—')}</td>
      <td class="mono truncate">${escapeHtml(row.destination_ip || '—')}</td>
      <td class="mono">${escapeHtml(row.protocol || '—')}</td>
    </tr>`, 11);

  tbody.querySelectorAll('tr[data-index]').forEach((row) => {
    row.addEventListener('click', () => {
      selected = items[Number(row.dataset.index)];
      renderDetail(selected);
      tbody.querySelectorAll('tr').forEach((tr) => tr.classList.remove('selected-row'));
      row.classList.add('selected-row');
    });
  });

  const page = Math.floor(offset / PAGE_SIZE) + 1;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  document.getElementById('page-indicator').textContent = `page ${page} of ${pages} · ${formatNumber(total)} records`;
  document.getElementById('older').disabled = offset + PAGE_SIZE >= total;
  document.getElementById('newer').disabled = offset === 0;
}

async function load() {
  try {
    const data = await api(`/api/detections?${queryString()}`);
    items = data.items;
    total = data.total;
    if (offset >= total && offset > 0) {
      offset = Math.max(0, Math.floor((total - 1) / PAGE_SIZE) * PAGE_SIZE);
      return load();
    }
    render();
  } catch (error) {
    toast(error.message, 'error');
  }
}

document.getElementById('filter-status').addEventListener('change', () => { offset = 0; load(); });
document.getElementById('filter-category').addEventListener('change', () => { offset = 0; load(); });
document.getElementById('feed-refresh').addEventListener('click', load);
document.getElementById('older').addEventListener('click', () => {
  if (offset + PAGE_SIZE < total) { offset += PAGE_SIZE; load(); }
});
document.getElementById('newer').addEventListener('click', () => {
  offset = Math.max(0, offset - PAGE_SIZE);
  load();
});

load();
setInterval(load, 6000);
