/* Attack history: filtered, paginated view of stored detections. */

mountShell();

const PAGE_SIZE = 50;
let offset = 0;
let total = 0;

function filters() {
  return {
    status: document.getElementById('history-status').value,
    category: document.getElementById('history-category').value,
  };
}

function queryString() {
  const { status, category } = filters();
  const params = new URLSearchParams({ limit: PAGE_SIZE, offset });
  if (status) params.set('status', status);
  if (category) params.set('category', category);
  return params.toString();
}

function syncExportLink() {
  const { status, category } = filters();
  const params = new URLSearchParams();
  if (status) params.set('status', status);
  if (category) params.set('category', category);
  const query = params.toString();
  document.getElementById('export-link').href = `/api/detections/export.csv${query ? `?${query}` : ''}`;
}

function render(page) {
  document.getElementById('history-body').innerHTML = page.items.length
    ? page.items.map((row) => `
      <tr>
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
      </tr>`).join('')
    : '<tr><td colspan="11" class="empty">No stored detections match these filters.</td></tr>';

  const pages = Math.max(1, Math.ceil(page.total / PAGE_SIZE));
  const current = Math.floor(offset / PAGE_SIZE) + 1;
  document.getElementById('history-page').textContent = `page ${current} of ${pages}`;
  document.getElementById('result-count').textContent = `${formatNumber(page.total)} records`;
  document.getElementById('prev-page').disabled = offset === 0;
  document.getElementById('next-page').disabled = offset + PAGE_SIZE >= page.total;
}

async function load() {
  try {
    const page = await api(`/api/detections?${queryString()}`);
    total = page.total;
    if (offset >= total && offset > 0) {
      offset = Math.max(0, Math.floor((total - 1) / PAGE_SIZE) * PAGE_SIZE);
      return load();
    }
    render(page);
    syncExportLink();
  } catch (error) {
    toast(error.message, 'error');
  }
}

document.getElementById('apply-filters').addEventListener('click', () => { offset = 0; load(); });
document.getElementById('prev-page').addEventListener('click', () => {
  offset = Math.max(0, offset - PAGE_SIZE);
  load();
});
document.getElementById('next-page').addEventListener('click', () => {
  if (offset + PAGE_SIZE < total) { offset += PAGE_SIZE; load(); }
});

load();
