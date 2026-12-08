/* CSV upload and offline prediction. */

mountShell();

const form = document.getElementById('upload-form');
const submit = document.getElementById('upload-submit');
const statusBox = document.getElementById('upload-status');
const alertBox = document.getElementById('page-alert');
const results = document.getElementById('results');

/* ------------------------------------------------------------- file drop zone */
const dropZone = document.getElementById('file-drop');
const fileInput = document.getElementById('csv-file');
const dropTitle = document.getElementById('file-drop-title');
const dropSub = document.getElementById('file-drop-sub');
const fileClear = document.getElementById('file-clear');
const DROP_DEFAULT_SUB = dropSub.textContent;

function formatSize(bytes) {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

function renderFile(file) {
  dropZone.classList.remove('invalid');
  if (file) {
    dropZone.classList.add('selected');
    dropTitle.textContent = file.name;
    dropSub.textContent = `${formatSize(file.size)} selected · click to replace`;
    fileClear.classList.remove('hidden');
  } else {
    dropZone.classList.remove('selected');
    dropTitle.textContent = 'Choose a CSV file';
    dropSub.textContent = DROP_DEFAULT_SUB;
    fileClear.classList.add('hidden');
  }
}

function showDropError(message) {
  dropZone.classList.add('invalid');
  dropZone.classList.remove('selected');
  dropTitle.textContent = 'Choose a CSV file';
  dropSub.textContent = message;
  fileClear.classList.add('hidden');
}

function acceptFile(file) {
  if (!/\.csv$/i.test(file.name)) {
    showDropError('Choose a file with a .csv extension.');
    return false;
  }
  return true;
}

dropZone.addEventListener('click', (event) => {
  if (event.target.closest('.file-clear')) return;
  fileInput.click();
});
fileInput.addEventListener('change', () => {
  const file = fileInput.files[0];
  if (file && acceptFile(file)) renderFile(file);
  else if (!file) renderFile(null);
});
['dragenter', 'dragover'].forEach((name) => dropZone.addEventListener(name, (event) => {
  event.preventDefault();
  dropZone.classList.add('dragover');
}));
['dragleave', 'drop'].forEach((name) => dropZone.addEventListener(name, (event) => {
  event.preventDefault();
  dropZone.classList.remove('dragover');
}));
dropZone.addEventListener('drop', (event) => {
  const file = event.dataTransfer && event.dataTransfer.files[0];
  if (!file) return;
  if (!acceptFile(file)) { fileInput.value = ''; return; }
  const transfer = new DataTransfer();
  transfer.items.add(file);
  fileInput.files = transfer.files;
  renderFile(file);
});
fileClear.addEventListener('click', (event) => {
  event.stopPropagation();
  fileInput.value = '';
  renderFile(null);
});

async function loadModelStatus() {
  try {
    const status = await api('/api/model/status');
    document.getElementById('schema-count').textContent = status.available
      ? `${status.features} features` : 'model bundle unavailable';
    if (!status.available) {
      alertBox.className = 'alert warn';
      alertBox.textContent = status.message;
      submit.disabled = true;
    }
  } catch (error) {
    toast(error.message, 'error');
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const file = document.getElementById('csv-file').files[0];
  if (!file || !acceptFile(file)) return;

  submit.disabled = true;
  statusBox.className = 'alert info';
  statusBox.textContent = 'Uploading and predicting… large files can take a while on CPU.';

  const body = new FormData();
  body.append('file', file);

  try {
    const started = performance.now();
    const data = await api('/api/upload', { method: 'POST', body });
    const elapsed = ((performance.now() - started) / 1000).toFixed(1);

    document.getElementById('res-rows').textContent = formatNumber(data.rows);
    document.getElementById('res-time').textContent =
      `${(data.duration_ms / 1000).toFixed(2)} s server processing · ${elapsed} s round trip`;
    document.getElementById('res-normal').textContent = formatNumber(data.normal);
    document.getElementById('res-anomaly').textContent = formatNumber(data.anomalies);
    document.getElementById('res-attacks').textContent = formatNumber(data.attacks);

    const tbody = document.getElementById('preview-body');
    fillTable(tbody, data.preview, (row) => `
      <tr>
        <td class="mono">${escapeHtml(row.record_id)}</td>
        <td>${escapeHtml(row.detection_status)}</td>
        <td>${categoryBadge(row.predicted_category)}</td>
        <td class="mono">${Number(row.reconstruction_error).toPrecision(4)}</td>
        <td class="mono">${Number(row.detection_threshold).toPrecision(4)}</td>
        <td class="mono">${row.confidence === null ? '—' : formatPercent(row.confidence, 1)}</td>
        <td class="mono truncate">${escapeHtml(row.source_ip || '—')}</td>
        <td class="mono truncate">${escapeHtml(row.destination_ip || '—')}</td>
      </tr>`, 8);
    document.getElementById('preview-note').textContent = data.preview_truncated
      ? `Showing the first ${data.preview.length} of ${formatNumber(data.rows)} rows.`
      : `Showing all ${formatNumber(data.rows)} rows.`;

    const download = document.getElementById('download-predictions');
    download.href = `/api/batches/${data.batch_id}/predictions.csv`;
    results.classList.remove('hidden');
    statusBox.className = 'alert success';
    statusBox.textContent = `Processed ${formatNumber(data.rows)} rows from ${data.filename}. Results were stored in the detection history.`;
    results.scrollIntoView({ behavior: 'smooth' });
  } catch (error) {
    statusBox.className = 'alert error';
    statusBox.textContent = error.message;
  } finally {
    submit.disabled = false;
  }
});

loadModelStatus();
