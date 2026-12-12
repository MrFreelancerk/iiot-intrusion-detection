/* Model evaluation: metrics, class-wise report, graphs and provenance. */

mountShell();

/* The autoencoder is stage 1, the ANN is shown on its own (run on every test record), and the
   two-stage system is the rule the application runs: autoencoder first, ANN on the anomalies. */
const MODEL_TITLES = {
  autoencoder: 'Autoencoder (stage 1, normal or anomaly)',
  ann: 'ANN classifier (on its own)',
  hybrid: 'Two-stage system (delivered)',
};
let report = null;

function prettyName(name) {
  return name.replaceAll('_', ' ').replace(/\b\w/g, (character) => character.toUpperCase());
}

function renderMetrics() {
  const tbody = document.getElementById('metrics-body');
  const models = ['autoencoder', 'ann', 'hybrid'].filter((key) => report.metrics[key]);
  if (!models.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">No metrics available yet.</td></tr>';
    return;
  }
  tbody.innerHTML = models.map((key) => {
    const binary = report.metrics[key].binary || {};
    return `<tr>
      <td><strong>${MODEL_TITLES[key]}</strong></td>
      <td class="mono">${formatMetric(binary.accuracy)}</td>
      <td class="mono">${formatMetric(binary.macro_precision)}</td>
      <td class="mono">${formatMetric(binary.macro_recall)}</td>
      <td class="mono">${formatMetric(binary.macro_f1)}</td>
      <td class="mono">${formatPercent(binary.false_positive_rate)}</td>
      <td class="mono">${formatMetric(binary.roc_auc)}</td>
    </tr>`;
  }).join('');
}

function renderClasswise() {
  const tbody = document.getElementById('classwise-body');
  const selected = document.getElementById('model-select').value;
  const multiclass = report.metrics[selected] && report.metrics[selected].multiclass;
  if (!multiclass || !multiclass.class_wise) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty">No ${MODEL_TITLES[selected]} class-wise report available.</td></tr>`;
    return;
  }
  tbody.innerHTML = multiclass.class_wise.map((row) => `
    <tr>
      <td>${categoryBadge(row.category)}</td>
      <td class="mono">${formatMetric(row.precision)}</td>
      <td class="mono">${formatMetric(row.recall)}</td>
      <td class="mono">${formatMetric(row.f1)}</td>
      <td class="mono">${formatNumber(row.support)}</td>
    </tr>`).join('') + `
    <tr>
      <td><strong>Macro average</strong></td>
      <td class="mono">${formatMetric(multiclass.macro_precision)}</td>
      <td class="mono">${formatMetric(multiclass.macro_recall)}</td>
      <td class="mono">${formatMetric(multiclass.macro_f1)}</td>
      <td class="mono">—</td>
    </tr>`;
}

function renderGraphs() {
  const grid = document.getElementById('graph-grid');
  document.getElementById('graph-count').textContent = `${report.graphs.length} graphs`;
  document.getElementById('graph-empty').classList.toggle('hidden', report.graphs.length > 0);
  grid.innerHTML = report.graphs.map((graph) => `
    <figure class="graph-card" style="margin:0">
      <a href="${graph.url}" target="_blank" rel="noopener">
        <img src="${graph.url}" alt="${escapeHtml(prettyName(graph.name))}" loading="lazy">
      </a>
      <figcaption class="caption">
        <span>${escapeHtml(prettyName(graph.name))}</span>
        <a class="btn small secondary" href="${graph.url}" download>Download</a>
      </figcaption>
    </figure>`).join('');
}

function renderProvenance() {
  const list = document.getElementById('provenance');
  const metadata = report.model_metadata;
  if (!metadata) {
    list.innerHTML = '<dt>Status</dt><dd>No model bundle metadata found. Copy the exported artifacts into backend/models/.</dd>';
    return;
  }
  const entries = Object.entries(metadata).filter(([, value]) =>
    ['string', 'number', 'boolean'].includes(typeof value));
  // Saved timestamps are UTC ISO strings (e.g. exported_utc); show them in IST like every other page.
  const isTimestamp = (value) => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value);
  list.innerHTML = entries.map(([key, value]) => {
    const label = prettyName(key.replace(/_utc$/i, ''));
    const shown = isTimestamp(value) ? formatTime(value) : value;
    return `<dt>${escapeHtml(label)}</dt><dd class="mono">${escapeHtml(shown)}</dd>`;
  }).join('');
}

async function load() {
  const alertBox = document.getElementById('eval-alert');
  try {
    report = await api('/api/evaluation');
    const missing = report.missing.length
      ? ` Missing outputs: ${report.missing.join(', ')}.` : '';
    const anyMetrics = Object.keys(report.metrics).length > 0;
    alertBox.className = anyMetrics ? 'alert info' : 'alert warn';
    alertBox.textContent = anyMetrics
      ? `Loaded saved evaluation outputs from this training run.${missing}`
      : `No evaluation outputs found yet. Run notebook 05 and copy results/ into this repository.${missing}`;
    document.getElementById('report-download').classList.toggle('hidden', !anyMetrics);
    renderMetrics();
    renderClasswise();
    renderGraphs();
    renderProvenance();
  } catch (error) {
    alertBox.className = 'alert error';
    alertBox.textContent = error.message;
  }
}

document.getElementById('model-select').addEventListener('change', () => {
  if (report) renderClasswise();
});
document.getElementById('refresh-eval').addEventListener('click', load);

load();
