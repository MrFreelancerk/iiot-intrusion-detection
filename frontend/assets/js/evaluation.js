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

/* The graphs come from the model bundle (the zip) that was installed. The line above them
   names that bundle with its export time, and every graph shows when the training notebook
   exported it. Both follow the zip: installing another one changes them. */
function renderGraphs() {
  const grid = document.getElementById('graph-grid');
  document.getElementById('graph-count').textContent = `${report.graphs.length} graphs`;
  document.getElementById('graph-empty').classList.toggle('hidden', report.graphs.length > 0);

  const bundle = report.bundle || {};
  const note = document.getElementById('graph-note');
  note.classList.toggle('hidden', !report.graphs.length || !bundle.exported_utc);
  if (report.graphs.length && bundle.exported_utc) {
    note.textContent = `From the model bundle of run ${bundle.run_id || 'unknown'}, exported by the training notebook on `
      + `${formatTime(bundle.exported_utc)}.`
      + (bundle.file
        ? ` Installed on this computer from ${bundle.file} on ${formatTime(bundle.installed_utc)}.`
        : ' The time under each graph is that of the bundle. To show each graph\'s own time, put the bundle zip '
          + 'in the application folder and start the application again.');
  }

  // A graph says where its time comes from: its own export, the bundle as a whole, or this computer.
  const timeLine = (graph) => {
    if (!graph.exported_utc) return '';
    const words = graph.time_source === 'local' ? 'Made on this computer' : 'Exported';
    const title = graph.time_source === 'local'
      ? 'This graph is not part of the model bundle. It was made on this computer at this time.'
      : graph.time_source === 'bundle'
        ? 'When the model bundle was exported by the training notebook.'
        : 'When the training notebook exported this graph, as stored in the model bundle.';
    return `<time class="caption-time" datetime="${escapeHtml(graph.exported_utc)}" title="${title}">`
      + `${words} ${escapeHtml(formatTime(graph.exported_utc))}</time>`;
  };
  grid.innerHTML = report.graphs.map((graph) => `
    <figure class="graph-card" style="margin:0">
      <a href="${graph.url}" target="_blank" rel="noopener">
        <img src="${graph.url}" alt="${escapeHtml(prettyName(graph.name))}" loading="lazy">
      </a>
      <figcaption class="caption">
        <span class="caption-text">
          <span>${escapeHtml(prettyName(graph.name))}</span>
          ${timeLine(graph)}
        </span>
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
  // Which zip this computer installed the run from, and when (recorded at installation).
  const bundle = report.bundle || {};
  if (bundle.file) entries.push(['installed_from', bundle.file]);
  if (bundle.installed_utc) entries.push(['installed_utc', bundle.installed_utc]);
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
    const run = report.bundle && report.bundle.run_id ? ` of run ${report.bundle.run_id}` : ' from this training run';
    const exported = report.bundle && report.bundle.exported_utc
      ? `, exported ${formatTime(report.bundle.exported_utc)}` : '';
    alertBox.textContent = anyMetrics
      ? `Loaded the saved evaluation outputs${run}${exported}.${missing}`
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
