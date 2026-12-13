/* Live monitoring: start/stop capture and poll detection windows. */

mountShell();

let liveChart = null;
let timelineChart = null;
let deviceRateChart = null;
let protocolMixChart = null;
let deviceAttackChart = null;
let categoriesChart = null;
let categoriesKey = null;
let timelineKey = null;
let timer = null;
let captureCommandPending = false;
let captureAuthorized = null;
let captureStatus = null;
let refreshVersion = 0;

function showCaptureMessage(message = '', kind = 'error') {
  const box = document.getElementById('mon-alert');
  box.className = `live-notice ${kind}`;
  if (box.textContent !== message) box.textContent = message;
  box.hidden = !message;
}

/* One card starts and stops everything. "Real network" captures on a chosen interface.
   "Test environment", offered when the server enables the simulator, starts the simulated
   devices and the loopback capture together. What is running decides which of the two is
   shown; the operator chooses only while everything is stopped. */
let liveSource = 'network';
let simulatorEnabled = false;
let followedLastCapture = false;

function renderLiveSource(status) {
  const enabled = Boolean(status.simulator && status.simulator.enabled);
  if (enabled !== simulatorEnabled) {
    simulatorEnabled = enabled;
    renderInterfaceOptions();       // the loopback interface belongs to the test environment
  }
  const devicesRunning = enabled && status.simulator.running;
  if (!enabled) liveSource = 'network';
  else if (status.running) liveSource = status.origin === 'simulated' ? 'test' : 'network';
  else if (devicesRunning) liveSource = 'test';
  // On the first look the card opens where the last capture left off.
  else if (!followedLastCapture && status.origin === 'simulated') liveSource = 'test';
  followedLastCapture = true;

  // Without a test environment there is nothing to switch to, so the source switch stays hidden.
  const busy = enabled && (status.running || devicesRunning || captureCommandPending);
  const tabs = document.getElementById('live-source');
  tabs.classList.toggle('hidden', !enabled);
  tabs.querySelector('[data-source="test"]').classList.toggle('hidden', !enabled);
  for (const button of tabs.querySelectorAll('button')) {
    button.setAttribute('aria-pressed', String(button.dataset.source === liveSource));
    button.disabled = busy;
    button.title = busy ? 'Stop first to switch' : '';
  }
  const test = liveSource === 'test';
  document.getElementById('live-network').classList.toggle('hidden', test);
  document.getElementById('live-test').classList.toggle('hidden', !test);
  document.getElementById('live-attacks').classList.toggle('hidden', !(test && (status.running || devicesRunning)));
}

function updateCaptureControls() {
  const status = captureStatus;
  const running = Boolean(status?.running);
  const cannotStart = captureCommandPending || !status || captureAuthorized === false;
  const start = document.getElementById('start-btn');
  const stop = document.getElementById('stop-btn');
  start.classList.toggle('hidden', running);
  stop.classList.toggle('hidden', !running);
  start.disabled = cannotStart;
  stop.disabled = captureCommandPending || !running;
  document.getElementById('interface').disabled = running || captureCommandPending;
  // While a capture runs the status line names the interface, so the list is put away.
  document.getElementById('live-interface').classList.toggle('hidden', running);

  // A test is on while the capture or the simulated devices run; "Stop test" ends both.
  const testOn = running || Boolean(status?.simulator?.running);
  const testStart = document.getElementById('test-start');
  const testStop = document.getElementById('test-stop');
  testStart.classList.toggle('hidden', testOn);
  testStop.classList.toggle('hidden', !testOn);
  testStart.disabled = cannotStart;
  testStop.disabled = captureCommandPending || !testOn;
}

/* When the last capture ended, as Unix milliseconds; null while one runs or before the first.
   The server keeps the traffic counters of an ended capture on its own last five minutes. */
function captureEndedAt(traffic) {
  const seconds = traffic ? traffic.ended_at : null;
  return typeof seconds === 'number' && Number.isFinite(seconds) ? seconds * 1000 : null;
}

/* The learning period that follows every start, while it runs. */
function learningPeriod(status) {
  const baseline = status.baseline;
  return status.running && baseline && baseline.state === 'learning' ? baseline.learning : null;
}

/* The card shows one phase at a time: idle, learning, monitoring or problem. The phase
   sets the icon and the colour of the status tile. */
const PHASE_ICONS = {
  idle: '<svg viewBox="0 0 24 24"><path d="M12 4v8"/><path d="M7.6 7.2a7 7 0 1 0 8.8 0"/></svg>',
  learning: '<svg viewBox="0 0 24 24"><path d="M7 3h10M7 21h10"/><path d="M8 3v3.6a4 4 0 0 0 1.5 3.1L12 12l2.5-2.3A4 4 0 0 0 16 6.6V3"/>'
    + '<path d="M8 21v-3.6a4 4 0 0 1 1.5-3.1L12 12l2.5 2.3a4 4 0 0 1 1.5 3.1V21"/></svg>',
  monitoring: '<svg viewBox="0 0 24 24"><path d="M3 12h4l2.5-6.5 4.5 13 2.5-6.5H21"/></svg>',
  problem: '<svg viewBox="0 0 24 24"><path d="M12 4 3 19.5h18L12 4Z"/><path d="M12 10v4.5m0 2.6h.01"/></svg>',
};
let learningClock = null;          // { endsAt, total } in milliseconds while a learning period runs

function formatCountdown(seconds) {
  const left = Math.max(0, Math.round(seconds));
  return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
}

/* Between two answers of the server the countdown runs on the page's own clock. It sits
   beside the status, so a screen reader hears the phase once and not every second. */
function tickLearning() {
  const progress = document.getElementById('phase-progress');
  if (!learningClock) {
    document.getElementById('mon-countdown').textContent = '';
    progress.setAttribute('aria-valuenow', '0');
    progress.firstElementChild.style.inlineSize = '0';
    return;
  }
  const left = Math.max(0, (learningClock.endsAt - Date.now()) / 1000);
  const done = Math.min(100, Math.max(0, 100 - (left * 100000) / learningClock.total));
  document.getElementById('mon-countdown').textContent = `${formatCountdown(left)} left`;
  progress.setAttribute('aria-valuenow', String(Math.round(done)));
  progress.firstElementChild.style.inlineSize = `${done}%`;
}

/* Show the learning progress strip only while normal traffic is actively learned. */
function renderLearningStrip(status, learning) {
  const strip = document.getElementById('live-learning');
  strip.classList.toggle('hidden', !learning);
  if (!learning) return;
  const text = `${formatNumber(learning.batches)} ${learning.batches === 1 ? 'batch' : 'batches'} · `
    + `${formatNumber(learning.conversations)} ${learning.conversations === 1 ? 'pair' : 'pairs'} · `
    + (status.origin === 'simulated' ? 'attacks locked until complete' : 'keep network free of attacks');
  const caption = document.getElementById('phase-learn');
  if (caption.textContent !== text) caption.textContent = text;
}

function renderCaptureOverview(status) {
  const card = document.getElementById('live-card');
  const running = status.running;
  const learning = learningPeriod(status);
  // Set when a capture has ended; the charts then hold still on that capture.
  const endedAt = running ? null : captureEndedAt(status.traffic);
  const test = status.origin === 'simulated';

  let phase = 'idle';
  let headline = endedAt === null ? 'Ready to start' : 'Stopped';
  if (learning) [phase, headline] = ['learning', 'Learning normal traffic'];
  else if (running && status.last_error) [phase, headline] = ['problem', 'Monitoring with errors'];
  else if (running) [phase, headline] = ['monitoring', 'Monitoring'];
  else if (status.simulator?.running) [phase, headline] = ['problem', 'Capture stopped, devices still running'];
  else if (status.last_error) [phase, headline] = ['problem', 'Stopped with an error'];
  const orb = document.getElementById('live-orb');
  if (card.dataset.phase !== phase || !orb.firstChild) {
    card.dataset.phase = phase;
    orb.innerHTML = PHASE_ICONS[phase];
  }
  const state = document.getElementById('mon-status');
  if (state.textContent !== headline) state.textContent = headline;
  learningClock = learning
    ? { endsAt: Date.now() + learning.seconds_left * 1000, total: learning.seconds * 1000 } : null;
  tickLearning();

  const where = status.interface ? `${status.interface}${test ? ' · simulated devices' : ''}` : null;
  const latest = Date.parse(status.last_window_at);
  const learned = status.baseline && status.baseline.state === 'active' ? status.baseline.learned : null;
  let context;
  if (running) {
    // What was learned is told in a full sentence under the card (renderLiveNote).
    const limitNote = learning || learned ? null : 'nothing learned yet · default threshold';
    context = [where, limitNote, Number.isFinite(latest) ? `last result ${formatClock(latest, { zone: true })}` : 'no result yet'];
  } else if (endedAt !== null) {
    context = [where ? `Last: ${where}` : null, `stopped ${formatClock(endedAt, { zone: true })}`,
      'charts held'];
  } else {
    const learnSeconds = status.baseline?.default_seconds || 180;
    const learnNote = status.baseline
      ? `learns normal traffic for ${learnSeconds >= 60 ? `${Math.round(learnSeconds / 60)} min` : `${learnSeconds} s`} on start`
      : null;
    context = [liveSource === 'test'
      ? 'Loopback simulator on this computer'
      : 'Choose interface to start',
      learnNote];
  }
  document.getElementById('capture-context').textContent = context.filter(Boolean).join(' · ');
  renderLearningStrip(status, learning);

  document.getElementById('capture-details').hidden = !status.last_error && !(status.simulator && status.simulator.errors && status.simulator.errors.length);
  document.getElementById('capture-error').textContent = status.last_error || '';
  if (running && status.interface_id) document.getElementById('interface').value = status.interface_id;
  // A message about a start that failed is out of date once a capture runs.
  if (running && document.getElementById('mon-alert').textContent.startsWith('Could not')) showCaptureMessage();
  updateCaptureControls();
}

/* When the running capture finished learning its limits, as Unix milliseconds; otherwise null. */
function learnedInThisCapture(status) {
  const baseline = status.baseline;
  const started = Date.parse(status.started_at);
  if (!status.running || !baseline || baseline.state !== 'active' || !Number.isFinite(started)) return null;
  const learnedAt = Date.parse(baseline.learned.learned_at);
  return Number.isFinite(learnedAt) && learnedAt >= started ? learnedAt : null;
}

/* Detection activity KPIs: batches analyzed, anomaly rate and suspected attacks over the
   latest batches. Two moments need care: while normal traffic is learned the counts carry no
   verdict colour because the new limits are not in use yet; right after learning, pre-learning
   batches are left out until newer batches have replaced them. */
function renderDetectionKpis(status) {
  let { window: checked, anomalies, attacks } = status.stats;
  const learning = Boolean(learningPeriod(status));
  const since = learnedInThisCapture(status);
  let sinceLearning = false;
  if (since !== null) {
    const limits = new Map(learnedConversations(status.baseline.learned).map((entry) => [entry.name, entry.limit]));
    const sameLimit = (used, limit) => Math.abs(used - limit) <= 1e-9 * Math.max(1, Math.abs(limit));
    // Checked after learning ended and, for a pair with a learned limit, judged against that limit.
    const current = status.recent.filter((row) => {
      const limit = limits.get([row.source_ip, row.destination_ip].sort().join(' <-> '));
      return Date.parse(row.detected_at) >= since && (limit === undefined || sameLimit(row.threshold, limit));
    });
    sinceLearning = current.length < status.recent.length;
    if (sinceLearning) {
      checked = current.length;
      anomalies = current.filter((row) => liveErrorOutcome(row) !== RESULT.normal).length;
      attacks = current.filter((row) => liveErrorOutcome(row) === RESULT.attack).length;
    }
  }

  const normal = Math.max(0, checked - anomalies);
  const unclassified = Math.max(0, anomalies - attacks);
  const anomalyTile = document.getElementById('mon-anomaly-tile');
  const attackTile = document.getElementById('mon-attacks-tile');

  document.getElementById('mon-batches-analyzed').textContent = checked ? formatNumber(checked) : '0';
  document.getElementById('mon-batches-breakdown').textContent = !checked
    ? (sinceLearning ? 'Waiting since learning ended' : 'No live batches yet')
    : learning
      ? 'Default threshold only'
      : `${formatNumber(normal)} normal · ${formatNumber(anomalies)} anomalous`;

  document.getElementById('mon-anomaly-rate').textContent = (!checked || learning) ? '—' : formatPercent(anomalies / checked, 1);
  document.getElementById('mon-anomalies').textContent = !checked
    ? (sinceLearning ? 'Waiting since learning ended' : 'Waiting for checked batches')
    : learning
      ? 'Pending · normal traffic being learned'
      : anomalies
        ? (unclassified
            ? `${formatNumber(anomalies)} of ${formatNumber(checked)} · ${formatNumber(unclassified)} unclassified`
            : `${formatNumber(anomalies)} of ${formatNumber(checked)} batches`)
        : `0 of ${formatNumber(checked)} · all normal`;

  const setTone = (el, tone) => {
    if (tone) el.dataset.tone = tone;
    else delete el.dataset.tone;
  };
  setTone(anomalyTile, learning ? 'warn' : '');

  document.getElementById('mon-attacks-count').textContent = (!checked || learning) ? '—' : formatNumber(attacks);
  document.getElementById('mon-attacks').textContent = !checked
    ? 'Predicted by classifier'
    : learning
      ? 'Held until learning ends'
      : attacks
        ? `Classifier-flagged ${attacks === 1 ? 'batch' : 'batches'}`
        : 'No attacks predicted';
  setTone(attackTile, !learning && checked && attacks > 0 ? 'attack' : '');
}

/* The strip under the phases: a running simulated attack, then anything that needs attention.
   What is being learned and which limits apply are told by the phases above. */
function renderLiveNote(status) {
  const simulator = status.simulator && status.simulator.enabled ? status.simulator : null;
  const lines = [];
  let problem = false;
  if (simulator && simulator.attack) {
    const attack = simulator.attack;
    lines.push(`${attack.label} running from ${deviceLabel(attack.source)} against ${deviceLabel(attack.target)} · ends in ${attack.seconds_left} s. `
      + `The simulator describes this traffic as ${attack.resembles}-like; what the model makes of it is in the charts below.`);
  }
  if (!status.running && simulator && simulator.running) {
    lines.push('The simulated devices are still sending traffic but nothing captures it. Press Stop test, then Start test.');
    problem = true;
  }
  if (status.last_error) {
    lines.push('The capture reported an error. See "Technical details" below.');
    problem = true;
  }
  // In plain words: what "normal" is based on, and why other devices can still be flagged.
  const baseline = status.baseline;
  if (!lines.length && status.running && !learningPeriod(status) && baseline && baseline.state === 'active') {
    const count = learnedConversations(baseline.learned).length;
    lines.push(`Normal traffic was learned on ${formatTime(baseline.learned.learned_at)} for ${formatNumber(count)} `
      + `${count === 1 ? 'pair' : 'pairs'} of devices. Other devices use the model's default threshold and can be marked by mistake.`);
  }
  const note = document.getElementById('live-note');
  const text = lines.join(' ');
  note.className = problem ? 'live-notice warn' : 'live-notice';
  if (note.textContent !== text) note.textContent = text;
  note.hidden = !text;

  // Notes of the simulator (a device that timed out, say) are kept with the other details.
  const problems = simulator && simulator.errors.length
    ? `Latest note from the simulator: ${simulator.errors[simulator.errors.length - 1]}` : '';
  const element = document.getElementById('simulator-problems');
  if (element.textContent !== problems) element.textContent = problems;
}

/* When the server does not answer, the last known state stays and a strip says so. */
function setOffline(offline) {
  const strip = document.getElementById('live-offline');
  if (offline) {
    strip.textContent = captureStatus
      ? 'No answer from the server. Showing the last known state and trying again.'
      : 'No answer from the server. Trying again.';
  }
  strip.hidden = !offline;
  document.getElementById('live-card').toggleAttribute('data-offline', offline);
  document.getElementById('monitoring-kpis').toggleAttribute('data-offline', offline);
}

setInterval(tickLearning, 1000);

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
  const omissionNote = omitted ? ` · ${omitted} omitted` : '';
  if (!points.length) {
    scaleNote.textContent = `Each point is one checked batch${omissionNote}`;
    reading.textContent = '';
    return;
  }

  scaleNote.textContent = relative
    ? `Error relative to threshold (log scale above 1×)${omissionNote}`
    : `Raw autoencoder reconstruction error (log scale)${canNormalize ? '' : ' · relative view unavailable'}${omissionNote}`;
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
  const windowDatasets = [{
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
                ...(raw.row.source_ip ? [`Device: ${raw.row.source_ip}`] : []),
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
    note.textContent = 'Batches per interval · IST';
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
  const buckets = [...counts.keys()].sort((a, b) => a - b);
  note.textContent = buckets.length === 1
    ? `Single ${bucketLabel} interval · IST`
    : `Per ${bucketLabel} · Processing time (IST)`;
  const palette = chartPalette();
  const outcomeColors = [palette.normal, palette.threshold, palette.anomaly];
  const axisTime = displayTimeFormat({
    ...(displayDayIndex(firstTime) !== displayDayIndex(lastTime) ? { month: 'short', day: 'numeric' } : {}),
    hour: '2-digit', minute: '2-digit', second: bucketSeconds < 60 ? '2-digit' : undefined,
  });
  const timelineData = modeLabels.map((label, index) => ({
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
        legend: { position: 'bottom' },
        tooltip: { callbacks: {
          title: ([item]) => item ? `${formatTime(item.raw.start)} · ${bucketLabel} interval` : '',
          afterBody: ([item]) => {
            if (!item) return '';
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
  // The card first: which source is shown, its controls, then the status and the note.
  renderLiveSource(status);
  renderSimulator(status.simulator, status);
  renderBaseline(status.baseline);
  renderCaptureOverview(status);
  renderLiveNote(status);
  const rows = status.recent;
  raiseAnomalyAlerts(rows);

  const endedAt = running ? null : captureEndedAt(status.traffic);
  const hasCapture = running || endedAt !== null || status.packets_captured > 0;
  document.getElementById('mon-net-dot').className = running ? 'live-sq on' : 'live-sq';
  document.getElementById('mon-packets').textContent = hasCapture ? formatNumber(status.packets_captured) : '—';
  document.getElementById('mon-windows').textContent = hasCapture
    ? `${formatNumber(status.windows_processed)} ${status.windows_processed === 1 ? 'batch' : 'batches'} built`
    : 'No batches built';
  renderDetectionKpis(status);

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

/* Group any small tail beyond the top 5 categories into "Other" so the donut stays legible. */
function compactCategories(categories, maxSlices = 5) {
  if (categories.length <= maxSlices) return categories;
  const head = categories.slice(0, maxSlices);
  const restCount = categories.slice(maxSlices).reduce((sum, [, count]) => sum + count, 0);
  return [...head, ['Other', restCount]];
}

function drawWindowBreakdowns(rows) {
  const palette = chartPalette();
  const attacks = rows.filter((row) => liveErrorOutcome(row) === RESULT.attack);
  const total = attacks.length;
  const rawCategories = countWindowLabels(attacks, 'predicted_category');
  const categories = compactCategories(rawCategories);

  document.getElementById('live-categories-badge').textContent = total
    ? `${formatNumber(total)} ${total === 1 ? 'batch' : 'batches'}`
    : 'Latest 60 batches';
  document.getElementById('live-categories-note').textContent =
    'Classifier breakdown · last 60 batches';

  const wrap = document.getElementById('live-categories-wrap');
  const empty = document.getElementById('live-categories-empty');
  const list = document.getElementById('live-categories-list');
  const canvas = document.getElementById('live-categories-chart');
  const hasAttacks = categories.length > 0;
  wrap.classList.toggle('hidden', !hasAttacks);
  empty.classList.toggle('hidden', hasAttacks);

  if (!hasAttacks) {
    categoriesKey = null;
    categoriesChart = destroyChart(categoriesChart);
    list.innerHTML = '';
    return;
  }

  const [topName, topCount] = categories[0];
  document.getElementById('live-categories-top-pct').textContent = formatPercent(topCount / total, 1);
  document.getElementById('live-categories-top-name').textContent = topName;

  const colorOf = (name) => palette.categories[name] || palette.fallback;
  const key = JSON.stringify([currentTheme(), categories]);
  if (key === categoriesKey && (categoriesChart || !window.Chart)) return;
  categoriesKey = key;

  list.innerHTML = categories.map(([name, count]) => `
    <li>
      <i class="attack-donut-swatch" aria-hidden="true" style="background-color:${colorOf(name)}"></i>
      <span class="attack-donut-pct">${formatPercent(count / total, 1)}</span>
      <span class="attack-donut-name">${escapeHtml(name)}</span>
      <span class="attack-donut-count">${formatNumber(count)} ${count === 1 ? 'batch' : 'batches'}</span>
    </li>`).join('');

  canvas.classList.toggle('hidden', !window.Chart);
  if (!window.Chart) {
    categoriesChart = destroyChart(categoriesChart);
    return;
  }

  const data = {
    labels: categories.map(([name]) => name),
    datasets: [{
      data: categories.map(([, count]) => count),
      backgroundColor: categories.map(([name]) => colorOf(name)),
      borderColor: currentTheme() === 'dark' ? '#1F1F21' : '#faf9f0',
      borderWidth: categories.length > 1 ? 2 : 0,
      hoverOffset: 3,
    }],
  };
  if (categoriesChart) {
    categoriesChart.data = data;
    categoriesChart.update('none');
    return;
  }
  categoriesChart = new Chart(canvas, {
    type: 'doughnut',
    data,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      cutout: '76%',
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: (item) => {
              const count = item.parsed;
              return `${item.label}: ${formatNumber(count)} ${count === 1 ? 'batch' : 'batches'} (${formatPercent(count / total, 1)})`;
            },
          },
        },
      },
    },
  });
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
function drawTrafficSeries(chart, { canvasId, emptyId, emptyMessage, series, traffic, stacked, colorOf, labelOf }) {
  const canvas = document.getElementById(canvasId);
  const empty = document.getElementById(emptyId);
  const names = Object.keys(series);
  const hasTraffic = names.some((name) => series[name].some((value) => value > 0));
  const canDraw = hasTraffic && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = hasTraffic ? 'The chart could not be loaded.' : emptyMessage;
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
        <span class="dot${device.active ? ' live' : ''}" title="${device.active ? 'Sent a packet in the last 10 seconds' : running ? 'Quiet for more than 10 seconds' : 'The capture is stopped'}"></span>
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
  // Before the first capture since the server started there is nothing to chart: one panel
  // says so in place of a row of empty boxes. A stopped capture keeps its charts.
  document.querySelector('.monitoring-bento').dataset.capture =
    traffic && !running && captureEndedAt(traffic) === null ? 'none' : 'some';
  if (!traffic) return;
  const palette = chartPalette();
  // Register colours in a stable order (local devices first, by first appearance).
  traffic.devices.forEach((device) => deviceColor(device.address, palette));

  const byDevice = traffic.packets_per_second_by_device;
  const complete = traffic.bucket_starts.length - 2;      // the newest bucket is still filling
  const rate = Object.values(byDevice).reduce((sum, values) => sum + (values[complete] || 0), 0);
  const endedAt = running ? null : captureEndedAt(traffic);
  document.getElementById('mon-pps').textContent = running ? packetRate.format(rate) : '—';
  document.getElementById('mon-pps-hint').textContent = running
    ? 'Latest interval'
    : endedAt !== null ? 'Capture stopped' : 'Waiting for capture';
  const devices = Array.isArray(traffic.devices) ? traffic.devices : [];
  const localCount = devices.filter((device) => device.local).length;
  const externalCount = devices.length - localCount;
  const hasDevices = running || endedAt !== null || devices.length > 0;
  document.getElementById('mon-devices').textContent = hasDevices ? formatNumber(devices.length) : '—';
  document.getElementById('mon-devices-hint').textContent = !devices.length
    ? 'Unique observed IPs'
    : externalCount > 0
      ? `${formatNumber(localCount)} local · ${formatNumber(externalCount)} external`
      : `${formatNumber(localCount)} local`;
  const named = Object.keys(byDevice).filter((name) => name !== 'Other devices').length;
  // While a capture runs the two charts follow the clock. After it has ended the server keeps
  // them on the capture's own last five minutes, so they hold still and say when it stopped.
  const period = endedAt === null ? 'Last 5 minutes' : `Stopped ${formatClock(endedAt)} · its last 5 minutes`;
  const emptyMessage = endedAt === null ? 'No packets captured in the last 5 minutes.'
    : 'No packets were captured in the last 5 minutes of this capture.';
  // The stopped label is long, so it replaces the device count; the legend still names them.
  document.getElementById('device-rate-badge').textContent = named && endedAt === null
    ? `${period} · ${named} ${named === 1 ? 'device' : 'devices'}` : period;
  document.getElementById('protocol-mix-badge').textContent = period;

  deviceRateChart = drawTrafficSeries(deviceRateChart, {
    canvasId: 'device-rate-chart', emptyId: 'device-rate-empty', emptyMessage, series: byDevice, traffic, stacked: false,
    colorOf: (name) => deviceColor(name, palette), labelOf: deviceLabel,
  });
  const protocolColors = { TCP: palette.sources[0], UDP: palette.sources[1], ICMP: palette.sources[3],
                           ARP: palette.sources[4], Other: palette.fallback };
  protocolMixChart = drawTrafficSeries(protocolMixChart, {
    canvasId: 'protocol-mix-chart', emptyId: 'protocol-mix-empty', emptyMessage,
    series: traffic.packets_per_second_by_protocol, traffic, stacked: true,
    colorOf: (name) => protocolColors[name] || palette.fallback, labelOf: (name) => name,
  });
  drawDeviceAttacks(traffic);
  renderDeviceCards(traffic, running, simulatedDevices);
}

/* ------------------------------------------- simulated devices (test environment)
   Offered only when the server enables the simulator (IIOT_SIMULATOR_ENABLED). The card's
   "Start test" and "Stop test" start and stop the devices together with the capture. */
let simulatedDevices = new Map();      // address -> { name, role, description }
let simulatorPending = false;
let simulatorControlsKey = null;

function renderSimulator(simulator, status) {
  const enabled = Boolean(simulator && simulator.enabled);
  if (!enabled) {
    simulatedDevices = new Map();
    simulatedNames = new Map();
    return;
  }
  simulatedDevices = new Map(simulator.devices.map((device) => [device.address, device]));
  simulatedNames = new Map(simulator.devices.map((device) => [device.address, device.name]));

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
               data-description="${escapeHtml(attack.description)}">${escapeHtml(attack.label)}</button>`).join('');
  }
  const attacking = Boolean(simulator.attack);
  const learning = Boolean(learningPeriod(status));
  // An attack needs the whole test running, and never runs while normal traffic is learned:
  // it would be learned as normal.
  const ready = simulator.running && status.running && status.origin === 'simulated' && !learning;
  document.querySelectorAll('#simulator-attacks button').forEach((button) => {
    button.disabled = simulatorPending || captureCommandPending || !ready || attacking;
    button.title = learning ? 'Available when learning ends' : ready ? button.dataset.description : 'Start the test first';
  });
  document.getElementById('simulator-source').disabled = attacking;
  document.getElementById('simulator-target').disabled = attacking;
  const stopAttack = document.getElementById('simulator-attack-stop');
  stopAttack.classList.toggle('hidden', !attacking);
  stopAttack.disabled = simulatorPending;
  document.getElementById('live-attacks-hint').textContent = learning ? 'Available when learning ends' : '';
}

async function simulatorCommand(path, body = {}) {
  simulatorPending = true;
  try {
    await api(`/api/simulator/${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
  } catch (error) {
    toast(error.message, 'error');
  } finally {
    simulatorPending = false;
    await refresh(true);
  }
}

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

/* ------------------------------------------- normal traffic of this network
   The model's own threshold was set on the training dataset, and on another network it
   can mark ordinary traffic as suspected attacks. Every start of a capture is therefore
   followed by a learning period (startLearning below); afterwards each pair of devices
   has its own detection threshold (status.baseline). What was learned is listed in plain
   words under "How the model decided", with the button that forgets it; cancelling a
   running period is beside the learning progress in the card. */
let baselinePending = false;

function learnedConversations(learned) {
  return learned.conversations.filter((entry) => entry.limit !== null);
}

function learningDuration(seconds) {
  if (seconds >= 60 && seconds % 60 === 0) return `${seconds / 60} ${seconds === 60 ? 'minute' : 'minutes'}`;
  return `${formatNumber(seconds)} seconds`;
}

function renderBaseline(baseline) {
  const panel = document.getElementById('baseline-panel');
  panel.classList.toggle('hidden', !baseline);          // an older server does not report it
  if (!baseline) return;
  const hasDefault = Number.isFinite(baseline.bundle_threshold);
  const threshold = hasDefault ? formatError(baseline.bundle_threshold) : 'unavailable';
  const { state, learned } = baseline;

  let summary = 'nothing learned yet';
  let note;
  if (state === 'learning') {
    summary = 'learning in progress';
    note = 'Learning is running. Until it ends, batches are checked with the thresholds learned earlier or, '
      + "if there are none, with the model's default threshold. Cancelling keeps the earlier ones.";
  } else if (state === 'active') {
    const count = learnedConversations(learned).length;
    summary = `${formatNumber(count)} ${count === 1 ? 'pair' : 'pairs'} of devices · learned ${formatTime(learned.learned_at)}`;
    note = `Learned on ${formatTime(learned.learned_at)} from ${learningDuration(learned.seconds)} of `
      + `${learned.origin === 'simulated' ? 'simulated' : 'captured'} traffic`
      + `${learned.interface ? ` on ${learned.interface}` : ''}: the system measured how each pair of devices normally scores. `
      + `${formatNumber(count)} ${count === 1 ? 'pair has its' : 'pairs have their'} own detection threshold, and a batch is normal `
      + 'while its reconstruction error stays at or below it. Any other pair, such as a device that was not there, '
      + `is checked with the model's default threshold (${threshold}) and can be marked by mistake. `
      + '"Normal" means "like the traffic during learning", so an attack that was running then can be missed. '
      + 'Forgetting puts every pair back on the default threshold.';
  } else if (state === 'stale') {
    summary = 'not in use · learned with another model';
    note = `These thresholds were learned on ${formatTime(learned.learned_at)} with model ${learned.run_id || 'unknown'}. `
      + `Another model is installed now, so they are not used: the model's default threshold (${threshold}) applies `
      + 'until the next capture has learned new ones.';
  } else {
    note = `Nothing is learned yet, so every batch is compared with the model's default threshold (${threshold}), which was `
      + 'set on the training dataset. Learning starts by itself when a capture starts.';
  }
  const summaryElement = document.getElementById('baseline-summary');
  if (summaryElement.textContent !== summary) summaryElement.textContent = summary;
  const noteElement = document.getElementById('baseline-note');
  if (noteElement.textContent !== note) noteElement.textContent = note;

  const cancel = document.getElementById('baseline-cancel');
  cancel.classList.toggle('hidden', state !== 'learning');
  cancel.disabled = baselinePending;
  const forget = document.getElementById('baseline-forget');
  forget.classList.toggle('hidden', !learned || state === 'learning');
  forget.disabled = baselinePending;

  document.getElementById('baseline-details').classList.toggle('hidden', !learned);
  if (learned) {
    // One status word per pair, so the numbers beside it can be read without knowing the rule.
    const batches = (count) => `${formatNumber(count)} ${count === 1 ? 'batch' : 'batches'}`;
    fillTable(document.getElementById('baseline-body'), learned.conversations, (entry) => {
      const own = entry.limit !== null;
      const used = own ? entry.limit : baseline.bundle_threshold;
      return `<tr>
      <td class="mono">${escapeHtml(entry.name.split(' <-> ').map(deviceLabel).join(' ↔ '))}</td>
      <td>${own ? `Learned from ${batches(entry.batches)}` : `Too little traffic (${batches(entry.batches)}) · default threshold`}</td>
      <td class="mono">${formatError(entry.median)}</td>
      <td class="mono">${Number.isFinite(used) ? formatError(used) : '—'}</td>
    </tr>`;
    }, 4);
  }
}

async function baselineCommand(action) {
  baselinePending = true;
  try {
    await api(`/api/monitoring/baseline/${action}`, { method: 'POST' });
  } catch (error) {
    toast(error.message, 'error');
  } finally {
    baselinePending = false;
    await refresh(true);
  }
}

document.getElementById('baseline-cancel').addEventListener('click', () => baselineCommand('cancel'));
document.getElementById('baseline-forget').addEventListener('click', () => baselineCommand('forget'));

/* ------------------------------------------------------- interface picker
   The server lists the interfaces it can capture on, with the names a person
   recognises ("Wi-Fi"), so nobody has to type a device path. */
let interfaceOptions = [];
let configuredInterface = '';
let interfacesLoaded = null;           // resolves when the list has arrived (or could not be read)

function renderInterfaceOptions() {
  if (!interfaceOptions.length) return;
  const select = document.getElementById('interface');
  const previous = select.value;
  // With a test environment tab, the loopback interface is started from there.
  const shown = interfaceOptions.filter((item) => !(simulatorEnabled && item.loopback));
  select.innerHTML = '<option value="">Choose an interface</option>' + shown.map((item) => {
    const details = [item.address || 'no address', item.loopback ? 'test environment' : null].filter(Boolean).join(' · ');
    return `<option value="${escapeHtml(item.id)}" title="${escapeHtml(item.description)}">`
      + `${escapeHtml(item.name)} · ${escapeHtml(details)}</option>`;
  }).join('');
  const configured = shown.find((item) => configuredInterface
    && [item.id, item.name, item.description].some((value) => value.toLowerCase() === configuredInterface));
  const active = captureStatus && captureStatus.running ? captureStatus.interface_id : '';
  select.value = active || previous || (configured ? configured.id : '');
}

async function loadInterfaces() {
  try {
    const data = await api('/api/monitoring/interfaces');
    interfaceOptions = data.interfaces;
    configuredInterface = (data.configured || '').toLowerCase();
    renderInterfaceOptions();
  } catch (error) {
    document.getElementById('interface').innerHTML = '<option value="">Interfaces unavailable</option>';
    showCaptureMessage(`Could not list the network interfaces. ${error.message}`, 'warn');
  }
}

let statusRequests = 0;          // answers that are still on their way

/* `force` is true after a command, whose result must be shown even while a poll is out. */
async function refresh(force) {
  // A slow answer is waited for. Asking again every two seconds regardless would make
  // every answer out of date before it arrives, and a busy server would freeze the page.
  if (captureCommandPending || (statusRequests && force !== true)) return;
  statusRequests += 1;
  const version = ++refreshVersion;
  try {
    const status = await api('/api/monitoring/status');
    if (version !== refreshVersion) return;
    setOffline(false);
    renderStatus(status);
  } catch (error) {
    if (version !== refreshVersion) return;
    setOffline(true);
    document.getElementById('live-error-window').textContent = 'Refresh failed';
    document.getElementById('device-rate-badge').textContent = 'Refresh failed · last loaded data';
  } finally {
    statusRequests -= 1;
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

/* Starting and stopping from the card. Polls are paused while a command runs, and the
   page is drawn again from the server's answer when it is over. */
function postJson(path, body = {}) {
  return api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
}

async function runLiveCommand(description, steps) {
  captureCommandPending = true;
  refreshVersion += 1;
  showCaptureMessage();
  updateCaptureControls();
  try {
    await steps();
  } catch (error) {
    showCaptureMessage(`Could not ${description}. ${error.message}`);
  } finally {
    captureCommandPending = false;
    await refresh(true);
  }
}

/* Every start is followed at once by a learning period, so learning the network's normal
   traffic is no step of its own. A server without that feature simply keeps capturing. */
async function startLearning() {
  if (!captureStatus || !captureStatus.baseline) return;
  try {
    await postJson('/api/monitoring/baseline/learn');
  } catch (error) {
    showCaptureMessage(`The capture is running, but learning normal traffic did not start. ${error.message}`, 'warn');
  }
}

function startCapture() {
  const input = document.getElementById('interface');
  if (!input.value) {
    showCaptureMessage('Choose a network interface to start capture.');
    input.focus();
    return;
  }
  runLiveCommand('start capture', async () => {
    await postJson('/api/monitoring/start', { interface: input.value });
    await startLearning();
  });
}

function startTest() {
  runLiveCommand('start the test', async () => {
    // The first list can take a few seconds; the button may be pressed before it is there.
    await interfacesLoaded;
    const loopback = interfaceOptions.find((item) => item.loopback);
    if (!loopback) throw new Error('No loopback interface was found on this computer, so the simulated devices cannot be captured.');
    await postJson('/api/simulator/start');
    try {
      await postJson('/api/monitoring/start', { interface: loopback.id });
    } catch (error) {
      // Nothing would show the devices' traffic, so they are not left running.
      await postJson('/api/simulator/stop').catch(() => {});
      throw error;
    }
    await startLearning();
  });
}

function stopTest() {
  runLiveCommand('stop the test', async () => {
    await postJson('/api/monitoring/stop');
    await postJson('/api/simulator/stop');
  });
}

document.getElementById('start-btn').addEventListener('click', startCapture);
document.getElementById('stop-btn').addEventListener('click', () => runLiveCommand('stop capture', () => postJson('/api/monitoring/stop')));
document.getElementById('test-start').addEventListener('click', startTest);
document.getElementById('test-stop').addEventListener('click', stopTest);
document.getElementById('live-source').addEventListener('click', ({ target }) => {
  const button = target.closest('button[data-source]');
  if (!button || button.disabled || !captureStatus) return;
  liveSource = button.dataset.source;
  renderLiveSource(captureStatus);
});

detectAuthorization();
interfacesLoaded = loadInterfaces();
refresh();
timer = setInterval(refresh, 2000);
document.addEventListener('themechange', () => {
  // Axis and grid colours come from the theme, so these charts are rebuilt rather than updated.
  deviceRateChart = destroyChart(deviceRateChart);
  protocolMixChart = destroyChart(protocolMixChart);
  deviceAttackChart = destroyChart(deviceAttackChart);
  categoriesChart = destroyChart(categoriesChart);
  categoriesKey = null;
});
document.addEventListener('themechange', refresh);
window.addEventListener('beforeunload', () => clearInterval(timer));
