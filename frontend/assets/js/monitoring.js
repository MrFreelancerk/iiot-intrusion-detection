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

/* The source whose detection results are shown, as the server names it. */
function resultSource() {
  return liveSource === 'test' ? 'simulated' : 'network';
}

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
  // One capture runs on the server at a time; another account's blocks starting one here.
  const cannotStart = captureCommandPending || !status || captureAuthorized === false
    || Boolean(status?.in_use_by_other);
  const start = document.getElementById('start-btn');
  const stop = document.getElementById('stop-btn');
  start.classList.toggle('hidden', running);
  stop.classList.toggle('hidden', !running);
  start.disabled = cannotStart;
  stop.disabled = captureCommandPending || !running;
  setInterfacePickerDisabled(running || captureCommandPending);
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
    + `${formatNumber(learning.conversations)} ${learning.conversations === 1 ? 'conversation' : 'conversations'} · `
    // A network that was too quiet for a single limit is listened to for longer.
    + (learning.extensions > 0 ? 'too little traffic so far, learning goes on · ' : '')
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
  if (status.in_use_by_other) headline = 'In use by another account';
  else if (learning) [phase, headline] = ['learning', 'Learning normal traffic'];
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

  // Several interfaces are named with the packets of each, so a silent one is noticed.
  const several = running && Array.isArray(status.interfaces) && status.interfaces.length > 1;
  const captured = several
    ? status.interfaces.map((item) => `${item.name} (${formatNumber(item.packets)} packets)`).join(' + ')
    : status.interface;
  const where = captured ? `${captured}${test ? ' · simulated devices' : ''}` : null;
  const latest = Date.parse(status.last_window_at);
  const learned = status.baseline && status.baseline.state === 'active' ? status.baseline.learned : null;
  let context;
  if (status.in_use_by_other) {
    context = ['Another account is capturing on this server; its traffic belongs to that account and is not shown here',
      'you can start your own capture when it stops'];
  } else if (running) {
    // What was learned is told in a full sentence under the card (renderLiveNote).
    const limitNote = learning || learned ? null : 'nothing learned yet · default threshold';
    context = [where, limitNote, Number.isFinite(latest) ? `last result ${formatClock(latest, { zone: true })}` : 'no result yet'];
  } else if (endedAt !== null) {
    context = [where ? `Last: ${where}` : null, `stopped ${formatClock(endedAt, { zone: true })}`,
      'charts held'];
  } else {
    const learnNote = status.baseline ? 'learns normal traffic on first start' : null;
    context = [liveSource === 'test'
      ? 'Loopback simulator on this computer'
      : 'Choose one or more interfaces to start',
      learnNote];
  }
  document.getElementById('capture-context').textContent = context.filter(Boolean).join(' · ');
  renderLearningStrip(status, learning);

  document.getElementById('capture-details').hidden = !status.last_error && !(status.simulator && status.simulator.errors && status.simulator.errors.length);
  document.getElementById('capture-error').textContent = status.last_error || '';
  if (running && Array.isArray(status.interfaces) && status.interfaces.length) {
    chooseInterfaces(status.interfaces.map((item) => item.id));
  }
  // A message about a start that failed is out of date once a capture runs.
  if (running && document.getElementById('mon-alert').textContent.startsWith('Could not')) showCaptureMessage();
  updateCaptureControls();
}

/* The time range of the detection results (KPIs, traffic breakdown and verdicts), chosen
   with the control above the KPIs and remembered by this browser. */
const MONITORING_RANGES = {
  '15m': { label: 'Last 15 min', sentence: 'the last 15 minutes' },
  '1h': { label: 'Last hour', sentence: 'the last hour' },
  '24h': { label: 'Last 24 hours', sentence: 'the last 24 hours' },
  '7d': { label: 'Last 7 days', sentence: 'the last 7 days' },
  '30d': { label: 'Last 30 days', sentence: 'the last 30 days' },
};
const MONITORING_RANGE_KEY = 'iiot-monitoring-range';
let monitoringRange = MONITORING_RANGES[localStorage.getItem(MONITORING_RANGE_KEY)]
  ? localStorage.getItem(MONITORING_RANGE_KEY) : '15m';

function rangeLabel() {
  return MONITORING_RANGES[monitoringRange].label;
}

/* Detection KPIs over the selected time range, counted by the server. Batches checked while
   normal traffic was learned have no verdict and are left out; while learning runs, the
   verdict tiles wait for it to end. */
function renderDetectionKpis(status) {
  const totals = { ...EMPTY_TOTALS, ...(status.activity?.totals || {}) };
  const learning = Boolean(learningPeriod(status));
  // Anomalous: above its limit. Isolated ones are no attack; a suspected attack is a
  // sustained run of anomalous batches of one device with an attack category.
  const anomalies = totals.isolated + totals.unclassified + totals.attacks;
  const checked = totals.normal + anomalies;
  const { attacks, unclassified, isolated } = totals;
  const anomalyTile = document.getElementById('mon-anomaly-tile');
  const attackTile = document.getElementById('mon-attacks-tile');
  const waiting = totals.learning && !checked ? 'Only batches checked while learning' : `None in ${MONITORING_RANGES[monitoringRange].sentence}`;

  document.getElementById('mon-batches-analyzed').textContent = formatNumber(checked);
  document.getElementById('mon-batches-breakdown').textContent = !checked
    ? waiting
    : learning
      ? 'Default threshold only'
      : `${formatNumber(totals.normal)} normal · ${formatNumber(anomalies)} anomalous`;

  document.getElementById('mon-anomaly-rate').textContent = (!checked || learning) ? '—' : formatPercent(anomalies / checked, 1);
  document.getElementById('mon-anomalies').textContent = !checked
    ? waiting
    : learning
      ? 'Pending · normal traffic being learned'
      : anomalies
        ? `${formatNumber(anomalies)} of ${formatNumber(checked)}`
          + (isolated ? ` · ${formatNumber(isolated)} isolated` : '')
          + (unclassified ? ` · ${formatNumber(unclassified)} unclassified` : '')
          + (!isolated && !unclassified ? ' batches' : '')
        : `0 of ${formatNumber(checked)} · all normal`;

  const setTone = (el, tone) => {
    if (tone) el.dataset.tone = tone;
    else delete el.dataset.tone;
  };
  setTone(anomalyTile, learning ? 'warn' : '');
  // The rule that turns anomalies into a suspected attack, as the server applies it.
  const rule = status.confirmation;
  // Batches are grouped into attacks by the server: one attack is a run of suspected attack
  // batches of one device, so a flood of hundreds of batches counts once.
  // A server older than this page sends no grouping (it was not restarted after an update):
  // then the tile shows batches and says so, instead of presenting batches as attacks.
  const grouped = Boolean(status.activity?.attack_runs);
  const runs = status.activity?.attack_runs || { count: attacks, batches: attacks, devices: 0, gap_seconds: 60 };
  let explanation = 'An attack is a sustained run of suspected attack batches from one device; a pause of more '
    + `than ${runs.gap_seconds} seconds starts a new attack. Each batch is a few seconds of traffic, so one `
    + 'attack usually has many batches.';
  if (rule) {
    explanation += ` A batch counts when it is part of a sustained run: at least ${rule.minimum_flagged} `
      + `anomalous batches from one device within ${rule.window_seconds} seconds, and at least `
      + `${Math.round(rule.minimum_share * 100)}% of that device's batches. A single unusual batch is an `
      + 'isolated anomaly, not an attack.'
      + (rule.minimum_flagged_unlearned
        ? ` A device that was not there while normal traffic was learned needs ${rule.minimum_flagged_unlearned}: `
          + 'being new is not an attack, a flood or a scan is.' : '');
  }
  attackTile.title = explanation;

  const batchWord = (count) => `${formatNumber(count)} ${count === 1 ? 'batch' : 'batches'}`;
  let attackLine = 'None confirmed';
  if (!checked) attackLine = 'Sustained anomalies only';
  else if (learning) attackLine = 'Held until learning ends';
  else if (!grouped && attacks) attackLine = 'Attack batches · restart the app to count attacks';
  else if (runs.count === 1 && runs.latest) attackLine = `${batchWord(runs.batches)} · from ${runs.latest.device}`;
  else if (runs.count > 1) {
    attackLine = `${batchWord(runs.batches)} · ${runs.devices} ${runs.devices === 1 ? 'device' : 'devices'}`;
  } else if (isolated) attackLine = `None confirmed · ${formatNumber(isolated)} isolated`;
  document.getElementById('mon-attacks-count').textContent = (!checked || learning) ? '—' : formatNumber(runs.count);
  document.getElementById('mon-attacks').textContent = attackLine;
  setTone(attackTile, !learning && checked && runs.count > 0 ? 'attack' : '');

  const note = document.getElementById('monitoring-range-note');
  // With a test environment there are two sources; the figures belong to the one shown.
  const source = !simulatorEnabled ? ''
    : status.activity?.source === 'simulated' ? 'Test environment (simulated devices) · ' : 'Real network · ';
  const text = `${source}${source ? 'checked' : 'Checked'} batches of ${MONITORING_RANGES[monitoringRange].sentence}`
    + (totals.learning ? ` · ${formatNumber(totals.learning)} checked while learning not counted` : '');
  if (note.textContent !== text) note.textContent = text;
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
  if (status.running && status.network_changed_at) {
    const network = status.network && status.network.length ? ` (${status.network.join(', ')})` : '';
    lines.push(`The adapter joined another network${network} at ${formatClock(Date.parse(status.network_changed_at), { zone: true })}. `
      + 'What was learned on the earlier network is not used here: this network is learned first, and the device '
      + 'counters started again.');
  }
  // Analysis that cannot keep up must never pass silently: those batches were not checked.
  if (status.windows_skipped > 0) {
    lines.push(`Analysis fell behind the traffic: ${formatNumber(status.windows_skipped)} `
      + `${status.windows_skipped === 1 ? 'batch was' : 'batches were'} not checked in this capture.`);
    problem = true;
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

/* The row under the phases while nothing is learned: what "normal" is based on, in plain
   words, with the length of the next learning period and "Learn again". */
function renderBaselineRow(status) {
  const row = document.getElementById('live-baseline');
  const baseline = status.baseline;
  const learning = learningPeriod(status);
  row.classList.toggle('hidden', !baseline || Boolean(learning));
  if (!baseline || learning) return;
  const learned = baseline.state === 'active' ? baseline.learned : null;
  const sameInterface = learned && status.interface && learned.interface === status.interface;
  // What was learned for the source that is shown: real networks or the test environment.
  const shown = resultSource();
  const sourceOf = (entry) => (entry.origin === 'simulated' ? 'simulated' : 'network');
  const keptHere = (baseline.kept || []).filter((entry) => sourceOf(entry) === shown);
  const keptNames = keptHere.map((entry) => (entry.network && entry.network.length
    ? entry.network.join(', ') : entry.interface || 'unnamed')).join('; ');
  let text;
  if (!status.running && baseline.learned && sourceOf(baseline.learned) !== shown) {
    // The limits used last belong to the other source; say what a start here will do.
    if (shown === 'simulated') {
      text = keptHere.length
        ? 'The normal traffic of the simulated devices was learned earlier and is used again when the test starts.'
        : 'The test environment has not been learned yet: the test first records the normal traffic of the simulated devices.';
    } else {
      text = keptHere.length
        ? `Normal traffic learned earlier is kept for ${keptHere.length === 1 ? 'network' : 'networks'} ${keptNames}. `
          + 'A capture there uses it right away; any other network is learned first, and nothing is judged before that.'
        : 'No real network has been learned yet: a capture first records normal traffic and judges nothing before that. '
          + 'Start it while the network is known to be free of attacks.';
    }
  } else if (learned && (sameInterface || !status.running)) {
    const conversations = learnedConversations(learned).length;
    const devices = new Set(learnedProfiles(learned).map((entry) => entry.device)).size;
    const loose = [...learnedConversations(learned), ...learnedProfiles(learned)].filter((entry) => entry.loose).length;
    text = `Normal traffic learned ${formatTime(learned.learned_at)}${learned.interface ? ` on ${learned.interface}` : ''}`
      + `${learned.network && learned.network.length ? ` (network ${learned.network.join(', ')})` : ''}: `
      + `${formatNumber(conversations)} ${conversations === 1 ? 'conversation' : 'conversations'}`
      + (devices ? ` and the internet or broadcast traffic of ${formatNumber(devices)} ${devices === 1 ? 'device' : 'devices'}` : '')
      + '. A device that joined after learning is shown as new; it counts as an attacker only at the volume of a flood or a scan.'
      + (loose ? ` ${formatNumber(loose)} learned ${loose === 1 ? 'limit is' : 'limits are'} loose (see "How the model decided").` : '')
      + (keptHere.length && shown === 'network'
        ? ` Also kept: ${keptHere.length === 1 ? 'network' : 'networks'} ${keptNames}.` : '');
  } else if (learned) {
    text = `Normal traffic was learned on ${learned.interface || 'another interface'}, not on `
      + `${status.interfaces && status.interfaces.length > 1 ? 'these interfaces together' : 'this one'}. `
      + 'Learn again to check this network against its own normal traffic.';
  } else if (baseline.state === 'stale' && baseline.stale_reason === 'network') {
    // The same adapter on another network: at home, on a phone hotspot, at a college.
    const elsewhere = baseline.learned && baseline.learned.network && baseline.learned.network.length
      ? `network ${baseline.learned.network.join(', ')}` : 'another network';
    text = `Normal traffic was learned on ${elsewhere}, not on the network this adapter is on now, so it is not `
      + 'used here. A capture learns this network first and judges nothing before that.';
  } else if (baseline.state === 'stale') {
    text = 'Normal traffic was learned with another model. A capture learns it again first and judges nothing before that.';
  } else {
    text = 'Nothing learned yet: the first capture records normal traffic before it checks against it. '
      + 'Start it while the network is known to be free of attacks.';
  }
  const element = document.getElementById('live-baseline-text');
  if (element.textContent !== text) element.textContent = text;
  const relearn = document.getElementById('baseline-relearn');
  relearn.classList.toggle('hidden', !status.running);
  relearn.disabled = baselinePending || captureCommandPending;
  relearn.textContent = learned && sameInterface ? 'Learn again' : 'Learn now';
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
const RESULT = { normal: 'Normal', isolated: 'Isolated anomaly', review: 'Unclassified anomaly',
                 attack: 'Suspected attack', learning: 'While learning' };
/* A batch above its limit counts as a suspected attack only when it is part of a sustained
   run of such batches of one device (the server decides). A single one is an isolated
   anomaly: shown, with the classifier's suggestion, but no attack and no alert. */
const ISOLATED_STATUS = 'Isolated anomaly';
const EMPTY_TOTALS = { normal: 0, isolated: 0, unclassified: 0, attacks: 0, learning: 0 };

/* A batch judged while normal traffic was learned was compared with the strict default
   threshold only: it has no verdict, and the page shows it apart in grey. */
function liveErrorOutcome(row) {
  if (row.while_learning) return RESULT.learning;
  if (row.traffic_status === 'NORMAL') return RESULT.normal;
  if (row.detection_status === ISOLATED_STATUS) return RESULT.isolated;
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
    [RESULT.isolated]: { point: 'triangle', color: palette.isolated },
    [RESULT.review]: { point: 'rectRot', color: palette.threshold },
    [RESULT.learning]: { point: 'circle', color: palette.fallback },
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

/* Batches per time bucket of the selected range, by verdict, from the server's counts. The
   time axis always spans the whole range, so a quiet stretch shows as empty bars. */
function drawTimeline(activity) {
  const key = JSON.stringify([currentTheme(), activity]);
  if (key === timelineKey) return;
  timelineKey = key;
  const canvas = document.getElementById('timeline-chart');
  const empty = document.getElementById('timeline-empty');
  const note = document.getElementById('monitoring-outcome-note');
  const summary = document.getElementById('monitoring-outcome-summary');
  const buckets = activity?.buckets || [];
  const totals = { ...EMPTY_TOTALS, ...(activity?.totals || {}) };
  const any = totals.normal + totals.isolated + totals.unclassified + totals.attacks + totals.learning > 0;
  summary.textContent = any
    ? `${formatNumber(totals.normal)} normal · ${formatNumber(totals.isolated)} isolated anomalies · `
      + `${formatNumber(totals.unclassified)} unclassified · ${formatNumber(totals.attacks)} suspected attack batches`
      + (totals.learning ? ` · ${formatNumber(totals.learning)} while learning (no verdict)` : '')
    : '';
  document.getElementById('monitoring-outcome-window').textContent = rangeLabel();
  timelineChart = destroyChart(timelineChart);
  const canDraw = any && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = any ? 'The chart could not be loaded.'
    : `No captured batches in ${MONITORING_RANGES[monitoringRange].sentence}.`;
  const seconds = activity?.bucket_seconds || 30;
  const bucketLabel = seconds < 60 ? `${seconds}-second` : seconds < 3600 ? `${seconds / 60}-minute`
    : seconds < 86400 ? `${seconds / 3600}-hour` : `${seconds / 86400}-day`;
  note.textContent = `Traffic activity at ${bucketLabel} intervals`;
  if (!canDraw) return;

  const width = seconds * 1000;
  const starts = buckets.map((bucket) => Date.parse(bucket.start));
  const palette = chartPalette();
  const series = [
    [RESULT.normal, 'normal', palette.normal],
    [RESULT.isolated, 'isolated', palette.isolated],
    [RESULT.review, 'unclassified', palette.threshold],
    [RESULT.attack, 'attacks', palette.anomaly],
    [RESULT.learning, 'learning', palette.fallback],
  ].filter(([label, field]) => !['learning', 'unclassified'].includes(field) || totals[field] > 0);
  const axisTime = displayTimeFormat(seconds >= 86400
    ? { month: 'short', day: 'numeric' }
    : seconds >= 3600 * 6
      ? { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }
      : { hour: '2-digit', minute: '2-digit', second: seconds < 60 ? '2-digit' : undefined });
  timelineChart = new Chart(canvas, {
    type: 'bar',
    data: {
      datasets: series.map(([label, field, color]) => ({
        label,
        data: buckets.map((bucket, index) => ({ x: starts[index] + width / 2, y: bucket[field] || 0, start: starts[index] })),
        backgroundColor: color,
        maxBarThickness: 34,
      })),
    },
    options: {
      responsive: true, maintainAspectRatio: false, animation: false,
      interaction: { mode: 'index', intersect: false },
      scales: {
        x: {
          type: 'linear', stacked: true, offset: false, min: starts[0], max: starts.at(-1) + width,
          // Labels sit on bucket boundaries at an even step (every 12 min for an hour, say).
          afterBuildTicks: (scale) => {
            const step = Math.max(1, Math.ceil(starts.length / 6));
            scale.ticks = starts.filter((_, index) => index % step === 0).map((start) => ({ value: start + width / 2 }));
          },
          ticks: { maxRotation: 0, autoSkip: false, callback: (value) => axisTime.format(value - width / 2) },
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
            const bucket = buckets[item.dataIndex];
            const total = bucket.normal + (bucket.isolated || 0) + bucket.unclassified + bucket.attacks + bucket.learning;
            return `Total: ${formatNumber(total)} ${total === 1 ? 'batch' : 'batches'}`;
          },
        } },
      },
    },
  });
}

function renderStatus(status) {
  // Another account's capture: this account sees its own, empty page and a note. The
  // server already left out that capture's traffic; the page also treats it as not running.
  if (status.in_use_by_other) {
    status = {
      ...status, running: false,
      simulator: status.simulator && status.simulator.enabled
        ? { ...status.simulator, running: false, attack: null } : status.simulator,
    };
  }
  const running = status.running;
  if (captureStatus?.started_at !== status.started_at) {
    observedIpPage = 1;
    observedIpExpanded = false;
    document.getElementById('observed-ips-search').value = '';
    document.getElementById('observed-ips-kind').value = 'all';
    document.getElementById('observed-ips-order').value = 'observed';
    document.getElementById('observed-ips-settings').open = false;
  }
  captureStatus = status;
  // The card first: which source is shown, its controls, then the status and the note.
  renderLiveSource(status);
  renderSimulator(status.simulator, status);
  renderBaseline(status.baseline);
  renderCaptureOverview(status);
  renderLiveNote(status);
  renderBaselineRow(status);
  const rows = status.recent;
  // While normal traffic is learned every batch is judged by the strict default threshold;
  // alerting on those would bury real alerts, so the alerts wait until learning ends.
  raiseAnomalyAlerts(rows, { quiet: Boolean(learningPeriod(status)) });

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
    const style = { [RESULT.normal]: 'normal', [RESULT.isolated]: 'isolated', [RESULT.review]: 'unclassified',
                    [RESULT.attack]: 'attack', [RESULT.learning]: 'learning' }[outcome];
    const processed = Date.parse(row.detected_at);
    // The classifier only runs on anomalies: a normal batch has no attack type, and an
    // anomaly it called BENIGN is unclassified, not benign.
    const attackType = outcome === RESULT.normal ? '<span class="outcome-none" title="Normal batches are not classified">—</span>'
      : outcome === RESULT.learning ? '<span class="outcome-none" title="Judged while normal traffic was learned: no verdict">—</span>'
      : outcome === RESULT.isolated
        ? `<span class="outcome-none" title="The classifier's suggestion for this single batch. It is not part of a sustained run, so no attack is reported.">${
            row.candidate_category && row.candidate_category !== 'BENIGN' ? `${escapeHtml(row.candidate_category)}?` : '—'}</span>`
      : outcome === RESULT.review ? '<span class="badge warn">Unclassified</span>'
        : categoryBadge(row.predicted_category);
    return `<tr>
      <td class="mono">${Number.isFinite(processed) ? escapeHtml(formatTime(processed, { zone: false })) : '—'}</td>
      <td><span class="window-outcome ${style}">${outcome}</span></td>
      <td>${attackType}</td>
    </tr>`;
  }, 3);
  currentLiveRows = rows;
  liveCaptureRunning = running;
  if (modelEvidence.open) drawLive(rows, running);
  drawTimeline(status.activity);
  drawWindowBreakdowns(status.activity);
  updateLearnedAddresses(status);
  renderDeviceTraffic(status.traffic, running);
}

/* Group any small tail beyond the top 5 categories into "Other" so the donut stays legible. */
function compactCategories(categories, maxSlices = 5) {
  if (categories.length <= maxSlices) return categories;
  const head = categories.slice(0, maxSlices);
  const restCount = categories.slice(maxSlices).reduce((sum, [, count]) => sum + count, 0);
  return [...head, ['Other', restCount]];
}

/* Every batch of the selected range has a verdict: normal, isolated anomaly, unclassified
   anomaly or a suspected attack of one type. The donut shows all of them, so it says something on a quiet network
   too (a full green ring) and an attack shows up as a growing red share. */
function drawWindowBreakdowns(activity) {
  const palette = chartPalette();
  const totals = { ...EMPTY_TOTALS, ...(activity?.totals || {}) };
  const normal = totals.normal;
  const isolated = totals.isolated;
  const review = totals.unclassified;
  const learning = totals.learning;
  const judged = normal + isolated + review + totals.attacks;
  const total = judged + learning;
  // Shares are of the judged batches. Batches checked while learning have no verdict: they
  // fill the ring in grey only while nothing has been judged yet.
  const denominator = judged || total;
  const attackTypes = compactCategories((activity?.categories || []).map((row) => [row.category, row.count]), 4);
  const slices = [
    ...(normal ? [{ name: RESULT.normal, count: normal, color: palette.normal }] : []),
    ...(isolated ? [{ name: RESULT.isolated, count: isolated, color: palette.isolated }] : []),
    ...(review ? [{ name: RESULT.review, count: review, color: palette.threshold }] : []),
    ...attackTypes.map(([name, count]) => ({
      name: `Suspected ${name}`, count, color: palette.categories[name] || palette.anomaly,
    })),
    ...(learning && !judged ? [{ name: RESULT.learning, count: learning, color: palette.fallback }] : []),
  ];

  document.getElementById('live-categories-badge').textContent = total
    ? (!judged
        ? 'Learning normal traffic'
        : totals.attacks
          ? `${formatNumber(totals.attacks)} suspected attack ${totals.attacks === 1 ? 'batch' : 'batches'}`
          : 'No suspected attacks')
    : rangeLabel();
  const count = judged || total;
  const action = judged ? 'analyzed' : 'collected during learning';
  document.getElementById('live-categories-note').textContent = count
    ? `${formatNumber(count)} ${count === 1 ? 'batch' : 'batches'} ${action} \u00b7 ${rangeLabel()}`
    : 'No batches analyzed';

  const wrap = document.getElementById('live-categories-wrap');
  const empty = document.getElementById('live-categories-empty');
  const list = document.getElementById('live-categories-list');
  const canvas = document.getElementById('live-categories-chart');
  const hasRows = total > 0;
  wrap.classList.toggle('hidden', !hasRows);
  empty.classList.toggle('hidden', hasRows);
  empty.textContent = `No checked batches in ${MONITORING_RANGES[monitoringRange].sentence}.`;

  if (!hasRows) {
    categoriesKey = null;
    categoriesChart = destroyChart(categoriesChart);
    list.innerHTML = '';
    return;
  }

  // The centre answers the first question: how much of the judged traffic of the range is normal.
  document.getElementById('live-categories-top-pct').textContent = judged ? formatPercent(normal / judged, 1) : '—';
  document.getElementById('live-categories-top-name').textContent = judged ? 'normal' : 'learning';

  const categories = slices.map(({ name, count }) => [name, count]);
  const colorOf = (name) => slices.find((slice) => slice.name === name)?.color || palette.fallback;
  const key = JSON.stringify([currentTheme(), categories]);
  if (key === categoriesKey && (categoriesChart || !window.Chart)) return;
  categoriesKey = key;

  list.innerHTML = categories.map(([name, count]) => `
    <li>
      <i class="attack-donut-swatch" aria-hidden="true" style="background-color:${colorOf(name)}"></i>
      <span class="attack-donut-pct">${formatPercent(count / denominator, 1)}</span>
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
              return `${item.label}: ${formatNumber(count)} ${count === 1 ? 'batch' : 'batches'} (${formatPercent(count / denominator, 1)})`;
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
      cubicInterpolationMode: 'monotone',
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

/* Checked batches per sending device: normal, isolated, unclassified and one segment per suspected
   attack type. On a quiet network every bar is green; a device under suspicion stands out
   by its red share, and devices with suspected attacks are listed first. */
function drawDeviceAttacks(traffic) {
  const canvas = document.getElementById('device-attack-chart');
  const empty = document.getElementById('device-attack-empty');
  const palette = chartPalette();
  const checked = traffic.devices.filter((device) => device.batches > 0)
    .sort((left, right) => right.suspected_attacks - left.suspected_attacks
      || right.batches - left.batches || left.address.localeCompare(right.address));
  const attackers = checked.filter((device) => device.suspected_attacks > 0);
  const totalAttacks = attackers.reduce((sum, device) => sum + device.suspected_attacks, 0);
  const shown = checked.slice(0, 8);
  document.getElementById('device-attack-badge').textContent = !checked.length
    ? 'This capture'
    : totalAttacks
      ? `${formatNumber(totalAttacks)} suspected-attack ${totalAttacks === 1 ? 'batch' : 'batches'} · ${attackers.length} ${attackers.length === 1 ? 'device' : 'devices'}`
      : `No suspected attacks · ${checked.length} ${checked.length === 1 ? 'device' : 'devices'}`;
  const canDraw = shown.length > 0 && Boolean(window.Chart);
  canvas.classList.toggle('hidden', !canDraw);
  empty.classList.toggle('hidden', canDraw);
  empty.textContent = shown.length ? 'The chart could not be loaded.' : 'No checked batches in this capture yet.';
  if (!canDraw) {
    deviceAttackChart = destroyChart(deviceAttackChart);
    return;
  }
  const types = [...new Set(shown.flatMap((device) => Object.keys(device.attack_types)))].sort();
  const normalOf = (device) => Math.max(0, device.batches - device.suspected_attacks - device.needs_review
    - (device.isolated || 0));
  const segment = (label, values, color) => ({ label, data: values, backgroundColor: color, maxBarThickness: 22 });
  const data = {
    labels: shown.map((device) => deviceLabel(device.address)),
    datasets: [
      segment(RESULT.normal, shown.map(normalOf), palette.normal),
      segment(RESULT.isolated, shown.map((device) => device.isolated || 0), palette.isolated),
      segment(RESULT.review, shown.map((device) => device.needs_review), palette.threshold),
      ...types.map((type) => segment(`Suspected ${type}`, shown.map((device) => device.attack_types[type] || 0),
        palette.categories[type] || palette.anomaly)),
    ].filter((dataset) => dataset.data.some((value) => value > 0)),     // no empty legend entries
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
             title: { display: true, text: 'Checked batches' } },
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
  if (device.last_result === 'learning') {
    return '<span class="badge muted" title="Batches are judged once normal traffic has been learned">Learning</span>';
  }
  if (device.last_result === 'attack') {
    return `<span class="badge alarm">${RESULT.attack}${device.last_attack_type ? ` · ${escapeHtml(device.last_attack_type)}` : ''}</span>`;
  }
  if (device.last_result === 'isolated') {
    return `<span class="badge muted" title="Its last batch was above its limit, but not part of a sustained run">${RESULT.isolated}</span>`;
  }
  if (device.last_result === 'review') return `<span class="badge warn">${RESULT.review}</span>`;
  if (device.last_result === 'normal') return `<span class="badge ok">${RESULT.normal}</span>`;
  return '<span class="badge muted">No batch checked yet</span>';
}

/* Addresses with a learned limit of their own (a conversation or a device profile), and
   addresses that were seen while learning at all; both null while nothing is learned for
   this network or learning runs. A device that was seen too seldom for a limit of its own is
   judged by the limit of the whole network. A device that was not seen at all is new: the
   model's default threshold judges it, which calls nearly all real traffic unusual, so it
   counts as an attacker only at the volume of a flood or a scan. */
let learnedAddresses = null;
let seenAddresses = null;
let unlearnedRunLength = 40;         // unusual batches a minute that make a new device a suspect
function updateLearnedAddresses(status) {
  const baseline = status.baseline;
  unlearnedRunLength = status.confirmation?.minimum_flagged_unlearned || unlearnedRunLength;
  if (!baseline || baseline.state !== 'active' || !baseline.learned) {
    learnedAddresses = null;
    seenAddresses = null;
    return;
  }
  const addresses = new Set();
  learnedConversations(baseline.learned)
    .forEach((entry) => entry.name.split(' <-> ').forEach((address) => addresses.add(address)));
  learnedProfiles(baseline.learned).forEach((entry) => addresses.add(entry.device));
  learnedAddresses = addresses;
  const seen = new Set(addresses);
  baseline.learned.conversations.forEach((entry) => entry.name.split(' <-> ').forEach((address) => seen.add(address)));
  (baseline.learned.profiles || []).forEach((entry) => seen.add(entry.device));
  seenAddresses = seen;
}

/* The line on a device card that says how well the device is known, or nothing. */
function deviceKnowledge(device) {
  if (!learnedAddresses || device.batches <= 0 || learnedAddresses.has(device.address)) return '';
  if (seenAddresses.has(device.address)) {
    return '<p class="device-role" title="This device was on the network while normal traffic was learned, but sent too '
      + 'little for a limit of its own. Its batches are compared with the limit learned from all traffic of this network. '
      + 'Learn again for longer to give it its own.">Seen too seldom while learning · judged by the network\'s limit</p>';
  }
  return '<p class="device-role device-unlearned" title="This device was not on the network while normal traffic was '
    + 'learned, so there is nothing to compare its traffic with: its batches count as unusual. It is reported as a '
    + `suspected attacker only at the volume of a flood or a scan (${formatNumber(unlearnedRunLength)} unusual batches `
    + 'within a minute); below that its batches are isolated anomalies. If the device belongs here, press Learn again.">'
    + 'New since learning · not learned</p>';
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
      ['Attack batches', device.suspected_attacks],
      ['Isolated anomalies', device.isolated || 0],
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
      ${deviceKnowledge(device)}
      ${deviceTrend(device.trend, color)}
      <dl>${counts.map(([label, value]) => `<div><dt>${label}</dt><dd>${formatNumber(value)}</dd></div>`).join('')}</dl>
      <footer>${deviceResult(device)}<span>Last packet ${escapeHtml(formatClock(device.last_seen * 1000))}</span></footer>
    </article>`;
  }).join('') + (hidden > 0 ? `<p class="live-error-note">${hidden} more local ${hidden === 1 ? 'device is' : 'devices are'} not shown.</p>` : '');
}

const OBSERVED_IP_PAGE_SIZE = 10;
const OBSERVED_IP_EXPANDED_PAGE_SIZE = 25;
let observedIpPage = 1;
let observedIpExpanded = false;
const OBSERVED_IP_ICONS = {
  local: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="1"/><path d="M8 20h8M12 16v4"/></svg>',
  self: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="3" width="14" height="13" rx="1"/><path d="M5 16l-3 4h20l-3-4"/></svg>',
  gateway: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="14" width="18" height="6" rx="1"/><path d="M7 14V5m10 9V5M7 17h.01M10 17h.01"/></svg>',
  internet: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>',
};

function renderObservedIps(traffic, running) {
  const devices = Array.isArray(traffic?.devices) ? traffic.devices : [];
  const names = traffic?.addresses || {};
  const search = document.getElementById('observed-ips-search');
  const query = search.value.trim().toLowerCase();
  const kind = document.getElementById('observed-ips-kind').value;
  const order = document.getElementById('observed-ips-order').value;
  const localCount = devices.filter((device) => device.local).length;
  const rows = devices.map((device) => {
    const info = names[device.address] || {};
    const name = info.name || simulatedNames.get(device.address) || info.hostname;
    const localName = info.role === 'self' ? 'Monitoring computer' : info.role === 'gateway' ? 'Router' : 'Local device';
    const hostname = name || (device.local ? localName : info.hostname_status === 'pending' ? 'Resolving hostname…' : 'Hostname unavailable');
    const icon = device.local && (info.role === 'self' || info.role === 'gateway')
      ? info.role : device.local ? 'local' : 'internet';
    return { ...device, hostname, icon, unresolved: !name && !device.local, network: device.local ? 'Local' : 'Internet' };
  }).filter((device) => (kind === 'all' || device.network.toLowerCase() === kind)
    && (!query || [device.address, device.hostname, device.network].some((value) => value.toLowerCase().includes(query))));
  if (order === 'packets') rows.sort((a, b) => b.packets - a.packets);
  if (order === 'recent') rows.sort((a, b) => b.last_seen - a.last_seen);
  const pageSize = observedIpExpanded ? OBSERVED_IP_EXPANDED_PAGE_SIZE : OBSERVED_IP_PAGE_SIZE;
  const pages = Math.max(1, Math.ceil(rows.length / pageSize));
  observedIpPage = Math.min(observedIpPage, pages);
  const start = (observedIpPage - 1) * pageSize;
  const shown = rows.slice(start, start + pageSize);
  const empty = document.getElementById('observed-ips-empty');
  const card = document.getElementById('observed-ips-card');
  const expand = document.getElementById('observed-ips-expand');
  card.classList.toggle('expanded', observedIpExpanded);
  card.parentElement.classList.toggle('observed-ips-expanded', observedIpExpanded);
  document.getElementById('observed-ips-collapse').classList.toggle('hidden', !observedIpExpanded);
  document.getElementById('observed-local-count').textContent = formatNumber(localCount);
  document.getElementById('observed-internet-count').textContent = formatNumber(devices.length - localCount);
  document.getElementById('observed-ips-search-wrap').classList.toggle('hidden', !devices.length);
  document.getElementById('observed-ips-body').classList.toggle('hidden', !rows.length);
  empty.classList.toggle('hidden', rows.length > 0);
  empty.textContent = devices.length ? 'No IP addresses match your filters.' : running ? 'Waiting for observed IP addresses…' : 'Start a capture to see observed IP addresses.';
  document.getElementById('observed-ips-footer').classList.toggle('hidden', !devices.length);
  document.getElementById('observed-ips-summary').textContent = rows.length
    ? `Showing ${formatNumber(start + 1)}–${formatNumber(start + shown.length)} of ${formatNumber(rows.length)} addresses` : '0 matching addresses';
  document.getElementById('observed-ips-page').textContent = `${observedIpPage} / ${pages}`;
  document.getElementById('observed-ips-prev').disabled = observedIpPage <= 1;
  document.getElementById('observed-ips-next').disabled = observedIpPage >= pages;
  document.querySelector('.observed-ips-pagination').classList.toggle('hidden', pages <= 1);
  expand.classList.toggle('hidden', observedIpExpanded || rows.length <= OBSERVED_IP_PAGE_SIZE);
  expand.setAttribute('aria-expanded', String(observedIpExpanded));
  expand.textContent = query || kind !== 'all' ? `View ${formatNumber(rows.length)} matches →` : `View all ${formatNumber(rows.length)} →`;

  document.getElementById('observed-ips-body').innerHTML = shown.map((device) => {
    const tone = device.local ? 'local' : 'internet';
    const seen = Number.isFinite(device.last_seen) ? formatTime(device.last_seen * 1000, { zone: false }) : '—';
    const seenTime = Number.isFinite(device.last_seen) ? formatClock(device.last_seen * 1000) : '—';
    return `<li class="observed-ip-row">
      <span class="observed-ip-icon" aria-hidden="true">${OBSERVED_IP_ICONS[device.icon]}</span>
      <div class="observed-ip-main">
        <strong class="observed-ip-address">${escapeHtml(device.address)}</strong>
        <span class="observed-ip-hostname${device.unresolved ? ' unresolved' : ''}" title="${escapeHtml(device.hostname)}">${escapeHtml(device.hostname)}</span>
      </div>
      <span class="observed-ip-kind ${tone}"><i class="observed-ip-dot ${tone}" aria-hidden="true"></i>${device.network}</span>
      <div class="observed-ip-activity" title="Packets observed · Last observed (IST)">
        <span class="observed-ip-packets">${formatNumber(device.packets)} <span>pkts</span></span>
        <span class="observed-ip-separator" aria-hidden="true">·</span>
        <time class="observed-ip-time" title="Last observed (IST): ${escapeHtml(seen)}">${escapeHtml(seenTime)}</time>
      </div>
    </li>`;
  }).join('');
}

document.getElementById('observed-ips-search').addEventListener('input', () => {
  observedIpPage = 1;
  document.getElementById('observed-ips-body').scrollTop = 0;
  renderObservedIps(captureStatus?.traffic, captureStatus?.running);
});
for (const id of ['observed-ips-kind', 'observed-ips-order']) {
  document.getElementById(id).addEventListener('change', () => {
    observedIpPage = 1;
    document.getElementById('observed-ips-body').scrollTop = 0;
    renderObservedIps(captureStatus?.traffic, captureStatus?.running);
  });
}
const observedIpSettings = document.getElementById('observed-ips-settings');
document.addEventListener('click', (event) => {
  if (observedIpSettings.open && !observedIpSettings.contains(event.target)) observedIpSettings.open = false;
});
observedIpSettings.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && observedIpSettings.open) {
    observedIpSettings.open = false;
    observedIpSettings.querySelector('summary').focus();
  }
});
document.getElementById('observed-ips-prev').addEventListener('click', () => {
  observedIpPage = Math.max(1, observedIpPage - 1);
  document.getElementById('observed-ips-body').scrollTop = 0;
  renderObservedIps(captureStatus?.traffic, captureStatus?.running);
});
document.getElementById('observed-ips-next').addEventListener('click', () => {
  observedIpPage += 1;
  document.getElementById('observed-ips-body').scrollTop = 0;
  renderObservedIps(captureStatus?.traffic, captureStatus?.running);
});
function setObservedIpExpanded(expanded) {
  observedIpExpanded = expanded;
  observedIpPage = 1;
  renderObservedIps(captureStatus?.traffic, captureStatus?.running);
  document.getElementById('observed-ips-card').scrollIntoView({ block: 'start' });
  const nextControl = document.getElementById(expanded ? 'observed-ips-collapse' : 'observed-ips-expand');
  (nextControl.classList.contains('hidden') ? document.getElementById('observed-ips-search') : nextControl).focus({ preventScroll: true });
}
document.getElementById('observed-ips-expand').addEventListener('click', () => setObservedIpExpanded(true));
document.getElementById('observed-ips-collapse').addEventListener('click', () => setObservedIpExpanded(false));

function renderDeviceTraffic(traffic, running) {
  // Before the first capture since the server started there is nothing to chart: one panel
  // says so in place of a row of empty boxes. A stopped capture keeps its charts.
  document.querySelector('.monitoring-bento').dataset.capture =
    traffic && !running && captureEndedAt(traffic) === null ? 'none' : 'some';
  renderObservedIps(traffic, running);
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
      ? `${formatNumber(localCount)} local · ${formatNumber(externalCount)} internet`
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

function learnedProfiles(learned) {
  return (learned.profiles || []).filter((entry) => entry.limit !== null);
}

const PROFILE_NAMES = { internet: 'internet traffic', group: 'broadcast and multicast traffic' };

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
    note = 'Learning is running. Batches captured until it ends are scored but get no verdict. '
      + (baseline.required
        ? 'Nothing learned earlier applies to this network, so learning cannot be skipped: on a quiet network it goes '
          + 'on until enough traffic was seen.'
        : 'Cancelling keeps the thresholds learned earlier.');
  } else if (state === 'active') {
    const count = learnedConversations(learned).length;
    const profiles = learnedProfiles(learned).length;
    const loose = [...learnedConversations(learned), ...learnedProfiles(learned)].filter((entry) => entry.loose).length;
    const looseFactor = baseline.rule?.loose_factor || 100;
    summary = `${formatNumber(count)} ${count === 1 ? 'conversation' : 'conversations'}`
      + (profiles ? ` · ${formatNumber(profiles)} device ${profiles === 1 ? 'profile' : 'profiles'}` : '')
      + ` · learned ${formatTime(learned.learned_at)}`;
    note = `Learned on ${formatTime(learned.learned_at)} from ${learningDuration(learned.seconds)} of `
      + `${learned.origin === 'simulated' ? 'simulated' : 'captured'} traffic`
      + `${learned.interface ? ` on ${learned.interface}` : ''}. A batch is normal while its reconstruction error stays at or `
      + 'below its detection threshold, which comes from, in this order: its conversation (two addresses that talked while '
      + 'learning); the device profile of its local device, for a new conversation with an internet host or a broadcast '
      + 'address; the threshold of the whole network, for what was seen while learning but too seldom for its own; '
      + `otherwise the model's default threshold (${threshold}). That last one judges a new device, or two local devices `
      + 'that never talked while learning. It calls nearly all real traffic unusual, so such a device is reported as new, '
      + `and as a suspected attacker only when it sends at least ${formatNumber(unlearnedRunLength)} unusual batches within `
      + 'a minute (a flood or a scan). "Normal" means "like the traffic during learning", so an attack that was running '
      + 'then can be missed.'
      + (loose ? ` ${formatNumber(loose)} ${loose === 1 ? 'threshold is' : 'thresholds are'} marked loose: more than `
        + `${formatNumber(looseFactor)} times the default, because that traffic already looked unusual while learning. `
        + 'Attacks inside it that look less unusual are missed.' : '')
      + ' Forgetting drops these thresholds; a running capture then learns its network again.';
  } else if (state === 'stale' && baseline.stale_reason === 'network') {
    summary = 'not in use · learned on another network';
    note = `These thresholds were learned on ${formatTime(learned.learned_at)}`
      + `${learned.network && learned.network.length ? ` on network ${learned.network.join(', ')}` : ''}. `
      + 'The adapter is on another network now, so they are not used. A capture learns this network first and '
      + 'judges nothing before that.';
  } else if (state === 'stale') {
    summary = 'not in use · learned with another model';
    note = `These thresholds were learned on ${formatTime(learned.learned_at)} with model ${learned.run_id || 'unknown'}. `
      + 'Another model is installed now, so they are not used. The next capture learns new ones first and judges '
      + 'nothing before that.';
  } else {
    note = `Nothing is learned yet. The model's default threshold (${threshold}) was set on the training dataset and `
      + 'flags most ordinary traffic of a real network, so a capture first learns the normal traffic of its network '
      + 'and judges nothing before that.';
  }
  const kept = (baseline.kept || []).length;
  if (kept) {
    note += ` Thresholds learned on ${formatNumber(kept)} other ${kept === 1 ? 'capture' : 'captures'} (other networks, `
      + 'adapters or the test environment) are kept and come into use when this computer captures there again.';
  }
  const summaryElement = document.getElementById('baseline-summary');
  if (summaryElement.textContent !== summary) summaryElement.textContent = summary;
  const noteElement = document.getElementById('baseline-note');
  if (noteElement.textContent !== note) noteElement.textContent = note;

  const cancel = document.getElementById('baseline-cancel');
  // Without thresholds to fall back on, cancelling would only start the same period again.
  cancel.classList.toggle('hidden', state !== 'learning' || Boolean(baseline.required));
  cancel.disabled = baselinePending;
  const forget = document.getElementById('baseline-forget');
  forget.classList.toggle('hidden', !learned || state === 'learning');
  forget.disabled = baselinePending;

  document.getElementById('baseline-details').classList.toggle('hidden', !learned);
  if (learned) {
    // One status word per pair, so the numbers beside it can be read without knowing the rule.
    const batches = (count) => `${formatNumber(count)} ${count === 1 ? 'batch' : 'batches'}`;
    const overall = learned.overall && learned.overall.limit !== null ? learned.overall : null;
    const entries = [
      ...learned.conversations.map((entry) => ({ ...entry, label: entry.name.split(' <-> ').map(deviceLabel).join(' ↔ ') })),
      ...(learned.profiles || []).map((entry) => ({
        ...entry, label: `${deviceLabel(entry.device)} · all ${PROFILE_NAMES[entry.kind] || entry.kind}`,
      })),
    ].sort((left, right) => (left.limit === null) - (right.limit === null)      // in use first
      || Boolean(right.kind) - Boolean(left.kind)                                  // device profiles first
      || right.batches - left.batches);
    // The whole network first: it judges every pair below that has too few batches.
    if (overall) entries.unshift({ ...overall, whole: true, label: 'Whole network · everything seen while learning' });
    fillTable(document.getElementById('baseline-body'), entries, (entry) => {
      const own = entry.limit !== null;
      const used = own ? entry.limit : baseline.bundle_threshold;
      // A conversation with too few batches falls back to its device profile when it has one,
      // then to the threshold of the whole network.
      const last = overall ? 'whole network' : 'default';
      const fallback = own ? null : entry.kind ? last : `device profile, else ${last}`;
      const watch = own && entry.loose
        ? ` <span class="badge warn" title="${formatNumber(Math.round(entry.times_threshold))} times the default threshold: attacks that look less unusual than this traffic pass">loose</span>`
        : '';
      return `<tr>
      <td class="mono">${escapeHtml(entry.label)}</td>
      <td>${own ? `Learned from ${batches(entry.batches)}` : `Too few batches (${batches(entry.batches)})`}</td>
      <td class="mono">${formatError(entry.median)}</td>
      <td class="mono">${fallback || (Number.isFinite(used) ? formatError(used) : '—')}${watch}</td>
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
   recognises ("Wi-Fi"), so nobody has to type a device path. One or several can be
   ticked: several are captured at once and monitored together, as one selection that
   is learned together. The loopback interface of the test environment is captured alone. */
let interfaceOptions = [];
let configuredInterface = '';
let interfacesLoaded = null;           // resolves when the list has arrived (or could not be read)
let interfacesReceived = false;        // the server has answered, even with an empty list
let chosenInterfaces = [];             // the identifiers that are ticked
let interfacePickerDisabled = false;

/* The interfaces offered here. With a test environment tab, loopback is started from there. */
function shownInterfaces() {
  return interfaceOptions.filter((item) => !(simulatorEnabled && item.loopback));
}

function interfaceDetails(item) {
  return [item.address || 'no address', item.loopback ? 'test environment' : null].filter(Boolean).join(' · ');
}

/* What the closed picker says: nothing chosen, the one chosen, or how many and which. */
function renderInterfaceSummary(placeholder) {
  const summary = document.getElementById('interface-summary');
  const shown = shownInterfaces();
  const chosen = shown.filter((item) => chosenInterfaces.includes(item.id));
  let text = placeholder;
  if (!text) {
    if (!chosen.length) text = shown.length > 1 ? 'Choose interfaces' : 'Choose an interface';
    else if (chosen.length === 1) text = `${chosen[0].name} · ${interfaceDetails(chosen[0])}`;
    else text = `${chosen.length} interfaces: ${chosen.map((item) => item.name).join(' + ')}`;
  }
  if (summary.textContent !== text) summary.textContent = text;
  summary.title = chosen.length > 1 ? chosen.map((item) => `${item.name} · ${interfaceDetails(item)}`).join('\n') : '';
}

/* Tick exactly these interfaces (the ones a running capture uses, for example). */
function chooseInterfaces(identifiers) {
  const wanted = identifiers.filter((id) => shownInterfaces().some((item) => item.id === id));
  if (wanted.length === chosenInterfaces.length && wanted.every((id) => chosenInterfaces.includes(id))) return;
  chosenInterfaces = wanted;
  for (const box of document.querySelectorAll('#interface-menu input[type="checkbox"]')) {
    box.checked = chosenInterfaces.includes(box.value);
  }
  renderInterfaceSummary();
}

function setInterfacePickerDisabled(disabled) {
  interfacePickerDisabled = disabled;
  const picker = document.getElementById('interface-picker');
  picker.classList.toggle('disabled', disabled);
  document.getElementById('interface-summary').setAttribute('aria-disabled', String(disabled));
  if (disabled) picker.open = false;
  for (const box of picker.querySelectorAll('input[type="checkbox"]')) box.disabled = disabled;
}

function renderInterfaceOptions() {
  if (!interfacesReceived) return;
  const menu = document.getElementById('interface-menu');
  const shown = shownInterfaces();
  // The server lists only adapters attached to a network (and loopback).
  if (!shown.length) {
    menu.innerHTML = '';
    chosenInterfaces = [];
    document.getElementById('interface-picker').open = false;
    renderInterfaceSummary('No connected network');
    return;
  }
  const configured = shown.find((item) => configuredInterface
    && [item.id, item.name, item.description].some((value) => value.toLowerCase() === configuredInterface));
  const active = captureStatus && captureStatus.running && Array.isArray(captureStatus.interfaces)
    ? captureStatus.interfaces.map((item) => item.id) : [];
  const previous = chosenInterfaces.filter((id) => shown.some((item) => item.id === id));
  chosenInterfaces = active.length ? active.filter((id) => shown.some((item) => item.id === id))
    : previous.length ? previous : (configured ? [configured.id] : []);
  menu.innerHTML = shown.map((item) => `<label class="interface-option" title="${escapeHtml(item.description)}">`
    + `<input type="checkbox" value="${escapeHtml(item.id)}"${item.loopback ? ' data-loopback="true"' : ''}`
    + `${chosenInterfaces.includes(item.id) ? ' checked' : ''}${interfacePickerDisabled ? ' disabled' : ''}>`
    + `<span class="interface-name">${escapeHtml(item.name)}</span>`
    + `<span class="interface-detail">${escapeHtml(interfaceDetails(item))}</span></label>`).join('')
    + (shown.filter((item) => !item.loopback).length > 1
      ? '<p class="interface-hint">Ticked interfaces are captured at once and monitored together.</p>' : '');
  renderInterfaceSummary();
}

(() => {
  const picker = document.getElementById('interface-picker');
  document.getElementById('interface-menu').addEventListener('change', ({ target }) => {
    if (!target.matches('input[type="checkbox"]')) return;
    // The test environment's loopback interface is captured on its own.
    if (target.checked) {
      const loopback = target.dataset.loopback === 'true';
      for (const box of picker.querySelectorAll('input[type="checkbox"]')) {
        if (box !== target && (loopback || box.dataset.loopback === 'true')) box.checked = false;
      }
    }
    chosenInterfaces = [...picker.querySelectorAll('input[type="checkbox"]:checked')].map((box) => box.value);
    renderInterfaceSummary();
    showCaptureMessage();
  });
  // A picker that cannot be used does not open; one that is open closes on Escape or a click elsewhere.
  document.getElementById('interface-summary').addEventListener('click', (event) => {
    if (interfacePickerDisabled || !shownInterfaces().length) event.preventDefault();
  });
  document.addEventListener('click', ({ target }) => {
    if (picker.open && !picker.contains(target)) picker.open = false;
  });
  picker.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape' || !picker.open) return;
    picker.open = false;
    document.getElementById('interface-summary').focus();
  });
})();

async function loadInterfaces() {
  try {
    const data = await api('/api/monitoring/interfaces');
    interfaceOptions = data.interfaces;
    configuredInterface = (data.configured || '').toLowerCase();
    interfacesReceived = true;
    renderInterfaceOptions();
  } catch (error) {
    renderInterfaceSummary('Interfaces unavailable');
    showCaptureMessage(`Could not list the network interfaces. ${error.message}`, 'warn');
  }
}

let statusRequests = 0;          // answers that are still on their way

/* `force` is true after a command, whose result must be shown even while a poll is out. */
const monitoringKpis = document.getElementById('monitoring-kpis');

async function refresh(force) {
  // A slow answer is waited for. Asking again every two seconds regardless would make
  // every answer out of date before it arrives, and a busy server would freeze the page.
  if (captureCommandPending || (statusRequests && force !== true)) return;
  statusRequests += 1;
  const version = ++refreshVersion;
  let other = false;
  try {
    // The results of one source: real network or test environment. On the first look
    // the server chooses (the running capture's, else the last one's).
    const source = followedLastCapture ? `&source=${resultSource()}` : '';
    const status = await api(`/api/monitoring/status?range=${encodeURIComponent(monitoringRange)}${source}`);
    if (version !== refreshVersion) return;
    setOffline(false);
    renderStatus(status);
    // A capture started elsewhere can show the other source than was asked for.
    other = Boolean(status.activity?.source) && status.activity.source !== resultSource()
      && !(status.running && status.owned);
  } catch (error) {
    if (version !== refreshVersion) return;
    setOffline(true);
    document.getElementById('live-error-window').textContent = 'Refresh failed';
    document.getElementById('device-rate-badge').textContent = 'Refresh failed · last loaded data';
  } finally {
    if (version === refreshVersion && !other) monitoringKpis.setAttribute('aria-busy', 'false');
    statusRequests -= 1;
  }
  if (other) await refresh(true);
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

/* A start learns the network's normal traffic only when nothing usable was learned on that
   interface and network with this model: starting again must not assume that the first
   minutes of every capture are free of attacks. The server starts that period itself, for
   as long as chosen here (sent with the start). "Learn again" records it anew on purpose. */
function learningSeconds() {
  const seconds = Number(document.getElementById('learn-seconds').value);
  return Number.isFinite(seconds) && seconds > 0 ? seconds : undefined;
}

// The chosen learning time is remembered on this browser.
const LEARN_SECONDS_KEY = 'iiot-learn-seconds';
(() => {
  const select = document.getElementById('learn-seconds');
  const saved = localStorage.getItem(LEARN_SECONDS_KEY);
  if (saved && [...select.options].some((option) => option.value === saved)) select.value = saved;
  select.addEventListener('change', () => localStorage.setItem(LEARN_SECONDS_KEY, select.value));
})();

async function startLearning({ onlyIfMissing = true } = {}) {
  if (!captureStatus || !captureStatus.baseline) return;
  try {
    await postJson('/api/monitoring/baseline/learn', { seconds: learningSeconds(), only_if_missing: onlyIfMissing });
  } catch (error) {
    showCaptureMessage(`The capture is running, but learning normal traffic did not start. ${error.message}`, 'warn');
  }
}

function startCapture() {
  const chosen = shownInterfaces().filter((item) => chosenInterfaces.includes(item.id)).map((item) => item.id);
  if (!chosen.length) {
    showCaptureMessage('Choose a network interface to start capture.');
    const picker = document.getElementById('interface-picker');
    // After this click has been handled: a click outside the list closes it.
    if (shownInterfaces().length) setTimeout(() => { picker.open = true; }, 0);
    document.getElementById('interface-summary').focus();
    return;
  }
  runLiveCommand('start capture', () => postJson('/api/monitoring/start',
    { interfaces: chosen, learn_seconds: learningSeconds() }));
}

function startTest() {
  runLiveCommand('start the test', async () => {
    // The first list can take a few seconds; the button may be pressed before it is there.
    await interfacesLoaded;
    const loopback = interfaceOptions.find((item) => item.loopback);
    if (!loopback) throw new Error('No loopback interface was found on this computer, so the simulated devices cannot be captured.');
    await postJson('/api/simulator/start');
    try {
      await postJson('/api/monitoring/start', { interface: loopback.id, learn_seconds: learningSeconds() });
    } catch (error) {
      // Nothing would show the devices' traffic, so they are not left running.
      await postJson('/api/simulator/stop').catch(() => {});
      throw error;
    }
  });
}

function stopTest() {
  runLiveCommand('stop the test', async () => {
    await postJson('/api/monitoring/stop');
    await postJson('/api/simulator/stop');
  });
}

document.getElementById('start-btn').addEventListener('click', startCapture);
document.getElementById('baseline-relearn').addEventListener('click', async () => {
  baselinePending = true;
  document.getElementById('baseline-relearn').disabled = true;
  try {
    await startLearning({ onlyIfMissing: false });
  } finally {
    baselinePending = false;
    await refresh(true);
  }
});
document.getElementById('stop-btn').addEventListener('click', () => runLiveCommand('stop capture', () => postJson('/api/monitoring/stop')));
document.getElementById('test-start').addEventListener('click', startTest);
document.getElementById('test-stop').addEventListener('click', stopTest);
document.getElementById('live-source').addEventListener('click', ({ target }) => {
  const button = target.closest('button[data-source]');
  if (!button || button.disabled || !captureStatus) return;
  liveSource = button.dataset.source;
  renderLiveSource(captureStatus);
  monitoringKpis.setAttribute('aria-busy', 'true');
  refresh(true);          // the detection results of the chosen source
});

/* The time range of the detection results. A change is shown at once and remembered. */
(() => {
  const control = document.getElementById('monitoring-range');
  const mark = () => control.querySelectorAll('button[data-range]').forEach((button) => {
    button.setAttribute('aria-pressed', String(button.dataset.range === monitoringRange));
  });
  mark();
  control.addEventListener('click', ({ target }) => {
    const button = target.closest('button[data-range]');
    if (!button || button.dataset.range === monitoringRange) return;
    monitoringKpis.setAttribute('aria-busy', 'true');
    monitoringRange = button.dataset.range;
    localStorage.setItem(MONITORING_RANGE_KEY, monitoringRange);
    mark();
    timelineKey = null;
    categoriesKey = null;
    refresh(true);
  });
})();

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
