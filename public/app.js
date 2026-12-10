const sitka = new Intl.DateTimeFormat('en-US', {
  timeZone: 'America/Sitka',
  month: 'short',
  day: 'numeric',
  hour: 'numeric',
  minute: '2-digit',
  timeZoneName: 'short',
});

const pstnClass = {
  CISCO_PSTN: 'pstn-cisco',
  INTEGRATED_CCP: 'pstn-ccp',
  NON_INTEGRATED_CCP: 'pstn-ccp',
  LOCAL_GATEWAY: 'pstn-gateway',
};

const state = {
  snapshot: null,
  selected: '',
  source: null,
};

const nodes = {
  live: document.querySelector('#live'),
  org: document.querySelector('#org'),
  setup: document.querySelector('#setup'),
  dashboard: document.querySelector('#dashboard'),
  banner: document.querySelector('#banner'),
  warnings: document.querySelector('#warnings'),
  stats: document.querySelector('#stats'),
  locations: document.querySelector('#locations'),
  calls: document.querySelector('#calls'),
  detailTitle: document.querySelector('#detail-title'),
  progress: document.querySelector('#progress'),
  formError: document.querySelector('#form-error'),
  search: document.querySelector('#search'),
  hideEmpty: document.querySelector('#hide-empty'),
  disconnect: document.querySelector('#disconnect'),
  exitDemo: document.querySelector('#exit-demo'),
  publicUrl: document.querySelector('#public-url'),
  poll: document.querySelector('#poll'),
  clientId: document.querySelector('#client-id'),
};

document.querySelector('#connect-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  nodes.formError.textContent = '';
  const body = {
    clientId: value('#client-id'),
    clientSecret: value('#client-secret'),
    refreshToken: value('#refresh-token'),
    accessToken: value('#access-token'),
    publicBaseUrl: value('#public-url'),
    poll: nodes.poll.checked,
  };
  await send('/api/settings', body, nodes.formError);
  document.querySelector('#client-secret').value = '';
  document.querySelector('#refresh-token').value = '';
  document.querySelector('#access-token').value = '';
});

document.querySelector('#preview').addEventListener('click', () => send('/api/demo', {}, nodes.formError));
document.querySelector('#exit-demo').addEventListener('click', () => send('/api/demo/exit', {}, nodes.formError));
document.querySelector('#sync').addEventListener('click', () => send('/api/sync', {}, nodes.formError));
document.querySelector('#seed').addEventListener('click', () => send('/api/seed', {}, nodes.formError));
document.querySelector('#register').addEventListener('click', () => send('/api/webhooks/register', {}, nodes.formError));
document.querySelector('#disconnect').addEventListener('click', async () => {
  if (!window.confirm('Forget the saved Webex credentials on this computer?')) return;
  await send('/api/disconnect', {}, nodes.formError);
});
nodes.search.addEventListener('input', () => render(state.snapshot));
nodes.hideEmpty.addEventListener('change', () => render(state.snapshot));

function value(selector) {
  return document.querySelector(selector).value.trim();
}

function csrf() {
  const match = document.cookie.match(/(?:^|; )portal_csrf=([a-f0-9]{64})/);
  return match ? match[1] : '';
}

async function send(url, body, errorNode) {
  errorNode.textContent = '';
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf(),
      },
      body: JSON.stringify(body),
    });
    const payload = await response.json();
    if (!response.ok) {
      errorNode.textContent = typeof payload.error === 'string' ? payload.error : 'The request failed.';
      return;
    }
    render(payload);
  } catch {
    errorNode.textContent = 'The portal could not be reached.';
  }
}

function formatTime(iso) {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return sitka.format(date);
}

function render(snapshot) {
  if (!snapshot) return;
  state.snapshot = snapshot;
  const status = snapshot.status || {};
  const showBoard = status.connected || status.demo || (snapshot.locations || []).length > 0;
  nodes.dashboard.hidden = !showBoard;
  if (showBoard && !state.didCollapse) {
    nodes.setup.open = false;
    state.didCollapse = true;
  }
  nodes.disconnect.hidden = !status.connected;
  nodes.exitDemo.hidden = !status.demo;
  nodes.live.className = `live ${status.demo ? 'warn' : status.connected ? 'ok' : status.starting ? '' : 'bad'}`;
  nodes.live.textContent = status.demo ? 'Preview' : status.starting ? 'Syncing' : status.connected ? 'Connected' : 'Not connected';
  const orgBits = [];
  if (status.orgName) orgBits.push(status.orgName);
  if (status.clientIdHint) orgBits.push(`App ${status.clientIdHint}`);
  nodes.org.textContent = orgBits.join(' · ');
  if (!state.formSynced) {
    state.formSynced = true;
    nodes.poll.checked = status.pollSeconds === 60;
    if (status.publicBaseUrl) nodes.publicUrl.value = status.publicBaseUrl;
  }
  if (status.clientIdHint) nodes.clientId.placeholder = `Saved (${status.clientIdHint})`;

  nodes.banner.hidden = !status.demo && !status.lastError;
  nodes.banner.replaceChildren();
  if (status.demo) nodes.banner.append(line('Sample data for Anchorage, Juneau, and Sitka. These are not your calls.'));
  if (status.lastError) nodes.banner.append(line(status.lastError));

  const warnings = Array.isArray(status.warnings) ? status.warnings : [];
  nodes.warnings.hidden = warnings.length === 0;
  nodes.warnings.replaceChildren();
  for (const warning of warnings) {
    if (typeof warning === 'string') nodes.warnings.append(line(warning));
  }

  const totals = snapshot.totals || {};
  nodes.stats.replaceChildren(
    stat('Active sessions', totals.sessions || 0),
    stat('On PSTN', totals.onPstn || 0),
    stat('On-net', totals.onNet || 0),
    stat('Emergency', totals.emergency || 0),
  );

  const directory = status.directory || {};
  const progress = [];
  if (status.seeding?.running) progress.push(`Loading calls ${status.seeding.completed} of ${status.seeding.total}.`);
  else if (status.seeding?.error) progress.push(status.seeding.error);
  if (status.webhookRegistered) {
    progress.push(status.lastWebhookAt ? `Webhook live. Last event ${formatTime(status.lastWebhookAt)}.` : 'Webhook registered. Waiting for the next call event.');
  } else if (status.connected) progress.push('Webhook not registered. Load active calls from the API, or add a public https origin.');
  if (!status.demo && status.connected) {
    progress.push(`${directory.locations || 0} locations · ${directory.people || 0} people · ${directory.workspaces || 0} workspaces · ${directory.virtualLines || 0} virtual lines`);
  }
  nodes.progress.textContent = progress.join(' ');

  const query = nodes.search.value.trim().toLowerCase();
  const locations = (snapshot.locations || []).filter((location) => {
    if (nodes.hideEmpty.checked && !location.active) return false;
    if (!query) return true;
    return `${location.name} ${location.pstnTitle} ${location.pstnDetail}`.toLowerCase().includes(query);
  });
  nodes.locations.replaceChildren();
  if (locations.length === 0) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 6;
    cell.className = 'empty';
    cell.textContent = status.connected || status.demo ? 'No locations match.' : 'Connect to Webex to load locations.';
    row.append(cell);
    nodes.locations.append(row);
  }
  for (const location of locations) {
    const row = document.createElement('tr');
    if (location.id === state.selected) row.className = 'selected';
    const nameCell = document.createElement('td');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'loc-btn';
    button.textContent = location.name || 'Unnamed location';
    button.addEventListener('click', () => {
      state.selected = state.selected === location.id ? '' : location.id;
      render(state.snapshot);
    });
    nameCell.append(button);
    const pstnCell = document.createElement('td');
    const pill = document.createElement('span');
    pill.className = `pstn ${pstnClass[location.pstnConnectionType] || 'pstn-none'}`;
    pill.textContent = location.pstnTitle || 'Not configured';
    pstnCell.append(pill);
    if (location.pstnDetail) {
      const detail = document.createElement('span');
      detail.className = 'sub';
      detail.textContent = location.pstnDetail;
      pstnCell.append(detail);
    }
    row.append(nameCell, pstnCell, num(location.active), num(location.onPstn), num(location.onNet), num(location.emergency));
    nodes.locations.append(row);
  }

  const selected = locations.find((location) => location.id === state.selected);
  nodes.detailTitle.textContent = selected ? `Active calls · ${selected.name}` : 'Active calls';
  const calls = (snapshot.calls || []).filter((call) => !state.selected || call.locationId === state.selected);
  nodes.calls.replaceChildren();
  if (calls.length === 0) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 8;
    cell.className = 'empty';
    cell.textContent = 'No active calls in this view.';
    row.append(cell);
    nodes.calls.append(row);
  }
  for (const call of calls) {
    const row = document.createElement('tr');
    for (const text of [call.locationName, call.partyText, call.remoteText, call.directionLabel, call.stateLabel, call.callTypeLabel, call.pstnTitle, formatTime(call.created)]) {
      const cell = document.createElement('td');
      cell.textContent = text || '';
      row.append(cell);
    }
    nodes.calls.append(row);
  }
}

function stat(label, value) {
  const box = document.createElement('div');
  box.className = 'stat';
  const caption = document.createElement('span');
  caption.textContent = label;
  const number = document.createElement('strong');
  number.textContent = String(value);
  box.append(caption, number);
  return box;
}

function num(value) {
  const cell = document.createElement('td');
  cell.className = 'num';
  cell.textContent = String(value || 0);
  return cell;
}

function line(text) {
  const paragraph = document.createElement('p');
  paragraph.textContent = text;
  return paragraph;
}

async function boot() {
  try {
    const response = await fetch('/api/snapshot');
    render(await response.json());
  } catch {
    nodes.live.textContent = 'Portal unavailable';
    nodes.live.className = 'live bad';
  }
  connectEvents();
}

function connectEvents() {
  if (state.source) state.source.close();
  const source = new EventSource('/api/events');
  state.source = source;
  source.addEventListener('snapshot', (event) => {
    try {
      render(JSON.parse(event.data));
    } catch {
      nodes.formError.textContent = 'The live update could not be read.';
    }
  });
}

boot();
