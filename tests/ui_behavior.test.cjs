const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, '../app/static/app.js'), 'utf8');
const html = fs.readFileSync(path.join(__dirname, '../app/static/index.html'), 'utf8');

test('live browser surfaces do not expose stale release versions', () => {
  assert.doesNotMatch(html, /v0\.11\.0|\/ 0\.11\.0|Control Server v0\.11\.0/i);
  assert.match(html, /v0\.13\.0/);
});
// These action handlers are line-scoped in the shipped UI. Evaluate their actual
// source with only the network and presentation boundaries replaced.
function actions(names, deps) {
  const lines = source.split('\n');
  const code = names.map(name => {
    const line = lines.find(line => line.startsWith(`async function ${name}(`) || line.startsWith(`function ${name}(`));
    assert.ok(line, `missing UI action ${name}`);
    return line;
  }).join('\n');
  const keys = Object.keys(deps);
  return Function(...keys, `${code}\nreturn {${names.join(',')}}`)(...keys.map(key => deps[key]));
}

test('rejected alert acknowledgement reports the API denial without success or refresh', async () => {
  const notices = [];
  let refreshes = 0;
  const { ack } = actions(['ack'], {
    fetch: async () => ({ ok: false, status: 403, json: async () => ({ detail: 'Clearance denied' }) }),
    showToast: message => notices.push(message),
    load: async () => { refreshes++; },
    encodeURIComponent,
    apiErrorMessage: data => data.detail,
  });
  await ack('AL-1');
  assert.deepEqual(notices, ['Clearance denied']);
  assert.equal(refreshes, 0);
});

test('rejected maintenance close remains visibly open and reports the denial', async () => {
  const notices = [];
  let refreshes = 0;
  const { closeMaintenance } = actions(['closeMaintenance'], {
    fetch: async () => ({ ok: false, status: 409, json: async () => ({ detail: 'Window already locked' }) }),
    showToast: message => notices.push(message),
    load: async () => { refreshes++; },
    encodeURIComponent,
    apiErrorMessage: data => data.detail,
  });
  await closeMaintenance('MA-1');
  assert.deepEqual(notices, ['Window already locked']);
  assert.equal(refreshes, 0);
});

test('rejected rule and route changes do not claim a changed policy', async () => {
  for (const actionName of ['toggleRule', 'toggleRoute']) {
    const notices = [];
    let refreshes = 0;
    const handler = actions([actionName], {
      fetch: async () => ({ ok: false, status: 403, json: async () => ({ detail: 'MFA required' }) }),
      showToast: message => notices.push(message),
      load: async () => { refreshes++; },
      encodeURIComponent,
      apiErrorMessage: data => data.detail,
    })[actionName];
    await handler('RULE-1', 0);
    assert.deepEqual(notices, ['MFA required'], actionName);
    assert.equal(refreshes, 0, actionName);
  }
});

test('project creation submits operator fields and only reports persisted creation', async () => {
  const notices = [], requests = [];
  let refreshes = 0;
  const { createProject } = actions(['createProject'], {
    openDpnModal: async () => ({ name: 'Pilot', category: 'Operations', owner: 'DPN', environment: 'Development', version: '', description: 'New program' }),
    fetch: async (url, init) => { requests.push({ url, body: JSON.parse(init.body) }); return { ok: true, json: async () => ({ project_id: 'PRJ-100' }) }; },
    showToast: message => notices.push(message), load: async () => { refreshes++; },
    apiErrorMessage: data => data.detail,
  });
  await createProject();
  assert.deepEqual(requests, [{ url: '/api/v1/projects', body: { name: 'Pilot', category: 'Operations', owner: 'DPN', environment: 'Development', version: '', description: 'New program' } }]);
  assert.deepEqual(notices, ['PRJ-100 created']);
  assert.equal(refreshes, 1);
});

test('service creation binds to a selected project and does not invent telemetry', async () => {
  const requests = [], notices = [];
  const { createService } = actions(['createService'], {
    state: { projects: [{ project_id: 'PRJ-100', name: 'Pilot' }] },
    openDpnModal: async () => ({ project_id: 'PRJ-100', name: 'API', host: 'pilot-host' }),
    fetch: async (url, init) => { requests.push({ url, body: JSON.parse(init.body) }); return { ok: true, json: async () => ({ service_id: 'SVC-100' }) }; },
    showToast: message => notices.push(message), load: async () => {}, apiErrorMessage: data => data.detail,
  });
  await createService();
  assert.deepEqual(requests, [{ url: '/api/v1/services', body: { project_id: 'PRJ-100', name: 'API', host: 'pilot-host' } }]);
  assert.deepEqual(notices, ['SVC-100 registered; awaiting agent link']);
});

test('readiness refresh shows actual failures and permits export only after a successful response', async () => {
  const elements = Object.fromEntries(['#readiness-description','#readiness-summary','#readiness-checks','#readiness-export'].map(id => [id, { textContent: '', innerHTML: '', disabled: true }]));
  const { refreshOperationsReadiness, renderOperationsReadiness } = actions(['renderOperationsReadiness', 'refreshOperationsReadiness'], {
    $: id => elements[id], esc: value => String(value).replaceAll('<','&lt;'),
    fetch: async () => ({ ok: true, json: async () => ({ version:'0.13.0',generated_at:'2026-09-26T00:00:00Z',summary:{passed:1,warnings:0,failed:1},checks:[{id:'db',name:'Database',status:'PASS',detail:'Ready'},{id:'agent',name:'Agent telemetry',status:'FAIL',detail:'No recent heartbeat'}] }) }),
    apiErrorMessage: data => data.detail,
  });
  // Both production functions are evaluated together, so this is the rendered UI outcome.
  await refreshOperationsReadiness();
  assert.match(elements['#readiness-summary'].innerHTML, /1 FAILED/);
  assert.match(elements['#readiness-checks'].innerHTML, /No recent heartbeat/);
  assert.equal(elements['#readiness-export'].disabled, false);
});

test('temporary password identity enters forced change flow before protected overview', () => {
  const modes = [], calls = [];
  const { enterApplication } = actions(['enterApplication'], {
    applyIdentityUi: () => {}, $: () => ({ classList: { add: () => {} } }),
    authMessage: () => {}, showAuth: mode => modes.push(mode),
    load: () => calls.push('overview'), refreshOperationsReadiness: () => calls.push('readiness'),
    clearInterval: () => {}, setInterval: () => {}, connectOpsSocket: () => calls.push('socket'),
    refreshTimer: null,
  });
  enterApplication({ must_change_password: true });
  assert.deepEqual(modes, ['password']);
  assert.deepEqual(calls, []);
});
