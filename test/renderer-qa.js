'use strict';
/*
 * Headless renderer QA harness.
 * Loads the real index.html + app.js in jsdom with a mocked window.api,
 * then drives every tab and event path, asserting the UI reacts. Catches
 * interaction-time exceptions that a static review can miss.
 *
 *   node test/renderer-qa.js
 */
const fs = require('fs');
const path = require('path');
const { JSDOM, VirtualConsole } = require('jsdom');

const ROOT = path.join(__dirname, '..', 'src', 'renderer');
const results = [];
const errors = [];
function check(name, cond, detail) {
  results.push({ name, ok: !!cond, detail: cond ? '' : detail || '' });
}

// ---- mocked main-process API ----
const calls = {};
function rec(n, ret) {
  calls[n] = calls[n] || [];
  return (...args) => {
    calls[n].push(args);
    return typeof ret === 'function' ? ret(...args) : Promise.resolve(ret);
  };
}
const handlers = {};
// Minimal stateful chat store mock (for multi-chat concurrency tests).
let chatSeq = 0;
const chatDb = {
  chats: new Map(),
  create(title) {
    const id = 'c' + (++chatSeq);
    const r = { id, title: title || '', sessionId: null, messages: [], titled: !!title };
    this.chats.set(id, r);
    return { ...r };
  },
  get(id) { const r = this.chats.get(id); return r ? JSON.parse(JSON.stringify(r)) : null; },
  append(id, msg) {
    let r = this.chats.get(id);
    if (!r) r = this.chats.get(this.create().id);
    r.messages.push({ role: msg.role, content: String(msg.content || ''), meta: msg.meta });
    if (!r.titled && msg.role === 'user') { r.title = String(msg.content).slice(0, 40); r.titled = true; }
    return true;
  },
  setSession(id, s) { const r = this.chats.get(id); if (r) r.sessionId = s; return true; },
  rename(id, t) { const r = this.chats.get(id); if (r) { r.title = t; r.titled = true; } return true; },
  del(id) { this.chats.delete(id); return true; },
  list() {
    return Array.from(this.chats.values())
      .map((r) => ({ id: r.id, title: r.title || 'New chat', updatedAt: 0, messageCount: r.messages.length }))
      .reverse();
  },
};
// Stateful findings store mock (mirrors main's FindingsStore for triage tests).
const findingsDb = new Map();
function seedFinding(f) {
  const rec_ = {
    id: f.id, ts: f.ts || Date.now(), source: f.source || 'manual', origin: f.origin || '',
    title: f.title, severity: f.severity || 'Info', detail: f.detail || '',
    status: f.status || 'needs-review',
    evidence: { flowId: f.flowId || null, collaboratorId: f.collaboratorId || null, request: f.request || '' },
  };
  findingsDb.set(rec_.id, rec_);
  return rec_;
}

const api = {
  startProxy: rec('startProxy', { running: true, port: 8080, intercept: false, caPath: '/x/ca.pem' }),
  stopProxy: rec('stopProxy', { running: false, port: 8080 }),
  proxyStatus: rec('proxyStatus', { running: false, port: 8080, intercept: false, caPath: '/x/ca.pem' }),
  setIntercept: rec('setIntercept', { running: true, port: 8080, intercept: true, caPath: '/x/ca.pem' }),
  resolveIntercept: rec('resolveIntercept', true),
  listFlows: rec('listFlows', []),
  getFlow: rec('getFlow', {
    id: 'f1', method: 'GET', scheme: 'https', host: 'ex.com', path: '/a',
    url: 'https://ex.com/a', httpVersion: '1.1',
    request: { headers: { host: 'ex.com', accept: '*/*' }, body: '' },
    response: { status: 200, statusMessage: 'OK', headers: { 'content-type': 'text/html' }, body: '<html>ok</html>', mime: 'text/html', length: 15 },
  }),
  clearFlows: rec('clearFlows', true),
  deleteFlows: rec('deleteFlows', 1),
  listWs: rec('listWs', []),
  wsrConnect: rec('wsrConnect', { ok: true }),
  wsrSend: rec('wsrSend', { ok: true }),
  wsrClose: rec('wsrClose', { ok: true }),
  getWs: rec('getWs', { id: 'w1', url: 'wss://ex.com/s', host: 'ex.com', closed: false,
    messages: [{ ts: Date.now(), direction: 'outgoing', binary: false, length: 5, data: 'hello' }] }),
  sendRequest: rec('sendRequest', { status: 200, statusMessage: 'OK', headers: { 'content-type': 'application/json' }, body: '{"ok":true}', length: 11, durationMs: 42, mime: 'application/json' }),
  // Intruder
  intruderCount: rec('intruderCount', { positions: 1, total: 3 }),
  intruderStart: rec('intruderStart', { attackId: 'atk1', total: 3, positions: 1, attackType: 'sniper' }),
  intruderStop: rec('intruderStop', true),
  intruderResult: rec('intruderResult', { request: { method: 'GET', url: 'https://ex.com/a', headers: {}, body: '' }, response: { status: 200, statusMessage: 'OK', headers: {}, body: 'x', length: 1, durationMs: 5 } }),
  // Sequencer
  startSequencer: rec('startSequencer', { jobId: 'seq1' }),
  stopSequencer: rec('stopSequencer', true),
  getSeqTokens: rec('getSeqTokens', []),
  // Discovery
  startDiscovery: rec('startDiscovery', { jobId: 'disc1' }),
  stopDiscovery: rec('stopDiscovery', true),
  discoveryResults: rec('discoveryResults', []),
  // Scope
  scopeList: rec('scopeList', [{ id: 's1', enabled: true, mode: 'include', host: 'ex.com' }]),
  scopeAdd: rec('scopeAdd', { ok: true, rule: { id: 's2' }, rules: [{ id: 's1', enabled: true, mode: 'include', host: 'ex.com' }, { id: 's2', enabled: true, mode: 'exclude', host: 'evil.com' }] }),
  scopeRemove: rec('scopeRemove', []),
  scopeToggle: rec('scopeToggle', [{ id: 's1', enabled: false, mode: 'include', host: 'ex.com' }]),
  scopeCheck: rec('scopeCheck', true),
  // Match & Replace
  mrList: rec('mrList', [{ id: 'm1', enabled: true, name: 'Redact', part: 'req-body', matchType: 'regex', match: 'pw=.*', replace: 'pw=X', comment: '' }]),
  mrAdd: rec('mrAdd', { id: 'm2', enabled: true, name: 'Rule', part: 'req-header', matchType: 'string', match: 'a', replace: 'b', comment: '' }),
  mrUpdate: rec('mrUpdate', true),
  mrRemove: rec('mrRemove', true),
  mrToggle: rec('mrToggle', true),
  // Collaborator
  collabStatus: rec('collabStatus', { running: false, starting: false, cloudflared: true, publicUrl: null, port: null, interactions: 0 }),
  collabStart: rec('collabStart', { running: true, starting: false, cloudflared: true, publicUrl: 'https://abc.trycloudflare.com', port: 5000, interactions: 0 }),
  collabStop: rec('collabStop', { running: false, starting: false, cloudflared: true, publicUrl: null }),
  collabGenerate: rec('collabGenerate', { id: 'ab12cd34ef', httpUrl: 'https://abc.trycloudflare.com/ab12cd34ef', host: 'abc.trycloudflare.com' }),
  collabList: rec('collabList', []),
  collabGet: rec('collabGet', { id: 1, method: 'GET', url: '/ab12cd34ef', httpVersion: '1.1', headers: { host: 'abc.trycloudflare.com' }, body: '', remote: '1.2.3.4', payload: 'ab12cd34ef' }),
  // Mail (disposable mailboxes)
  mailStatus: rec('mailStatus', { accounts: 0, polling: false, domain: 'euploading.com' }),
  mailCreate: rec('mailCreate', { id: 'mb1', address: 'pad1234@euploading.com', password: 'secret123' }),
  mailAccounts: rec('mailAccounts', []),
  mailMessages: rec('mailMessages', [{ id: 'm1', seq: 1, from: 'noreply@target.test', subject: 'Confirm your account', intro: 'Click to verify', ts: Date.now(), links: 1 }]),
  mailMessage: rec('mailMessage', { id: 'm1', seq: 1, from: 'noreply@target.test', subject: 'Confirm your account', ts: Date.now(), text: 'Your code is 482913. Verify: https://target.test/verify?t=abc', html: '', links: ['https://target.test/verify?t=abc'], codes: ['482913'], verificationLink: 'https://target.test/verify?t=abc', verificationCode: '482913' }),
  mailPoll: rec('mailPoll', { ok: true, fresh: 1 }),
  mailDelete: rec('mailDelete', { ok: true }),
  // Findings triage
  findingsList: rec('findingsList', () => Promise.resolve([...findingsDb.values()])),
  findingsAdd: rec('findingsAdd', (f) => Promise.resolve(seedFinding({ ...f, id: f.id || findingsDb.size + 1 }))),
  findingsSetStatus: rec('findingsSetStatus', (id, status) => {
    const r = findingsDb.get(Number(id));
    if (!r) return Promise.resolve(null);
    r.status = status;
    return Promise.resolve({ ...r });
  }),
  findingsRemove: rec('findingsRemove', (id) => { findingsDb.delete(Number(id)); return Promise.resolve(true); }),
  findingsClear: rec('findingsClear', () => { findingsDb.clear(); return Promise.resolve(true); }),
  // Export / import
  exportJson: rec('exportJson', { ok: true, count: 3 }),
  exportHar: rec('exportHar', { ok: true, count: 3 }),
  importJson: rec('importJson', { ok: true, count: 2 }),
  listBrowsers: rec('listBrowsers', [{ id: 'chrome', name: 'Google Chrome', path: '/x/chrome' }]),
  openBrowser: rec('openBrowser', { ok: true, browser: 'Google Chrome' }),
  caPath: rec('caPath', '/x/ca.pem'),
  revealCa: rec('revealCa', true),
  getSettings: rec('getSettings', { port: 8080, model: 'sonnet', browser: '' }),
  setSettings: rec('setSettings', { port: 8080, model: 'opus', browser: '' }),
  checkAuth: rec('checkAuth', { authenticated: true }),
  authStatus: rec('authStatus', { loggedIn: true, email: 'user@example.com', subscriptionType: 'max', authMethod: 'claude.ai' }),
  authLogin: rec('authLogin', { ok: true }),
  authLogout: rec('authLogout', { ok: true }),
  auditEndpoint: rec('auditEndpoint', { report: 'ok' }),
  auditJs: rec('auditJs', { report: 'ok' }),
  auditAllJs: rec('auditAllJs', { files: 0 }),
  // Build / plugins
  pluginsList: rec('pluginsList', [{ name: 'Security headers', enabled: true, error: null, description: '' }]),
  pluginRead: rec('pluginRead', 'register({ name: "Security headers", onResponse(f, a) {} });'),
  pluginSave: rec('pluginSave', { ok: true, name: 'My Plugin' }),
  pluginDelete: rec('pluginDelete', true),
  pluginToggle: rec('pluginToggle', true),
  pluginTemplate: rec('pluginTemplate', 'register({ name: "Security headers", onResponse(flow, api) {} });'),
  pluginRun: rec('pluginRun', { ok: true, name: 'Security headers' }),
  pluginFindings: rec('pluginFindings', []),
  pluginClearFindings: rec('pluginClearFindings', true),
  // Build: Claude agent
  assistantSend: rec('assistantSend', { sessionId: 'sess-1' }),
  assistantStop: rec('assistantStop', true),
  assistantWorkspace: rec('assistantWorkspace', '/Users/x/.proxyaudit/workspace'),
  listModels: rec('listModels', [{ id: 'claude-opus-5-5', label: 'Claude Opus 5.5' }, { id: 'claude-sonnet-5-5', label: 'Claude Sonnet 5.5' }, { id: 'sonnet', label: 'sonnet' }]),
  // Build: chat history — a small stateful store so multi-chat behaviour
  // (background runs persisting to the right conversation) can be tested.
  chatsList: rec('chatsList', () => chatDb.list()),
  chatCreate: rec('chatCreate', (title) => chatDb.create(title)),
  chatGet: rec('chatGet', (id) => chatDb.get(id)),
  chatRename: rec('chatRename', (id, title) => chatDb.rename(id, title)),
  chatDelete: rec('chatDelete', (id) => chatDb.del(id)),
  chatsClear: rec('chatsClear', () => { chatDb.chats.clear(); return true; }),
  chatAppend: rec('chatAppend', (id, message) => chatDb.append(id, message)),
  chatSetSession: rec('chatSetSession', (id, sessionId) => chatDb.setSession(id, sessionId)),
  // Mobile interception
  mobileInfo: rec('mobileInfo', { enabled: false, running: false, boundHost: '127.0.0.1', port: 8080, lan: [{ iface: 'en0', address: '192.168.1.42' }], certHosts: ['proxyaudit'], certPort: null }),
  mobileSetLan: rec('mobileSetLan', { enabled: true, running: true, boundHost: '0.0.0.0', port: 8080, lan: [{ iface: 'en0', address: '192.168.1.42' }], certHosts: ['proxyaudit'], certPort: 8099 }),
  on: (channel, handler) => { (handlers[channel] = handlers[channel] || []).push(handler); return () => {}; },
};
function fire(channel, payload) { (handlers[channel] || []).forEach((h) => h(payload)); }

// ---- build DOM ----
const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8')
  .replace('<script src="app.js"></script>', '');
const vc = new VirtualConsole();
vc.on('jsdomError', (e) => errors.push('jsdomError: ' + (e.detail || e.message)));
const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, virtualConsole: vc });
const { window } = dom;
window.api = api;
window.requestAnimationFrame = (cb) => setTimeout(() => cb(Date.now()), 0);
window.addEventListener('error', (e) => errors.push('window.error: ' + (e.error ? e.error.stack : e.message)));
window.onerror = (m, s, l, c, err) => { errors.push('onerror: ' + (err ? err.stack : m)); };
try {
  Object.defineProperty(window.navigator, 'clipboard', {
    value: { writeText: () => Promise.resolve() }, configurable: true,
  });
} catch (_) { /* ignore */ }
// Electron (and the app) use an in-app modal, not window.prompt. Keep confirm
// stubbed for the mailbox-delete path.
window.prompt = () => { throw new Error('window.prompt is not supported'); };
window.confirm = () => true;

// Load the helper scripts (transforms/diff/sitemap) exactly as index.html does.
for (const dep of ['transforms.js', 'diff.js', 'sitemap.js', 'httpcolor.js', 'searchbar.js', 'codeeditor.js', 'msgview.js', 'targetview.js', 'httpfilter.js', 'ctxmenu.js']) {
  try {
    window.eval(fs.readFileSync(path.join(ROOT, dep), 'utf8'));
  } catch (e) {
    errors.push(`${dep} eval threw: ` + e.stack);
  }
}
const appjs = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
const $ = (sel) => window.document.querySelector(sel);

function click(el) {
  if (!el) return false;
  el.dispatchEvent(new window.Event('click', { bubbles: true }));
  return true;
}
function setVal(el, v) {
  el.value = v;
  el.dispatchEvent(new window.Event('input', { bubbles: true }));
  el.dispatchEvent(new window.Event('change', { bubbles: true }));
}
const wait = (ms = 10) => new Promise((r) => setTimeout(r, ms));

// Two-level nav: click the view's top group then its sub-tab (if any).
function goto(view) {
  const sub = window.document.querySelector(`#subtabbar .subnav[data-view="${view}"]`);
  const group = sub ? sub.closest('.subnav-group').dataset.group : view;
  const gbtn = Array.from(window.document.querySelectorAll('#tabbar .nav')).find((n) => n.dataset.group === group);
  if (gbtn) click(gbtn);
  if (sub) click(sub);
}

(async () => {
  // Guard against the contextBridge collision class: a bare global-scope
  // `const api = window.api` is a SyntaxError in a real <script> (window.api is
  // a non-configurable global), which jsdom's eval scope cannot reproduce.
  // Requiring the body to be IIFE-wrapped prevents any global-lexical top-level
  // declaration from regressing.
  {
    const iife = appjs.indexOf('(function () {');
    const apiDecl = appjs.indexOf('const api = window.api');
    check('app.js body is IIFE-wrapped (no global-lexical `const api`)',
      iife !== -1 && apiDecl !== -1 && iife < apiDecl,
      'app.js must wrap its body in an IIFE so top-level const/let are function-scoped');
  }
  try {
    window.eval(appjs);
  } catch (e) {
    errors.push('eval threw: ' + e.stack);
  }
  await wait(30); // let init() resolve

  // 1) Navigation: each nav switches to its view
  const views = ['proxy', 'sitemap', 'intercept', 'repeater', 'intruder', 'sequencer',
    'decoder', 'comparer', 'discovery', 'scope', 'matchreplace', 'websockets',
    'collaborator', 'mail', 'build', 'settings'];
  for (const v of views) {
    goto(v);
    await wait(2);
    const section = $('#view-' + v);
    check('nav → ' + v + ' activates view', section && section.classList.contains('active'),
      'view-' + v + ' not active after clicking nav');
  }

  // 2) Settings populated from getSettings + listBrowsers
  check('settings: port populated', $('#setPort').value === '8080', 'port=' + $('#setPort').value);
  check('settings: model populated', $('#setModel').value === 'sonnet', 'model=' + $('#setModel').value);
  check('settings: browser option added', $('#setBrowser').options.length >= 2, 'opts=' + $('#setBrowser').options.length);
  setVal($('#setModel'), 'opus');
  await wait(2);
  check('settings: changing model calls setSettings', calls.setSettings.length, 'setSettings not called');

  // 3) Repeater send
  goto('repeater');
  check('repeater: initial tab exists', window.document.querySelectorAll('#repeaterTabs .tab').length >= 1, 'no repeater tab');
  setVal($('#repUrl'), 'https://ex.com/api');
  click($('#repSendBtn'));
  await wait(20);
  check('repeater: send calls api.sendRequest', calls.sendRequest.length, 'sendRequest not called');
  check('repeater: response rendered', /HTTP 200/.test($('#repResponse').textContent), 'resp=' + $('#repResponse').textContent.slice(0, 40));

  // 4) Open browser button
  click($('#openBrowserBtn'));
  await wait(10);
  check('browser: openBrowser called', calls.openBrowser.length, 'openBrowser not called');

  // 5) Flow event → table row
  fire('evt:status', { running: true, port: 8080, intercept: false, caPath: '/x/ca.pem' });
  fire('evt:flow', { id: 'f1', method: 'GET', scheme: 'https', host: 'ex.com', path: '/a', url: 'https://ex.com/a', status: null, mime: '', length: 0 });
  fire('evt:flow-update', { id: 'f1', method: 'GET', scheme: 'https', host: 'ex.com', path: '/a', url: 'https://ex.com/a', status: 200, mime: 'text/html', length: 15 });
  await wait(10);
  check('proxy: flow row rendered', window.document.querySelectorAll('#flowBody tr').length >= 1, 'no flow rows');
  check('proxy: flow count updated', $('#flowCount').textContent === '1', 'count=' + $('#flowCount').textContent);

  // 6) Select flow → detail
  click(window.document.querySelector('#flowBody tr'));
  await wait(10);
  check('proxy: request detail shown (MsgView)', /GET \/a/.test($('#reqView').textContent), 'req=' + $('#reqView').textContent.slice(0, 40));
  check('proxy: → Comparer btn enabled (has response)', !$('#toComparerBtn').disabled, 'toComparer disabled');

  // 7) Send to repeater from detail
  click($('#toRepeaterBtn'));
  await wait(5);
  check('proxy: → repeater adds tab', window.document.querySelectorAll('#repeaterTabs .tab').length >= 2, 'tabs=' + window.document.querySelectorAll('#repeaterTabs .tab').length);

  // Sortable headers + arrow-key navigation
  goto('proxy');
  ['zPOST', 'aGET', 'mPUT'].forEach((tag, i) =>
    fire('evt:flow-update', { id: 'sf' + i, method: tag.slice(1), scheme: 'https', host: tag[0] + '.com', path: '/' + i, url: 'https://' + tag[0] + '.com/' + i, status: 200 + i, mime: 'text/html', length: 100 * (3 - i) })
  );
  await wait(10);
  const methodTh = Array.from(window.document.querySelectorAll('#flowTable thead th')).find((t) => t.dataset.key === 'method');
  click(methodTh);
  await wait(5);
  const firstMethod = window.document.querySelector('#flowBody tr .method') && window.document.querySelector('#flowBody tr .method').textContent;
  check('proxy: header click sorts (by method asc)', firstMethod === 'GET', 'first=' + firstMethod);
  check('proxy: sorted header shows indicator', /▲/.test(methodTh.textContent), 'no arrow: ' + methodTh.textContent);
  // Multi-column sort: Method asc, then Shift+click Host (asc → desc)
  fire('evt:flow-update', { id: 'sf3', method: 'GET', scheme: 'https', host: 'b.com', path: '/3', url: 'https://b.com/3', status: 200, mime: 'text/html', length: 10 });
  await wait(10);
  const hostTh = Array.from(window.document.querySelectorAll('#flowTable thead th')).find((t) => t.dataset.key === 'host');
  const sfOrder = () => Array.from(window.document.querySelectorAll('#flowBody tr')).map((r) => r.dataset.id).filter((id) => /^sf/.test(id));
  hostTh.dispatchEvent(new window.MouseEvent('click', { bubbles: true, shiftKey: true }));
  await wait(5);
  check('proxy: shift+click adds secondary sort (method, host asc)', sfOrder().join() === 'sf1,sf3,sf0,sf2', 'order=' + sfOrder().join());
  check('proxy: multi-sort headers show priority', /▲1/.test(methodTh.textContent) && /▲2/.test(hostTh.textContent), methodTh.textContent + ' / ' + hostTh.textContent);
  hostTh.dispatchEvent(new window.MouseEvent('click', { bubbles: true, shiftKey: true }));
  await wait(5);
  check('proxy: shift+click again flips secondary to desc', sfOrder().join() === 'sf3,sf1,sf0,sf2', 'order=' + sfOrder().join());
  click(hostTh);
  await wait(5);
  check('proxy: plain click resets to single-column sort', !/▲|▼/.test(methodTh.textContent) && /Host ▲$/.test(hostTh.textContent), methodTh.textContent + ' / ' + hostTh.textContent);
  click(methodTh);
  await wait(5);
  // arrow-down from a selected row moves selection to the next row
  const firstRow = window.document.querySelector('#flowBody tr');
  firstRow.click();
  await wait(5);
  const beforeSel = window.document.querySelector('#flowBody tr.selected');
  window.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }));
  await wait(5);
  const afterSel = window.document.querySelector('#flowBody tr.selected');
  check('proxy: ArrowDown moves selection to next item', afterSel && beforeSel && afterSel !== beforeSel, 'selection did not move');

  // Right-click "Send to AI"
  const rowForMenu = window.document.querySelector('#flowBody tr');
  rowForMenu.dispatchEvent(new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 20, clientY: 20 }));
  await wait(10);
  const ctxMenu = window.document.querySelector('.ctx-menu');
  check('ctxmenu: Send to AI item present + highlighted', !!ctxMenu && /Send to AI/.test(ctxMenu.textContent) && !!ctxMenu.querySelector('.ctx-item.ctx-ai'), 'no AI item');
  const aiItem = ctxMenu && Array.from(ctxMenu.querySelectorAll('.ctx-item.ctx-ai')).find((x) => /new chat/.test(x.textContent));
  const sendsBeforeAI = calls.assistantSend.length;
  if (aiItem) aiItem.click();
  await wait(90);
  check('ctxmenu: Send to AI (new chat) opens Build + sends', $('#view-build').classList.contains('active') && calls.assistantSend.length > sendsBeforeAI, 'AI send did not fire');
  check('ctxmenu: Send to AI payload is a curl command', /curl /.test(calls.assistantSend[calls.assistantSend.length - 1][0].message || ''), 'no curl in AI message');
  // complete the AI turn so it doesn't block the next Build test
  const aiTurn = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  fire('evt:assistant-event', { turnId: aiTurn, event: { type: 'done', sessionId: 'sess-1' } });
  await wait(5);

  // 8-9) Build tab: Claude agent chat
  goto('build');
  check('build: workspace shown on init', /workspace:/.test($('#chatWorkspace').textContent), 'no workspace');
  check('build: chat history loaded on init', calls.chatsList.length >= 1, 'chatsList not called');
  setVal($('#chatInput'), 'Audit every request for auth issues');
  click($('#chatSendBtn'));
  await wait(30);
  check('build: send persists + calls assistantSend', calls.assistantSend.length >= 1 && calls.chatCreate.length >= 1, 'assistantSend/chatCreate not called');
  check('build: user message rendered', /Audit every request/.test($('#chatMessages').textContent), 'no user bubble');
  const turn = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  check('build: send is busy (stop enabled)', !$('#chatStopBtn').disabled, 'stop not enabled');
  check('build: Send button becomes Stop while running', $('#chatSendBtn').textContent === 'Stop', 'send label=' + $('#chatSendBtn').textContent);
  fire('evt:assistant-event', { turnId: turn, event: { type: 'tool_use', name: 'mcp__proxy__list_flows', input: {} } });
  await wait(5);
  check('build: tool-use card rendered', /list_flows/.test($('#chatMessages').textContent), 'no tool card');
  fire('evt:assistant-event', { turnId: turn, event: { type: 'text', text: 'Found **2 flows**. The login POST looks interesting.' } });
  await wait(5);
  check('build: assistant text rendered', /login POST looks interesting/.test($('#chatMessages').textContent), 'no assistant text');
  fire('evt:assistant-event', { turnId: turn, event: { type: 'done', sessionId: 'sess-1' } });
  await wait(5);
  check('build: done re-enables send', !$('#chatSendBtn').disabled && $('#chatStopBtn').disabled, 'still busy after done');
  check('build: shows done status line', !!window.document.querySelector('.chat-msg.status.done') && /·\s*done/.test($('#chatMessages').textContent), 'no done status');
  click($('#chatNewBtn'));
  check('build: new chat resets messages', /New chat/.test($('#chatMessages').textContent), 'not reset');

  // Slash commands + autonomous goal
  setVal($('#chatInput'), '/help');
  click($('#chatSendBtn'));
  await wait(5);
  check('build: /help shows commands', /Commands/.test($('#chatMessages').textContent), 'no help');
  setVal($('#chatInput'), '/agent on');
  click($('#chatSendBtn'));
  await wait(5);
  check('build: /agent on toggles Agent mode', $('#chatAgentMode').checked === true, 'agent not on');
  const sendsBefore = calls.assistantSend.length;
  setVal($('#chatInput'), '/goal find all IDOR issues');
  click($('#chatSendBtn'));
  await wait(30);
  check('build: /goal shows goal bar', !$('#chatGoalBar').classList.contains('hidden'), 'goal bar hidden');
  check('build: /goal starts a turn (agent mode)', calls.assistantSend.length > sendsBefore && $('#chatAgentMode').checked, 'goal did not start');
  const gturn = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  fire('evt:assistant-event', { turnId: gturn, event: { type: 'text', text: 'Done.\nGOAL COMPLETE' } });
  fire('evt:assistant-event', { turnId: gturn, event: { type: 'done', sessionId: 'sess-1' } });
  await wait(10);
  check('build: GOAL COMPLETE clears the goal', $('#chatGoalBar').classList.contains('hidden'), 'goal still active');
  // Todo rendering
  const tturn = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  setVal($('#chatInput'), 'go');
  click($('#chatSendBtn'));
  await wait(20);
  const t2 = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  fire('evt:assistant-event', { turnId: t2, event: { type: 'tool_use', name: 'TodoWrite', input: { todos: [{ content: 'Recon', status: 'completed' }, { content: 'Exploit', status: 'in_progress' }] } } });
  await wait(5);
  check('build: TodoWrite renders a checklist', window.document.querySelectorAll('#chatMessages .todo-item').length >= 2, 'no todo items');
  fire('evt:assistant-event', { turnId: t2, event: { type: 'done', sessionId: 'sess-1' } });
  await wait(5);

  // Subagent visibility: started → nested tool calls → progress → completed
  setVal($('#chatInput'), 'audit the JS');
  click($('#chatSendBtn'));
  await wait(20);
  const t3 = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  fire('evt:assistant-event', { turnId: t3, event: { type: 'tool_use', name: 'Agent', id: 'tu-1', input: { subagent_type: 'security-auditor', description: 'Client-side JS review' } } });
  fire('evt:assistant-event', { turnId: t3, event: { type: 'subagent', phase: 'started', taskId: 'task-1', toolUseId: 'tu-1', subagentType: 'security-auditor', description: 'Client-side JS review' } });
  await wait(5);
  const card = () => window.document.querySelector('#chatMessages .chat-msg.subagent');
  check('build: subagent card appears on task_started', !!card() && /security-auditor/.test(card().textContent) && /running/.test(card().textContent), card() ? card().textContent : 'no card');
  const toolsBefore = window.document.querySelectorAll('#chatMessages .chat-msg.tool').length;
  fire('evt:assistant-event', { turnId: t3, event: { type: 'tool_use', name: 'mcp__proxy__list_js_files', input: {}, parent: 'tu-1' } });
  await wait(5);
  check('build: subagent tool calls update the card, not the main transcript', window.document.querySelectorAll('#chatMessages .chat-msg.tool').length === toolsBefore && /1 tool use/.test(card().textContent) && /list_js_files/.test(card().textContent), card().textContent);
  fire('evt:assistant-event', { turnId: t3, event: { type: 'subagent', phase: 'notification', taskId: 'task-1', toolUseId: 'tu-1', status: 'completed', summary: 'Found DOM-XSS sink in app.js', usage: { tool_uses: 7, duration_ms: 65000 } } });
  await wait(5);
  check('build: subagent card shows completion + result', card().classList.contains('completed') && /7 tool uses/.test(card().textContent) && /1m 5s/.test(card().textContent) && /DOM-XSS/.test(card().textContent), card().textContent);
  fire('evt:assistant-event', { turnId: t3, event: { type: 'done', sessionId: 'sess-1' } });
  await wait(5);

  // 9b) Multi-chat: conversations run concurrently in the background
  click($('#chatNewBtn'));
  await wait(5);
  setVal($('#chatInput'), 'Audit chat A');
  click($('#chatSendBtn'));
  await wait(10);
  const turnA = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  check('multichat: chat A turn is running', $('#chatSendBtn').textContent === 'Stop', 'A not busy');
  const stopsBefore = calls.assistantStop.length;
  // Switch to a brand-new chat B while A keeps running.
  click($('#chatNewBtn'));
  await wait(10);
  check('multichat: switching away does NOT stop chat A', calls.assistantStop.length === stopsBefore, 'A was stopped on switch');
  check('multichat: new chat B is idle', $('#chatSendBtn').textContent === 'Send', 'B shows busy');
  check('multichat: sidebar marks A as running', window.document.querySelectorAll('#chatList .chat-run-dot').length >= 1, 'no running dot');
  setVal($('#chatInput'), 'Audit chat B');
  click($('#chatSendBtn'));
  await wait(10);
  const turnB = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  check('multichat: chat B starts its own turn', turnB && turnB !== turnA, 'B reused A turn');
  // Chat A streams + finishes in the background (B is on screen).
  fire('evt:assistant-event', { turnId: turnA, event: { type: 'text', text: 'ALPHA-FINDING' } });
  await wait(5);
  check('multichat: background output stays out of the active view', !/ALPHA-FINDING/.test($('#chatMessages').textContent), 'A leaked into B view');
  fire('evt:assistant-event', { turnId: turnA, event: { type: 'done', sessionId: 'sess-A' } });
  await wait(5);
  // Switch back to A: its background output persisted and renders.
  const aItem = Array.from(window.document.querySelectorAll('#chatList .chat-list-item')).find((el) => /Audit chat A/.test(el.textContent));
  check('multichat: chat A is in the sidebar', !!aItem, 'A missing from list');
  click(aItem);
  await wait(10);
  check('multichat: chat A kept its background output', /ALPHA-FINDING/.test($('#chatMessages').textContent), 'A text missing after switch');
  check('multichat: chat A idle after its done', $('#chatSendBtn').textContent === 'Send', 'A still busy');
  // Clean up B.
  fire('evt:assistant-event', { turnId: turnB, event: { type: 'done', sessionId: 'sess-B' } });
  await wait(5);

  // Queue: messages typed while a turn runs wait, then go out together.
  click($('#chatNewBtn'));
  await wait(10);
  setVal($('#chatInput'), 'first task');
  click($('#chatSendBtn'));
  await wait(10);
  const turnQ = calls.assistantSend[calls.assistantSend.length - 1][0].turnId;
  const sendsQ = calls.assistantSend.length;
  setVal($('#chatInput'), 'follow up one');
  check('queue: send button says Queue while busy with text', $('#chatSendBtn').textContent === 'Queue', 'btn=' + $('#chatSendBtn').textContent);
  click($('#chatSendBtn'));
  await wait(5);
  setVal($('#chatInput'), 'follow up two');
  click($('#chatSendBtn'));
  await wait(5);
  check('queue: queued messages are not sent yet', calls.assistantSend.length === sendsQ, 'sent early');
  check('queue: both shown above input', window.document.querySelectorAll('#chatQueue .chat-queue-item').length === 2, 'queue items missing');
  check('queue: input cleared', $('#chatInput').value === '', 'input not cleared');
  click(window.document.querySelectorAll('#chatQueue [data-act=del]')[1]);
  await wait(5);
  check('queue: remove drops an item', window.document.querySelectorAll('#chatQueue .chat-queue-item').length === 1, 'not removed');
  fire('evt:assistant-event', { turnId: turnQ, event: { type: 'done', sessionId: 'sess-Q' } });
  await wait(250);
  const qSend = calls.assistantSend[calls.assistantSend.length - 1][0];
  check('queue: drained as the next turn', calls.assistantSend.length === sendsQ + 1 && qSend.message === 'follow up one', 'msg=' + (qSend && qSend.message));
  check('queue: emptied after drain', $('#chatQueue').classList.contains('hidden'), 'queue still shown');
  // Send now: interrupts the running turn and sends immediately.
  setVal($('#chatInput'), 'urgent');
  click($('#chatSendBtn'));
  await wait(5);
  const stopsQ = calls.assistantStop.length;
  click(window.document.querySelector('#chatQueue [data-act=now]'));
  await wait(20);
  check('queue: send now stops current turn', calls.assistantStop.length === stopsQ + 1, 'not stopped');
  check('queue: send now sends the message', calls.assistantSend[calls.assistantSend.length - 1][0].message === 'urgent', 'not sent');
  fire('evt:assistant-event', { turnId: calls.assistantSend[calls.assistantSend.length - 1][0].turnId, event: { type: 'done' } });
  await wait(250);
  check('queue: idle after last turn', $('#chatSendBtn').textContent === 'Send', 'btn=' + $('#chatSendBtn').textContent);

  // 10) WebSocket event → list + frames
  goto('websockets');
  fire('evt:ws-open', { id: 'w1', ts: Date.now(), url: 'wss://ex.com/s', host: 'ex.com' });
  await wait(5);
  check('ws: connection row rendered', window.document.querySelectorAll('#wsBody tr').length >= 1, 'no ws rows');
  check('ws: count updated', $('#wsCount').textContent === '1', 'wsCount=' + $('#wsCount').textContent);
  click(window.document.querySelector('#wsBody tr'));
  await wait(10);
  check('ws: getWs called on select', calls.getWs.length, 'getWs not called');
  check('ws: frames rendered', window.document.querySelectorAll('#wsFrames .ws-frame').length >= 1, 'no frames');

  // 11) Intercept event → editor + forward
  goto('intercept');
  fire('evt:intercept', { id: 'f9', method: 'POST', scheme: 'https', host: 'ex.com', path: '/login', httpVersion: '1.1',
    request: { headers: { host: 'ex.com' }, body: 'u=a' }, intercepted: true });
  await wait(5);
  check('intercept: editor populated', /POST \/login/.test($('#interceptEditor').value), 'editor=' + $('#interceptEditor').value.slice(0, 30));
  check('intercept: forward enabled', !$('#forwardBtn').disabled, 'forward disabled');
  check('intercept: count badge shown', !$('#interceptCount').classList.contains('hidden'), 'badge hidden');
  click($('#forwardBtn'));
  await wait(5);
  check('intercept: forward calls resolveIntercept', calls.resolveIntercept.length, 'resolveIntercept not called');

  // 12) Scope: loaded from scopeList, add rule
  check('scope: rules loaded on init', calls.scopeList.length >= 1, 'scopeList not called');
  check('scope: rule row rendered', window.document.querySelectorAll('#scopeBody tr').length >= 1, 'no scope rows');
  setVal($('#scopeHost'), 'evil.com');
  $('#scopeMode').value = 'exclude';
  click($('#scopeAddBtn'));
  await wait(5);
  check('scope: add calls scopeAdd', calls.scopeAdd.length >= 1, 'scopeAdd not called');

  // 13) Match & Replace: loaded, open new form, save
  check('matchreplace: rules loaded on init', calls.mrList.length >= 1, 'mrList not called');
  check('matchreplace: rule row rendered', window.document.querySelectorAll('#mrBody tr').length >= 1, 'no mr rows');
  click($('#mrNewBtn'));
  setVal($('#mrName'), 'Test');
  click($('#mrSaveBtn'));
  await wait(5);
  check('matchreplace: save calls mrAdd', calls.mrAdd.length >= 1, 'mrAdd not called');

  // 14) Intruder: template + count + start
  goto('intruder');
  setVal($('#intrTarget'), 'https://ex.com');
  setVal($('#intrTemplate'), 'GET /a?x=§1§ HTTP/1.1\nHost: ex.com\n\n');
  await wait(5);
  check('intruder: count called on template edit', calls.intruderCount.length >= 1, 'intruderCount not called');
  check('intruder: payload type selector present', !!$('#intrPayloadType'), 'no payload type select');
  const setTa = window.document.querySelector('#intrParams [data-param="items"]');
  check('intruder: simple-list editor rendered', !!setTa, 'no payload items editor');
  if (setTa) setVal(setTa, 'a\nb\nc');
  check('intruder: processing rule can be added', (() => { click($('#intrRuleAdd')); return window.document.querySelectorAll('#intrRules .intr-rule').length >= 1; })(), 'no rule row');
  click($('#intrStartBtn'));
  await wait(10);
  check('intruder: start calls intruderStart', calls.intruderStart.length >= 1, 'intruderStart not called');
  fire('evt:intruder-result', { attackId: 'atk1', row: { index: 0, payloads: ['a'], status: 200, length: 10, durationMs: 5 } });
  await wait(10);
  check('intruder: result row rendered', window.document.querySelectorAll('#intrBody tr').length >= 1, 'no intruder rows');

  // 15) Decoder: pick base64 encode
  goto('decoder');
  const decPick = window.document.querySelector('#decoderChain .decoder-pick');
  const decInput = window.document.querySelector('#decoderChain .decoder-input');
  check('decoder: transform dropdown populated', decPick && decPick.options.length > 2, 'dropdown empty');
  if (decInput && decPick) {
    setVal(decInput, 'hello');
    decPick.value = 'b64enc';
    decPick.dispatchEvent(new window.Event('change', { bubbles: true }));
    await wait(10);
    const out = window.document.querySelector('#decoderChain .decoder-out');
    check('decoder: base64 output produced', out && out.value === 'aGVsbG8=', 'got ' + (out && out.value));
  }

  // 16) Comparer
  goto('comparer');
  setVal($('#cmpA'), 'alpha\nbeta');
  setVal($('#cmpB'), 'alpha\nBETA');
  click($('#cmpCompareBtn'));
  await wait(5);
  check('comparer: diff rendered', /diff-(ins|del|eq)/.test($('#cmpResult').innerHTML), 'no diff output');

  // 17) Discovery start
  goto('discovery');
  setVal($('#discBaseUrl'), 'https://ex.com');
  click($('#discStartBtn'));
  await wait(5);
  check('discovery: start calls startDiscovery', calls.startDiscovery.length >= 1, 'startDiscovery not called');
  const discJob = calls.startDiscovery[0][0].jobId; // app generates its own id
  fire('evt:disc-result', { jobId: discJob, row: { status: 200, length: 100, path: '/admin', mime: 'text/html' } });
  await wait(5);
  check('discovery: hit row rendered', window.document.querySelectorAll('#discBody tr').length >= 1, 'no disc rows');

  // 18) Sequencer start
  goto('sequencer');
  setVal(window.document.getElementById('seq-request'), 'GET https://ex.com/ HTTP/1.1\n\n');
  setVal(window.document.getElementById('seq-src-name'), 'SID');
  click(window.document.getElementById('seq-start'));
  await wait(5);
  check('sequencer: start calls startSequencer', calls.startSequencer.length >= 1, 'startSequencer not called');

  // 19) Collaborator: status loaded, start, interaction
  check('collaborator: status checked on init', calls.collabStatus.length >= 1, 'collabStatus not called');
  goto('collaborator');
  click($('#collabStartBtn'));
  await wait(10);
  check('collaborator: start calls collabStart', calls.collabStart.length >= 1, 'collabStart not called');
  check('collaborator: start auto-mints a payload (no separate Generate)', calls.collabGenerate.length >= 1, 'collabGenerate not called on start');
  check('collaborator: payload URL shown after start', $('#collabUrl').textContent.indexOf('trycloudflare.com') >= 0, 'collab URL not populated: ' + $('#collabUrl').textContent);
  check('collaborator: Copy enabled after start', $('#collabCopyBtn').disabled === false, 'copy button still disabled');
  check('collaborator: Generate button removed', !window.document.getElementById('collabGenBtn'), 'collabGenBtn still present');
  fire('evt:collab-interaction', { id: 1, method: 'GET', url: '/ab12cd34ef', remote: '1.2.3.4', payload: 'ab12cd34ef', ts: Date.now(), httpVersion: '1.1', headers: {}, body: '' });
  await wait(5);
  check('collaborator: interaction row rendered', window.document.querySelectorAll('#collabBody tr').length >= 1, 'no collab rows');
  fire('evt:collab-interaction', { id: 2, method: 'POST', url: '/other99', remote: '9.9.9.9', payload: 'other99', ts: Date.now(), httpVersion: '1.1', headers: {}, body: '' });
  await wait(5);
  check('collaborator: second interaction row rendered', window.document.querySelectorAll('#collabBody tr').length >= 2, 'expected 2 collab rows');
  setVal($('#collabFilter'), 'ab12cd34ef');
  await wait(5);
  check('collaborator: filter narrows rows', window.document.querySelectorAll('#collabBody tr').length === 1, 'filter did not narrow to 1 row');
  check('collaborator: filter keeps the matching row', window.document.querySelector('#collabBody tr') && window.document.querySelector('#collabBody tr').dataset.id === '1', 'wrong row survived filter');
  check('collaborator: count shows filtered/total', $('#collabCount').textContent === '1/2', 'count not "1/2": ' + $('#collabCount').textContent);
  setVal($('#collabFilter'), '9.9.9.9');
  await wait(5);
  check('collaborator: filter matches on source IP', window.document.querySelectorAll('#collabBody tr').length === 1 && window.document.querySelector('#collabBody tr').dataset.id === '2', 'IP filter failed');
  fire('evt:collab-interaction', { id: 3, method: 'POST', url: '/beacon', remote: '5.5.5.5', payload: 'beacon', ts: Date.now(), httpVersion: '1.1', headers: { 'user-agent': 'sneaky-exfil-bot' }, body: 'secret=TOPSECRET42' });
  await wait(5);
  setVal($('#collabFilter'), 'topsecret42');
  await wait(5);
  check('collaborator: filter matches on body contents', window.document.querySelectorAll('#collabBody tr').length === 1 && window.document.querySelector('#collabBody tr').dataset.id === '3', 'body filter failed');
  setVal($('#collabFilter'), 'sneaky-exfil-bot');
  await wait(5);
  check('collaborator: filter matches on header contents', window.document.querySelectorAll('#collabBody tr').length === 1 && window.document.querySelector('#collabBody tr').dataset.id === '3', 'header filter failed');
  click($('#collabClearBtn'));
  await wait(5);
  check('collaborator: clear resets the filter', window.document.querySelectorAll('#collabBody tr').length === 3 && $('#collabFilter').value === '', 'clear did not reset filter');

  // 19b) Findings tab: aggregate, filter/sort by severity + status, triage.
  goto('findings');
  await wait(5);
  const fLow = seedFinding({ id: 201, source: 'plugin', origin: 'Security headers', title: 'Missing CSP header', severity: 'Low', detail: 'No Content-Security-Policy.', flowId: 'f1' });
  const fHigh = seedFinding({ id: 202, source: 'agent', origin: 'Build agent', title: 'IDOR on /api/orders/{id}', severity: 'High', detail: 'Swapping id returns another user order.', flowId: 'f1' });
  fire('evt:finding', fLow);
  fire('evt:finding', fHigh);
  await wait(5);
  check('findings: rows rendered', window.document.querySelectorAll('#findingsBody tr').length === 2, 'expected 2 findings rows');
  check('findings: sorted by severity (High first)', window.document.querySelector('#findingsBody tr') && window.document.querySelector('#findingsBody tr').dataset.id === '202', 'High finding not first');
  check('findings: badge shows open count', $('#findingsCount').textContent === '2', 'badge not "2": ' + $('#findingsCount').textContent);
  setVal($('#findingsSeverity'), 'Low');
  await wait(5);
  check('findings: severity filter narrows', window.document.querySelectorAll('#findingsBody tr').length === 1 && window.document.querySelector('#findingsBody tr').dataset.id === '201', 'severity filter failed');
  setVal($('#findingsSeverity'), '');
  setVal($('#findingsFilter'), 'idor');
  await wait(5);
  check('findings: text filter matches title', window.document.querySelectorAll('#findingsBody tr').length === 1 && window.document.querySelector('#findingsBody tr').dataset.id === '202', 'text filter failed');
  click($('#findingsClearFilterBtn'));
  await wait(5);
  check('findings: clear filter restores rows', window.document.querySelectorAll('#findingsBody tr').length === 2 && $('#findingsFilter').value === '', 'clear filter failed');
  click(window.document.querySelector('#findingsBody tr[data-id="202"]'));
  await wait(5);
  check('findings: selecting enables triage buttons', $('#findingsConfirmBtn').disabled === false, 'confirm button still disabled');
  click($('#findingsConfirmBtn'));
  await wait(5);
  check('findings: confirm updates status pill', !!window.document.querySelector('#findingsBody tr[data-id="202"] .fs-confirmed'), 'status pill not confirmed');
  check('findings: badge drops after confirm', $('#findingsCount').textContent === '1', 'badge not "1" after confirm: ' + $('#findingsCount').textContent);
  setVal($('#findingsStatusFilter'), 'confirmed');
  await wait(5);
  check('findings: status filter narrows to confirmed', window.document.querySelectorAll('#findingsBody tr').length === 1 && window.document.querySelector('#findingsBody tr').dataset.id === '202', 'status filter failed');
  setVal($('#findingsStatusFilter'), '');
  await wait(5);
  click(window.document.querySelector('#findingsBody tr[data-id="201"]'));
  await wait(5);
  click($('#findingsDeleteBtn'));
  await wait(5);
  check('findings: delete removes the row', !window.document.querySelector('#findingsBody tr[data-id="201"]') && window.document.querySelectorAll('#findingsBody tr').length === 1, 'delete did not remove row');

  // 20) Sitemap renders from flows
  fire('evt:flow', { id: 'f1', method: 'GET', scheme: 'https', host: 'ex.com', path: '/a', url: 'https://ex.com/a', status: 200, mime: 'text/html', length: 15 });
  goto('sitemap');
  await wait(10);
  check('sitemap: tree rendered from flows', $('#smTree').children.length >= 1 || $('#smTree').querySelectorAll('*').length >= 1, 'tree empty');

  // 21) Export / import buttons
  goto('proxy');
  click($('#exportJsonBtn'));
  await wait(5);
  check('export: Export JSON calls exportJson', calls.exportJson.length >= 1, 'exportJson not called');

  // 22) Keyboard shortcuts
  const key = (k, opts = {}) =>
    window.dispatchEvent(new window.KeyboardEvent('keydown', { key: k, metaKey: true, bubbles: true, cancelable: true, ...opts }));
  // ensure a current flow is selected
  fire('evt:flow', { id: 'f1', method: 'GET', scheme: 'https', host: 'ex.com', path: '/a', url: 'https://ex.com/a', status: 200, mime: 'text/html', length: 15 });
  await wait(5);
  click(window.document.querySelector('#flowBody tr'));
  await wait(10);
  const tabsBefore = window.document.querySelectorAll('#repeaterTabs .tab').length;
  key('r'); // Cmd+R → send to repeater
  await wait(10);
  check('shortcut ⌘R sends to Repeater', window.document.querySelectorAll('#repeaterTabs .tab').length > tabsBefore && $('#view-repeater').classList.contains('active'), 'repeater not updated');
  key('i'); // Cmd+I → intruder
  await wait(10);
  check('shortcut ⌘I sends to Intruder', $('#view-intruder').classList.contains('active'), 'intruder not active');
  key('r', { shiftKey: true }); // Cmd+Shift+R → go to repeater tab
  await wait(5);
  check('shortcut ⌘⇧R opens Repeater tab', $('#view-repeater').classList.contains('active'), 'not on repeater');
  key('/'); // help overlay
  await wait(5);
  check('shortcut ⌘/ opens help overlay', !$('#shortcutHelp').classList.contains('hidden'), 'overlay hidden');
  check('shortcut help lists entries', window.document.querySelectorAll('#shortcutList .sc-row').length >= 5, 'no shortcut rows');
  key('r'); // Escape-less close test via close button
  click($('#shortcutClose'));
  await wait(5);
  check('shortcut help closes', $('#shortcutHelp').classList.contains('hidden'), 'overlay still open');
  // editor transform: select text in repeater request and Cmd+B
  goto('repeater');
  const rta = $('#repRequest');
  rta.value = 'hello';
  rta.focus();
  rta.selectionStart = 0; rta.selectionEnd = 5;
  key('b'); // base64 encode selection
  await wait(10);
  check('shortcut ⌘B base64-encodes selection', rta.value === 'aGVsbG8=', 'got ' + rta.value);
  // ⌘H HTML-encode
  rta.value = '<a>'; rta.focus(); rta.selectionStart = 0; rta.selectionEnd = 3;
  key('h');
  await wait(10);
  check('shortcut ⌘H html-encodes selection', /&lt;a&gt;/.test(rta.value), 'got ' + rta.value);
  // ⌘⇧D smart-decode (base64 → text)
  rta.value = 'aGVsbG8='; rta.focus(); rta.selectionStart = 0; rta.selectionEnd = 8;
  key('d', { shiftKey: true });
  await wait(10);
  check('shortcut ⌘⇧D smart-decodes selection', rta.value === 'hello', 'got ' + rta.value);

  // Remap: Settings rows render, and recording a new combo persists
  check('shortcuts: settings rows rendered', window.document.querySelectorAll('#shortcutSettings .sc-set-row').length >= 10, 'no remap rows');
  const setCallsBefore = calls.setSettings.length;
  const recBtn = window.document.querySelector('#shortcutSettings .sc-rec'); // first = send-repeater
  click(recBtn);
  await wait(5);
  key('j', { shiftKey: true, altKey: true }); // record mod+alt+shift+j
  await wait(10);
  check('shortcuts: remap persists via setSettings', calls.setSettings.length > setCallsBefore && calls.setSettings.some((a) => a[0] && a[0].shortcuts), 'setSettings(shortcuts) not called');
  check('shortcuts: reset button present', !!window.document.getElementById('shortcutResetBtn'), 'no reset button');

  // Auth panel: status loaded on init, sign-in/out wired
  check('auth: status checked on init', calls.authStatus.length >= 1, 'authStatus not called');
  check('auth: shows signed-in account + plan', /user@example\.com/.test($('#authDetail').textContent) && /max/i.test($('#authDetail').textContent), 'detail=' + $('#authDetail').textContent);
  check('auth: signed-in hides login button', $('#authLoginBtn').classList.contains('hidden'), 'login btn visible');
  click($('#authLogoutBtn'));
  await wait(10);
  check('auth: sign out calls authLogout', calls.authLogout.length >= 1, 'authLogout not called');

  // 22b) HTTP history multi-select: ⌘A selects all rows, Delete/right-click acts on the selection
  goto('proxy');
  ['ma', 'mb', 'mc', 'md'].forEach((id, i) => fire('evt:flow-update', { id, method: 'GET', scheme: 'https', host: 'multi.com', path: '/' + i, url: 'https://multi.com/' + i, status: 200, mime: 'text/html', length: 1 }));
  await wait(10);
  const rowsNow = () => Array.from(window.document.querySelectorAll('#flowBody tr'));
  const rowById = (id) => window.document.querySelector(`#flowBody tr[data-id="${id}"]`);
  const mdown = (el) => el.dispatchEvent(new window.MouseEvent('mousedown', { bubbles: true }));
  mdown(rowById('ma')); click(rowById('ma'));
  await wait(5);
  // a real click on a (non-focusable) row moves focus off any text field; jsdom doesn't
  if (window.document.activeElement && window.document.activeElement.blur) window.document.activeElement.blur();
  window.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'a', metaKey: true, bubbles: true, cancelable: true }));
  await wait(5);
  check('proxy: ⌘A selects every visible row', rowsNow().length > 1 && rowsNow().every((r) => r.classList.contains('selected')), rowsNow().filter((r) => !r.classList.contains('selected')).length + ' unselected');
  mdown(rowById('mb')); click(rowById('mb'));
  rowById('md').dispatchEvent(new window.MouseEvent('click', { bubbles: true, metaKey: true }));
  await wait(5);
  check('proxy: ⌘+click adds to selection', rowById('mb').classList.contains('selected') && rowById('md').classList.contains('selected') && !rowById('mc').classList.contains('selected'), 'sel=' + rowsNow().filter((r) => r.classList.contains('selected')).map((r) => r.dataset.id));
  rowById('md').dispatchEvent(new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 10, clientY: 10 }));
  await wait(5);
  const bulkMenu = window.document.querySelector('.ctx-menu');
  const delItem = bulkMenu && Array.from(bulkMenu.querySelectorAll('.ctx-item')).find((x) => /Delete 2 selected items/.test(x.textContent));
  check('proxy: right-click on selection offers bulk delete + clear', !!delItem && /Clear history/.test(bulkMenu.textContent), bulkMenu ? bulkMenu.textContent : 'no menu');
  if (delItem) delItem.click();
  await wait(10);
  check('proxy: bulk delete removes rows + calls main store', !rowById('mb') && !rowById('md') && !!rowById('mc') && calls.deleteFlows.length >= 1 && calls.deleteFlows.at(-1)[0].length === 2, 'mb/md still present or deleteFlows not called');
  mdown(rowById('mc')); click(rowById('mc'));
  await wait(5);
  window.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Backspace', bubbles: true, cancelable: true }));
  await wait(10);
  check('proxy: Delete/Backspace removes selected row', !rowById('mc'), 'mc still present');

  // 23) Clear flows
  goto('proxy');
  click($('#clearFlowsBtn'));
  await wait(5);
  check('proxy: clear empties table', window.document.querySelectorAll('#flowBody tr').length === 0, 'rows remain');

  // 24) Burp-style message editors: search, colouring, line numbers
  {
    const barIn = (el) => el.closest('.ms-wrap, .mv-wrap, .ce-wrap').querySelector('.ms-bar');
    const typeIn = (bar, v) => {
      const inp = bar.querySelector('.ms-input');
      inp.value = v;
      inp.dispatchEvent(new window.Event('input', { bubbles: true }));
    };
    const setOpt = (bar, k, on) => {
      const cb = bar.querySelector(`.ms-menu input[data-o="${k}"]`);
      cb.checked = on;
      cb.dispatchEvent(new window.Event('change', { bubbles: true }));
    };
    const count = (bar) => bar.querySelector('.ms-count').textContent;
    goto('repeater');
    const resp = $('#repResponse').querySelector('.mv-body');
    const rbar = barIn(resp);
    check('search: repeater response has a Burp-style bar', !!rbar && !!rbar.querySelector('.ms-gear') && /highlights/.test(count(rbar)), 'no bar');
    resp.textContent = 'HTTP 200 OK\ncontent-type: application/json\n\n{"token":"abc","Token2":"TOKEN"}';
    await wait(5);
    typeIn(rbar, 'token');
    const hits = resp.querySelectorAll('mark.ms-hit');
    check('search: highlights all case-insensitive matches', hits.length === 3 && resp.querySelectorAll('mark.ms-cur').length === 1, `hits=${hits.length}`);
    check('search: count label', count(rbar) === '3 highlights', count(rbar));
    rbar.querySelector('.ms-next').click();
    check('search: next moves current match', resp.querySelector('mark.ms-cur').dataset.hit === '1', resp.querySelector('mark.ms-cur').dataset.hit);
    check('search: text unchanged by highlighting', resp.textContent.endsWith('{"token":"abc","Token2":"TOKEN"}'), resp.textContent);
    setOpt(rbar, 'case', true);
    check('search: case-sensitive option (gear menu)', resp.querySelectorAll('mark.ms-hit').length === 1, String(resp.querySelectorAll('mark.ms-hit').length));
    setOpt(rbar, 'case', false);
    resp.textContent = 'HTTP 500\n\ntoken token';
    await wait(5);
    check('search: re-highlights when the response changes', resp.querySelectorAll('mark.ms-hit').length === 2, String(resp.querySelectorAll('mark.ms-hit').length));
    setOpt(rbar, 'regex', true);
    typeIn(rbar, 'to+k');
    check('search: regex option', resp.querySelectorAll('mark.ms-hit').length === 2, String(resp.querySelectorAll('mark.ms-hit').length));
    typeIn(rbar, '([');
    check('search: invalid regex reported', /Invalid regex/.test(count(rbar)), count(rbar));
    setOpt(rbar, 'regex', false);
    typeIn(rbar, '');
    check('search: clearing removes marks', !resp.querySelector('mark'), 'marks remain');

    // Proxy-style viewer: numbered + coloured rows
    const mv = window.MsgView.mount(window.document.createElement('div'));
    mv.setMessage('HTTP/2 200 OK\nSet-Cookie: sid=abc; Path=/\nContent-Type: application/json\n\n{"a":1}');
    const vb = mv.search.target;
    check('viewer: one numbered row per line', vb.querySelectorAll('.ln-row').length === 7, String(vb.querySelectorAll('.ln-row').length));
    check('viewer: header names / cookie values / JSON keys coloured', !!vb.querySelector('.tk-hname') && vb.querySelector('.tk-pval').textContent === 'abc' && !!vb.querySelector('.tk-key'), vb.innerHTML.slice(0, 300));
    mv.setMode('raw');
    check('viewer: raw mode also numbered + coloured', vb.querySelectorAll('.ln-row').length === 5 && !!vb.querySelector('.tk-status'), vb.innerHTML.slice(0, 200));
    mv.search.setTerm('sid');
    check('viewer: search across coloured rows', vb.querySelectorAll('mark.ms-hit').length === 1, vb.innerHTML.slice(0, 300));
    mv.destroy();

    // Editable request: textarea + coloured, numbered overlay
    const reqTa = $('#repRequest');
    const qbar = barIn(reqTa);
    const back = reqTa.parentNode.querySelector('.ce-back');
    reqTa.value = 'Cookie: sid=1\nX-Sid: 2\n\nq=§x§';
    await wait(40);
    check('editor: overlay has a numbered line per textarea line', back && back.querySelectorAll('.ce-line').length === 4, back ? back.innerHTML : 'no overlay');
    check('editor: overlay text matches textarea', back.textContent === reqTa.value.replace(/\n/g, ''), back.textContent);
    check('editor: headers + § positions coloured', !!back.querySelector('.tk-hname') && !!back.querySelector('.tk-pos'), back.innerHTML);
    typeIn(qbar, 'sid');
    check('editor: search highlights in overlay', back.querySelectorAll('mark.ms-hit').length === 2 && count(qbar) === '2 highlights', back.innerHTML);
    reqTa.value = 'sid sid sid';
    await wait(40);
    check('editor: programmatic value change re-highlights', back.querySelectorAll('mark.ms-hit').length === 3, back.innerHTML);
    typeIn(qbar, '');

    goto('proxy');
    check('search: proxy message viewer has a search bar', !!$('#reqView').querySelector('.ms-bar'), 'no bar');
    check('search: intruder result panes use message viewers', !!$('#intrResRaw').querySelector('.ms-bar') && $('#intrResRaw').classList.contains('hidden'), 'missing');
  }

  // 25) WebSocket -> Repeater (Burp-style WS Repeater tab)
  {
    fire('evt:ws-open', { id: 'w1', url: 'wss://ex.com/s', host: 'ex.com' });
    goto('proxy');
    await wait(5);
    const row = window.document.querySelector('#wsBody tr');
    click(row);
    await wait(10);
    const fr = window.document.querySelector('#wsFrames .ws-frame');
    if (fr) click(fr);
    click($('#wsToRepeaterBtn'));
    await wait(10);
    check('ws->repeater: opens a WS tab', !$('#repWsPane').classList.contains('hidden') && $('#repHttpPane').classList.contains('hidden'), 'WS pane not shown');
    check('ws->repeater: URL + handshake carried over', $('#wsrUrl').value === 'wss://ex.com/s', $('#wsrUrl').value);
    click($('#wsrConnectBtn'));
    await wait(10);
    const cc = calls.wsrConnect.at(-1);
    check('ws repeater: connect uses tab URL', cc && cc[1] === 'wss://ex.com/s', JSON.stringify(cc));
    const connId = cc[0];
    fire('evt:wsr-state', { id: connId, state: 'open', detail: '' });
    await wait(5);
    check('ws repeater: shows Connected', $('#wsrState').textContent === 'Connected' && !$('#wsrSendBtn').disabled, $('#wsrState').textContent);
    $('#wsrMessage').value = '{"a":1}';
    click($('#wsrSendBtn'));
    await wait(10);
    check('ws repeater: send passes message', calls.wsrSend.at(-1)[1] === '{"a":1}', JSON.stringify(calls.wsrSend.at(-1)));
    fire('evt:wsr-frame', { id: connId, frame: { ts: Date.now(), direction: 'incoming', binary: false, length: 5, data: 'reply' } });
    await wait(5);
    check('ws repeater: incoming frames appear in history', /reply/.test($('#wsrFrames').textContent), $('#wsrFrames').textContent);
    click(window.document.querySelector('#repeaterTabs .tab'));
    await wait(5);
    check('ws repeater: switching to an HTTP tab restores HTTP pane', !$('#repHttpPane').classList.contains('hidden') && $('#repWsPane').classList.contains('hidden'), 'panes wrong');
  }

  // ---- Mail: create mailbox, receive message, open verification link ----
  goto('mail');
  await wait(5);
  click($('#mailNewBtn'));
  await wait(10);
  check('mail: New mailbox calls api.mailCreate', calls.mailCreate.length, 'mailCreate not called');
  check('mail: created mailbox listed', /euploading\.com/.test($('#mailAccounts').textContent), 'account not listed: ' + $('#mailAccounts').textContent.slice(0, 60));
  check('mail: copy/delete buttons enabled after select', !$('#mailDeleteBtn').disabled && !$('#mailCopyBtn').disabled, 'buttons still disabled');
  fire('evt:mail-message', { accountId: 'mb1', address: 'pad1234@euploading.com', message: { id: 'm1', subject: 'Confirm your account', links: 1 } });
  await wait(10);
  check('mail: inbound message bumps badge', $('#mailCount').textContent === '1', 'count=' + $('#mailCount').textContent);
  check('mail: message row rendered', /Confirm your account/.test($('#mailBody').textContent), 'no message row');
  click(window.document.querySelector('#mailBody tr[data-id]'));
  await wait(10);
  check('mail: opening a message fetches it', calls.mailMessage.length, 'mailMessage not called');
  check('mail: verification link surfaced', /target\.test\/verify/.test($('#mailMsgView').textContent), 'no verify link: ' + $('#mailMsgView').textContent.slice(0, 80));
  check('mail: verification code surfaced', /482913/.test($('#mailMsgView').textContent), 'no code shown: ' + $('#mailMsgView').textContent.slice(0, 80));

  // ---- Continuous scan: toggling the panel + auto-enabling agent mode ----
  goto('build');
  await wait(5);
  if ($('#chatScanBtn')) {
    click($('#chatScanBtn'));
    await wait(10);
    // Autonomous-scan target dialog (in-app modal, not window.prompt).
    check('scan: target dialog opens (no window.prompt crash)', !!$('#appPromptInput'), 'app-prompt modal not shown');
    if ($('#appPromptInput')) { setVal($('#appPromptInput'), 'https://demo.test'); click($('#appPromptOk')); }
    await wait(20);
    check('scan: panel shown on start', !$('#orchPanel').classList.contains('hidden'), 'orch panel still hidden');
    check('scan: agent mode auto-enabled', $('#chatAgentMode').checked, 'agent mode off');
    check('scan: first supervisor turn sent', calls.assistantSend.some((a) => /CONTINUOUS (AUTONOMOUS )?SCAN/i.test(a[0].message)), 'no scan turn');
    check('scan: target drives the supervisor prompt', calls.assistantSend.some((a) => /demo\.test/.test(a[0].message) && /SIGN UP|create_email_account/i.test(a[0].message)), 'target/signup not in scan prompt');
    // A subagent lifecycle event should populate the matching pane.
    const scanTurn = calls.assistantSend.find((a) => /CONTINUOUS (AUTONOMOUS )?SCAN/i.test(a[0].message));
    if (scanTurn) {
      fire('evt:assistant-event', { turnId: scanTurn[0].turnId, event: { type: 'subagent', phase: 'started', taskId: 't1', toolUseId: 'tu1', subagentType: 'verifier', description: 'confirm IDOR on /users/{id}', status: 'running' } });
      await wait(5);
      check('scan: verifier subagent lands in its pane', /confirm IDOR/.test($('#orchVerifier').textContent), 'verifier pane: ' + $('#orchVerifier').textContent.slice(0, 60));
    }
    click($('#orchStopBtn'));
    await wait(5);
    check('scan: Stop halts the scan', /stopped/i.test($('#orchStatus').textContent), 'status=' + $('#orchStatus').textContent);
  }

  // ---- report ----
  const pass = results.filter((r) => r.ok).length;
  const fail = results.filter((r) => !r.ok);
  console.log(`\n==== RENDERER QA: ${pass}/${results.length} passed ====`);
  for (const r of results) console.log((r.ok ? '  ✓ ' : '  ✗ ') + r.name + (r.ok ? '' : '  → ' + r.detail));
  if (errors.length) {
    console.log('\n==== RUNTIME ERRORS (' + errors.length + ') ====');
    errors.slice(0, 20).forEach((e) => console.log('  • ' + e.split('\n').slice(0, 3).join('\n    ')));
  }
  console.log('');
  process.exit(fail.length || errors.length ? 1 : 0);
})();
