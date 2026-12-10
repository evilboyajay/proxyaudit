'use strict';

const {
  app,
  BrowserWindow,
  ipcMain,
  Menu,
  shell,
  dialog,
  clipboard,
} = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');

const { ProxyEngine } = require('./proxy/engine');
const { Store } = require('./store');
const { sendRequest } = require('./proxy/repeater');
const { WsRepeater } = require('./wsrepeater');

// Burp-style WebSocket Repeater connections (one per Repeater WS tab).
const wsRepeater = new WsRepeater();
wsRepeater.on('state', (s) => send('evt:wsr-state', s));
wsRepeater.on('frame', (f) => send('evt:wsr-frame', f));
const auditor = require('./audit/auditor');
const browser = require('./browser');
const { Intruder } = require('./intruder');
const { Sequencer } = require('./sequencer');
const { Discovery } = require('./discovery');
const { Scope } = require('./scope');
const { MatchReplace } = require('./matchreplace');
const { Collaborator } = require('./collaborator');
const { Mail } = require('./mail');
const exporter = require('./exporter');
const auth = require('./auth');
const { PluginHost } = require('./plugins');
const { FindingsStore } = require('./findings');
const { PassiveScanner } = require('./scanner');
const { Assistant } = require('./assistant');
const { ChatStore } = require('./chatstore');
const { BrowserControl } = require('./browsercontrol');
const { BrowserRouter } = require('./browser-router');
const { ExtensionBridge, EXTENSION_PORT } = require('./extension-bridge');
const { CertServer } = require('./certserver');
const models = require('./models');

const CA_DIR = path.join(os.homedir(), '.proxyaudit');
const SETTINGS_PATH = path.join(CA_DIR, 'settings.json');

let mainWindow = null;
const store = new Store();
let engine = null;
let settings = loadSettings();

// Feature singletons
const intruder = new Intruder();
const sequencer = new Sequencer();
const discovery = new Discovery();
const scope = new Scope(); // persists to ~/.proxyaudit/scope.json
const matchReplace = new MatchReplace({ dir: CA_DIR });
const collaborator = new Collaborator();
const mail = new Mail(); // disposable mailboxes (mail.tm) for account-signup testing
const pluginHost = new PluginHost();
const findings = new FindingsStore(); // persists to ~/.proxyaudit/findings.json
const scanner = new PassiveScanner(); // deterministic passive header/cookie/CORS checks
const assistant = new Assistant({ store, workspace: path.join(CA_DIR, 'workspace') });
const chatStore = new ChatStore(); // persists to ~/.proxyaudit/chats

// Let the Build agent drive the proxied Chromium to generate captured traffic.
// Start the proxy if it isn't already, so the agent's browser has something to
// route through (otherwise the browser shows ERR_PROXY_CONNECTION_FAILED).
async function ensureEngineRunning() {
  if (!engine) createEngine();
  if (!engine.running) {
    try {
      await engine.start();
    } catch (_) {
      /* port may already be served; carry on */
    }
  }
  return engine;
}

// The Build agent's "open in browser": if the ProxyAudit extension is connected,
// drive the user's own Chrome (preferred); otherwise launch the dedicated,
// CDP-controllable Chromium pointed at the proxy's ACTUAL bound port.
assistant.browse = async (url) => {
  await ensureEngineRunning();
  extensionBridge.setProxyPort(engine.port);
  if (extensionBridge.isConnected()) {
    try {
      const r = await extensionBridge.navigate(url);
      return { ok: true, browser: 'Chrome extension', url: r && r.url };
    } catch (e) {
      /* fall through to launching our own browser */
    }
  }
  return browser.launchAgent({
    port: engine.port,
    binaryPath: settings.browser,
    startUrl: url,
    cdpPort: browser.CDP_PORT,
  });
};
// Two browser executors behind one surface the agent uses:
//  - the ProxyAudit Chrome extension (user's own Chrome), preferred when loaded
//  - the launched CDP Chromium, as a fallback
const cdpControl = new BrowserControl({
  port: browser.CDP_PORT,
  launch: (url) => assistant.browse(url),
});
const extensionBridge = new ExtensionBridge({ port: EXTENSION_PORT });
assistant.browser = new BrowserRouter({ cdp: cdpControl, ext: extensionBridge });

// Let the Build agent STAGE requests into the Repeater / Intruder tabs (the Burp
// "Send to Repeater/Intruder" action — loads the request into the UI, sends
// nothing), and mint OOB collaborator payloads to confirm blind findings.
assistant.sendToRepeater = (spec) => { send('evt:assistant-to-repeater', spec); return { ok: true }; };
assistant.sendToIntruder = (spec) => { send('evt:assistant-to-intruder', spec); return { ok: true }; };
assistant.collaborator = collaborator;
// Give the Build agent disposable mailboxes so it can register accounts on an
// authorized target and read back verification/confirmation emails autonomously.
assistant.mail = mail;
assistant.findings = findings; // report_finding / list_findings tools

// Standalone LAN server that hands the CA cert to phones (no proxy required).
const certServer = new CertServer({
  caPath: () => path.join(CA_DIR, 'certs', 'ca.pem'),
  port: 8099,
});

// Surface extension connection state to the renderer and keep the extension's
// proxy port in sync with the engine's actual bound port.
extensionBridge.on('connected', () => send('extension:status', extensionBridge.status()));
extensionBridge.on('ready', () => send('extension:status', extensionBridge.status()));
extensionBridge.on('disconnected', () => send('extension:status', extensionBridge.status()));
extensionBridge.start().catch((e) => {
  console.error('[extension-bridge] failed to start:', e && e.message);
});

// Where the unpacked Chrome extension lives on disk (a real folder the user can
// "Load unpacked"): the repo's extension/ in dev, Contents/Resources/extension
// in a packaged app (shipped via build.extraResources).
function extensionDir() {
  return app.isPackaged
    ? path.join(process.resourcesPath, 'extension')
    : path.join(__dirname, '..', '..', 'extension');
}

function loadSettings() {
  try {
    return JSON.parse(fs.readFileSync(SETTINGS_PATH, 'utf8'));
  } catch (_) {
    return { port: 8080, model: 'sonnet' };
  }
}
function saveSettings() {
  try {
    fs.mkdirSync(CA_DIR, { recursive: true });
    fs.writeFileSync(SETTINGS_PATH, JSON.stringify(settings, null, 2));
  } catch (_) {
    /* ignore */
  }
}

function send(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

// Resilience: a stray per-connection error (e.g. a malformed WebSocket upgrade)
// must never crash the whole app with the Electron error dialog. Log it, tell
// the renderer, and keep the proxy running.
process.on('uncaughtException', (err) => {
  console.error('[uncaughtException]', err && err.stack ? err.stack : err);
  try {
    send('evt:error', 'Internal error (handled): ' + (err && err.message ? err.message : String(err)));
  } catch (_) {
    /* ignore */
  }
});
process.on('unhandledRejection', (reason) => {
  console.error('[unhandledRejection]', reason && reason.stack ? reason.stack : reason);
});

// Summary + in-scope flag for the renderer.
function summaryWithScope(flow) {
  return { ...store.summary(flow), inScope: scope.inScope(flow.url) };
}

// Run the deterministic passive scanner over a completed response and record
// any new header/cookie/CORS issues as findings. In-scope only (so it doesn't
// flag every third-party site the browser touches) and de-duplicated per
// host+issue inside the scanner. Toggle off with settings.passiveScan = false.
function runPassiveScan(flow) {
  try {
    if (settings.passiveScan === false) return;
    if (!scope.inScope(flow.url)) return;
    for (const i of scanner.scan(flow)) {
      findings.add({
        source: 'scanner',
        origin: 'Passive scanner',
        title: i.title,
        severity: i.severity,
        detail: i.detail,
        flowId: i.flowId,
      });
    }
  } catch (_) {
    /* scanning must never break capture */
  }
}

function createEngine() {
  engine = new ProxyEngine({
    port: settings.port || 8080,
    caDir: CA_DIR,
    matchreplace: matchReplace,
    // Bind to all interfaces when the user has enabled device/mobile access.
    host: settings.mobileLan ? '0.0.0.0' : '127.0.0.1',
  });

  engine.on('flow', (flow) => {
    store.addFlow(flow);
    send('evt:flow', summaryWithScope(flow));
    pluginHost.process(flow, 'request');
  });
  engine.on('flow-update', (flow) => {
    store.updateFlow(flow);
    send('evt:flow-update', summaryWithScope(flow));
    pluginHost.process(flow, 'response');
    runPassiveScan(flow);
  });
  engine.on('intercept', (flow) => {
    send('evt:intercept', flow);
  });
  engine.on('ws-open', (conn) => {
    store.addWs(conn);
    send('evt:ws-open', {
      id: conn.id,
      ts: conn.ts,
      url: conn.url,
      host: conn.host,
    });
  });
  engine.on('ws-message', (connId, frame) => {
    store.addWsMessage(connId, frame);
    send('evt:ws-message', { connId, frame });
  });
  engine.on('ws-close', (connId) => {
    store.closeWs(connId);
    send('evt:ws-close', connId);
  });
  engine.on('status', (state) => {
    send('evt:status', state);
    // Keep the extension routing through the proxy's actual bound port.
    if (engine && engine.port) extensionBridge.setProxyPort(engine.port);
  });
  engine.on('error', (msg) => send('evt:error', msg));
}

// Forward feature-engine events to the renderer.
function wireFeatureEvents() {
  intruder.on('status', (s) => send('evt:intruder-status', s));
  intruder.on('error', (m) => send('evt:error', m));
  intruder.on('intruder-progress', (p) => send('evt:intruder-progress', p));
  intruder.on('intruder-result', (r) => send('evt:intruder-result', r));
  intruder.on('intruder-done', (d) => send('evt:intruder-done', d));

  sequencer.on('seq-progress', (p) => send('evt:seq-progress', p));
  sequencer.on('seq-done', (p) => send('evt:seq-done', p));
  sequencer.on('error', (m) => send('evt:error', m));

  discovery.on('disc-result', (p) => send('evt:disc-result', p));
  discovery.on('disc-progress', (p) => send('evt:disc-progress', p));
  discovery.on('disc-done', (p) => send('evt:disc-done', p));

  scope.on('changed', (rules) => send('evt:scope-changed', rules));

  collaborator.on('interaction', (rec) => send('evt:collab-interaction', rec));
  collaborator.on('status', (s) => send('evt:collab-status', s));
  collaborator.on('error', (m) => send('evt:error', m));

  mail.on('account', (a) => send('evt:mail-account', a));
  mail.on('message', (m) => send('evt:mail-message', m));
  mail.on('status', (s) => send('evt:mail-status', s));
  mail.on('error', (m) => send('evt:error', m));

  pluginHost.on('log', (l) => send('evt:plugin-log', l));
  pluginHost.on('finding', (f) => {
    send('evt:plugin-finding', f);
    // Mirror plugin findings into the aggregated, persistent Findings store so
    // they show up in the Findings tab for triage alongside agent findings.
    findings.add({
      source: 'plugin',
      origin: f.plugin || 'plugin',
      title: f.title,
      severity: f.severity,
      detail: f.detail,
      flowId: f.flowId,
    });
  });
  pluginHost.on('changed', () => send('evt:plugin-changed'));

  findings.on('finding', (f) => send('evt:finding', f));
  findings.on('changed', () => send('evt:finding-changed'));
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    minWidth: 900,
    minHeight: 600,
    backgroundColor: '#ffffff',
    titleBarStyle: 'hiddenInset',
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload', 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });
  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  // Forward renderer console + crashes to the main stdout for debugging.
  mainWindow.webContents.on('console-message', (...a) => {
    const d = a[a.length - 1];
    if (d && typeof d === 'object') {
      console.log(`[renderer:${d.level}] ${d.message} (${d.sourceId || ''}:${d.lineNumber || ''})`);
    } else {
      console.log('[renderer]', a[1], a[2], `(${a[4] || ''}:${a[3] || ''})`);
    }
  });
  mainWindow.webContents.on('preload-error', (_e, p, err) =>
    console.log('[preload-error]', p, err && err.stack)
  );
  mainWindow.webContents.on('render-process-gone', (_e, d) =>
    console.log('[render-process-gone]', JSON.stringify(d))
  );
  if (process.argv.includes('--dev')) {
    mainWindow.webContents.openDevTools({ mode: 'detach' });
  }
  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

function buildMenu() {
  const template = [
    { role: 'appMenu' },
    { role: 'editMenu' },
    {
      label: 'Proxy',
      submenu: [
        { label: 'Reveal CA Certificate in Finder', click: () => revealCa() },
        {
          label: 'Copy CA Certificate Path',
          click: () => clipboard.writeText(engine ? engine.caPath() : ''),
        },
        { type: 'separator' },
        {
          label: 'Clear History',
          click: () => {
            store.clear();
            send('evt:cleared');
          },
        },
      ],
    },
    {
      // Custom View menu WITHOUT Reload (Cmd+R) / Force Reload (Cmd+Shift+R),
      // so those accelerators are free for the in-app shortcuts.
      label: 'View',
      submenu: [
        { role: 'toggleDevTools' },
        { type: 'separator' },
        { role: 'resetZoom' },
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { type: 'separator' },
        { role: 'togglefullscreen' },
      ],
    },
    { role: 'windowMenu' },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function revealCa() {
  const p = engine ? engine.caPath() : path.join(CA_DIR, 'certs', 'ca.pem');
  if (fs.existsSync(p)) {
    shell.showItemInFolder(p);
  } else {
    dialog.showMessageBox(mainWindow, {
      type: 'info',
      message: 'CA not generated yet',
      detail:
        'Start the proxy once so the CA certificate is generated, then try again.\n\nExpected location:\n' +
        p,
    });
  }
}

// ----------------------------- IPC -----------------------------
function registerIpc() {
  ipcMain.handle('proxy:start', async () => {
    if (!engine) createEngine();
    await engine.start();
    return engine.state();
  });
  ipcMain.handle('proxy:stop', async () => {
    if (engine) await engine.stop();
    return engine ? engine.state() : { running: false };
  });
  ipcMain.handle('proxy:status', async () =>
    engine ? engine.state() : { running: false, port: settings.port }
  );
  ipcMain.handle('proxy:setIntercept', async (_e, enabled) => {
    if (engine) engine.setIntercept(enabled);
    return engine ? engine.state() : null;
  });
  ipcMain.handle('intercept:resolve', async (_e, { flowId, decision, edited }) =>
    engine ? engine.resolveIntercept(flowId, decision, edited) : false
  );

  ipcMain.handle('flows:list', async () =>
    store.listFlows().map((f) => ({ ...f, inScope: scope.inScope(f.url) }))
  );
  ipcMain.handle('flows:get', async (_e, id) => store.getFlow(id));
  ipcMain.handle('flows:delete', async (_e, ids) => store.removeFlows(Array.isArray(ids) ? ids : []));
  ipcMain.handle('flows:clear', async () => {
    store.clear();
    return true;
  });

  ipcMain.handle('ws:list', async () => store.listWs());
  ipcMain.handle('ws:get', async (_e, id) => store.getWs(id));

  ipcMain.handle('repeater:send', async (_e, spec) => sendRequest(spec));
  ipcMain.handle('wsr:connect', async (_e, { id, url, headers }) => wsRepeater.connect(id, { url, headers }));
  ipcMain.handle('wsr:send', async (_e, { id, data, binary }) => wsRepeater.send(id, data, { binary }));
  ipcMain.handle('wsr:close', async (_e, id) => wsRepeater.close(id));

  // ----------------------------- Intruder -----------------------------
  ipcMain.handle('intruder:count', async (_e, { attackType, template, payloadSets }) => {
    const { positions } = Intruder.parseTemplate(template);
    return {
      positions: positions.length,
      total: intruder.countRequests(attackType, positions, payloadSets),
    };
  });
  ipcMain.handle('intruder:start', async (_e, opts) => intruder.start(opts));
  ipcMain.handle('intruder:stop', async (_e, attackId) => intruder.stop(attackId));
  ipcMain.handle('intruder:result', async (_e, { attackId, index }) =>
    intruder.getResult(attackId, index)
  );

  // ----------------------------- Sequencer -----------------------------
  ipcMain.handle('sequencer:start', async (_e, opts) => sequencer.start(opts));
  ipcMain.handle('sequencer:stop', async (_e, { jobId }) => sequencer.stop(jobId));
  ipcMain.handle('sequencer:tokens', async (_e, { jobId }) =>
    sequencer.getTokens(jobId)
  );

  // ------------------------- Content discovery -------------------------
  ipcMain.handle('discovery:start', async (_e, opts) => discovery.start(opts));
  ipcMain.handle('discovery:stop', async (_e, jobId) => discovery.stop(jobId));
  ipcMain.handle('discovery:results', async (_e, jobId) =>
    discovery.getResults(jobId)
  );

  // ------------------------------ Scope --------------------------------
  ipcMain.handle('scope:list', async () => scope.list());
  ipcMain.handle('scope:add', async (_e, rule) => {
    const r = scope.add(rule);
    return { ok: !r.error, rule: r, rules: scope.list() };
  });
  ipcMain.handle('scope:remove', async (_e, id) => {
    scope.remove(id);
    return scope.list();
  });
  ipcMain.handle('scope:toggle', async (_e, { id, enabled }) => {
    scope.setEnabled(id, enabled);
    return scope.list();
  });
  ipcMain.handle('scope:check', async (_e, url) => scope.inScope(url));

  // -------------------------- Match & Replace --------------------------
  ipcMain.handle('matchrepl:list', async () => matchReplace.list());
  ipcMain.handle('matchrepl:add', async (_e, rule) => matchReplace.add(rule));
  ipcMain.handle('matchrepl:update', async (_e, { id, patch }) =>
    matchReplace.update(id, patch)
  );
  ipcMain.handle('matchrepl:remove', async (_e, id) => matchReplace.remove(id));
  ipcMain.handle('matchrepl:toggle', async (_e, { id, enabled }) =>
    matchReplace.setEnabled(id, enabled)
  );

  // ---------------------------- Collaborator ---------------------------
  ipcMain.handle('collab:status', async () => collaborator.state());
  ipcMain.handle('collab:start', async () => collaborator.start());
  ipcMain.handle('collab:stop', async () => collaborator.stop());
  ipcMain.handle('collab:generate', async () => collaborator.generatePayload());
  ipcMain.handle('collab:list', async () => collaborator.list());
  ipcMain.handle('collab:get', async (_e, id) => collaborator.getInteraction(id));

  // ------------------------------- Mail --------------------------------
  ipcMain.handle('mail:status', async () => mail.state());
  ipcMain.handle('mail:create', async (_e, opts) => {
    try { return await mail.createAccount(opts || {}); }
    catch (e) { return { error: e.message || String(e) }; }
  });
  ipcMain.handle('mail:accounts', async () => mail.listAccounts());
  ipcMain.handle('mail:messages', async (_e, accountId) => mail.getMessages(accountId));
  ipcMain.handle('mail:message', async (_e, { accountId, messageId }) => mail.getMessage(accountId, messageId));
  ipcMain.handle('mail:poll', async (_e, accountId) => {
    try { return { ok: true, fresh: (await mail.poll(accountId)).length }; }
    catch (e) { return { error: e.message || String(e) }; }
  });
  ipcMain.handle('mail:delete', async (_e, accountId) => mail.deleteAccount(accountId));

  // ------------------------- Export / import ---------------------------
  ipcMain.handle('export:json', async () => {
    const data = exporter.toJSON(store.flows);
    const res = await exporter.saveDialog({
      window: mainWindow,
      defaultName: 'proxy-history.json',
      data,
      filters: [{ name: 'JSON', extensions: ['json'] }],
    });
    return { ok: !res.canceled, path: res.filePath, count: store.flows.length };
  });
  ipcMain.handle('export:har', async () => {
    const data = JSON.stringify(exporter.toHAR(store.flows), null, 2);
    const res = await exporter.saveDialog({
      window: mainWindow,
      defaultName: 'proxy-history.har',
      data,
      filters: [{ name: 'HAR 1.2', extensions: ['har', 'json'] }],
    });
    return { ok: !res.canceled, path: res.filePath, count: store.flows.length };
  });
  ipcMain.handle('import:json', async () => {
    const res = await exporter.openDialog({
      window: mainWindow,
      filters: [{ name: 'JSON', extensions: ['json'] }],
    });
    if (res.canceled) return { ok: false, canceled: true, count: 0 };
    let flows;
    try {
      flows = exporter.fromJSON(res.text);
    } catch (e) {
      return { ok: false, error: e.message, count: 0 };
    }
    let added = 0;
    for (const flow of flows) {
      store.addFlow(flow);
      send('evt:flow', summaryWithScope(flow));
      added += 1;
    }
    return { ok: true, count: added, path: res.filePath };
  });

  // ------------------------------ Browser ------------------------------
  ipcMain.handle('browser:list', async () => browser.detect());
  ipcMain.handle('browser:open', async (_e, opts = {}) => {
    if (!engine) createEngine();
    let warning = null;
    if (!engine.running) {
      try {
        await engine.start();
      } catch (e) {
        // Port already in use likely means a proxy is already listening there,
        // so the browser can still route through it. Open anyway and warn.
        warning = 'Proxy did not start (' + e.message + '). Opening browser anyway.';
      }
    }
    // Use the SAME CDP-controllable browser the Build agent drives (shared
    // profile + remote-debugging port), so one testing browser serves both the
    // manual "Open browser" button and the agent's crawl/navigate/click.
    const res = await browser.launchAgent({
      port: engine.port || settings.port || 8080,
      binaryPath: opts.binaryPath || settings.browser,
      startUrl: opts.startUrl,
      cdpPort: browser.CDP_PORT,
    });
    if (warning && res.ok) res.warning = warning;
    return res;
  });

  // --------------------------- Chrome extension ---------------------------
  // The ProxyAudit extension turns the user's own Chrome into the agent's
  // browser: Claude build sends it where to go / what to do, it does the
  // visiting and info-gathering and (optionally) routes through our proxy.
  ipcMain.handle('extension:status', async () => extensionBridge.status());
  ipcMain.handle('extension:dir', async () => extensionDir());
  ipcMain.handle('extension:reveal', async () => {
    const dir = extensionDir();
    try { shell.showItemInFolder(path.join(dir, 'manifest.json')); return { ok: true, dir }; }
    catch (e) { return { ok: false, error: e.message, dir }; }
  });
  ipcMain.handle('extension:setProxyRouting', async (_e, on) => {
    extensionBridge.autoProxy = on !== false;
    if (!engine) createEngine();
    extensionBridge.setProxyPort(engine.port || settings.port || 8080, extensionBridge.autoProxy);
    return extensionBridge.status();
  });

  // --------------------------- Mobile interception ---------------------------
  // Intercept a phone's traffic: bind the proxy to the LAN, point the phone's
  // Wi-Fi proxy at this machine, and install the CA via http://proxyaudit.
  function lanAddresses() {
    const out = [];
    const ifaces = os.networkInterfaces();
    for (const name of Object.keys(ifaces)) {
      for (const ni of ifaces[name] || []) {
        if (ni.family === 'IPv4' && !ni.internal) out.push({ iface: name, address: ni.address });
      }
    }
    return out;
  }
  function mobileInfo() {
    const port = (engine && engine.port) || settings.port || 8080;
    return {
      enabled: !!settings.mobileLan,
      running: !!(engine && engine.running),
      boundHost: engine ? engine.host : (settings.mobileLan ? '0.0.0.0' : '127.0.0.1'),
      port,
      lan: lanAddresses(),
      certHosts: ['proxyaudit', 'mitm.it', 'burp'],
      certPort: certServer.port, // direct cert-download server (null if off)
    };
  }
  ipcMain.handle('mobile:info', async () => mobileInfo());
  ipcMain.handle('mobile:setLan', async (_e, on) => {
    settings.mobileLan = !!on;
    saveSettings();
    // Re-bind the proxy on the new interface if it is running.
    if (engine) {
      const wasRunning = engine.running;
      try { await engine.stop(); } catch (_) {}
      engine.setHost(settings.mobileLan ? '0.0.0.0' : '127.0.0.1');
      if (wasRunning) { try { await engine.start(); } catch (e) { send('evt:error', 'Could not rebind proxy: ' + e.message); } }
    }
    // Start/stop the standalone LAN cert server.
    if (settings.mobileLan) {
      try { await certServer.start('0.0.0.0'); } catch (e) { send('evt:error', 'Cert server failed: ' + e.message); }
    } else {
      await certServer.stop();
    }
    return mobileInfo();
  });

  // --------------------------- CA + settings ---------------------------
  ipcMain.handle('ca:path', async () =>
    engine ? engine.caPath() : path.join(CA_DIR, 'certs', 'ca.pem')
  );
  ipcMain.handle('ca:reveal', async () => {
    revealCa();
    return true;
  });
  ipcMain.handle('settings:get', async () => settings);
  ipcMain.handle('settings:set', async (_e, patch) => {
    settings = { ...settings, ...patch };
    saveSettings();
    if (engine && patch.port) engine.port = patch.port;
    return settings;
  });

  // ------------------------------- Audit -------------------------------
  // ----------------------------- Build / plugins ----------------------
  ipcMain.handle('plugins:list', async () => pluginHost.list());
  ipcMain.handle('plugins:read', async (_e, name) => pluginHost.read(name));
  ipcMain.handle('plugins:save', async (_e, { name, code }) => pluginHost.save(name, code));
  ipcMain.handle('plugins:delete', async (_e, name) => pluginHost.remove(name));
  ipcMain.handle('plugins:toggle', async (_e, { name, enabled }) =>
    pluginHost.setEnabled(name, enabled)
  );
  ipcMain.handle('plugins:template', async () => pluginHost.template());
  ipcMain.handle('plugins:run', async (_e, { code }) =>
    pluginHost.runCode(code, store.flows)
  );
  ipcMain.handle('plugins:findings', async () => pluginHost.listFindings());
  ipcMain.handle('plugins:clearFindings', async () => {
    pluginHost.clearFindings();
    return true;
  });

  // --------------------------- Findings triage ------------------------
  ipcMain.handle('findings:list', async () => findings.list());
  ipcMain.handle('findings:add', async (_e, f) => findings.add(f || {}));
  ipcMain.handle('findings:setStatus', async (_e, { id, status }) => findings.setStatus(id, status));
  ipcMain.handle('findings:remove', async (_e, id) => findings.remove(id));
  ipcMain.handle('findings:clear', async () => {
    findings.clear();
    scanner.reset(); // let a fresh scan re-report passive issues
    return true;
  });

  // ------------------------- Build: Claude agent ----------------------
  ipcMain.handle('assistant:send', async (_e, { turnId, message, sessionId, model, agentMode }) =>
    assistant.chat({
      turnId,
      message,
      sessionId,
      model, // '' / undefined => assistant uses the account default
      agentMode,
      onEvent: (event) => send('evt:assistant-event', { turnId, event }),
    })
  );
  ipcMain.handle('assistant:stop', async (_e, turnId) => assistant.stop(turnId));
  ipcMain.handle('assistant:workspace', async () => assistant.workspace);
  ipcMain.handle('models:list', async (_e, force) => models.list(force));

  // ------------------------- Build: chat history ----------------------
  ipcMain.handle('chats:list', async () => chatStore.list());
  ipcMain.handle('chats:create', async (_e, title) => chatStore.create(title));
  ipcMain.handle('chats:get', async (_e, id) => chatStore.get(id));
  ipcMain.handle('chats:rename', async (_e, { id, title }) => chatStore.rename(id, title));
  ipcMain.handle('chats:delete', async (_e, id) => chatStore.remove(id));
  ipcMain.handle('chats:clear', async () => chatStore.clear());
  ipcMain.handle('chats:append', async (_e, { id, message }) => chatStore.appendMessage(id, message));
  ipcMain.handle('chats:setSession', async (_e, { id, sessionId }) => chatStore.setSession(id, sessionId));

  // ------------------------- Claude account auth ----------------------
  ipcMain.handle('auth:status', async () => auth.status());
  ipcMain.handle('auth:login', async () =>
    auth.login((line) => send('evt:auth-login', line))
  );
  ipcMain.handle('auth:logout', async () => auth.logout());

  ipcMain.handle('audit:check', async () => auditor.checkAuth());
  ipcMain.handle('audit:endpoint', async (_e, { jobId, flowId }) => {
    const flow = store.getFlow(flowId);
    if (!flow) return { error: 'Flow not found' };
    return runAuditJob(jobId, () =>
      auditor.auditEndpoint(flow, {
        model: settings.model,
        onDelta: (t) => send('evt:audit-delta', { jobId, text: t }),
      })
    );
  });
  ipcMain.handle('audit:js', async (_e, { jobId, flowId }) => {
    const flow = store.getFlow(flowId);
    if (!flow || !flow.response) return { error: 'Flow/response not found' };
    return runAuditJob(jobId, () =>
      auditor.auditJs(flow.url, flow.response.body, {
        model: settings.model,
        onDelta: (t) => send('evt:audit-delta', { jobId, text: t }),
      })
    );
  });
  ipcMain.handle('audit:allJs', async (_e, { jobId }) => {
    const files = store.jsFiles();
    send('evt:audit-delta', {
      jobId,
      text: `Found ${files.length} distinct JavaScript file(s) in history.\n\n`,
    });
    const results = [];
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      send('evt:audit-delta', {
        jobId,
        text: `\n\n---\n## [${i + 1}/${files.length}] ${f.url}\n\n`,
      });
      try {
        const r = await auditor.auditJs(f.url, f.content, {
          model: settings.model,
          onDelta: (t) => send('evt:audit-delta', { jobId, text: t }),
        });
        results.push({ url: f.url, ...r });
      } catch (e) {
        send('evt:audit-delta', { jobId, text: `\n[error] ${e.message}\n` });
        results.push({ url: f.url, error: e.message });
      }
    }
    send('evt:audit-done', { jobId, result: { files: results.length } });
    return { files: results.length };
  });
}

async function runAuditJob(jobId, fn) {
  try {
    const result = await fn();
    send('evt:audit-done', { jobId, result });
    return result;
  } catch (e) {
    const msg = String(e && e.message ? e.message : e);
    send('evt:audit-done', { jobId, result: { error: msg } });
    return { error: msg };
  }
}

// --------------------------- lifecycle --------------------------
app.whenReady().then(() => {
  createEngine();
  wireFeatureEvents();
  registerIpc();
  buildMenu();
  createWindow();
  // If device/mobile access was left on, bring the LAN cert server back up.
  if (settings.mobileLan) {
    certServer.start('0.0.0.0').catch((e) => console.error('[certserver]', e && e.message));
  }
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (engine) engine.stop();
  if (collaborator) collaborator.stop();
  if (mail) mail.stop();
  wsRepeater.closeAll();
  if (process.platform !== 'darwin') app.quit();
});
