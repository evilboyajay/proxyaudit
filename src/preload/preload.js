'use strict';

const { contextBridge, ipcRenderer } = require('electron');

// Whitelisted event channels the renderer may subscribe to.
const EVENTS = [
  'evt:flow',
  'evt:flow-update',
  'evt:intercept',
  'evt:ws-open',
  'evt:ws-message',
  'evt:ws-close',
  'evt:wsr-state',
  'evt:wsr-frame',
  'evt:status',
  'evt:error',
  'evt:audit-delta',
  'evt:audit-done',
  'evt:cleared',
  // Intruder
  'evt:intruder-status',
  'evt:intruder-progress',
  'evt:intruder-result',
  'evt:intruder-done',
  // Sequencer
  'evt:seq-progress',
  'evt:seq-done',
  // Content discovery
  'evt:disc-progress',
  'evt:disc-result',
  'evt:disc-done',
  // Scope
  'evt:scope-changed',
  // Collaborator
  'evt:collab-interaction',
  'evt:collab-status',
  // Mail (disposable mailboxes)
  'evt:mail-account',
  'evt:mail-message',
  'evt:mail-status',
  // Claude account auth
  'evt:auth-login',
  // Build / plugins
  'evt:plugin-log',
  'evt:plugin-finding',
  'evt:plugin-changed',
  // Findings triage
  'evt:finding',
  'evt:finding-changed',
  // Build: Claude agent
  'evt:assistant-event',
  // Build agent → Repeater / Intruder staging
  'evt:assistant-to-repeater',
  'evt:assistant-to-intruder',
  // Chrome extension bridge
  'extension:status',
];

contextBridge.exposeInMainWorld('api', {
  // Proxy control
  startProxy: () => ipcRenderer.invoke('proxy:start'),
  stopProxy: () => ipcRenderer.invoke('proxy:stop'),
  proxyStatus: () => ipcRenderer.invoke('proxy:status'),
  setIntercept: (enabled) => ipcRenderer.invoke('proxy:setIntercept', enabled),
  resolveIntercept: (flowId, decision, edited) =>
    ipcRenderer.invoke('intercept:resolve', { flowId, decision, edited }),

  // History
  listFlows: () => ipcRenderer.invoke('flows:list'),
  getFlow: (id) => ipcRenderer.invoke('flows:get', id),
  clearFlows: () => ipcRenderer.invoke('flows:clear'),
  deleteFlows: (ids) => ipcRenderer.invoke('flows:delete', ids),

  // WebSocket
  listWs: () => ipcRenderer.invoke('ws:list'),
  getWs: (id) => ipcRenderer.invoke('ws:get', id),

  // Repeater
  sendRequest: (spec) => ipcRenderer.invoke('repeater:send', spec),
  // WebSocket Repeater
  wsrConnect: (id, url, headers) => ipcRenderer.invoke('wsr:connect', { id, url, headers }),
  wsrSend: (id, data, binary) => ipcRenderer.invoke('wsr:send', { id, data, binary }),
  wsrClose: (id) => ipcRenderer.invoke('wsr:close', id),

  // Intruder
  intruderCount: (spec) => ipcRenderer.invoke('intruder:count', spec),
  intruderStart: (opts) => ipcRenderer.invoke('intruder:start', opts),
  intruderStop: (attackId) => ipcRenderer.invoke('intruder:stop', attackId),
  intruderResult: (attackId, index) =>
    ipcRenderer.invoke('intruder:result', { attackId, index }),

  // Sequencer
  startSequencer: (opts) => ipcRenderer.invoke('sequencer:start', opts),
  stopSequencer: (jobId) => ipcRenderer.invoke('sequencer:stop', { jobId }),
  getSeqTokens: (jobId) => ipcRenderer.invoke('sequencer:tokens', { jobId }),

  // Content discovery
  startDiscovery: (opts) => ipcRenderer.invoke('discovery:start', opts),
  stopDiscovery: (jobId) => ipcRenderer.invoke('discovery:stop', jobId),
  discoveryResults: (jobId) => ipcRenderer.invoke('discovery:results', jobId),

  // Scope
  scopeList: () => ipcRenderer.invoke('scope:list'),
  scopeAdd: (rule) => ipcRenderer.invoke('scope:add', rule),
  scopeRemove: (id) => ipcRenderer.invoke('scope:remove', id),
  scopeToggle: (id, enabled) => ipcRenderer.invoke('scope:toggle', { id, enabled }),
  scopeCheck: (url) => ipcRenderer.invoke('scope:check', url),

  // Match & Replace
  mrList: () => ipcRenderer.invoke('matchrepl:list'),
  mrAdd: (rule) => ipcRenderer.invoke('matchrepl:add', rule),
  mrUpdate: (id, patch) => ipcRenderer.invoke('matchrepl:update', { id, patch }),
  mrRemove: (id) => ipcRenderer.invoke('matchrepl:remove', id),
  mrToggle: (id, enabled) => ipcRenderer.invoke('matchrepl:toggle', { id, enabled }),

  // Collaborator
  collabStatus: () => ipcRenderer.invoke('collab:status'),
  collabStart: () => ipcRenderer.invoke('collab:start'),
  collabStop: () => ipcRenderer.invoke('collab:stop'),
  collabGenerate: () => ipcRenderer.invoke('collab:generate'),
  collabList: () => ipcRenderer.invoke('collab:list'),
  collabGet: (id) => ipcRenderer.invoke('collab:get', id),

  // Mail (disposable mailboxes via mail.tm)
  mailStatus: () => ipcRenderer.invoke('mail:status'),
  mailCreate: (opts) => ipcRenderer.invoke('mail:create', opts || {}),
  mailAccounts: () => ipcRenderer.invoke('mail:accounts'),
  mailMessages: (accountId) => ipcRenderer.invoke('mail:messages', accountId),
  mailMessage: (accountId, messageId) => ipcRenderer.invoke('mail:message', { accountId, messageId }),
  mailPoll: (accountId) => ipcRenderer.invoke('mail:poll', accountId),
  mailDelete: (accountId) => ipcRenderer.invoke('mail:delete', accountId),

  // Export / import
  exportJson: () => ipcRenderer.invoke('export:json'),
  exportHar: () => ipcRenderer.invoke('export:har'),
  importJson: () => ipcRenderer.invoke('import:json'),

  // Browser
  listBrowsers: () => ipcRenderer.invoke('browser:list'),
  openBrowser: (opts) => ipcRenderer.invoke('browser:open', opts || {}),

  // Chrome extension (user's own Chrome as the agent's browser)
  extensionStatus: () => ipcRenderer.invoke('extension:status'),
  extensionDir: () => ipcRenderer.invoke('extension:dir'),
  extensionReveal: () => ipcRenderer.invoke('extension:reveal'),
  extensionSetProxyRouting: (on) => ipcRenderer.invoke('extension:setProxyRouting', on),

  // Mobile interception (intercept a phone's traffic over the LAN)
  mobileInfo: () => ipcRenderer.invoke('mobile:info'),
  mobileSetLan: (on) => ipcRenderer.invoke('mobile:setLan', on),

  // CA + settings
  caPath: () => ipcRenderer.invoke('ca:path'),
  revealCa: () => ipcRenderer.invoke('ca:reveal'),
  getSettings: () => ipcRenderer.invoke('settings:get'),
  setSettings: (patch) => ipcRenderer.invoke('settings:set', patch),

  // Build / plugins
  pluginsList: () => ipcRenderer.invoke('plugins:list'),
  pluginRead: (name) => ipcRenderer.invoke('plugins:read', name),
  pluginSave: (name, code) => ipcRenderer.invoke('plugins:save', { name, code }),
  pluginDelete: (name) => ipcRenderer.invoke('plugins:delete', name),
  pluginToggle: (name, enabled) => ipcRenderer.invoke('plugins:toggle', { name, enabled }),
  pluginTemplate: () => ipcRenderer.invoke('plugins:template'),
  pluginRun: (code) => ipcRenderer.invoke('plugins:run', { code }),
  pluginFindings: () => ipcRenderer.invoke('plugins:findings'),
  pluginClearFindings: () => ipcRenderer.invoke('plugins:clearFindings'),

  // Findings triage
  findingsList: () => ipcRenderer.invoke('findings:list'),
  findingsAdd: (f) => ipcRenderer.invoke('findings:add', f),
  findingsSetStatus: (id, status) => ipcRenderer.invoke('findings:setStatus', { id, status }),
  findingsRemove: (id) => ipcRenderer.invoke('findings:remove', id),
  findingsClear: () => ipcRenderer.invoke('findings:clear'),

  // Build: Claude agent
  assistantSend: (opts) => ipcRenderer.invoke('assistant:send', opts),
  assistantStop: (turnId) => ipcRenderer.invoke('assistant:stop', turnId),
  assistantWorkspace: () => ipcRenderer.invoke('assistant:workspace'),
  listModels: (force) => ipcRenderer.invoke('models:list', force),

  // Build: chat history
  chatsList: () => ipcRenderer.invoke('chats:list'),
  chatCreate: (title) => ipcRenderer.invoke('chats:create', title),
  chatGet: (id) => ipcRenderer.invoke('chats:get', id),
  chatRename: (id, title) => ipcRenderer.invoke('chats:rename', { id, title }),
  chatDelete: (id) => ipcRenderer.invoke('chats:delete', id),
  chatsClear: () => ipcRenderer.invoke('chats:clear'),
  chatAppend: (id, message) => ipcRenderer.invoke('chats:append', { id, message }),
  chatSetSession: (id, sessionId) => ipcRenderer.invoke('chats:setSession', { id, sessionId }),

  // Claude account auth
  authStatus: () => ipcRenderer.invoke('auth:status'),
  authLogin: () => ipcRenderer.invoke('auth:login'),
  authLogout: () => ipcRenderer.invoke('auth:logout'),

  // Audit
  checkAuth: () => ipcRenderer.invoke('audit:check'),
  auditEndpoint: (jobId, flowId) =>
    ipcRenderer.invoke('audit:endpoint', { jobId, flowId }),
  auditJs: (jobId, flowId) => ipcRenderer.invoke('audit:js', { jobId, flowId }),
  auditAllJs: (jobId) => ipcRenderer.invoke('audit:allJs', { jobId }),

  // Events
  on: (channel, handler) => {
    if (!EVENTS.includes(channel)) return () => {};
    const listener = (_e, payload) => handler(payload);
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  },
});
