'use strict';

/**
 * Persistent findings store. Aggregates security findings from every source —
 * the Build agent (via its report_finding tool), plugins (PluginHost), and
 * manual entries from the UI — into one triage list the reviewer keeps across
 * restarts. Deliberately simple: a flat JSON file under ~/.proxyaudit, mirroring
 * how PluginHost persists its enabled set and ChatStore persists chats.
 *
 * Each finding: { id, ts, source, origin, title, severity, detail, status,
 *   evidence: { flowId, collaboratorId, request } }
 *   - source:   'agent' | 'plugin' | 'manual'
 *   - origin:   free label (plugin name, agent, auditor…)
 *   - severity: Critical | High | Medium | Low | Info
 *   - status:   needs-review | confirmed | false-positive  (the human verdict)
 *
 * Events: 'finding' (a new finding was added), 'changed' (status set / removed /
 * cleared). main.js forwards these to the renderer as evt:finding /
 * evt:finding-changed.
 */
const { EventEmitter } = require('events');
const fs = require('fs');
const os = require('os');
const path = require('path');

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const SEVERITY_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
const STATUSES = ['needs-review', 'confirmed', 'false-positive'];

function normSeverity(s) {
  const t = String(s == null ? '' : s).trim().toLowerCase();
  for (const sev of SEVERITIES) if (sev.toLowerCase() === t) return sev;
  if (t === 'informational' || t === 'information' || t === 'none' || t === '') return 'Info';
  if (t === 'moderate' || t === 'med') return 'Medium';
  if (t === 'crit') return 'Critical';
  return 'Info';
}

function normStatus(s) {
  const t = String(s == null ? '' : s).trim().toLowerCase();
  return STATUSES.includes(t) ? t : 'needs-review';
}

class FindingsStore extends EventEmitter {
  constructor(opts = {}) {
    super();
    this.dir = opts.dir || path.join(os.homedir(), '.proxyaudit');
    this.file = opts.file || path.join(this.dir, 'findings.json');
    this.limit = opts.limit || 5000;
    this.findings = [];
    this.nextId = 1;
    this._load();
  }

  _load() {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (Array.isArray(raw.findings)) this.findings = raw.findings;
      const maxId = this.findings.reduce((m, f) => Math.max(m, f.id || 0), 0);
      this.nextId = Math.max(raw.nextId || 1, maxId + 1);
    } catch (_) {
      this.findings = [];
      this.nextId = 1;
    }
  }

  _save() {
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      fs.writeFileSync(this.file, JSON.stringify({ nextId: this.nextId, findings: this.findings }));
    } catch (_) {
      /* best-effort persistence; losing the file must not crash the app */
    }
  }

  add(f = {}) {
    const ev = f.evidence || {};
    const finding = {
      id: this.nextId++,
      ts: f.ts || Date.now(),
      source: f.source || 'manual',
      origin: String(f.origin || '').slice(0, 200),
      title: String(f.title || 'Finding').slice(0, 300),
      severity: normSeverity(f.severity),
      detail: String(f.detail || '').slice(0, 20000),
      status: normStatus(f.status),
      evidence: {
        flowId: ev.flowId != null ? ev.flowId : (f.flowId != null ? f.flowId : null),
        collaboratorId:
          ev.collaboratorId != null ? ev.collaboratorId : (f.collaboratorId != null ? f.collaboratorId : null),
        request: String(ev.request || f.request || '').slice(0, 20000),
      },
    };
    this.findings.push(finding);
    if (this.findings.length > this.limit) this.findings.shift();
    this._save();
    this.emit('finding', finding);
    return finding;
  }

  get(id) {
    return this.findings.find((f) => f.id === Number(id)) || null;
  }

  list() {
    return this.findings.slice();
  }

  setStatus(id, status) {
    const f = this.get(id);
    if (!f) return null;
    f.status = normStatus(status);
    this._save();
    this.emit('changed', f);
    return f;
  }

  remove(id) {
    const i = this.findings.findIndex((f) => f.id === Number(id));
    if (i < 0) return false;
    this.findings.splice(i, 1);
    this._save();
    this.emit('changed', null);
    return true;
  }

  clear() {
    this.findings = [];
    this._save();
    this.emit('changed', null);
  }
}

module.exports = { FindingsStore, SEVERITIES, SEVERITY_RANK, STATUSES };
