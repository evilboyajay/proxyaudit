'use strict';

const crypto = require('crypto');
const { EventEmitter } = require('events');

/**
 * Disposable-mailbox service backed by mail.tm.
 *
 * Creates throwaway email accounts, polls their inboxes, and surfaces received
 * messages. Built for the authorized-pentest workflow where the Build agent (or
 * the tester) needs a real, receivable inbox to register accounts on a target
 * under test and read back confirmation / verification / password-reset emails
 * — including auto-extracting the verification link from a message body.
 *
 * mail.tm is a free public temp-mail API (https://docs.mail.tm). It is HTTP/JSON
 * with JSON-LD envelopes (fields live under "hydra:member"). Rate limit is ~8
 * QPS; we poll gently and serialise per-account fetches.
 *
 * Events: 'account' (new mailbox), 'message' ({accountId, address, message}),
 *         'status' (state), 'error' (message)
 */

const BASE = 'https://api.mail.tm';
const POLL_MS = 6000;      // inbox poll cadence
const REQ_TIMEOUT = 15000; // per-request timeout
const VERIFY_HINT = /(verif|confirm|activat|validat|token|magic|sign[\s-]?up|password|reset|unlock|auth|login|account)/i;

class Mail extends EventEmitter {
  constructor() {
    super();
    this.accounts = new Map();  // id -> { id, address, password, token, createdAt, messages[], _ids:Set }
    this.domainCache = null;    // { names:[], at }
    this._poller = null;
    this._polling = false;
    this._seq = 0;
  }

  // ------------------------------- HTTP ------------------------------------
  async _api(method, pathname, { token, body } = {}) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), REQ_TIMEOUT);
    try {
      const res = await fetch(BASE + pathname, {
        method,
        headers: {
          accept: 'application/ld+json, application/json',
          ...(body != null ? { 'content-type': 'application/json' } : {}),
          ...(token ? { authorization: 'Bearer ' + token } : {}),
        },
        body: body != null ? JSON.stringify(body) : undefined,
        signal: ctrl.signal,
      });
      const text = await res.text();
      let json = null;
      try { json = text ? JSON.parse(text) : null; } catch (_) { /* non-JSON */ }
      if (!res.ok) {
        const msg = (json && (json['hydra:description'] || json.detail || json.message)) ||
          `HTTP ${res.status}`;
        const err = new Error(msg);
        err.status = res.status;
        throw err;
      }
      return json;
    } finally {
      clearTimeout(t);
    }
  }

  static _members(json) {
    if (!json) return [];
    if (Array.isArray(json['hydra:member'])) return json['hydra:member'];
    if (Array.isArray(json)) return json;
    return [];
  }

  // --------------------------- domains / creation --------------------------
  async domains() {
    if (this.domainCache && Date.now() - this.domainCache.at < 300000) return this.domainCache.names;
    const json = await this._api('GET', '/domains?page=1');
    const names = Mail._members(json)
      .filter((d) => d && d.isActive !== false)
      .map((d) => d.domain)
      .filter(Boolean);
    this.domainCache = { names, at: Date.now() };
    return names;
  }

  static _rand(n) {
    return crypto.randomBytes(n).toString('hex').slice(0, n);
  }

  /**
   * Create a disposable mailbox. Optional `address` (local part or full
   * address) and `password`; otherwise random ones are generated.
   * Returns { id, address, password }.
   */
  async createAccount({ address, password } = {}) {
    const names = await this.domains();
    if (!names.length) throw new Error('mail.tm has no active domains right now — try again shortly');
    const domain = names[0];
    const pass = password || Mail._rand(16);

    const mk = () => {
      let a = String(address || '').trim().toLowerCase();
      if (!a) a = 'pa' + Mail._rand(8) + '@' + domain;        // pa<hex>@domain
      else if (!a.includes('@')) a = a + '@' + domain;        // local part only
      return a;
    };

    let acct = null;
    for (let attempt = 0; attempt < 3 && !acct; attempt++) {
      const addr = mk();
      try {
        const created = await this._api('POST', '/accounts', { body: { address: addr, password: pass } });
        acct = { id: created.id, address: created.address || addr };
      } catch (e) {
        // 422 = address taken / invalid domain. Retry with a fresh random one
        // only when the caller didn't pin a specific address.
        if ((e.status === 422 || e.status === 400) && !address) continue;
        throw e;
      }
    }
    if (!acct) throw new Error('could not allocate a mailbox (address kept colliding)');

    const tok = await this._api('POST', '/token', { body: { address: acct.address, password: pass } });
    const rec = {
      id: acct.id,
      address: acct.address,
      password: pass,
      token: tok.token,
      createdAt: Date.now(),
      messages: [],
      _ids: new Set(),
    };
    this.accounts.set(rec.id, rec);
    this.emit('account', this._acctBrief(rec));
    this.emit('status', this.state());
    this._ensurePoller();
    // Immediate first poll so a just-triggered email shows up fast.
    this.poll(rec.id).catch(() => {});
    return { id: rec.id, address: rec.address, password: rec.password };
  }

  async _ensureToken(rec) {
    if (rec.token) return rec.token;
    const tok = await this._api('POST', '/token', { body: { address: rec.address, password: rec.password } });
    rec.token = tok.token;
    return rec.token;
  }

  // ------------------------------- polling ---------------------------------
  _ensurePoller() {
    if (this._poller || !this.accounts.size) return;
    this._poller = setInterval(() => this._pollAll().catch(() => {}), POLL_MS);
  }

  _maybeStopPoller() {
    if (this._poller && !this.accounts.size) {
      clearInterval(this._poller);
      this._poller = null;
    }
  }

  async _pollAll() {
    if (this._polling) return;
    this._polling = true;
    try {
      for (const rec of this.accounts.values()) {
        await this.poll(rec.id).catch(() => {}); // serialise to respect the rate limit
      }
    } finally {
      this._polling = false;
    }
  }

  /** Fetch new messages for one account; emits 'message' per newly-seen email. */
  async poll(id) {
    const rec = this.accounts.get(id);
    if (!rec) return [];
    let list;
    try {
      const json = await this._api('GET', '/messages?page=1', { token: await this._ensureToken(rec) });
      list = Mail._members(json);
    } catch (e) {
      if (e.status === 401) { rec.token = null; return []; } // re-auth next tick
      this.emit('error', 'mail poll: ' + (e.message || e));
      return [];
    }
    const fresh = [];
    for (const m of list) {
      if (!m || !m.id || rec._ids.has(m.id)) continue;
      rec._ids.add(m.id);
      let full = m;
      try {
        full = await this._api('GET', '/messages/' + m.id, { token: rec.token });
      } catch (_) { /* keep the summary if the detail fetch fails */ }
      const msg = this._normalizeMessage(full);
      rec.messages.push(msg);
      if (rec.messages.length > 500) rec.messages.shift();
      fresh.push(msg);
      this.emit('message', { accountId: rec.id, address: rec.address, message: this._msgBrief(msg) });
    }
    return fresh;
  }

  _normalizeMessage(m) {
    const html = Array.isArray(m.html) ? m.html.join('\n') : (m.html || '');
    const text = m.text || '';
    const from = m.from && (m.from.address || m.from.name)
      ? (m.from.name ? `${m.from.name} <${m.from.address || ''}>` : m.from.address)
      : (typeof m.from === 'string' ? m.from : '');
    return {
      id: m.id,
      seq: ++this._seq,
      from,
      subject: m.subject || '(no subject)',
      intro: m.intro || (text ? text.slice(0, 160) : ''),
      ts: m.createdAt ? Date.parse(m.createdAt) || Date.now() : Date.now(),
      text,
      html,
      links: Mail.extractLinks(text + '\n' + html),
      codes: Mail.extractCodes(text + '\n' + html),
    };
  }

  /** Pull http(s) links out of an email body (text + html), de-duplicated. */
  static extractLinks(body) {
    const out = [];
    const seen = new Set();
    const src = String(body || '');
    // href="..." first (most reliable), then bare URLs.
    const push = (u) => {
      u = (u || '').replace(/&amp;/g, '&').replace(/[)\].,'">]+$/, '').trim();
      if (/^https?:\/\//i.test(u) && !seen.has(u)) { seen.add(u); out.push(u); }
    };
    let m;
    const href = /href\s*=\s*["']([^"']+)["']/gi;
    while ((m = href.exec(src))) push(m[1]);
    const bare = /https?:\/\/[^\s"'<>]+/gi;
    while ((m = bare.exec(src))) push(m[0]);
    return out;
  }

  /** Best-guess verification/confirmation link for an email (or null). */
  static verificationLink(msg) {
    const links = (msg && msg.links) || [];
    return links.find((u) => VERIFY_HINT.test(u)) || links[0] || null;
  }

  /**
   * Pull likely one-time / verification CODES (OTP, email confirmation codes)
   * out of an email body. Keyword-adjacent codes rank first, then standalone
   * 6-digit (then 4/5/7/8-digit) numbers. Alphanumeric codes must contain a
   * digit to avoid matching ordinary uppercase words.
   */
  static extractCodes(body) {
    const src = String(body || '').replace(/<[^>]+>/g, ' ');
    const out = [];
    const seen = new Set();
    const push = (c) => { c = (c || '').trim(); if (c && !seen.has(c)) { seen.add(c); out.push(c); } };
    const TOKEN = '(?:[0-9]{4,8}|(?=[0-9A-Z]*[0-9])[0-9A-Z]{4,8})';
    let m;
    // keyword → code  ("your verification code is 123456", "use code AB7K9Q")
    const kw = new RegExp('(?:verification|verify|one[\\s-]?time|o\\.?t\\.?p|passcode|pass\\s?code|security|confirmation|confirm|access|login|sign[\\s-]?in|\\bpin\\b|\\bcode\\b)[^\\n]{0,40}?\\b(' + TOKEN + ')\\b', 'ig');
    while ((m = kw.exec(src))) push(m[1]);
    // code → keyword  ("123456 is your code", "AB7K9Q to verify")
    const kw2 = new RegExp('\\b(' + TOKEN + ')\\b[^\\n]{0,30}?(?:is your|verification|verify|\\bcode\\b|otp|passcode)', 'ig');
    while ((m = kw2.exec(src))) push(m[1]);
    // spaced / hyphenated digit groups ("7 3 9 2 0 1", "123-456")
    const spaced = /(?:[0-9][\s. -]){3,7}[0-9]/g;
    while ((m = spaced.exec(src))) { const d = m[0].replace(/[^0-9]/g, ''); if (d.length >= 4 && d.length <= 8) push(d); }
    // standalone digit runs, 6 first (most common OTP length)
    for (const len of [6, 4, 5, 7, 8]) {
      const re = new RegExp('(?<![0-9])([0-9]{' + len + '})(?![0-9])', 'g');
      while ((m = re.exec(src))) push(m[1]);
    }
    return out.slice(0, 8);
  }

  /** Best-guess one-time / verification code for an email (or null). */
  static verificationCode(msg) {
    return (msg && msg.codes && msg.codes[0]) || null;
  }

  // ------------------------------- queries ---------------------------------
  _acctBrief(rec) {
    return { id: rec.id, address: rec.address, createdAt: rec.createdAt, messages: rec.messages.length };
  }
  _msgBrief(m) {
    return { id: m.id, seq: m.seq, from: m.from, subject: m.subject, intro: m.intro, ts: m.ts,
      links: m.links.length, code: (m.codes && m.codes[0]) || null };
  }

  listAccounts() {
    return [...this.accounts.values()].sort((a, b) => a.createdAt - b.createdAt).map((r) => this._acctBrief(r));
  }

  getMessages(accountId) {
    const rec = this.accounts.get(accountId);
    if (!rec) return [];
    return rec.messages.slice().sort((a, b) => b.seq - a.seq).map((m) => this._msgBrief(m));
  }

  getMessage(accountId, messageId) {
    const rec = this.accounts.get(accountId);
    if (!rec) return null;
    const m = rec.messages.find((x) => x.id === messageId);
    if (!m) return null;
    return { ...m, verificationLink: Mail.verificationLink(m), verificationCode: Mail.verificationCode(m) };
  }

  async deleteAccount(id) {
    const rec = this.accounts.get(id);
    if (!rec) return { ok: true };
    try {
      await this._api('DELETE', '/accounts/' + id, { token: await this._ensureToken(rec) });
    } catch (_) { /* best-effort; drop it locally regardless */ }
    this.accounts.delete(id);
    this._maybeStopPoller();
    this.emit('status', this.state());
    return { ok: true };
  }

  state() {
    return {
      accounts: this.accounts.size,
      polling: !!this._poller,
      domain: this.domainCache && this.domainCache.names[0] || null,
    };
  }

  stop() {
    if (this._poller) { clearInterval(this._poller); this._poller = null; }
  }
}

module.exports = { Mail };
