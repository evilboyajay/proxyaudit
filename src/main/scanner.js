'use strict';

/**
 * Passive security scanner. Deterministically inspects captured responses for
 * the common HTTP security-header, cookie and CORS issues that an LLM auditor
 * notices only inconsistently (so a scan "won't find header issues" reliably).
 * Findings are recorded in the shared FindingsStore by main.js.
 *
 * Burp-style de-duplication: at most ONE finding per (host, issue), so a site
 * with hundreds of responses yields a handful of findings, not thousands. Call
 * reset() to clear the de-dup memory (e.g. when findings are cleared).
 */

function lowerKeys(h) {
  const o = {};
  for (const k in (h || {})) {
    const v = h[k];
    o[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v == null ? '' : v);
  }
  return o;
}

function setCookies(h) {
  for (const k in (h || {})) {
    if (k.toLowerCase() === 'set-cookie') {
      const v = h[k];
      return Array.isArray(v) ? v : [String(v == null ? '' : v)];
    }
  }
  return [];
}

class PassiveScanner {
  constructor() {
    this.seen = new Set(); // `${host}|${key}` — one finding per host+issue
  }

  reset() {
    this.seen.clear();
  }

  /**
   * Inspect one response flow. Returns an array of finding-shaped objects:
   * { key, title, severity, detail, flowId }. Nothing already reported for the
   * same host+issue is returned again.
   */
  scan(flow) {
    if (!flow || !flow.response) return [];
    const res = flow.response;
    const host = flow.host || (() => { try { return new URL(flow.url).host; } catch (_) { return ''; } })();
    const https = (flow.scheme || '').toLowerCase() === 'https' || /^https:/i.test(flow.url || '');
    const H = lowerKeys(res.headers);
    const ctype = (H['content-type'] || '').toLowerCase();
    // Header checks matter for documents / API responses; skip static
    // sub-resources (images, fonts, css, js) to cut noise.
    const isDoc = ctype.includes('text/html') || ctype.includes('application/json')
      || ctype.includes('application/xml') || ctype.includes('text/xml') || ctype === '';

    const out = [];
    const add = (key, title, severity, detail) => {
      const dk = `${host}|${key}`;
      if (this.seen.has(dk)) return;
      this.seen.add(dk);
      out.push({
        key,
        title: host ? `${title} (${host})` : title,
        severity,
        detail: `${detail}\n\nFirst seen: ${flow.method} ${flow.url} → HTTP ${res.status || '?'}`,
        flowId: flow.id,
      });
    };

    if (isDoc) {
      const csp = H['content-security-policy'] || '';
      if (!csp) {
        add('csp', 'Missing Content-Security-Policy', 'Medium',
          'No Content-Security-Policy header. CSP is the primary browser defence against XSS and data injection; without it no content restrictions are applied.');
      }
      if (!(H['x-content-type-options'] || '').includes('nosniff')) {
        add('xcto', 'Missing X-Content-Type-Options: nosniff', 'Low',
          'Responses can be MIME-sniffed by the browser, enabling content-type confusion (e.g. a text response treated as script).');
      }
      if (!H['x-frame-options'] && !csp.includes('frame-ancestors')) {
        add('xfo', 'Missing clickjacking protection', 'Medium',
          'Neither X-Frame-Options nor a CSP frame-ancestors directive is set, so the page can be framed by any origin (clickjacking).');
      }
      if (!H['referrer-policy']) {
        add('refpol', 'Missing Referrer-Policy', 'Info',
          'No Referrer-Policy header; the full URL (including sensitive path/query) can leak to third-party origins via the Referer header.');
      }
    }

    if (https && !H['strict-transport-security']) {
      add('hsts', 'Missing Strict-Transport-Security (HSTS)', 'Medium',
        'HTTPS response has no HSTS header, so the browser will not pin future requests to TLS — leaving the first/every connection open to an SSL-strip downgrade.');
    }

    for (const raw of setCookies(res.headers)) {
      const c = String(raw || '');
      if (!c) continue;
      const cname = (c.split('=')[0] || '').trim();
      const lc = c.toLowerCase();
      const missing = [];
      if (!lc.includes('httponly')) missing.push('HttpOnly');
      if (https && !lc.includes('secure')) missing.push('Secure');
      if (!/samesite=/i.test(c)) missing.push('SameSite');
      if (missing.length) {
        const sensitive = /sess|auth|token|sid|jwt|login|csrf/i.test(cname);
        add('cookie:' + cname, `Cookie "${cname}" missing ${missing.join(', ')}`, sensitive ? 'Medium' : 'Low',
          `The Set-Cookie for "${cname}" is missing ${missing.join(', ')}. ` +
          'Without HttpOnly the cookie is readable by JavaScript (XSS theft); without Secure it can be sent over plaintext HTTP; without SameSite it is sent on cross-site requests (CSRF).');
      }
    }

    const acao = H['access-control-allow-origin'];
    const acac = (H['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    if (acao === '*' && acac) {
      add('cors', 'Insecure CORS: wildcard origin with credentials', 'High',
        'Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true is a serious CORS misconfiguration — if the origin is reflected rather than literally "*", any site can read this origin\'s authenticated responses.');
    }

    if (H['x-powered-by']) {
      add('xpoweredby', 'Technology disclosure via X-Powered-By', 'Info',
        `X-Powered-By: ${H['x-powered-by']} discloses the server technology/version, aiding targeted attacks.`);
    }
    if (H['server'] && /\d/.test(H['server'])) {
      add('serverver', 'Server version disclosure', 'Info',
        `Server: ${H['server']} discloses the software and version in use.`);
    }

    return out;
  }
}

module.exports = { PassiveScanner };
