'use strict';

/**
 * BrowserRouter — one browser-control surface the agent uses, backed by two
 * executors:
 *   1. the ProxyAudit Chrome extension (the user's own Chrome), when connected
 *   2. the launched, CDP-controlled proxied Chromium, as a fallback
 *
 * The extension is preferred whenever it is connected, so the agent drives the
 * user's real browser ("all visiting/info-gathering done by our extension; what
 * to do and where to go sent by our Claude build"). If the extension is not
 * loaded, everything transparently falls back to the CDP browser, so existing
 * behavior is unchanged.
 *
 * Exposes the BrowserControl surface the agent's MCP tools call:
 * navigate / getLinks / click / evaluate / currentUrl / crawl, plus readPage.
 */
class BrowserRouter {
  constructor(opts = {}) {
    this.cdp = opts.cdp || null; // BrowserControl
    this.ext = opts.ext || null; // ExtensionBridge
  }

  /** Which executor handles calls right now. */
  _active() {
    if (this.ext && this.ext.isConnected()) return this.ext;
    return this.cdp;
  }

  /** Human-readable name of the active channel (for status/log). */
  activeChannel() {
    return this.ext && this.ext.isConnected() ? 'extension' : 'cdp';
  }

  async navigate(url, timeoutMs) {
    return this._active().navigate(url, timeoutMs);
  }

  async getLinks(sameOriginOnly = true) {
    return this._active().getLinks(sameOriginOnly);
  }

  async click(selector) {
    return this._active().click(selector);
  }

  async evaluate(expression) {
    return this._active().evaluate(expression);
  }

  /**
   * List the forms + input fields on the current page, each with a CSS selector,
   * so the agent can fill them (signup/login/etc.). Implemented via evaluate so
   * it works on both the CDP browser and the Chrome extension.
   */
  async inspectForms(maxForms = 12) {
    const expr = `(() => {
      const sel = (el) => {
        if (el.id) return '#' + CSS.escape(el.id);
        if (el.name) return el.tagName.toLowerCase() + '[name=' + JSON.stringify(el.name) + ']';
        return null;
      };
      const forms = Array.from(document.querySelectorAll('form')).slice(0, ${Number(maxForms) || 12});
      const mapFields = (root) => Array.from(root.querySelectorAll('input,select,textarea'))
        .filter((el) => (el.type || '') !== 'hidden')
        .map((el) => ({
          selector: sel(el), tag: el.tagName.toLowerCase(), type: el.type || '',
          name: el.name || '', id: el.id || '', placeholder: el.placeholder || '',
          label: ((el.labels && el.labels[0] && el.labels[0].innerText) || el.getAttribute('aria-label') || '').trim().slice(0, 60),
          required: !!el.required,
        }));
      const out = forms.map((f, i) => {
        const submit = f.querySelector('button[type=submit],input[type=submit],button:not([type])');
        return { index: i, action: f.action || '', method: (f.getAttribute('method') || 'get').toUpperCase(),
          submitSelector: submit ? (sel(submit) || 'form button[type=submit]') : null, fields: mapFields(f) };
      });
      // SPAs often render inputs with no <form>; surface those too.
      const looseInputs = document.querySelector('form') ? [] : mapFields(document);
      return { forms: out, looseInputs };
    })()`;
    return this._active().evaluate(expr);
  }

  /**
   * Type values into fields. `fields` = [{selector, value}]. Sets the value via
   * the native setter and fires input/change/keyup so React/Vue/Angular register
   * it; checkboxes/radios get `checked` toggled instead.
   */
  async fill(fields) {
    const expr = `(() => {
      const setVal = (el, value) => {
        el.focus();
        const t = (el.type || '').toLowerCase();
        if (t === 'checkbox' || t === 'radio') {
          el.checked = (value === true || value === 'true' || value === 'on' || value === '1' || value === 'yes');
          el.dispatchEvent(new Event('click', { bubbles: true }));
        } else if (el.tagName === 'SELECT') {
          el.value = value;
        } else {
          const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
          const desc = Object.getOwnPropertyDescriptor(proto, 'value');
          if (desc && desc.set) desc.set.call(el, value); else el.value = value;
        }
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true }));
      };
      const out = [];
      for (const f of ${JSON.stringify(fields || [])}) {
        const el = document.querySelector(f.selector);
        if (!el) { out.push({ selector: f.selector, ok: false, error: 'no element matches' }); continue; }
        try { setVal(el, f.value); out.push({ selector: f.selector, ok: true }); }
        catch (e) { out.push({ selector: f.selector, ok: false, error: String((e && e.message) || e) }); }
      }
      return out;
    })()`;
    return this._active().evaluate(expr);
  }

  /** Submit a form: click the given submit selector, else submit the focused field's form / first form. */
  async submit(selector) {
    const expr = `(() => {
      ${selector
        ? `const btn = document.querySelector(${JSON.stringify(selector)}); if (!btn) return { ok:false, error:'no submit element matches' }; btn.click(); return { ok:true, how:'click' };`
        : `const a = document.activeElement; const f = (a && a.form) || document.querySelector('form'); if (!f) return { ok:false, error:'no form on page' }; if (f.requestSubmit) f.requestSubmit(); else f.submit(); return { ok:true, how:'form' };`}
    })()`;
    return this._active().evaluate(expr);
  }

  async currentUrl() {
    return this._active().currentUrl();
  }

  async crawl(startUrl, opts) {
    return this._active().crawl(startUrl, opts);
  }

  /** Rich page read — only the extension implements it; CDP approximates. */
  async readPage(maxChars = 12000) {
    const a = this._active();
    if (typeof a.readPage === 'function') return a.readPage(maxChars);
    // CDP fallback: title + visible text + links via evaluate.
    const expr = `(() => ({
      url: location.href,
      title: document.title,
      text: (document.body ? document.body.innerText : '').slice(0, ${Number(maxChars) || 12000}),
      links: Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0, 300)
    }))()`;
    return a.evaluate(expr);
  }
}

module.exports = { BrowserRouter };
