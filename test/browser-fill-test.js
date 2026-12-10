'use strict';
/*
 * Smoke test for BrowserRouter.fill / inspectForms shadow-DOM handling.
 * Reproduces the Etsy signup failure: a custom element (clg-text-input) whose
 * real <input> lives in a shadow root. Run: node test/browser-fill-test.js
 */
const { JSDOM } = require('jsdom');
const { BrowserRouter } = require('../src/main/browser-router');

const dom = new JSDOM(
  '<!DOCTYPE html><body><form>' +
    '<input id="plain" name="plain" type="text">' +
    '<clg-text-input id="email-wrap" name="email"></clg-text-input>' +
    '</form></body>',
  { runScripts: 'outside-only' }
);
const { window } = dom;
// Real Chromium exposes CSS.escape globally; jsdom does not, so polyfill it for
// the page expressions (inspectForms uses CSS.escape for id selectors).
if (!window.CSS || !window.CSS.escape) {
  window.CSS = { escape: (s) => String(s).replace(/[^a-zA-Z0-9_ -￿-]/g, (c) => '\\' + c) };
}

// Build the web component: a real <input> inside an open shadow root.
const host = window.document.getElementById('email-wrap');
const shadow = host.attachShadow({ mode: 'open' });
const inner = window.document.createElement('input');
inner.type = 'email';
inner.setAttribute('name', 'email_inner');
shadow.appendChild(inner);

// The real component would listen on the host; verify composed events reach it.
let hostGotInput = false;
host.addEventListener('input', () => { hostGotInput = true; });

// Fake executor: run the generated page expression in the jsdom window.
const router = new BrowserRouter({ cdp: { evaluate: (expr) => window.eval(expr) }, ext: null });

(async () => {
  const results = [];
  const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: cond ? '' : (detail || '') });

  const r1 = await router.fill([{ selector: 'clg-text-input[name="email"]', value: 'me@example.com' }]);
  check('shadow host fill resolves to inner <input>', r1[0].ok && inner.value === 'me@example.com', JSON.stringify(r1[0]));
  check('fill flags shadow:true', r1[0].shadow === true, JSON.stringify(r1[0]));
  check('composed input event crosses shadow boundary to host', hostGotInput);

  const r2 = await router.fill([{ selector: '#plain', value: 'hello' }]);
  check('light-DOM input still fills', r2[0].ok && window.document.getElementById('plain').value === 'hello', JSON.stringify(r2[0]));

  const r3 = await router.fill([{ selector: '#does-not-exist', value: 'x' }]);
  check('missing selector reports not-found', r3[0].ok === false && /no element/.test(r3[0].error || ''), JSON.stringify(r3[0]));

  const forms = await router.inspectForms();
  const names = forms.forms.flatMap((f) => f.fields.map((x) => x.name));
  check('inspectForms surfaces shadow-DOM field', names.includes('email_inner'), JSON.stringify(names));

  let failed = 0;
  for (const r of results) { if (!r.ok) failed++; console.log((r.ok ? 'PASS' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '  -> ' + r.detail)); }
  console.log(`\n==== BROWSER-FILL QA: ${results.length - failed}/${results.length} passed ====`);
  process.exit(failed ? 1 : 0);
})();
