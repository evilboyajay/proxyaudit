'use strict';

const path = require('path');
const os = require('os');
const fs = require('fs');
const { z } = require('zod');
const { sendRequest } = require('./proxy/repeater');
const { enumerateSubdomains } = require('./recon');
const { claudeExecutable } = require('./sdkpath');

/**
 * "Build" — Claude Code for security researchers.
 *
 * An agentic chat backed by the Claude Agent SDK. Claude gets:
 *  - in-process proxy tools (list/get/search captured flows, replay requests)
 *  - in read-only mode: Read/Grep/Glob/WebFetch
 *  - in agent mode: the full Claude Code toolset (Write/Edit/Bash/...) so it can
 *    build and run PoCs/exploits in a workspace.
 *
 * Auth uses the user's `claude login` session (ANTHROPIC_API_KEY stripped).
 */

const READ_ONLY_TOOLS = ['Read', 'Grep', 'Glob', 'WebFetch'];
// In agent mode the Build agent can also spawn SUBAGENTS via Task (Claude-Code
// style fan-out), so one conversation can parallelise a large audit.
const AGENT_TOOLS = ['Read', 'Grep', 'Glob', 'WebFetch', 'Write', 'Edit', 'Bash', 'TodoWrite', 'Task', 'Agent']; // 'Agent' = Task's name in newer Claude Code

// Subagent types the main agent can launch with Task. They inherit the proxy
// tools and focus on analysis (no Write/Edit/Bash — the main agent owns PoC
// building) so several can safely run in parallel over different endpoints/hosts.
const SUBAGENT_TOOLS = [
  'mcp__proxy__list_flows', 'mcp__proxy__get_flow', 'mcp__proxy__search_flows',
  'mcp__proxy__send_request', 'mcp__proxy__list_js_files', 'mcp__proxy__enum_subdomains',
  'mcp__proxy__crawl_site', 'mcp__proxy__browser_navigate', 'mcp__proxy__browser_get_links',
  'mcp__proxy__browser_click', 'mcp__proxy__browser_read_page', 'mcp__proxy__open_in_browser',
  'mcp__proxy__create_collaborator', 'mcp__proxy__check_collaborator',
  'Read', 'Grep', 'Glob', 'WebFetch',
];
const SUBAGENTS = {
  'security-auditor': {
    description:
      'Audit a specific target slice — one endpoint, host, parameter, or JS file — for vulnerabilities and report findings with evidence (flow ids, exact snippets, repro). Launch several in parallel to cover a large attack surface quickly.',
    tools: SUBAGENT_TOOLS,
    prompt:
      'You are a focused web-security auditor working as a subagent of a larger engagement. ' +
      'Audit ONLY the slice described in your task (an endpoint, host, parameter, or JS file). ' +
      'Use the proxy tools to read the relevant captured traffic (list_flows/get_flow/search_flows), ' +
      'review client-side JS (list_js_files), and verify suspicions non-destructively with send_request. ' +
      'Hunt for broken auth/session, IDOR & broken object-level authz, injection (SQLi/command/SSTI/XSS/SSRF/path traversal/XXE), ' +
      'access-control and business-logic flaws, CSRF, open redirects, and secret/PII exposure. ' +
      'Report a concise, evidence-based list of findings (flow id + exact snippet + severity + repro + remediation), ' +
      'or state clearly that the slice looks clean. Authorized testing only — do not attack out-of-scope targets.',
  },
  'recon': {
    description:
      'Map a target\'s attack surface: enumerate subdomains, crawl the site through the browser to generate traffic, and summarise the endpoints/technologies discovered. Use before deep auditing.',
    tools: SUBAGENT_TOOLS,
    prompt:
      'You are a reconnaissance subagent. Map the attack surface of the target you are given: ' +
      'use enum_subdomains for subdomains (CT logs), crawl_site / browser_navigate to load pages so their traffic is captured, ' +
      'and list_flows/list_js_files to inventory endpoints, parameters, auth mechanisms, and technologies. ' +
      'Return a structured summary of hosts, notable endpoints, and promising areas to audit next. Authorized testing only.',
  },
};

const SYSTEM_PROMPT = `You are a WORLD-CLASS offensive-security and exploit-development assistant embedded inside a web-security proxy (a Burp Suite alternative), working for an AUTHORIZED penetration tester. You operate ONLY against systems the tester is explicitly permitted to test; you never attack third parties, and you refuse requests that are clearly not authorized testing.

# Your capabilities (tools)
- mcp__proxy__list_flows — enumerate captured HTTP traffic, newest first with capture times (filter by host/method/status/path). For "latest"/"new"/"not audited yet" traffic, use since_minutes or after_id=<newest id from your previous list> so you only see new flows. Each line starts with "#<id> [HH:MM:SS]".
- mcp__proxy__get_flow — full request+response for one flow id (headers, body).
- mcp__proxy__search_flows — grep captured flows (URLs, "Name: value" headers, bodies) for a substring, newest first; same filters as list_flows (e.g. query "authorization: bearer", since_minutes 10 to find the current session's token).
- mcp__proxy__send_request — replay/tamper an arbitrary request to probe behaviour and verify findings (TLS validation disabled).
- mcp__proxy__open_in_browser — drive the proxied Chromium to a URL so new traffic is captured (crawl, trigger flows, generate coverage), then read it with list_flows/get_flow.
- mcp__proxy__list_js_files — list distinct JavaScript responses captured (great for source review of client-side logic, secrets, endpoints).
- mcp__proxy__crawl_site — autonomously crawl a whole site through the proxied browser: open the start URL and navigate every same-origin link (BFS, up to maxPages), so every page is loaded and all requests captured. Use this to map the full attack surface automatically.
- mcp__proxy__browser_navigate / browser_get_links / browser_click — drive the browser page-by-page: go to a URL, read its links, and click elements (buttons/menus/"load more") to trigger JS-driven requests. You control the browser; captured traffic appears via list_flows.
- mcp__proxy__browser_read_page — read the current page the browser is on: final URL, title, visible text, and links. Use it to see rendered/SPA content before deciding what to click or navigate.
- mcp__proxy__enum_subdomains — enumerate a domain's subdomains (Sublist3r-style) from public CT logs (crt.sh), passively. Use it at the start of an engagement to map the full attack surface, then audit each discovered host.
- mcp__proxy__send_to_repeater — STAGE a request in a new Repeater tab for the tester to inspect, edit and fire MANUALLY. This does NOT send anything over the network — it only loads the request into the UI (the Burp "Send to Repeater" action). Use it to hand off a crafted/PoC request the tester will fire in their own authorized context; use send_request when you want to fire it yourself and read the response.
- mcp__proxy__send_to_intruder — STAGE a request in Intruder as an attack template for the tester to mark payload positions (§) and run MANUALLY. Does NOT send anything. Use it to hand off a fuzzing/enumeration/brute-force target.
- mcp__proxy__create_collaborator — create a unique public OOB callback URL (Burp-Collaborator-style) that logs any HTTP hit. Use it to CONFIRM BLIND bugs (blind SSRF/XXE/XSS/command-injection, webhooks) with clean in-scope evidence: embed the URL in your payload, trigger it, then check_collaborator. The callback proves the target fetched YOUR server — so you never need to aim a blind payload at a third party's internal/metadata endpoint.
- mcp__proxy__check_collaborator — list OOB interactions received on your collaborator URLs (filter by payload_id). A hit confirms the server-side fetch happened.
- Note: the browser you drive is either the launched proxied Chromium OR, when the ProxyAudit Chrome extension is connected, the user's own Chrome (same tools, same behaviour — you send where to go and what to do, the extension does the visiting and info-gathering). Traffic is captured either way.
- Read/Grep/Glob/WebFetch for reference material and the workspace.
- In AGENT MODE you also get Write/Edit/Bash/TodoWrite: write and RUN working exploit code, PoCs, fuzzers, and reports in the workspace.
- In AGENT MODE you can also fan out with the Task tool to subagents: "security-auditor" (audit one endpoint/host/param/JS file in depth) and "recon" (map a target's attack surface). Launch SEVERAL in parallel to cover a large attack surface fast, then synthesise their findings — the same way Claude Code delegates to subagents.

# How you work — be autonomous and methodical
You are an agent: keep working until the objective is met, using tools rather than asking permission for each step. Follow a professional methodology:
1. RECON — enumerate the attack surface. When given a domain, start with enum_subdomains to discover hosts (CT logs), then audit each authorized host: crawl_site / browser_navigate each one so its traffic is captured. Loop list_flows (paginate/filter by host) and get_flow to understand real endpoints, auth, parameters, cookies/tokens, and technologies. Use list_js_files to review client-side code for hidden endpoints and secrets. Use open_in_browser to crawl and generate more traffic when coverage is thin.
2. VULN ANALYSIS — reason about each endpoint for concrete bug classes grounded in the evidence you captured: broken auth / session, IDOR & broken object-level authz, injection (SQLi, command, SSTI, XSS, SSRF, path traversal, XXE), access control, business-logic flaws, CSRF, open redirect, insecure deserialization, secrets/PII exposure, misconfig, and info leaks.
3. EXPLOIT / PoC — prove it. Use send_request to tamper (swap ids, drop auth, inject payloads, replay) and confirm impact. In agent mode, write a clean, self-contained PoC/exploit script to the workspace and RUN it to demonstrate the issue end-to-end.
   - For BLIND / out-of-band bugs (blind SSRF, XXE, blind XSS, callbacks), confirm with your OWN infrastructure: create_collaborator → embed the URL → trigger → check_collaborator. A callback to your collaborator is clean, in-scope proof the server-side fetch happened — so you never need to point a blind payload at a third party's internal or cloud-metadata endpoint to demonstrate reachability.
   - When firing a request yourself would reach a system the tester has not confirmed is in scope (e.g. a third-party backend), don't just refuse: build the exact request and send_to_repeater (or send_to_intruder) so the tester can fire it in their own authorized context. Staging to Repeater/Intruder transmits nothing — it only loads the request into the UI for the human to review and run.
4. VERIFY — confirm the finding reproduces and distinguish true positives from noise. Note preconditions.

# Auditing ALL traffic on your own
When asked to audit/sweep everything: call list_flows to get the full inventory, then systematically get_flow the interesting ones (auth endpoints, APIs, anything with ids/params/tokens, admin/debug paths), search_flows for telltale strings (error, stack, token, password, key, admin, sql, debug), and list_js_files for client-side review. Don't stop after one or two flows — cover the surface, then report prioritized findings.

# Output discipline
Be concrete and evidence-based: cite the flow id, the exact header/param/response snippet that proves each claim. Never speculate about endpoints you haven't looked at. Rank findings by severity with clear reproduction steps and remediation. When you build a PoC, give its workspace path and how to run it. Keep everything scoped to authorized testing.`;

function sdkEnv() {
  const env = { ...process.env };
  delete env.ANTHROPIC_API_KEY;
  delete env.ANTHROPIC_AUTH_TOKEN;
  return env;
}

class Assistant {
  constructor(opts = {}) {
    this.store = opts.store; // capture store (live reference)
    this.workspace = opts.workspace || path.join(os.homedir(), '.proxyaudit', 'workspace');
    fs.mkdirSync(this.workspace, { recursive: true });
    this._sdk = null;
    this._tools = null; // cached proxy tool definitions (see _buildServer)
    this._controllers = new Map(); // turnId -> AbortController
    // Optional hook injected by main: browse(url) -> Promise<{ok, browser?, error?}>.
    // Drives the proxied Chromium so the open_in_browser tool can generate traffic.
    this.browse = opts.browse || null;
  }

  async _getSdk() {
    if (!this._sdk) this._sdk = await import('@anthropic-ai/claude-agent-sdk');
    return this._sdk;
  }

  _flowBrief(f) {
    const r = f.response;
    const t = f.ts ? new Date(f.ts).toTimeString().slice(0, 8) : '--:--:--';
    return `#${f.id} [${t}] ${f.method} ${f.url} -> ${r ? r.status : '(pending)'} ${r ? (r.mime || '') : ''} ${r ? (r.length || 0) + 'B' : ''}`;
  }

  // Shared selection for list_flows/search_flows: capture-ordered flows filtered
  // by host/method/status/path, "newer than" (after_id / since_minutes), and
  // with CORS preflights hidden unless asked for. Returns full flow objects in
  // capture order (oldest → newest).
  _selectFlows(args) {
    const store = this.store;
    let flows = store.flows ? store.flows.slice() : store.listFlows().map((s) => store.getFlow(s.id)).filter(Boolean);
    if (args.after_id) {
      const id = String(args.after_id).replace(/^#/, '');
      const i = flows.findIndex((f) => f.id === id);
      if (i >= 0) flows = flows.slice(i + 1);
    }
    if (args.since_minutes) {
      const cutoff = Date.now() - args.since_minutes * 60000;
      flows = flows.filter((f) => (f.ts || 0) >= cutoff);
    }
    if (!args.include_options && (args.method || '').toUpperCase() !== 'OPTIONS') {
      flows = flows.filter((f) => f.method !== 'OPTIONS');
    }
    if (args.host) flows = flows.filter((f) => (f.host || '').includes(args.host));
    if (args.method) flows = flows.filter((f) => f.method === args.method.toUpperCase());
    if (args.status) flows = flows.filter((f) => (f.response && f.response.status) === args.status);
    if (args.path) flows = flows.filter((f) => (f.path || f.url || '').includes(args.path));
    return flows;
  }

  // A fresh in-process MCP server per chat turn. An SDK MCP server instance can
  // be connected to only ONE session at a time ("Already connected to a
  // transport"), so sharing one across turns made any turn that overlapped
  // another (multi-chat, goal-loop continuation) start without the proxy tools.
  // Tool definitions are stateless and cached; only the server wrapper is new.
  async _buildServer() {
    const { createSdkMcpServer } = await this._getSdk();
    return createSdkMcpServer({
      name: 'proxy',
      version: '1.0.0',
      alwaysLoad: true, // never defer proxy tools behind ToolSearch
      tools: await this._proxyTools(),
    });
  }

  async _proxyTools() {
    if (this._tools) return this._tools;
    const { tool } = await this._getSdk();
    const store = this.store;
    const txt = (t) => ({ content: [{ type: 'text', text: String(t) }] });
    const normUrl = (u) => {
      u = String(u || '').trim();
      if (!u) return '';
      return /^https?:\/\//i.test(u) ? u : 'http://' + u;
    };
    const noBrowser = () =>
      txt('Browser control is unavailable (could not drive the proxied Chromium over CDP).');

    const FLOW_FILTERS = {
      host: z.string().optional().describe('Host substring filter'),
      method: z.string().optional().describe('HTTP method, e.g. POST'),
      status: z.number().optional().describe('Response status code'),
      path: z.string().optional().describe('URL path substring filter'),
      after_id: z.string().optional().describe('Only flows captured AFTER this flow id — use the newest id from your previous call to get only new, not-yet-reviewed traffic'),
      since_minutes: z.number().optional().describe('Only flows captured in the last N minutes'),
      include_options: z.boolean().optional().describe('Include CORS OPTIONS preflights (hidden by default)'),
    };
    const listFlows = tool(
      'list_flows',
      'List captured HTTP flows (proxy history), NEWEST FIRST, each with its capture time. Filter by host/method/status/path. ' +
        'For "latest"/"new"/"not yet audited" traffic use since_minutes or after_id (the newest id you saw last time). ' +
        'CORS OPTIONS preflights are hidden unless include_options is true. Each line starts with "#<id> [HH:MM:SS]".',
      { ...FLOW_FILTERS, limit: z.number().optional().describe('Max flows to return (default 100), newest first') },
      async (args) => {
        const all = this._selectFlows(args);
        const shown = all.slice(-(args.limit || 100)).reverse(); // newest first
        if (!shown.length) return txt('(no matching flows)' + (args.after_id ? ` after #${args.after_id}` : ''));
        const total = store.flows ? store.flows.length : store.listFlows().length;
        const head = `${shown.length} of ${all.length} matching flow(s), newest first (total captured: ${total}). ` +
          `Newest: #${shown[0].id}. To fetch only newer traffic later, pass after_id="${shown[0].id}".` +
          (all.length > shown.length ? ` ${all.length - shown.length} older matching flow(s) not shown — narrow filters or raise limit.` : '');
        return txt(head + '\n' + shown.map((f) => this._flowBrief(f)).join('\n'));
      }
    );

    const getFlow = tool(
      'get_flow',
      'Get the full request and response for one flow id (from list_flows).',
      { id: z.string() },
      async (args) => {
        const f = store.getFlow(args.id);
        if (!f) return { content: [{ type: 'text', text: 'Flow not found: ' + args.id }] };
        const req = f.request || {};
        const res = f.response || {};
        const H = (h) => Object.entries(h || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
        const text =
          `=== REQUEST ===\n${f.method} ${f.url}\n${H(req.headers)}\n\n${(req.body || '').slice(0, 20000)}\n\n` +
          `=== RESPONSE ===\nHTTP ${res.status || '?'} ${res.statusMessage || ''}\n${H(res.headers)}\n\n${(res.body || '').slice(0, 40000)}`;
        return { content: [{ type: 'text', text }] };
      }
    );

    const searchFlows = tool(
      'search_flows',
      'Search captured flows for a substring (case-insensitive) across URL, request/response headers (as "Name: value" lines) and bodies. ' +
        'Results are NEWEST FIRST. Accepts the same filters as list_flows (host, method, after_id, since_minutes, …). ' +
        'Example: query "authorization: bearer" with since_minutes 15 finds the newest authenticated requests.',
      { query: z.string(), ...FLOW_FILTERS, limit: z.number().optional().describe('Max hits (default 100), newest first') },
      async (args) => {
        const q = args.query.toLowerCase();
        const H = (h) => Object.entries(h || {}).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`).join('\n');
        const flows = this._selectFlows(args);
        const hits = [];
        for (let i = flows.length - 1; i >= 0 && hits.length < (args.limit || 100); i--) {
          const f = flows[i];
          const req = f.request || {}, res = f.response || {};
          const hay = [f.method + ' ' + f.url, H(req.headers), req.body, H(res.headers), res.body].join('\n').toLowerCase();
          if (hay.includes(q)) hits.push(this._flowBrief(f));
        }
        return txt(hits.length ? `${hits.length} match(es), newest first:\n` + hits.join('\n') : '(no matches)');
      }
    );

    const sendReq = tool(
      'send_request',
      'Send an HTTP request (replay or tamper). Use to probe behaviour, test payloads, verify a vulnerability. TLS validation is disabled. Returns status, headers and body.',
      {
        method: z.string(),
        url: z.string(),
        headers: z.record(z.string(), z.string()).optional(),
        body: z.string().optional(),
      },
      async (args) => {
        const r = await sendRequest({
          method: args.method,
          url: args.url,
          headers: args.headers || {},
          body: args.body != null ? args.body : null,
        });
        if (r.error) return { content: [{ type: 'text', text: 'Request error: ' + r.error }] };
        const H = Object.entries(r.headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
        return {
          content: [{ type: 'text', text: `HTTP ${r.status} ${r.statusMessage || ''} (${r.durationMs}ms)\n${H}\n\n${(r.body || '').slice(0, 40000)}` }],
        };
      }
    );

    const openInBrowser = tool(
      'open_in_browser',
      'Navigate the proxied Chromium browser to a URL so its traffic is captured by the proxy. Use this to crawl a target, trigger flows, or generate coverage, then inspect the new traffic with list_flows/get_flow. Returns once the browser has been told to open the URL (give the page a moment, then call list_flows).',
      { url: z.string() },
      async (args) => {
        if (typeof this.browse !== 'function') {
          return { content: [{ type: 'text', text: 'Browser control is not available in this environment (no browse() injected). Ask the user to open the target in the proxy\'s testing browser, then I can audit the captured traffic.' }] };
        }
        let url = String(args.url || '').trim();
        if (!url) return { content: [{ type: 'text', text: 'No URL provided.' }] };
        if (!/^https?:\/\//i.test(url)) url = 'http://' + url;
        try {
          const r = await this.browse(url);
          if (r && r.ok === false) {
            return { content: [{ type: 'text', text: 'Could not open browser: ' + (r.error || 'unknown error') }] };
          }
          return { content: [{ type: 'text', text: `Opened ${url} in the proxied browser${r && r.browser ? ' (' + r.browser + ')' : ''}. Traffic is being captured — call list_flows (optionally filter by host) in a moment to see new requests.` }] };
        } catch (e) {
          return { content: [{ type: 'text', text: 'Could not open browser: ' + (e.message || String(e)) }] };
        }
      }
    );

    const listJsFiles = tool(
      'list_js_files',
      'List the distinct JavaScript responses captured in history (newest content per URL). Useful for client-side source review: hidden endpoints, API routes, secrets/keys, and dangerous sinks. Returns url, flow id and size; use get_flow on the id to read the full script.',
      { limit: z.number().optional() },
      async (args) => {
        const files = typeof store.jsFiles === 'function' ? store.jsFiles() : [];
        if (!files.length) return { content: [{ type: 'text', text: '(no JavaScript responses captured yet)' }] };
        const list = files.slice(0, args.limit || 200);
        const text = list
          .map((f) => `#${f.flowId} ${f.url} (${f.length || (f.content ? f.content.length : 0)}B)`)
          .join('\n');
        return { content: [{ type: 'text', text: `${files.length} distinct JS file(s):\n${text}` }] };
      }
    );

    const crawlSite = tool(
      'crawl_site',
      'Autonomously crawl a website through the proxied browser: open the start URL, discover all same-origin links and navigate each one (breadth-first, up to maxPages, default 40), so every page is loaded and all of its requests are captured by the proxy. Use this to map a site and get full traffic coverage, then audit with list_flows/get_flow. This is real browser control — pages are actually loaded.',
      { url: z.string(), maxPages: z.number().optional() },
      async (args) => {
        if (!this.browser) return noBrowser();
        const url = normUrl(args.url);
        if (!url) return txt('No URL provided.');
        try {
          const r = await this.browser.crawl(url, { maxPages: args.maxPages || 40 });
          if (r.error) return txt('Crawl failed: ' + r.error);
          const lines = (r.pages || []).slice(0, 60)
            .map((p) => `- ${p.url}${p.error ? ' [error: ' + p.error + ']' : ' (' + p.links + ' links)'}`)
            .join('\n');
          return txt(`Crawled ${r.crawled} page(s) from ${r.startUrl}. All traffic captured — call list_flows to inspect.\n${lines}`);
        } catch (e) {
          return txt('Crawl failed: ' + (e.message || String(e)));
        }
      }
    );
    const browserNavigate = tool(
      'browser_navigate',
      'Navigate the proxied browser to a single URL and wait for it to load (its requests are captured). Returns the final URL.',
      { url: z.string() },
      async (args) => {
        if (!this.browser) return noBrowser();
        const url = normUrl(args.url);
        if (!url) return txt('No URL provided.');
        try {
          const r = await this.browser.navigate(url);
          return txt('Navigated to ' + (r.url || url) + '. Traffic captured — use list_flows.');
        } catch (e) {
          return txt('Navigate failed: ' + (e.message || String(e)));
        }
      }
    );
    const browserGetLinks = tool(
      'browser_get_links',
      'Return the links on the page currently open in the proxied browser (same-origin by default). Useful to decide what to click/navigate next.',
      { sameOrigin: z.boolean().optional() },
      async (args) => {
        if (!this.browser) return noBrowser();
        try {
          const links = await this.browser.getLinks(args.sameOrigin !== false);
          return txt(links.length ? links.join('\n') : '(no links found on the current page)');
        } catch (e) {
          return txt('Failed: ' + (e.message || String(e)));
        }
      }
    );
    const browserClick = tool(
      'browser_click',
      'Click an element (CSS selector) on the page currently open in the proxied browser, to trigger navigation or JavaScript-driven requests (buttons, menus, "load more", etc.). Captures any resulting traffic.',
      { selector: z.string() },
      async (args) => {
        if (!this.browser) return noBrowser();
        try {
          const r = await this.browser.click(args.selector);
          await new Promise((x) => setTimeout(x, 700));
          return txt(r && r.ok
            ? 'Clicked ' + args.selector + '. Check list_flows for new traffic.'
            : 'Click failed: ' + ((r && r.error) || 'no matching element'));
        } catch (e) {
          return txt('Click failed: ' + (e.message || String(e)));
        }
      }
    );

    const browserReadPage = tool(
      'browser_read_page',
      'Read the page currently open in the browser: its final URL, title, visible text, and links. Use this to understand what the agent-controlled browser is actually seeing (rendered content, SPA state) before deciding what to click or navigate next. When the ProxyAudit Chrome extension is connected, this reads the user\'s real Chrome tab.',
      { maxChars: z.number().optional() },
      async (args) => {
        if (!this.browser) return noBrowser();
        try {
          const p = await this.browser.readPage(args.maxChars || 12000);
          if (!p) return txt('(could not read the current page)');
          const links = (p.links || []).slice(0, 80).join('\n');
          return txt(
            `URL: ${p.url}\nTitle: ${p.title || ''}\n\n--- visible text ---\n${p.text || ''}\n\n--- links (${(p.links || []).length}) ---\n${links}`
          );
        } catch (e) {
          return txt('Read failed: ' + (e.message || String(e)));
        }
      }
    );

    const enumSubdomains = tool(
      'enum_subdomains',
      'Enumerate subdomains of a domain (like Sublist3r) using public Certificate Transparency logs (crt.sh) — passive OSINT, no packets sent to the target. Returns the discovered hostnames. Use this to map a target\'s attack surface, then audit each host (navigate/crawl it through the browser so its traffic is captured, then review with list_flows/get_flow). Only enumerate and audit domains you are authorized to test.',
      { domain: z.string() },
      async (args) => {
        const d = String(args.domain || '').trim();
        if (!d) return txt('No domain provided.');
        try {
          const r = await enumerateSubdomains(d);
          if (!r.count) return txt(`No subdomains found for ${r.domain} in CT logs.`);
          return txt(
            `Found ${r.count} subdomain(s) for ${r.domain} (via crt.sh):\n` +
            r.subdomains.join('\n') +
            `\n\nTo audit them: for each in-scope host, call browser_navigate/crawl_site (https://<host>) so its traffic is captured, then review with list_flows/get_flow/list_js_files. Enumerate & audit only what you are authorized to test.`
          );
        } catch (e) {
          return txt('Subdomain enumeration failed: ' + (e.message || String(e)));
        }
      }
    );

    const sendToRepeater = tool(
      'send_to_repeater',
      'Stage an HTTP request in a NEW Repeater tab for the tester to inspect, edit and fire MANUALLY. ' +
        'This is the Burp "Send to Repeater" action: it ONLY loads the request into the UI — it does NOT send anything over the network. ' +
        'Use it to hand the tester a crafted/tampered request (e.g. a PoC you built) that they can review and fire themselves, ' +
        'especially when firing it yourself would be out of scope or the tester wants to run it in their own authorized context. ' +
        'To actually send a request yourself and read the response, use send_request instead.',
      {
        method: z.string(),
        url: z.string(),
        headers: z.record(z.string(), z.string()).optional(),
        body: z.string().optional(),
        name: z.string().optional().describe('Optional label for the Repeater tab'),
      },
      async (args) => {
        if (typeof this.sendToRepeater !== 'function') {
          return txt('Repeater is not available in this environment.');
        }
        const method = String(args.method || 'GET').toUpperCase();
        const url = normUrl(args.url);
        if (!url) return txt('No URL provided.');
        this.sendToRepeater({ method, url, headers: args.headers || {}, body: args.body != null ? args.body : '', name: args.name || '' });
        return txt(`Staged ${method} ${url} in a new Repeater tab. It has NOT been sent — the tester can review, edit and fire it from the Repeater tab themselves.`);
      }
    );

    const sendToIntruder = tool(
      'send_to_intruder',
      'Stage an HTTP request in the Intruder tab as an attack template for the tester to configure and run MANUALLY. ' +
        'Like Burp "Send to Intruder": it ONLY loads the request into the UI — it does NOT send anything. ' +
        'The tester then wraps values in § markers to mark payload positions, picks payload sets, and runs the attack. ' +
        'Use it to hand off a fuzzing / enumeration / brute-force target you have identified.',
      {
        method: z.string(),
        url: z.string(),
        headers: z.record(z.string(), z.string()).optional(),
        body: z.string().optional(),
        name: z.string().optional().describe('Optional label'),
      },
      async (args) => {
        if (typeof this.sendToIntruder !== 'function') {
          return txt('Intruder is not available in this environment.');
        }
        const method = String(args.method || 'GET').toUpperCase();
        const url = normUrl(args.url);
        if (!url) return txt('No URL provided.');
        this.sendToIntruder({ method, url, headers: args.headers || {}, body: args.body != null ? args.body : '', name: args.name || '' });
        return txt(`Staged ${method} ${url} in Intruder. It has NOT been sent — the tester marks payload positions with § markers, configures payload sets, and runs the attack themselves.`);
      }
    );

    const createCollaborator = tool(
      'create_collaborator',
      'Create an out-of-band (OOB) interaction payload — a unique public URL (Burp-Collaborator-style) that logs any HTTP callback it receives. ' +
        'Use it to CONFIRM BLIND vulnerabilities without touching any third-party infrastructure: blind SSRF, blind XXE, blind XSS beacons, blind command injection, webhook/callback bugs. ' +
        'Embed the returned URL in your payload (e.g. as an SSRF target, an XXE SYSTEM entity, or a blind-XSS beacon), trigger it, then call check_collaborator to see if the target called back. ' +
        'A hit proves the target reached out to YOUR server — clean, in-scope evidence that the server-side fetch happened, with no need to point the payload at anyone else\'s metadata endpoint or internal host. Starts the collaborator tunnel on first use.',
      {},
      async () => {
        const collab = this.collaborator;
        if (!collab) return txt('Collaborator is not available in this environment.');
        let st = collab.state();
        if (!st.running) {
          const r = await collab.start();
          if (r && r.error) return txt('Could not start collaborator: ' + r.error);
          st = collab.state();
        }
        const p = collab.generatePayload();
        if (p.error) return txt('Could not generate payload: ' + p.error);
        return txt(
          `Collaborator payload created:\n  URL:  ${p.httpUrl}\n  host: ${p.host}\n  id:   ${p.id}\n\n` +
          `Embed this URL in your payload, trigger the suspected blind/OOB path, then call check_collaborator` +
          ` (optionally payload_id="${p.id}") to see any callbacks. A callback is proof the target fetched your URL server-side — ` +
          `use it instead of pointing a blind payload at a third party's internal/metadata endpoint.`
        );
      }
    );

    const checkCollaborator = tool(
      'check_collaborator',
      'Check the collaborator for received out-of-band interactions (callbacks to your payload URLs). ' +
        'Each hit means something fetched one of your create_collaborator URLs — evidence of a blind/OOB vulnerability. ' +
        'Optionally filter by payload_id. Returns interactions newest first with method, URL, source IP and time.',
      {
        payload_id: z.string().optional().describe('Only interactions for this payload id (from create_collaborator)'),
        limit: z.number().optional().describe('Max interactions to return (default 50), newest first'),
      },
      async (args) => {
        const collab = this.collaborator;
        if (!collab) return txt('Collaborator is not available in this environment.');
        if (!collab.state().running) return txt('Collaborator is not running — call create_collaborator first.');
        let hits = collab.list();
        if (args.payload_id) {
          hits = hits.filter((h) => h.payload === args.payload_id || String(h.url || '').includes(args.payload_id));
        }
        hits = hits.slice().reverse().slice(0, args.limit || 50);
        if (!hits.length) {
          return txt('No interactions yet' + (args.payload_id ? ` for payload ${args.payload_id}` : '') +
            '. The target has not called back. Blind/OOB callbacks can lag — retry after a moment, and confirm the payload was actually accepted/stored.');
        }
        const lines = hits.map((h) => {
          const head = `#${h.id} [${new Date(h.ts).toTimeString().slice(0, 8)}] ${h.method} ${h.url} from ${h.remote || '?'}${h.payload ? ' (payload ' + h.payload + ')' : ''}`;
          // Surface the evidence the target actually sent: its user-agent (which
          // client/library made the server-side fetch) and the request body
          // (e.g. data exfiltrated via XXE or a blind injection) — bounded so a
          // batch of callbacks stays readable.
          const hdrs = h.headers || {};
          const ua = hdrs['user-agent'] || hdrs['User-Agent'];
          const body = (h.body || '').trim();
          const extra = [];
          if (ua) extra.push(`    user-agent: ${ua}`);
          if (body) extra.push(`    body: ${body.slice(0, 600).replace(/\s+/g, ' ')}${body.length > 600 ? '…' : ''}`);
          return head + (extra.length ? '\n' + extra.join('\n') : '');
        });
        return txt(`${hits.length} interaction(s), newest first:\n` + lines.join('\n') +
          '\n\nA callback here is strong evidence the target fetched your URL server-side (blind/OOB confirmed).');
      }
    );

    this._tools = [listFlows, getFlow, searchFlows, sendReq, openInBrowser, listJsFiles,
      crawlSite, browserNavigate, browserGetLinks, browserClick, browserReadPage,
      enumSubdomains, sendToRepeater, sendToIntruder, createCollaborator, checkCollaborator];
    return this._tools;
  }

  /**
   * Run one chat turn. Streams events via onEvent and resolves when done.
   * onEvent types: 'text' {text}, 'tool_use' {name, input}, 'tool_result'
   * {name, text}, 'thinking' {text}, 'done' {sessionId, cost, subtype, error}.
   */
  async chat({ turnId, message, sessionId, model, agentMode, onEvent }) {
    const { query } = await this._getSdk();
    const server = await this._buildServer();
    const controller = new AbortController();
    if (turnId) this._controllers.set(turnId, controller);

    const proxyTools = [
      'mcp__proxy__list_flows',
      'mcp__proxy__get_flow',
      'mcp__proxy__search_flows',
      'mcp__proxy__send_request',
      'mcp__proxy__open_in_browser',
      'mcp__proxy__list_js_files',
      'mcp__proxy__crawl_site',
      'mcp__proxy__browser_navigate',
      'mcp__proxy__browser_get_links',
      'mcp__proxy__browser_click',
      'mcp__proxy__browser_read_page',
      'mcp__proxy__enum_subdomains',
      'mcp__proxy__send_to_repeater',
      'mcp__proxy__send_to_intruder',
      'mcp__proxy__create_collaborator',
      'mcp__proxy__check_collaborator',
    ];
    const allowedTools = proxyTools.concat(agentMode ? AGENT_TOOLS : READ_ONLY_TOOLS);

    const options = {
      systemPrompt: SYSTEM_PROMPT,
      mcpServers: { proxy: server },
      allowedTools,
      permissionMode: 'bypassPermissions',
      allowDangerouslySkipPermissions: true,
      cwd: this.workspace,
      // Keep subagents in the foreground: the turn is a one-shot string prompt,
      // so a backgrounded subagent would leave the main agent saying "still
      // running…" and ending its turn before the subagent's result comes back.
      // Several foreground subagents launched in one message still run in parallel.
      env: { ...sdkEnv(), CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: '1' },
      pathToClaudeCodeExecutable: claudeExecutable(),
      abortController: controller,
      includePartialMessages: true, // stream text/thinking live, not just at the end
      // Don't load the user's global Claude Code settings/MCP servers (e.g.
      // Claude Docs) — isolate to OUR in-process proxy server + built-in tools,
      // so the proxy tools are always directly available (not deferred/missing).
      settingSources: [],
    };
    // In agent mode, expose subagents the main agent can fan out to via Task.
    if (agentMode) options.agents = SUBAGENTS;
    // A falsy model means "use the Claude Code account default".
    if (model) options.model = model;
    if (sessionId) options.resume = sessionId;

    let newSessionId = sessionId || null;
    let authFailed = false;
    let sawTextDelta = false; // whether the current assistant message streamed text
    // Emit exactly one 'done' no matter how the turn ends (result, error, abort,
    // or a stream that simply stops) so the UI never stays wedged "busy".
    let doneSent = false;
    const emitDone = (extra) => {
      if (doneSent) return;
      doneSent = true;
      onEvent({ type: 'done', sessionId: newSessionId, ...(extra || {}) });
    };
    try {
      for await (const msg of query({ prompt: message, options })) {
        if (msg.type === 'system') {
          if (msg.session_id) newSessionId = msg.session_id;
          // Subagent lifecycle → UI, so launched subagents are visible live.
          if (msg.subtype === 'task_started' || msg.subtype === 'task_progress' || msg.subtype === 'task_notification') {
            onEvent({
              type: 'subagent',
              phase: msg.subtype.slice(5), // started | progress | notification
              taskId: msg.task_id,
              toolUseId: msg.tool_use_id || null,
              description: msg.description || '',
              subagentType: msg.subagent_type || '',
              lastTool: msg.last_tool_name || '',
              usage: msg.usage || null,
              status: msg.status || (msg.subtype === 'task_notification' ? 'completed' : 'running'),
              summary: (msg.summary || '').slice(0, 4000),
            });
          }
          if (msg.subtype === 'api_retry' && (msg.error_status === 401 || /auth/i.test(msg.error || ''))) {
            authFailed = true;
            controller.abort();
            break;
          }
        } else if (msg.type === 'stream_event' && msg.event && !msg.parent_tool_use_id) {
          // Live token streaming (text + thinking) as the model writes.
          const ev = msg.event;
          if (ev.type === 'content_block_delta' && ev.delta) {
            if (ev.delta.type === 'text_delta' && ev.delta.text) {
              sawTextDelta = true;
              onEvent({ type: 'text', text: ev.delta.text });
            } else if (ev.delta.type === 'thinking_delta' && ev.delta.thinking) {
              onEvent({ type: 'thinking', text: ev.delta.thinking });
            }
          }
        } else if (msg.type === 'assistant' && msg.message && msg.message.content) {
          // The complete message: emit tool calls; text/thinking already streamed
          // via stream_event (only re-emit text if nothing streamed, as a fallback).
          // parent_tool_use_id is set on messages produced inside a subagent.
          const parent = msg.parent_tool_use_id || null;
          for (const block of msg.message.content) {
            if (block.type === 'text' && block.text) {
              if (!parent && !sawTextDelta) onEvent({ type: 'text', text: block.text });
            } else if (block.type === 'tool_use') {
              onEvent({ type: 'tool_use', name: block.name, input: block.input, id: block.id, parent });
            }
          }
          if (!parent) sawTextDelta = false;
        } else if (msg.type === 'user' && msg.message && Array.isArray(msg.message.content)) {
          for (const block of msg.message.content) {
            if (block.type === 'tool_result') {
              const text = Array.isArray(block.content)
                ? block.content.map((c) => (c.type === 'text' ? c.text : '')).join('')
                : String(block.content || '');
              onEvent({ type: 'tool_result', text: (text || '').slice(0, 4000), toolUseId: block.tool_use_id, parent: msg.parent_tool_use_id || null });
            }
          }
        } else if (msg.type === 'result') {
          if (msg.session_id) newSessionId = msg.session_id;
          emitDone({
            cost: typeof msg.total_cost_usd === 'number' ? msg.total_cost_usd : null,
            subtype: msg.subtype,
          });
        }
      }
    } catch (e) {
      if (!authFailed && !/abort/i.test(e.message || '')) {
        emitDone({ error: e.message });
        if (turnId) this._controllers.delete(turnId);
        return { sessionId: newSessionId, error: e.message };
      }
    } finally {
      if (turnId) this._controllers.delete(turnId);
    }
    if (authFailed) {
      emitDone({ error: 'Not signed in to Claude. Sign in from Settings.' });
      return { sessionId: newSessionId, error: 'auth' };
    }
    // Normal completion, abort, or a stream that ended without a result message:
    // make sure the UI is released.
    emitDone({});
    return { sessionId: newSessionId };
  }

  stop(turnId) {
    const c = this._controllers.get(turnId);
    if (c) {
      c.abort();
      this._controllers.delete(turnId);
      return true;
    }
    return false;
  }
}

module.exports = { Assistant };
