/** Mesh Home (v0.4.0) — 4-view --ph-* surface: Machines & Topology, Control & Domain, Access & Policy, and Mesh Files. */
const DASH = '—';
const words = value => typeof value === 'string' && value ? value : DASH;
const list = value => Array.isArray(value) ? value : [];
const LEGACY_SCREENS = new Set(['flows', 'placement', 'boundary', 'join']);
const SCOPED_READS = new Set(['status','nodes','token-status','leader','presence','operator-presence']);

export function asObject(result) {
  if (result == null || result.ok === false) return null;
  if (typeof result === 'object') return typeof result.output === 'string' ? asObject(result.output) : result;
  if (typeof result !== 'string') return null;
  for (let start = 0; start < result.length; start++) {
    if (!'{['.includes(result[start])) continue;
    let depth = 0, quoted = false;
    for (let end = start; end < result.length; end++) {
      const ch = result[end];
      if (quoted) { if (ch === '\\') end++; else if (ch === '"') quoted = false; }
      else if (ch === '"') quoted = true;
      else if ('{['.includes(ch)) depth++;
      else if ('}]'.includes(ch) && --depth === 0) {
        try { return JSON.parse(result.slice(start, end + 1)); } catch { break; }
      }
    }
  }
  return null;
}

export function joinNodes(status, doctor) {
  return list(status?.nodes).map(node => {
    const probe = list(doctor).find(p => node.ip ? p.ip === node.ip : !p.ip && node.hostname && p.hostname === node.hostname);
    const loginApplicable = !node.self && !/^(ios|ipados|android)$/i.test(node.os || '') && !node.vault_only;
    const reach = probe?.reachable === true ? 'reachable' : probe?.reachable === false && (probe.sshConfigured || node.self) ? 'unreachable' : 'unprobed';
    let tone = 'neutral', severity = 1, label = 'Not probed';
    if (node.vault_only) { label = 'Recorded only'; severity = -2; }
    else if (node.online === false) { label = 'Offline'; severity = -1; }
    else if (node.online === true && reach === 'unreachable') { label = 'Stops at Run'; tone = 'danger'; severity = 4; }
    else if (loginApplicable && node.access_state !== 'configured') { label = 'Stops at Login'; tone = 'warn'; severity = 3; }
    else if (!loginApplicable && !node.self) { label = 'Member · no remote shell'; severity = 0; }
    else if (reach === 'reachable') { label = 'Execution verified'; tone = 'ok'; severity = 0; }
    return { ...node, probe, reach, loginApplicable, vaultOnly: node.vault_only === true, accessState: node.access_state, tone, severity, label, runtimes: list(probe?.runtimes), harnesses: list(probe?.harnesses), reason: probe?.error };
  });
}

export function meshVerdict(status, doctor, leader) {
  if (!status) return { tone: 'neutral', text: 'Cannot verify the mesh.' };
  if (status.state !== 'connected') return { tone: 'danger', text: 'This machine is disconnected.' };
  if (status.control?.verified !== true) return { tone: 'danger', text: 'Control server unverified; observations are incomplete.' };
  const nodes = joinNodes(status, doctor).filter(n => !n.vaultOnly && (n.loginApplicable || n.self) && n.online !== false);
  if (!nodes.length) return { tone: 'neutral', text: 'No online execution targets observed.' };
  const danger = nodes.filter(n => n.tone === 'danger').length;
  if (danger) return { tone: 'danger', text: `${danger} online machine${danger === 1 ? '' : 's'} failed execution.` };
  const missing = nodes.filter(n => n.label === 'Stops at Login').length;
  if (missing) return { tone: 'warn', text: `${missing} machine${missing === 1 ? '' : 's'} need a recorded login.` };
  if (nodes.some(n => n.reach !== 'reachable') || !Array.isArray(doctor) || !leader) return { tone: 'warn', text: 'Execution is partly verified.' };
  return { tone: 'ok', text: 'Online execution targets answered.' };
}

export function capabilityState(node, column) {
  const [kind, name] = column.split(':');
  if (kind === 'io') {
    const io = node.io;
    const values = { screen: io?.display?.present, microphone: io?.audio?.input, speaker: io?.audio?.output, camera: io?.camera?.present, headless: io?.headless };
    return typeof values[name] === 'boolean' ? values[name] ? 'Present · recorded' : 'Absent · recorded' : 'Unknown';
  }
  if (node.reach !== 'reachable') return 'Unknown';
  const available = kind === 'runtime' ? node.runtimes : node.harnesses;
  if (available.includes(name)) return 'Present';
  const tested = kind === 'runtime' ? node.probe?.tested_runtimes : node.probe?.tested_harnesses;
  return list(tested).includes(name) ? 'Absent' : 'Unknown';
}

function hostName(url) { try { return new URL(url).host; } catch { return DASH; } }
function magicDnsDomain(nodes) {
  for (const n of list(nodes)) {
    const h = typeof n?.hostname === 'string' ? n.hostname.trim() : '';
    const idx = h.indexOf('.');
    if (idx > 0 && h.slice(idx + 1).includes('.')) return h.slice(idx + 1);
  }
  return DASH;
}
const sourceLabels = { grants: 'Secrets', plugins: 'Plugins', updates: 'Updates', tasks: 'Scheduled work', agents: 'Agents', alerts: 'Alerts', deployments: 'Deployments', policy: 'Policy', presence: 'Presence' };

export class MeshHome extends HTMLElement {
  constructor() {
    super();
    this._host = null;
    this._unsubTheme = null;
    this._unsubScope = null;this._scopeEpoch=0;this._scopeFingerprint=null;this._scopeState=null;
    this.status = null; this.nodes = null; this.credential = null; this.doctor = null; this.leader = null;
    this.errors = {}; this.views = {}; this.loading = {}; this.pings = {};
    this.screen = 'machines'; this.selected = null; this.filters = new Set();
    this.loginDrafts = {};
    this.vfsTargetUri = '';
    this.vfsListing = null;
    this.vfsDocs = null;
    this.busy = false; this.confirmEnrollment = false;
  }

  set host(value) {
    if(this._host!==value){this._unsubScope?.();this._unsubScope=null;this._scopeFingerprint=null;this._scopeEpoch++;}
    this._host = value || null;
    if (typeof this._unsubTheme === 'function') {
      try { this._unsubTheme(); } catch {}
      this._unsubTheme = null;
    }
    const initial = value?.surface?.theme?.();
    if (initial) this._applyTheme(initial);
    if (typeof value?.surface?.onThemeChange === 'function') {
      this._unsubTheme = value.surface.onThemeChange(next => this._applyTheme(next));
    }
    if(this.isConnected)this._bindScope();
  }

  get host() {
    return this._host;
  }

  _applyTheme(theme) {
    const dark=theme==='dark'||theme?.darkMode===true||theme?.surface==='ink-dark';
    this.setAttribute('data-theme',dark?'dark':'light');
  }

  get scoped() {return Boolean(this.host?.scope && typeof this.host.onScopeChange==='function');}
  _bindScope(){
    if(!this.scoped)return;
    if(!this._unsubScope)this._unsubScope=this.host.onScopeChange(s=>this._observeScope(s));
    this._observeScope(this.host.scope);
  }
  _observeScope(scope){
    const fingerprint=JSON.stringify([scope?.status,scope?.key]);
    if(this._scopeFingerprint===fingerprint)return;
    this._scopeFingerprint=fingerprint;this._scopeState=scope?.status||'unavailable';this._scopeEpoch++;
    this.status=this.nodes=this.credential=this.doctor=this.leader=null;this.errors={};this.views={};this.loading={};this.pings={};
    this.selected=null;this.vfsListing=this.vfsDocs=null;this.vfsTargetUri='';this.busy=false;this.readPromise=null;this.actionMessage='';this.loginDrafts={};this.screen='machines';this.lastAttempt=null;
    this.paint();
    if(this._scopeState==='ready')void this.read();
  }
  get screens() {
    if(this.scoped)return [{id:'machines',label:'Machines & Topology'}];
    return [
      { id: 'machines', label: 'Machines & Topology' },
      { id: 'control', label: 'Control & Domain' },
      { id: 'access', label: 'Access & Policy' },
      { id: 'files', label: 'Mesh Files' },
    ];
  }

  connectedCallback() {
    if (!this.shadowRoot) this.attachShadow({ mode: 'open' });
    if (!this.hasAttribute('data-theme')) {
      const dark = typeof globalThis.matchMedia === 'function' && globalThis.matchMedia('(prefers-color-scheme: dark)').matches;
      this._applyTheme(this._host?.surface?.theme?.() || (dark ? 'dark' : 'light'));
    }
    this.render();
    if(this.scoped)this._bindScope();else void this.read();
  }

  disconnectedCallback() {
    this._unsubScope?.();this._unsubScope=null;
    if(this.scoped){this._scopeFingerprint=null;this._scopeEpoch++;this._scopeState='unavailable';}
    if (typeof this._unsubTheme === 'function') {
      try { this._unsubTheme(); } catch {}
      this._unsubTheme = null;
    }
  }

  async call(operation, args = []) {
    if (!this.host?.run) throw new Error('Mesh command runner unavailable. Open this view in the dashboard.');
    if(this.scoped&&(this._scopeState!=='ready'||!SCOPED_READS.has(operation)||args.some(arg=>arg!=='--json')))throw new Error('This scoped Mesh Home supports passive topology reads only.');
    const result = await this.host.run(operation, args);
    if (result?.ok === false) throw new Error('Owner command failed. Inspect its CLI result.');
    return result;
  }

  async readOne(key, op, args) {
    const epoch=this._scopeEpoch;
    if(this.scoped&&this._scopeState!=='ready')return;
    this[key] = null; delete this.errors[key]; this.paint();
    try {
      const value = asObject(await this.call(op, args));
      if(epoch!==this._scopeEpoch)return;
      if (!value || key === 'doctor' && !Array.isArray(value) || key !== 'doctor' && Array.isArray(value)) throw new Error('Command returned an unreadable observation.');
      if (key === 'nodes' && !Array.isArray(value.nodes)) throw new Error('Mesh did not return a node list.');
      if (key === 'credential' && typeof value.present !== 'boolean') throw new Error('Auth did not return credential presence.');
      this[key] = value;
    } catch (error) { if(epoch!==this._scopeEpoch)return;this.errors[key] = key === 'credential' ? 'Credential status is unavailable from Auth.' : error.message; }
    if(epoch===this._scopeEpoch)this.paint();
  }

  read() {
    if(this.scoped&&this._scopeState!=='ready')return Promise.resolve();
    const epoch=this._scopeEpoch;
    if (this.busy) return this.readPromise;
    if (!this.loading.doctor) { this.doctor = null; delete this.errors.doctor; }
    this.busy = true; this.lastAttempt = new Date().toISOString(); this.pings = {}; this.paint();
    this.readPromise = Promise.all([
      this.readOne('status', 'status', ['--json']), this.readOne('nodes', 'nodes', ['--json']),
      this.readOne('credential', 'token-status', ['--json']),
      this.readOne('leader', 'leader', ['--json']), this.readView(this.screen, true),
    ]).finally(() => { if(epoch===this._scopeEpoch){this.busy = false; this.paint();} });
    return this.readPromise;
  }

  async readDoctor() {
    if (this.loading.doctor) return;
    this.loading.doctor = true;
    try { await this.readOne('doctor', 'doctor', ['--json']); }
    finally { delete this.loading.doctor; this.paint(); }
  }

  async readView(screen, force = false) {
    const epoch=this._scopeEpoch;
    if(this.scoped&&(this._scopeState!=='ready'||screen!=='machines'))return;
    if (this.loading[screen]) return this.loading[screen];
    if (this.views[screen] && !force) return;
    delete this.views[screen]; delete this.errors[`view-${screen}`];
    this.loading[screen] = (async () => {
      try {
        // The native scoped Home never invokes the broad cross-owner `view` command.
        // Read only two exact passive Mesh receipts.
        const view = this.scoped ? {sources:Object.fromEntries(await Promise.all([['presence','presence'],['operatorPresence','operator-presence']].map(async ([name,op])=>{
          try{return [name,{ok:true,data:asObject(await this.call(op,['--json']))}];}catch{return [name,{ok:false,error:'Observation unavailable'}];}
        })))} : asObject(await this.call('view', [screen, '--json']));
        if(epoch!==this._scopeEpoch)return;
        if (!view?.sources || typeof view.sources !== 'object') throw new Error('Screen sources were not returned.');
        this.views[screen] = view;
      } catch (error) { if(epoch===this._scopeEpoch)this.errors[`view-${screen}`] = error.message; }
      finally { if(epoch===this._scopeEpoch){delete this.loading[screen]; this.paint();} }
    })();
    this.paint(); return this.loading[screen];
  }

  async show(screen) {
    if(this.scoped&&screen!=='machines')return;
    if (!this.screens.some(s => s.id === screen) && !LEGACY_SCREENS.has(screen)) return;
    this.screen = screen; this.confirmEnrollment = false; this.paint();
    if (this.busy) await this.readPromise;
    await this.readView(screen);
  }

  canRun(operation) { if(this.scoped)return false;return Array.isArray(this.host?.operations) && this.host.operations.includes(operation); }

  async ping(node) {
    this.pings[node.ip] = { state: 'checking' }; this.paint();
    try {
      const value = asObject(await this.call('ping', [node.ip, '--json']));
      const rows = Array.isArray(value) ? value : value?.ip ? [value] : list(value?.results);
      const observation = rows.find(row => row.ip === node.ip || row.node === node.ip || row.hostname === node.hostname);
      if (!observation || typeof observation.reachable !== 'boolean') throw new Error('Ping returned no matching path observation.');
      this.pings[node.ip] = { state: observation.reachable ? 'passed' : 'failed', detail: observation.latency_ms == null ? words(observation.error) : `${observation.latency_ms} ms` };
    } catch (error) { this.pings[node.ip] = { state: 'failed', detail: error.message }; }
    this.paint();
  }

  async browseVfs(uri, mode = 'list') {
    if (!uri) return;
    this.vfsTargetUri = uri;
    this.actionMessage = `${mode === 'docs' ? 'Querying SSSS documents' : 'Listing files'} at ${uri}…`;
    this.paint();
    try {
      const out = asObject(await this.call('vfs', [mode === 'docs' ? 'docs' : 'list', '--uri', uri, '--limit', '80', '--json']));
      if (mode === 'docs') {
        this.vfsDocs = out;
        this.vfsListing = null;
      } else {
        this.vfsListing = out;
        this.vfsDocs = null;
      }
      this.actionMessage = `Read ${out?.count ?? 0} ${mode === 'docs' ? 'SSSS document(s)' : 'file(s)'} from ${uri}.`;
    } catch (error) {
      this.actionMessage = `VFS read failed: ${error.message}`;
    }
    this.paint();
  }

  async action(operation, args, label) {
    this.actionMessage = `${label}…`; this.paint();
    try { await this.call(operation, args); this.actionMessage = `${label} completed.`; await this.read(); }
    catch (error) { this.actionMessage = `${label} failed: ${error.message}`; }
    this.paint();
  }

  el(tag, props = {}, ...children) {
    const element = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (key === 'text') element.textContent = value;
      else if (key === 'class') element.className = value;
      else if (key === 'dataset') Object.assign(element.dataset, value);
      else if (key.startsWith('on')) element.addEventListener(key.slice(2), value);
      else element.setAttribute(key, value);
    }
    for (const child of children.flat(Infinity)) if (child) element.append(child);
    return element;
  }

  text(value, cls = '') { return this.el('p', { text: value, class: cls }); }
  button(label, fn, props = {}) { return this.el('button', { type: 'button', text: label, onclick: fn, ...props }); }
  section(title, ...children) { return this.el('section', { class: 'block' }, this.el('h3', { text: title }), children); }
  command(value) { return this.el('pre', { class: 'command', text: value }); }
  fields(rows) { return this.el('dl', {}, rows.map(([key, value]) => [this.el('dt', { text: key }), this.el('dd', { text: value == null ? DASH : String(value) })])); }

  render() {
    this.shadowRoot.innerHTML = `
      <style>
      :host {
        --mesh-bg: var(--ph-bg, var(--color-background, #ffffff));
        --mesh-surface: var(--ph-surface, var(--color-surface, #f5f7f6));
        --mesh-text: var(--ph-ink, var(--color-text, #14221e));
        --mesh-muted: var(--ph-muted, var(--color-muted, #476056));
        --mesh-border: var(--ph-border, var(--color-border, #cbd8d1));
        --mesh-accent: var(--ph-accent, var(--color-accent, #1b6b50));
        --mesh-ok: var(--color-ok, #0f766e);
        --mesh-warn: var(--color-warn, #b45309);
        --mesh-danger: var(--color-danger, #be123c);
        display:block; container-type:inline-size; overscroll-behavior:contain;
        color:var(--mesh-text); background:var(--mesh-bg);
        border:1px solid var(--mesh-border); border-radius:var(--radius-md,10px);
        padding:var(--spacing-md,16px); font:14px/1.5 var(--typography-body-font-family,system-ui,sans-serif);
      }
      :host([data-theme="dark"]) {
        --mesh-bg: var(--ph-bg, var(--color-background, #14221e));
        --mesh-surface: var(--ph-surface, var(--color-surface, #1f322b));
        --mesh-text: var(--ph-ink, var(--color-text, #edf8f0));
        --mesh-muted: var(--ph-muted, var(--color-muted, #bfdbcc));
        --mesh-border: var(--ph-border, var(--color-border, #617e70));
        --mesh-accent: var(--ph-accent, var(--color-accent, #bbefd2));
        --mesh-ok: var(--color-ok, #a3e8b9);
        --mesh-warn: var(--color-warn, #ffdf99);
        --mesh-danger: var(--color-danger, #ffbcb2);
      }
      * { box-sizing:border-box; min-width:0; }
      h2,h3,p { margin:0 0 8px; }
      h2 { font:600 clamp(1.5rem,5vw,2rem)/1.2 var(--typography-heading-font-family,Georgia,serif); }
      h3 { font-size:1rem; }
      header svg { width:1.1em; height:1.1em; vertical-align:middle; color:var(--mesh-accent); }
      button,input,select,.remote-link {
        font:inherit; min-height:44px; color:inherit; background:var(--mesh-bg);
        border:1px solid var(--mesh-border); border-radius:var(--radius-md,8px); padding:8px 12px;
      }
      button { cursor:pointer; text-align:left; }
      button:disabled { opacity:.65; cursor:wait; }
      button:hover,.remote-link:hover,nav button[aria-selected=true],.roster button[aria-pressed=true] { border-color:var(--mesh-accent); }
      button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible,.remote-link:focus-visible { outline:2px solid var(--mesh-accent); outline-offset:2px; }
      [data-tone=ok] { color:var(--mesh-ok); }
      [data-tone=warn] { color:var(--mesh-warn); }
      [data-tone=danger],.error { color:var(--mesh-danger); }
      .muted,dt,small { color:var(--mesh-muted); }
      .strip { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin:14px 0; }
      .strip div { border-top:1px solid var(--mesh-border); padding-top:8px; }
      .strip strong { display:block; overflow-wrap:anywhere; }
      .verdict { border-inline-start:3px solid currentColor; padding:8px 12px; background:var(--mesh-surface); }
      nav,.actions,.filters { display:flex; flex-wrap:wrap; gap:8px; margin:12px 0; }
      nav button[aria-selected=true] { background:var(--mesh-surface); font-weight:600; }
      .block { padding:14px; background:var(--mesh-surface); border:1px solid var(--mesh-border); border-radius:var(--radius-md,8px); margin-bottom:12px; overflow-wrap:anywhere; }
      .panes { display:grid; grid-template-columns:minmax(190px,.8fr) minmax(0,1.6fr); gap:12px; align-items:start; }
      .roster,.ladder { display:grid; gap:8px; }
      .roster-row { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:8px; }
      .roster button { display:grid; gap:3px; width:100%; }
      .remote-link { display:flex; align-items:center; align-self:center; text-decoration:none; }
      .rung { display:grid; grid-template-columns:70px 1fr; gap:8px; border:1px dashed var(--mesh-border); padding:10px; }
      .rung[data-state=passed] { border-style:solid; border-inline-start:4px solid var(--mesh-ok); }
      .rung[data-state=failed] { border-style:double; border-inline-start:4px solid var(--mesh-danger); }
      .rung[data-state=na] { border-style:dotted; color:var(--mesh-muted); }
      .filters label { display:flex; align-items:center; gap:6px; min-height:44px; padding:0 8px; border:1px solid var(--mesh-border); }
      .filters input { min-height:20px; width:20px; }
      dl { display:grid; grid-template-columns:minmax(90px,.6fr) minmax(0,1.4fr); gap:5px 12px; margin:10px 0; }
      dd { margin:0; overflow-wrap:anywhere; }
      .command { white-space:pre-wrap; overflow-wrap:anywhere; font:12px/1.6 var(--typography-mono-font-family,ui-monospace,monospace); background:var(--mesh-bg); padding:12px; border:1px solid var(--mesh-border); }
      .error { padding:10px; border:1px solid currentColor; margin:8px 0; overflow-wrap:anywhere; }
      .flow { border-bottom:1px solid var(--mesh-border); padding:12px 0; }
      .flow:last-child { border:0; }
      .table-wrap { max-width:100%; overflow:auto; overscroll-behavior:contain; }
      table { border-collapse:collapse; width:100%; font-size:12px; }
      th,td { text-align:left; padding:9px; border:1px solid var(--mesh-border); vertical-align:top; }
      th { background:var(--mesh-bg); }
      summary { min-height:44px; cursor:pointer; padding:10px 0; }
      .recorded,.foot { margin-top:12px; }
      .login-form { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:8px; }
      .login-form label { display:grid; gap:3px; }
      .login-form button { grid-column:1/-1; }
      .vfs-bar { display:flex; flex-wrap:wrap; gap:8px; margin:10px 0; }
      .vfs-bar input { flex:1 1 240px; font-family:var(--typography-mono-font-family,ui-monospace,monospace); }
      .danger { border-color:var(--mesh-danger); }
      .foot { font-size:12px; color:var(--mesh-muted); }
      @container(max-width:690px) {
        .panes,.login-form { grid-template-columns:1fr; }
        .strip { grid-template-columns:repeat(2,minmax(0,1fr)); }
      }
      </style>
      <header><h2><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" aria-hidden="true"><circle cx="12" cy="4" r="3"/><circle cx="4" cy="19" r="3"/><circle cx="20" cy="19" r="3"/><path d="M10 7 5 16m9-9 5 9M7 19h10"/></svg> Mesh &amp; Files Atlas</h2><div id="strip" class="strip"></div><p id="verdict" class="verdict"></p></header>
      <div id="controls" class="actions"></div><nav id="tabs" role="tablist" aria-label="Mesh views"></nav><div id="errors" role="status"></div><main id="body" role="tabpanel"></main><footer id="foot" class="foot"></footer>`;
    this.paint();
  }

  activeTabId() {
    if (this.screen === 'placement') return 'machines';
    if (this.screen === 'flows' || this.screen === 'join') return 'control';
    if (this.screen === 'boundary') return 'access';
    return this.screen;
  }

  paint() {
    const root = this.shadowRoot; if (!root?.querySelector('#body')) return;
    const focused = root.activeElement;
    const focusKey = focused && ['id', 'aria-label', 'name'].map(attribute => [attribute, focused.getAttribute(attribute)]).find(([, value]) => value);
    const roster = this.nodes ? { ...this.status, nodes: this.nodes.nodes } : this.status;
    const verdict = meshVerdict(this.status && roster, this.doctor, this.leader);
    root.querySelector('#verdict').textContent = verdict.text; root.querySelector('#verdict').dataset.tone = verdict.tone;
    const status = this.status;
    const tabId = this.activeTabId();
    root.querySelector('#strip').replaceChildren(...[
      ['Control', `${hostName(status?.control?.url)} · ${status?.control?.verified === true ? 'Verified' : 'Not verified'}`],
      ['Auth credential', this.credential?.present === true ? 'Saved in Auth' : this.credential?.present === false ? 'Missing' : this.errors.credential ? 'Unavailable' : 'Checking'],
      ['Leader', `${words(this.leader?.leader?.hostname)} · ${words(this.leader?.leader?.strategy)}`],
      ['This machine', `${words(status?.enrollment?.hostname)} · ${words(status?.enrollment?.state)}`],
    ].map(([title, value]) => this.el('div', {}, this.el('strong', { text: title }), this.el('span', { text: value }))));
    root.querySelector('#tabs').replaceChildren(...this.screens.map(screen => this.button(screen.label, () => void this.show(screen.id), { role: 'tab', id: `tab-${screen.id}`, 'aria-selected': String(tabId === screen.id), 'aria-controls': 'body' })));
    root.querySelector('#controls').replaceChildren(
      this.button(this.busy ? 'Reading…' : 'Refresh network', () => void this.read(), { id: 'refresh', ...(this.busy||this.scoped&&this._scopeState!=='ready' ? { disabled: '' } : {}) }),
      ...(this.canRun('doctor') ? [this.button(this.loading.doctor ? 'Verifying…' : 'Verify fleet execution', () => void this.readDoctor(), { id: 'verify-fleet', ...(this.loading.doctor ? { disabled: '' } : {}) })] : [])
    );
    root.querySelector('#errors').replaceChildren(...Object.entries(this.errors).map(([key, error]) => this.text(`${key}: ${error}`, 'error')), ...(status?.control?.error || status?.control?.reason ? [this.text(`Control: ${status.control.error || status.control.reason}`, 'error')] : []), ...(this.actionMessage ? [this.text(this.actionMessage)] : []));
    const nodes = joinNodes(roster, this.doctor);
    const body = root.querySelector('#body'); body.setAttribute('aria-labelledby', `tab-${tabId}`);
    const firstRun = !this.scoped && status?.configured === false && ['no-headscale-api-key', 'no-control-url'].includes(status.control?.reason);
    const rendered = firstRun
      ? this.firstRun()
      : this.screen === 'machines' ? this.machinesAndTopology(nodes)
      : this.screen === 'control' ? this.controlAndDomain()
      : this.screen === 'access' ? this.boundary(nodes)
      : this.screen === 'files' ? this.meshFiles(nodes)
      : this.screen === 'flows' ? this.flows()
      : this.screen === 'placement' ? this.placement(nodes)
      : this.screen === 'boundary' ? this.boundary(nodes)
      : this.join();
    body.replaceChildren(this.scoped&&this._scopeState!=='ready'?this.section('Mesh',this.text(this._scopeState==='resolving'?'Connecting…':'Selected device unavailable.','muted')):rendered);
    root.querySelector('#foot').textContent = this.lastAttempt ? `Last refresh attempted ${this.lastAttempt}. Hardware and access records retain their own dates.` : 'No observations yet.';
    if (focusKey) [...root.querySelectorAll('button,input,select,summary,a')].find(element => element.getAttribute(focusKey[0]) === focusKey[1])?.focus({ preventScroll: true });
  }

  presenceFor(node) {
    const source = this.views.machines?.sources?.presence;
    if (!source?.ok) return `Presence unavailable${source?.error ? `: ${source.error}` : ' · checking'}`;
    const data = source.data;
    const record = [data.local, ...list(data.peers)].find(item => item?.mesh_ip && item.mesh_ip === node.ip);
    if (!record || record.state === 'unavailable') return `Presence unavailable${record?.error ? `: ${record.error}` : ''}`;
    const age = Date.now() - Date.parse(record.timestamp);
    if (!Number.isFinite(age) || age < -5000 || age > 60000) return 'Presence stale · refresh to check activity';
    if (!Number.isFinite(record.idle_seconds) || record.idle_seconds < 0 || typeof record.user_active !== 'boolean') return 'Activity unknown · no idle measurement';
    return `${record.user_active === true ? 'Host activity observed' : record.user_active === false ? 'Host idle' : 'Activity unknown'}${typeof record.idle_seconds === 'number' ? ` · ${record.idle_seconds}s idle` : ''}`;
  }

  machinesAndTopology(nodes) {
    const source = this.views.machines?.sources?.operatorPresence;
    const receipt = source?.ok ? source.data : null;
    const fresh = receipt?.schema === 'mesh.operator-presence/v1' && Date.parse(receipt.observed_at) <= Date.now() &&
      Date.parse(receipt.expires_at) > Date.now() && Date.parse(receipt.expires_at) - Date.parse(receipt.observed_at) === 60000;
    // CLI-backed views cannot identify the requesting web or remote controller.
    const message = fresh && receipt.state === 'verified-requesting-device' ?
      'Authenticated request from a paired device. Operator activity remains unknown.' :
      'Current operator device unknown · this dashboard has no verified paired request.';
    const host = fresh ? receipt.observation_host?.node_id : null;
    const presence = this.section('Where is the operator?', this.text(message, 'muted'),
      this.text(host ? `Receipt execution host: ${host} (not the controlling device)` : 'Receipt execution host unknown', 'muted'),
      this.text('Remote session host and physical location are unknown unless independently verified. Online mesh machines are not proof of operator activity.', 'muted'));
    return this.el('div', {}, presence, this.machines(nodes), this.scoped ? null : this.placement(nodes));
  }

  machines(nodes) {
    const live = nodes.filter(node => !node.vaultOnly).sort((a, b) => b.severity - a.severity || words(a.hostname).localeCompare(words(b.hostname)));
    const selected = live.find(node => node.ip === this.selected) || live[0];
    if (selected) this.selected = selected.ip;
    const roster = this.el('div', { class: 'roster', 'aria-label': 'Machines' }, live.map(node => {
      const hostname = words(node.hostname);
      const displayName = typeof node.title === 'string' && node.title.trim() && node.title.trim() !== node.hostname
        ? node.title.trim()
        : hostname;
      const select = this.button('', () => { this.selected = node.ip; this.paint(); }, { 'aria-pressed': String(selected?.ip === node.ip), 'aria-label': `${displayName}: ${node.label}` });
      select.append(
        this.el('strong', { text: displayName }),
        ...(displayName !== hostname ? [this.el('small', { text: hostname })] : []),
        this.el('span', { text: node.label, dataset: { tone: node.tone } }),
        this.el('small', { text: this.presenceFor(node) }),
      );
      const remote = !this.scoped && typeof node.id === 'string' && node.id.trim() ? this.el('a', {
        class: 'remote-link', text: 'Remote', 'aria-label': `Remote for ${hostname}`,
        href: `/remote/?${new URLSearchParams({ node: node.id })}`, target: '_top',
        onclick: event => this.openRemote(event, hostname),
      }) : null;
      return this.el('div', { class: 'roster-row' }, select, remote);
    }));
    const recorded = nodes.filter(node => node.vaultOnly);
    if (recorded.length) roster.append(this.el('details', { class: 'recorded' }, this.el('summary', { text: `${recorded.length} recorded-only record${recorded.length === 1 ? '' : 's'}` }), recorded.map(node => this.text(`${words(node.hostname)} · recorded ${words(node.last_heartbeat)}`, 'muted'))));
    const inventoryRead = Boolean(this.nodes || this.status);
    return this.el('div', { class: 'panes' }, this.section(`${inventoryRead ? live.length : DASH} members`, roster), selected ? this.machineDetail(selected) : this.section('Machines', this.text(inventoryRead ? 'No member machines returned.' : 'Machine inventory is unreadable.')));
  }

  openRemote(event, hostname) {
    const href = event.currentTarget.getAttribute('href');
    const report = reason => { this.actionMessage = `Remote for ${hostname} did not open: ${reason} Address: ${href}`; this.paint(); };
    if (typeof this.host?.navigate === 'function') {
      event.preventDefault();
      Promise.resolve().then(() => this.host.navigate(href)).catch(error => report(`${error?.message || 'the dashboard refused the request'}.`));
    } else if (globalThis.origin === 'null') {
      event.preventDefault();
      report('this dashboard version offers panels no navigation.');
    }
  }

  machineDetail(node) {
    const ping = this.pings[node.ip];
    const applicable = node.loginApplicable || node.self;
    const hostname = words(node.hostname);
    const displayName = typeof node.title === 'string' && node.title.trim() && node.title.trim() !== node.hostname
      ? node.title.trim()
      : hostname;
    const rungs = [
      ['Control', node.online === true ? 'passed' : node.online === false ? 'failed' : 'checking', node.online === true ? 'Online on the mesh' : node.online === false ? 'Offline · sleeping devices are not faults' : 'Not yet checked'],
      ['Path', node.self ? 'na' : ping?.state || 'checking', node.self ? 'Not applicable · this machine' : ping?.detail || 'Not yet checked · use Ping now'],
      ['Login', node.self || !applicable ? 'na' : node.access_state === 'configured' ? 'passed' : 'failed', node.self ? 'Not applicable · local execution' : !applicable ? 'Not applicable · no remote shell on this device' : node.access_state === 'configured' ? `Recorded ${words(node.access?.ssh_user)} · verified ${words(node.access?.verified_at)}` : 'No SSH login recorded'],
      ['Run', !applicable ? 'na' : node.reach === 'reachable' ? 'passed' : node.reach === 'unreachable' ? 'failed' : 'checking', !applicable ? 'Not applicable' : node.reach === 'reachable' ? 'Probe command executed' : node.reason || 'Not yet checked'],
    ];
    if(this.scoped)return this.section(displayName,this.text(words(node.os),'muted'),this.el('div',{class:'ladder'},rungs.filter(([name])=>name==='Control').map(([name,state,evidence])=>this.el('div',{class:'rung',dataset:{state}},this.el('strong',{text:name}),this.text(evidence,'muted')))),this.fields([['Heartbeat recorded',node.last_heartbeat]]));
    const actions = !node.self && node.ip && this.canRun('ping')
      ? this.el('div', { class: 'actions' }, this.button('Ping now', () => void this.ping(node))) : null;
    const detail = this.section(displayName, this.text(`${displayName !== hostname ? `${hostname} · ` : ''}${words(node.ip)} · ${words(node.os)}`, 'muted'), this.el('div', { class: 'ladder' }, rungs.map(([name, state, evidence]) => this.el('div', { class: 'rung', dataset: { state } }, this.el('strong', { text: name }), this.el('div', {}, this.el('b', { text: state === 'na' ? 'Not applicable' : state === 'checking' ? 'Not yet checked' : state === 'passed' ? 'Passed' : 'Failed' }), this.text(evidence, 'muted'))))), actions);
    if (!this.scoped && node.loginApplicable && node.access_state !== 'configured') {
      if (this.canRun('access')) detail.append(this.button('Find a login', () => void this.action('access', ['discover', node.ip], 'Login discovery')), this.loginForm(node));
      else detail.append(this.text('This Home is read-only. Find or record a login through the CLI.'), this.command(`present mesh access discover ${node.ip}\npresent mesh access ${node.ip} --user <login>`));
    }
    if (!this.scoped && node.reach === 'reachable' && !node.self) detail.append(this.text('SSH handoff'), this.command(`present mesh ssh ${node.ip}`));
    detail.append(this.el('h3', { text: 'Recorded earlier' }), this.fields([
      ['Hardware measured', node.io?.measured_at], ['Login source', node.access?.source], ['Login verified', node.access?.verified_at], ['Heartbeat recorded', node.last_heartbeat], ['LAN address', node.lan_ip],
    ]), this.text('Only physical LAN and mesh addresses are shown; a recorded heartbeat is not a live probe.', 'muted'));
    return detail;
  }

  loginForm(node) {
    const form = this.el('form', { class: 'login-form' });
    const controls = {};
    for (const [key, label, value] of [['user', 'Login account', ''], ['host', 'SSH host', node.ip || ''], ['port', 'Port', '22'], ['identity', 'Key file path (optional)', '']]) {
      const input = this.el('input', { name: key, value: this.loginDrafts[node.ip]?.[key] ?? value, oninput: event => { (this.loginDrafts[node.ip] ||= {})[key] = event.target.value; }, ...(key === 'user' ? { required: '' } : {}), ...(key === 'port' ? { type: 'number', min: '1', max: '65535' } : {}) });
      controls[key] = input; form.append(this.el('label', { text: label }, input));
    }
    form.append(this.el('button', { type: 'submit', text: 'Record login' }));
    form.addEventListener('submit', event => {
      event.preventDefault(); const args = [node.ip, '--user', controls.user.value, '--host', controls.host.value, '--port', controls.port.value];
      if (controls.identity.value) args.push('--identity', controls.identity.value);
      void this.action('access', args, 'Record login');
    });
    return form;
  }

  controlAndDomain() {
    const status = this.status || {};
    const rosterNodes = this.nodes?.nodes || status.nodes || [];
    const domainSummary = this.section(
      'Control server & MagicDNS domain',
      this.text('Control API verification, MagicDNS base domain, and client login server are read separately.', 'muted'),
      this.fields([
        ['Control URL', status.control?.url],
        ['Control host', hostName(status.control?.url)],
        ['Control API', status.control?.verified === true ? 'Verified' : status.control?.state || DASH],
        ['MagicDNS domain', magicDnsDomain(rosterNodes)],
        ['Client login server', status.enrollment?.login_server],
        ['Observed at', status.observed_at],
      ]),
    );
    return this.el('div', {}, domainSummary, this.flows(), this.join());
  }

  sourceBlock(name, source) {
    if (!source) return this.el('div', { class: 'flow' }, this.el('h3', { text: sourceLabels[name] || name }), this.text('Observation not yet read.', 'muted'));
    return this.el('details', { class: 'flow' }, this.el('summary', { text: `${sourceLabels[name] || name} · ${source.ok ? this.flowHeadline(name, source.data) : `Unavailable: ${words(source.error)}`}`, dataset: { tone: source.ok ? 'neutral' : 'danger' } }), source.ok ? this.describeSource(name, source.data) : this.text(`Unavailable: ${words(source.error)}`, 'error'), this.el('small', { text: `Attempted ${words(source.checked_at)}` }));
  }

  flowHeadline(name, data) {
    if (name === 'grants') return Array.isArray(data.grants) ? `${data.grants.length} secret grants` : 'Grant inventory unreadable';
    if (name === 'updates') return data.last ? `${data.last.failed ?? DASH} failures in the last recorded update` : 'No recorded update report';
    if (name === 'deployments') return data.executionConfigured === false ? 'Not configured for this project' : 'Release state read';
    if (name === 'plugins') return Array.isArray(data.peers) ? `${data.peers.filter(peer => peer.status === 'ok').length} peers answered · ${data.peers.filter(peer => peer.status === 'offline').length} offline · ${data.peers.filter(peer => !['ok', 'offline'].includes(peer.status)).length} unavailable` : 'Peer observations unreadable';
    if (name === 'tasks') return Array.isArray(data.nodes) ? `Task declarations from ${data.nodes.filter(node => node.status === 'ok').length} nodes · ${data.nodes.filter(node => node.status !== 'ok').length} unavailable` : 'Task declarations read';
    if (name === 'agents') return Array.isArray(data) ? `${data.length} process records` : 'Process inventory read';
    if (name === 'alerts') { const count = Array.isArray(data) ? data.length : 1; return `${count} recorded delivery attempt${count === 1 ? '' : 's'}`; }
    return 'Observation read';
  }

  describeSource(name, data) {
    if (name === 'grants') {
      if (!Array.isArray(data.grants)) return this.text('Grant list was not returned.', 'error');
      return this.el('div', {}, data.grants.length ? data.grants.map(grant => this.text(`${grant.node || grant.tag || grant.user || grant.selector?.node || grant.selector?.tag || grant.selector?.user || 'Unrecognised selector'} → ${list(grant.keys).join(', ') || 'No key names returned'}`)) : this.text('No machine may read a secret through the mesh.'));
    }
    if (name === 'updates') {
      const report = data.last || data.report || data;
      return this.fields([['Last result', report.ok === true || report.success === true ? 'Succeeded' : report.ok === false || report.success === false ? 'Failed' : words(report.status || report.state)], ['Recorded', report.finished_at || report.completed_at || report.timestamp || report.at], ['Failures', Array.isArray(report.failures) ? report.failures.length : report.failed ?? DASH]]);
    }
    if (name === 'deployments') return data.executionConfigured === false ? this.text('No deployment execution is configured for this project. Other projects are not inferred.') : this.fields([['Active slot', data.activeSlot || data.active_slot || data.slot], ['Release', data.activeVersion || data.version || data.release], ['Health', typeof data.healthy === 'boolean' ? String(data.healthy) : data.health?.status]]);
    if (name === 'tasks' && Array.isArray(data.nodes)) return this.el('div', {}, data.nodes.map(node => this.el('div', {}, this.text(`${words(node.hostname)} · ${words(node.status)}${node.error ? ` · ${node.error}` : ''}`), list(node.automations).map(task => this.text(`${words(task.intent)} · ${words(task.placement)} · ${words(task.schedule)}`, 'muted')))));
    if (name === 'plugins' && data.mesh?.available === false) return this.text('Peer sharing is unavailable because the mesh is unavailable.', 'error');
    const rows = Array.isArray(data) ? data : name === 'alerts' && data.event_id ? [data] : data.peers || data.agents || data.tasks || data.automations || data.events || data.entries || data.hosts;
    if (!Array.isArray(rows)) return this.text('Owner returned no recognised inventory. Inspect the owner CLI for details.', 'muted');
    if (!rows.length) return this.text(name === 'agents' ? 'No agent processes returned.' : name === 'tasks' ? 'No scheduled tasks returned.' : name === 'plugins' ? 'No peer sharing observations returned.' : 'No entries returned.');
    return this.el('div', {}, rows.slice(0, 30).map(row => this.fields([
      [name === 'plugins' ? 'Peer' : 'Name', row.hostname || row.node || row.node_id || row.name || row.intent || row.id || row.type],
      ['State', row.status || row.state || row.result?.status],
      ...(!['plugins', 'alerts'].includes(name) ? [['Runs on', row.target_node || row.node_name || row.node || row.placement]] : []),
      ...(name === 'alerts' ? [['Channel', row.channel], ['Observed', row.at]] : []),
      ...(name === 'plugins' ? [['Shared plugins', row.status === 'ok' && Array.isArray(row.plugins) ? row.plugins.length : DASH]] : []),
    ])), rows.length > 30 ? this.text(`${rows.length - 30} more entries are available through the owner CLI.`, 'muted') : null);
  }

  flows() {
    const sources = this.views.flows?.sources || this.views.control?.sources || {};
    return this.section('What moves across the mesh', this.text('Each row is an independent owner observation; a grant or configuration is not proof of a successful transfer.', 'muted'), ['grants', 'plugins', 'updates', 'tasks', 'agents', 'alerts', 'deployments'].map(name => this.sourceBlock(name, sources[name])), this.text('Transfer history, per-node service health and speed are not readable through the current CLI.', 'muted'));
  }

  placement(nodes) {
    const live = nodes.filter(node => !node.vaultOnly);
    const columns = [...new Set(live.flatMap(node => [...node.runtimes.map(name => `runtime:${name}`), ...node.harnesses.map(name => `agent:${name}`), ...list(node.probe?.tested_runtimes).map(name => `runtime:${name}`), ...list(node.probe?.tested_harnesses).map(name => `agent:${name}`)]))].sort();
    columns.push(...['screen', 'microphone', 'speaker', 'camera', 'headless'].map(name => `io:${name}`));
    const filters = this.el('div', { class: 'filters' }, columns.map(column => {
      const input = this.el('input', { type: 'checkbox', 'aria-label': `Require ${column}`, ...(this.filters.has(column) ? { checked: '' } : {}), onchange: event => { event.target.checked ? this.filters.add(column) : this.filters.delete(column); this.paint(); } });
      return this.el('label', {}, input, this.el('span', { text: column }));
    }));
    const matches = live.filter(node => [...this.filters].every(column => capabilityState(node, column).startsWith('Present')));
    const table = this.el('table', {}, this.el('thead', {}, this.el('tr', {}, this.el('th', { text: 'Machine' }), columns.map(column => this.el('th', { text: column })))), this.el('tbody', {}, matches.map(node => this.el('tr', {}, this.el('th', { text: `${words(node.title || node.hostname)} · hardware ${words(node.io?.measured_at)}` }), columns.map(column => this.el('td', { text: capabilityState(node, column) }))))));
    const sources = this.views.placement?.sources || this.views.control?.sources || {};
    const capabilities = this.capabilities || sources.capabilities?.data;
    const gib = n => Number.isFinite(n) ? (n / 2**30).toFixed(2) + ' GiB' : 'Unknown';
    const capTable = this.el('div', { class: 'table-wrap', tabindex: '0', 'aria-label': 'Fresh resource observations' }, this.el('table', {}, this.el('thead', {}, this.el('tr', {}, ['Machine','Probe','CPU','RAM available / total','Home disk free','Load (1m)','Local model service','Runtimes'].map(text => this.el('th', { text })))), this.el('tbody', {}, list(capabilities?.nodes).map(node => {
      const r = node.resources;
      const fresh = node.probeState === 'verified' && Date.parse(node.expiresAt) > Date.now();
      return this.el('tr', {}, this.el('th', { text: words(node.title || node.hostname) }), this.el('td', { text: fresh ? 'Verified · ' + node.observedAt : node.probeState === 'verified' ? 'Stale' : words(node.reason || node.probeState) }), this.el('td', { text: r ? words(r.arch) + ' · ' + words(r.cores) + ' cores' : 'Unknown' }), this.el('td', { text: r ? gib(r.ramAvailableBytes) + ' / ' + gib(r.ramTotalBytes) : 'Unknown' }), this.el('td', { text: gib(r?.diskAvailableBytes) }), this.el('td', { text: words(r?.load1) }), this.el('td', { text: words(r?.services?.ollama) }), this.el('td', { text: Object.entries(r?.tools || {}).filter(([,v]) => v.present && v.version).map(([k]) => k).join(', ') || 'Unknown' }));
    }))));
    const capBlock = this.el('div', {}, this.el('h3', { text: 'Fresh node resources' }), this.text('Each observation expires after five minutes. Memory measures differ by OS; disk is the login home volume. Placement is advisory, never a job lease.', 'muted'), this.canRun('capabilities') ? this.button(this.loading.capabilities ? 'Probing…' : 'Probe resources', () => { if (this.loading.capabilities) return; this.loading.capabilities = true; void this.readOne('capabilities','capabilities',['--json']).finally(() => {delete this.loading.capabilities; this.paint();}); }, { id: 'probe-resources', ...(this.loading.capabilities ? { disabled: '' } : {}) }) : null, capabilities ? capTable : this.text('Resources not yet observed.', 'muted'));
    return this.section('Where work can run', this.text('Runtime and agent cells come from execution probes. Hardware cells are recorded facts with their own measurement date.', 'muted'), filters, this.el('div', { class: 'table-wrap', tabindex: '0', 'aria-label': 'Machine capability matrix' }, table), !matches.length ? this.text('No machine has all selected capabilities confirmed.') : null, capBlock, this.integrationMatrix(nodes), this.el('h3', { text: 'Where work runs' }), this.sourceBlock('tasks', sources.tasks), this.sourceBlock('agents', sources.agents));
  }

  integrationMatrix(nodes) {
    const declarations = this.views.placement?.declarations || this.views.machines?.declarations || this.views.control?.declarations;
    const rows = list(declarations?.integrations).map(integration => {
      const [screen, sourceName] = integration.observation.split('.');
      const source = sourceName ? (this.views[screen]?.sources?.[sourceName] || this.views.control?.sources?.[sourceName] || this.views.access?.sources?.[sourceName]) : null;
      let state = 'Not checked', tone = 'neutral';
      if (integration.id === 'ssh') {
        const targets = nodes.filter(node => !node.vaultOnly && (node.loginApplicable || node.self));
        state = Array.isArray(this.doctor) ? `${targets.filter(node => node.reach === 'reachable').length}/${targets.length} execution probes answered` : 'Execution not checked';
      } else if (source?.ok === false) { state = `Failed: ${words(source.error)}`; tone = 'danger'; }
      else if (source?.ok) {
        const data = source.data;
        if (integration.id === 'auth' || integration.id === 'headscale') { state = data.control?.verified === true ? 'Authentication verified' : 'Authentication unverified'; tone = data.control?.verified ? 'ok' : 'danger'; }
        else if (integration.id === 'tailscale') { state = data.network_available === true ? 'Network observed' : 'Network unavailable'; tone = data.network_available ? 'ok' : 'warn'; }
        else if (integration.id === 'updates') { state = data.last ? `${data.last.failed ?? DASH} failures in last recorded report` : 'No last report returned'; tone = data.last?.failed > 0 ? 'danger' : 'neutral'; }
        else if (integration.id === 'deployments') state = data.executionConfigured === false ? 'Not configured for selected project' : 'Release state read';
        else if (integration.id === 'presence') { const failures = list(data.peers).filter(peer => peer.state === 'unavailable').length; state = failures ? `${failures} peers unavailable` : 'Activity observations read'; tone = failures ? 'warn' : 'neutral'; }
        else state = 'Owner observation read';
      }
      return this.el('tr', {}, this.el('th', { text: integration.id }), this.el('td', { text: integration.owner }), this.el('td', { text: integration.purpose }), this.el('td', { text: state, dataset: { tone } }), this.el('td', { text: integration.evidence }), this.el('td', { text: source?.checked_at || (integration.id === 'ssh' ? this.lastAttempt : DASH) }));
    });
    const table = this.el('table', {}, this.el('thead', {}, this.el('tr', {}, ['Integration', 'Owner', 'Declared purpose', 'Observed result', 'Evidence means', 'Attempted'].map(text => this.el('th', { text })))), this.el('tbody', {}, rows));
    const primitives = list(declarations?.provides);
    const primitiveTable = this.el('table', {}, this.el('thead', {}, this.el('tr', {}, ['Primitive', 'Operation', 'Effect', 'Observation contract'].map(text => this.el('th', { text })))), this.el('tbody', {}, primitives.map(capability => this.el('tr', {}, [capability.id, capability.operation, capability.effect || 'See command declaration', capability.observation || 'No read-back contract'].map(text => this.el('td', { text }))))));
    return this.section('Plugin integration matrix', this.text('Support comes from this plugin’s manifest. Read results certify only the named observation, not every action in an integration.', 'muted'), this.button('Verify integrations', () => void Promise.all(['machines', 'control', 'access', 'files'].map(screen => this.readView(screen, true))), { ...(this.busy || Object.keys(this.loading).length ? { disabled: '' } : {}) }), rows.length ? this.el('div', { class: 'table-wrap', tabindex: '0', 'aria-label': 'Plugin integration capability matrix' }, table) : this.text('Manifest integration declarations were not returned.', 'muted'), this.el('details', {}, this.el('summary', { text: `${primitives.length} declared mesh primitives` }), this.text('Effects come from the command declaration. This inventory grants no authority and does not certify unobserved actions.', 'muted'), this.el('div', { class: 'table-wrap', tabindex: '0', 'aria-label': 'Declared mesh primitives' }, primitiveTable)));
  }

  boundary(nodes) {
    const sources = this.views.boundary?.sources || this.views.access?.sources || {};
    const policy = sources.policy;
    let parsed = policy?.data?.policy ?? policy?.data;
    if (typeof parsed === 'string') { try { parsed = JSON.parse(parsed); } catch {} }
    const policyView = !policy?.ok ? this.text(policy?.error || 'Policy not yet read.', 'muted') : this.el('div', {},
      parsed && typeof parsed === 'object' ? list(parsed.acls).map(rule => this.text(`${words(rule.action)}: ${list(rule.src).join(', ')} → ${list(rule.dst).join(', ')}`)) : this.text('No structured policy returned; no permissions are inferred.'),
      parsed && typeof parsed === 'object' ? list(parsed.ssh).map(rule => this.text(`SSH ${words(rule.action)}: ${list(rule.src).join(', ')} → ${list(rule.dst).join(', ')} as ${list(rule.users).join(', ')}${list(rule.users).includes('root') ? ' · root access is enabled' : ''}`)) : null,
      this.text('Policy changes stay in the CLI; review a dry run before applying.'), this.command('present mesh policy get\npresent mesh policy init-ssh --dry-run'));
    const macs = new Map();
    for (const node of nodes) for (const face of list(node.interfaces).filter(i => i.kind === 'ethernet' && i.mac)) { const names = macs.get(face.mac) || new Set(); names.add(node.hostname); macs.set(face.mac, names); }
    const duplicates = [...macs.values()].filter(names => names.size > 1);
    return this.el('div', { class: 'panes' }, this.section('Inside the boundary', this.text(`${this.status ? nodes.filter(node => !node.vaultOnly).length : DASH} mesh members. Membership defines who enters this boundary.`), policyView, this.sourceBlock('grants', sources.grants), duplicates.map(names => this.text(`Possible duplicate records: ${[...names].join(', ')}. Record retirement is not readable through the current CLI.`, 'muted')), this.text('Exit nodes and subnet routes are not readable through the current CLI.', 'muted')),
      this.section('Outside the boundary', this.text('Public exposure and tunnel inventories are not readable through the current CLI. No absence of exposure is inferred.'), this.text('DNS, release health and firewall findings remain with their owning plugins; no live security audit is started by this view.', 'muted'), this.command('present domains --help\npresent deploy status --json\npresent security status --json')));
  }

  meshFiles(nodes) {
    const sources = this.views.files?.sources || {};
    const vfsStatus = sources.vfsStatus?.ok ? sources.vfsStatus.data : null;
    const vfsRoots = sources.vfsRoots?.ok ? sources.vfsRoots.data : null;
    const localRoots = list(vfsRoots?.localRoots);
    const meshEndpoints = list(vfsRoots?.meshNodes);
    const defaultUri = this.vfsTargetUri || (localRoots[0]?.uri || '');

    const summary = this.section(
      'Unified Mesh VFS',
      this.text('Cross-node Virtual File System addressing local workspace roots and enrolled mesh peers with SHA-256 version preconditions.', 'muted'),
      vfsStatus
        ? this.fields([
            ['Workspace base', vfsStatus.workspaceBase],
            ['Local roots', vfsStatus.localRoots],
            ['Mesh nodes', `${vfsStatus.onlineNodes ?? DASH} online / ${vfsStatus.meshNodes ?? DASH} total (${vfsStatus.configuredNodes ?? DASH} SSH configured)`],
            ['Canonical / Delegating', `${vfsStatus.auditCounts?.canonical ?? DASH} canonical · ${vfsStatus.auditCounts?.delegates ?? DASH} delegates`],
            ['Checked at', vfsStatus.checkedAt],
          ])
        : this.text(sources.vfsStatus?.error || 'Mesh VFS status not yet observed.', 'muted'),
    );

    if (this.canRun('vfs')) {
      const uriInput = this.el('input', {
        name: 'vfs-uri',
        'aria-label': 'VFS URI',
        value: defaultUri,
        placeholder: 'vfs://local/<root>[/<prefix>]',
        oninput: ev => { this.vfsTargetUri = ev.target.value; },
      });
      summary.append(
        this.el('div', { class: 'vfs-bar' },
          uriInput,
          this.button('Browse files', () => void this.browseVfs(uriInput.value.trim(), 'list')),
          this.button('Query SSSS docs', () => void this.browseVfs(uriInput.value.trim(), 'docs')),
        ),
      );
    } else {
      summary.append(this.command('present mesh vfs status --json\npresent mesh vfs roots --json\npresent mesh vfs list --uri vfs://local/<workspace> --json'));
    }

    const peerBlock = this.section(
      'Mesh peer VFS endpoints',
      meshEndpoints.length
        ? this.el('div', { class: 'table-wrap', tabindex: '0', 'aria-label': 'Mesh VFS nodes' },
            this.el('table', {},
              this.el('thead', {}, this.el('tr', {}, ['Node', 'URI prefix', 'Network', 'SSH access'].map(t => this.el('th', { text: t })))),
              this.el('tbody', {}, meshEndpoints.map(peer => this.el('tr', {},
                this.el('th', { text: words(peer.title || peer.hostname) }),
                this.el('td', { text: words(peer.uriPrefix) }),
                this.el('td', { text: peer.online ? 'Online' : 'Offline', dataset: { tone: peer.online ? 'ok' : 'neutral' } }),
                this.el('td', { text: words(peer.accessState) }),
              ))),
            ))
        : this.text(`${nodes.filter(n => !n.vaultOnly).length || DASH} live mesh peer(s) observed; run Refresh network to load VFS root prefixes.`, 'muted'),
    );

    const rootsBlock = this.section(
      `Local workspace roots (${localRoots.length || (vfsStatus?.localRoots ?? DASH)})`,
      localRoots.length
        ? this.el('div', { class: 'table-wrap', tabindex: '0', 'aria-label': 'Local VFS roots' },
            this.el('table', {},
              this.el('thead', {}, this.el('tr', {}, ['Root', 'URI', 'Git', ...(this.canRun('vfs') ? ['Inspect'] : [])].map(t => this.el('th', { text: t })))),
              this.el('tbody', {}, localRoots.slice(0, 40).map(r => this.el('tr', {},
                this.el('th', { text: words(r.root) }),
                this.el('td', { text: words(r.uri) }),
                this.el('td', { text: r.isGitRepo ? 'Git repo' : 'Folder' }),
                ...(this.canRun('vfs') ? [this.el('td', {}, this.button('Open', () => void this.browseVfs(r.uri, 'list')))] : []),
              ))),
            ))
        : this.text('Local workspace roots not yet read.', 'muted'),
    );

    const resultsBlock = this.vfsListing
      ? this.section(
          `Files in ${words(this.vfsListing.uri)} (${this.vfsListing.count ?? 0})`,
          list(this.vfsListing.entries).length
            ? this.el('div', { class: 'table-wrap' },
                this.el('table', {},
                  this.el('thead', {}, this.el('tr', {}, ['Path', 'Size (B)', 'Version'].map(t => this.el('th', { text: t })))),
                  this.el('tbody', {}, list(this.vfsListing.entries).map(e => this.el('tr', {},
                    this.el('td', { text: words(e.path) }),
                    this.el('td', { text: String(e.size ?? DASH) }),
                    this.el('td', { text: words(e.version || e.hash) }),
                  ))),
                ))
            : this.text('No files returned under this URI.', 'muted'),
        )
      : this.vfsDocs
        ? this.section(
            `SSSS documents in ${words(this.vfsDocs.uri)} (${this.vfsDocs.count ?? 0})`,
            list(this.vfsDocs.documents).length
              ? this.el('div', { class: 'table-wrap' },
                  this.el('table', {},
                    this.el('thead', {}, this.el('tr', {}, ['Document path', 'Type', 'Title', 'Hash'].map(t => this.el('th', { text: t })))),
                    this.el('tbody', {}, list(this.vfsDocs.documents).map(d => this.el('tr', {},
                      this.el('td', { text: words(d.vfs_path) }),
                      this.el('td', { text: words(d.type) }),
                      this.el('td', { text: words(d.title) }),
                      this.el('td', { text: words(d.hash) }),
                    ))),
                  ))
              : this.text('No SSSS Markdown documents returned under this URI.', 'muted'),
          )
        : null;

    // Private media names and enrollment are deliberately not exposed through
    // the generic dashboard bridge. MediaMix must use its owner-scoped catalog.
    const privateMedia = this.section('Private media inventory',
      this.text('Audio · Video · Images', 'muted'),
      this.text('Local operator-approved roots only. Metadata, not playback.', 'muted'));
    return this.el('div', {}, summary, privateMedia, resultsBlock, this.el('div', { class: 'panes' }, peerBlock, rootsBlock));
  }

  firstRun() {
    return this.section('Configure your own mesh', this.text('A control server credential or URL is missing. Configure your own server before admitting machines.'), this.command(this.status?.control?.url ? 'present mesh token status\npresent mesh token --help' : 'present mesh server init --host <your-host> --domain <your-domain>'), this.text('The server must belong to this project’s operator. No shared server address is supplied.', 'muted'));
  }

  join() {
    const enrollment = this.status?.enrollment || {};
    const target = words(enrollment.hostname);
    const view = this.section('Admit a machine', this.text('Every admitted machine enters the mesh trust boundary. Review membership and policy before adding one.'), this.fields([
      ['This machine', target], ['Enrollment', enrollment.state], ['Backend', enrollment.backend_state], ['Addresses', list(enrollment.ips).join(', ') || DASH], ['Auto-enroll', typeof enrollment.auto_enroll_enabled === 'boolean' ? enrollment.auto_enroll_enabled ? 'Enabled' : 'Disabled' : DASH], ['Blocked reason', enrollment.auto_enroll_blocked_reason || DASH], ['Checked', enrollment.checked_at],
    ]), this.el('h3', { text: 'Enrollment key handoff' }), this.text('Mint the key in your shell, then pass it directly to the new machine. This view never requests or displays the enrollment key.'), this.command('present mesh preauthkey\n# Optional: --reusable admits multiple machines; --ephemeral removes a disconnected node.\n# On the new machine: tailscale up --login-server <your-control-server> --auth-key <key-from-your-shell>'));
    if (enrollment.hostname && this.canRun('enroll')) {
      view.append(this.button(`Re-enroll ${target}`, () => { this.confirmEnrollment = true; this.paint(); }, { class: 'danger' }));
      if (this.confirmEnrollment) view.append(this.text(`Re-enroll ${target}? This may interrupt its mesh connection.`, 'error'), this.button(`Confirm re-enrollment of ${target}`, () => { this.confirmEnrollment = false; void this.action('enroll', ['--force'], 'Re-enrollment'); }, { class: 'danger', 'data-action': 'confirm-enroll' }), this.button('Cancel', () => { this.confirmEnrollment = false; this.paint(); }));
    }
    else if (enrollment.hostname) view.append(this.text(`This Home is read-only. Re-enrolling ${target} can interrupt its connection. Use the CLI after confirming that target.`), this.command('present mesh enroll --force'));
    return view;
  }
}

if (!customElements.get('mesh-home')) {
  customElements.define('mesh-home', MeshHome);
}
export default MeshHome;
