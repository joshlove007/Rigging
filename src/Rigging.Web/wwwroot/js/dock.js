// Rigging's side of the Dock protocol, version 1 (HomePort docs/dock/protocol.md). Written for Rigging from the spec
// and served from Rigging's own origin; it loads nothing from the host. It speaks only to the host origins in
// <meta name="rigging-dock-hosts"> (Rigging:FrameAncestors) and only while the page is framed.
// Capabilities: theme, navigate, sections, search, shortcuts. It never turns strings into HTML or code, so it's CSP- and
// Trusted Types-safe. Search and the Ctrl+K shortcut follow SHIP's dock-ship.js (SHIP 5be74b15): one reply per search,
// on time, navigation only.

const WIRE_VERSION = 1;
const CAPABILITIES = ['theme', 'navigate', 'sections', 'search', 'shortcuts'];
const MAX_MESSAGE = 16 * 1024;
const TOKEN = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const REQUEST_ID = /^[A-Za-z0-9_-]{1,32}$/;
const MAX_QUERY = 100;
const MAX_RESULTS = 15;
// The manifest promises an answer within 800 ms (DockSearch.TimeoutMs); this leaves room for the message.
const SEARCH_REPLY_MS = 700;
// Each icon is the exact path the manifest declares (§8.2); a host ignores any other.
const SECTIONS = [
  { id: 'overview', label: 'Overview', path: '/', icon: '/dock/sections/overview.svg' },
  { id: 'apps', label: 'Apps', path: '/apps', icon: '/dock/sections/apps.svg' },
  { id: 'containers', label: 'Containers', path: '/containers', icon: '/dock/sections/containers.svg' },
  { id: 'hosts', label: 'Hosts', path: '/hosts', icon: '/dock/sections/hosts.svg' },
  { id: 'dns', label: 'DNS', path: '/dns', icon: '/dock/sections/dns.svg' },
  { id: 'proxy', label: 'Reverse proxy', path: '/proxy', icon: '/dock/sections/proxy.svg' },
  { id: 'network', label: 'Network', path: '/network', icon: '/dock/sections/network.svg' },
  { id: 'settings', label: 'Settings', path: '/settings', icon: '/dock/sections/settings.svg' },
];
// Other addresses that are part of a section.
const ALIASES = { '/rig': 'apps', '/wire': 'apps', '/library': 'apps', '/connections': 'settings', '/system': 'settings', '/audit': 'settings' };
// Pages the host may never send us to (protocol §8.1): passwords, sign-out, token management, and actions in a query.
const NO_NAVIGATE = ['/signin', '/signout', '/settings/tokens', '/settings/sign-in', '/settings/users', '/account'];

const meta = document.querySelector('meta[name="rigging-dock-hosts"]');
const hosts = (meta?.content ?? '').split(' ').filter(o => /^https?:\/\/[^/\s]+$/.test(o));
// The hosts where everything works inside (full-app framing, §12.2): Rigging's admin's choice per host, on Settings >
// Address and framing. Reported in dock:hello to that host only.
const fullAppHosts = (document.querySelector('meta[name="rigging-dock-full-app"]')?.content ?? '').split(' ').filter(o => hosts.includes(o));
// On by default: the menu moves into the host's bar. The page leaves the tag out when an admin keeps Rigging's side
// menu (Settings > Portals).
const navInHost = document.querySelector('meta[name="rigging-dock-nav"]')?.content === 'host';

let host = null;     // the host origin that welcomed us
let granted = [];
let lastLocation = '';
let lastSectionsCurrent;

if (window.top !== window.self && hosts.length > 0) {
  window.addEventListener('message', onMessage);
  sayHello();
}

function sayHello() {
  const hello = {
    dock: WIRE_VERSION,
    type: 'dock:hello',
    supportedVersions: [WIRE_VERSION],
    app: { id: 'app.rigging', name: 'Rigging' },
    capabilities: CAPABILITIES,
  };
  // At 0, 500 and 1,000 ms until a welcome arrives (§7). The browser delivers it only if the parent has that origin.
  for (const delay of [0, 500, 1000]) {
    setTimeout(() => {
      if (host === null) {
        // Each host hears only its own fullApp: the browser delivers a message only if the parent has that origin.
        for (const origin of hosts) window.parent.postMessage({ ...hello, fullApp: fullAppHosts.includes(origin) }, origin);
      }
    }, delay);
  }
}

// Receiving rate: 20 a second overall, navigation 4 a second (§6). Over the limit is dropped silently.
const buckets = { all: bucket(20, 40), navigate: bucket(4, 4), search: bucket(4, 4), shortcut: bucket(2, 2) };

function bucket(perSecond, burst) {
  let tokens = burst;
  let last = performance.now();
  return () => {
    const now = performance.now();
    tokens = Math.min(burst, tokens + (now - last) / 1000 * perSecond);
    last = now;
    if (tokens < 1) return false;
    tokens -= 1;
    return true;
  };
}

function onMessage(event) {
  if (event.source !== window.parent || !hosts.includes(event.origin)) return;
  if (host !== null && event.origin !== host) return;
  const message = event.data;
  if (!message || typeof message !== 'object' || Array.isArray(message)) return;
  if (message.dock !== WIRE_VERSION || typeof message.type !== 'string' || !message.type.startsWith('dock:')) return;
  let size;
  try {
    size = JSON.stringify(message).length;
  } catch {
    return;
  }
  if (size > MAX_MESSAGE || !buckets.all()) return;

  if (message.type === 'dock:welcome') {
    onWelcome(message, event.origin);
  } else if (host === null) {
    // Nothing but a welcome counts before the handshake.
  } else if (message.type === 'dock:theme' && granted.includes('theme')) {
    applyTheme(message.mode);
  } else if (message.type === 'dock:navigate' && granted.includes('navigate') && buckets.navigate()) {
    navigate(message.path);
  } else if (message.type === 'dock:search' && granted.includes('search')) {
    search(message);
  }
}

function onWelcome(message, origin) {
  if (host !== null) return; // a repeated welcome answers a repeated hello; the first one counts
  if (message.version !== WIRE_VERSION || !Array.isArray(message.granted)) return;
  const tokens = message.granted.filter(t => typeof t === 'string' && TOKEN.test(t) && CAPABILITIES.includes(t));
  if (message.theme !== undefined && (message.theme === null || typeof message.theme !== 'object')) return;
  host = origin;
  granted = tokens;
  // The host that framed us, checked by the handshake: TopLevelOnly asks for it (js/top-level.js) where the browser has
  // no location.ancestorOrigins.
  document.documentElement.dataset.dockHost = origin;
  document.dispatchEvent(new CustomEvent('rigging:docked'));
  // Docked: the host's top bar is the only one.
  document.documentElement.dataset.docked = '';
  if (granted.includes('theme') && message.theme) applyTheme(message.theme.mode);
  if (navInHost && granted.includes('sections')) document.documentElement.dataset.dockSections = '';
  if (granted.includes('navigate') || granted.includes('sections')) watchLocation();
  report();
}

function send(message) {
  if (host !== null) window.parent.postMessage({ dock: WIRE_VERSION, ...message }, host);
}

function applyTheme(mode) {
  if (mode === 'light' || mode === 'dark') document.documentElement.dataset.dockTheme = mode;
}

// §9: a path from the host must stay on this origin, with no control characters, backslashes or a second slash.
function safePath(path) {
  if (typeof path !== 'string' || path.length < 1 || path.length > 2048) return null;
  if (path[0] !== '/' || path[1] === '/' || path[1] === '\\') return null;
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f || c === 0x5c) return null;
  }
  let url;
  try {
    url = new URL(path, location.origin);
  } catch {
    return null;
  }
  if (url.origin !== location.origin || url.pathname.startsWith('//')) return null;
  return url;
}

// The URL for a path the host may send the frame to, or null: §9, then the pages the host may never open (§8.1).
function allowedPath(path) {
  const url = safePath(path);
  if (url === null) return null;
  let lower;
  try {
    // Blazor routes the decoded path, so /settings/sign%2Din is /settings/sign-in.
    lower = decodeURIComponent(url.pathname).toLowerCase();
  } catch {
    return null;
  }
  if (NO_NAVIGATE.some(p => lower === p || lower.startsWith(p + '/'))) return null;
  if (url.searchParams.has('do')) return null;
  return url;
}

function navigate(path) {
  const url = allowedPath(path);
  if (url === null) return;
  const target = url.pathname + url.search;
  if (window.Blazor?.navigateTo) {
    window.Blazor.navigateTo(target);
  } else {
    location.assign(target);
  }
}

// Text the host shows (§6, revision 1.0.1): tab, LF and CR become a space, other control, bidi and zero-width
// characters go, whitespace collapses.
function cleanText(text, max) {
  return text
    .replace(/[\t\n\r]/g, ' ')
    .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

// §8.1, §12.4: one search in flight; exactly one dock:results per accepted search, within the reply time, and nothing
// kept. Rigging searches as the admin signed in here (POST /dock/search), within what Settings > Portals allows. Results
// are navigation only, and a page the host couldn't open anyway (sign-in, tokens, users) is left out.
let searching = false;

function search(message) {
  if (typeof message.requestId !== 'string' || !REQUEST_ID.test(message.requestId) || typeof message.query !== 'string' ||
      message.query.length > MAX_QUERY || searching || !buckets.search()) {
    return;
  }
  searching = true;
  const requestId = message.requestId;
  const abort = new AbortController();
  let replied = false;
  const reply = items => {
    if (replied) return;
    replied = true;
    searching = false;
    abort.abort();
    send({ type: 'dock:results', requestId, items: cleanResults(items) });
  };
  setTimeout(() => reply([]), SEARCH_REPLY_MS);
  fetch('/dock/search', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: message.query }),
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    signal: abort.signal,
  })
    .then(response => (response.ok ? response.json() : { items: [] }))
    .then(body => reply(Array.isArray(body?.items) ? body.items : []), () => reply([]));
}

function cleanResults(items) {
  const results = [];
  for (const item of items) {
    if (results.length >= MAX_RESULTS) break;
    if (!item || typeof item !== 'object') continue;
    const kind = typeof item.kind === 'string' && TOKEN.test(item.kind) && item.kind !== 'action' ? item.kind : null;
    const label = typeof item.label === 'string' ? cleanText(item.label, 40) : '';
    const detail = typeof item.detail === 'string' ? cleanText(item.detail, 80) : '';
    const url = typeof item.path === 'string' ? allowedPath(item.path) : null;
    if (!kind || !label || url === null) continue;
    const path = url.pathname + url.search;
    results.push(detail ? { kind, label, detail, path } : { kind, label, path });
  }
  return results;
}

// Ctrl+K (Cmd+K on Apple systems) opens the host's palette instead (§8.2 dock:shortcut). On Apple systems plain Ctrl+K
// in a text field deletes to the end of the line, so it's left alone there. Ahead of any palette of Rigging's own.
const apple = /Mac|iPhone|iPad/.test(navigator.userAgentData?.platform || navigator.platform || '');

window.addEventListener('keydown', event => {
  if (host === null || !granted.includes('shortcuts') || event.isComposing) return;
  if (typeof event.key !== 'string' || event.key.toLowerCase() !== 'k' || event.altKey || event.shiftKey) return;
  if (!(event.ctrlKey || event.metaKey)) return;
  const field = event.target instanceof Element && event.target.closest('input, textarea, select, [contenteditable=""], [contenteditable="true"]');
  if (apple && event.ctrlKey && !event.metaKey && field) return;
  event.preventDefault();
  event.stopImmediatePropagation();
  if (buckets.shortcut()) send({ type: 'dock:shortcut', name: 'search' });
}, true);

let reportTimer = 0;

// Blazor changes the address with history.pushState and the title a moment later, so report once both settle.
function scheduleReport() {
  clearTimeout(reportTimer);
  reportTimer = setTimeout(report, 50);
}

function watchLocation() {
  if (watchLocation.done) return;
  watchLocation.done = true;
  for (const name of ['pushState', 'replaceState']) {
    const original = history[name];
    history[name] = function (...args) {
      const result = original.apply(this, args);
      scheduleReport();
      return result;
    };
  }
  window.addEventListener('popstate', scheduleReport);
  const title = document.querySelector('title');
  if (title) new MutationObserver(scheduleReport).observe(title, { childList: true, characterData: true, subtree: true });
}

function report() {
  const path = location.pathname + location.search;
  if (granted.includes('navigate')) {
    const title = cleanText(document.title, 120);
    const key = path + '\n' + title;
    if (key !== lastLocation) {
      lastLocation = key;
      send(title ? { type: 'dock:location', path, title } : { type: 'dock:location', path });
    }
  }
  if (granted.includes('sections')) {
    // An empty list when the menu stays in Rigging, so the host shows none of the manifest's either.
    const path = location.pathname.toLowerCase();
    const current = navInHost
      ? SECTIONS.find(s => path === s.path || (s.path !== '/' && path.startsWith(s.path + '/')))?.id ?? ALIASES[path] ?? null
      : null;
    if (current !== lastSectionsCurrent) {
      lastSectionsCurrent = current;
      send({ type: 'dock:sections', items: navInHost ? SECTIONS : [], current });
    }
  }
}
