// Whether this page is shown inside another page's frame, and by which site. Pages that take credentials show their
// controls only at the top level, or (with FullApp) inside a site where everything works inside (Dock §12.2).
export function isFramed() {
  return window.self !== window.top;
}

// The origin of the page directly around this one: from the browser where it says (location.ancestorOrigins), else
// the host dock.js checked in its handshake, waited for up to 2 seconds. Null when it can't be told.
export function frameHost() {
  if (window.self === window.top) return Promise.resolve(null);
  const ancestors = window.location.ancestorOrigins;
  if (ancestors && ancestors.length > 0) {
    // Every site around this page must have it, not just the nearest one.
    for (let i = 1; i < ancestors.length; i++) {
      if (ancestors[i] !== ancestors[0]) return Promise.resolve(null);
    }
    return Promise.resolve(ancestors[0]);
  }
  const known = document.documentElement.dataset.dockHost;
  // dock.js can only tell the parent: a deeper frame is never trusted this way.
  if (window.parent !== window.top) return Promise.resolve(null);
  if (known) return Promise.resolve(known);
  return new Promise(resolve => {
    const timer = setTimeout(() => resolve(null), 2000);
    document.addEventListener('rigging:docked', () => {
      clearTimeout(timer);
      resolve(document.documentElement.dataset.dockHost ?? null);
    }, { once: true });
  });
}
