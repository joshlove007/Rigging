// The small "Confirm it's you" sign-in window, for the dialog (Components/Parts/ConfirmItsYouDialog) and the Dock
// pairing page. Its result never comes through here: the server hears it from the provider's callback.

// Whether this page is inside another page's frame: then changes need a more recent confirm (Dock §12.2).
export function isFramed() {
  return window.self !== window.top;
}

// Opens the sign-in in a small window that holds nothing of this one. False when the browser blocked it.
export function openWindow(url) {
  const opened = window.open('', 'rg-confirm', 'popup,width=520,height=720');
  if (!opened) return false;
  try {
    opened.opener = null;
    opened.location.href = new URL(url, document.baseURI).href;
    return true;
  } catch {
    return false;
  }
}

// Loaded once per page, whatever imports it: a second listener would open the window twice.
if (!window.rgConfirm) {
  window.rgConfirm = true;

  // The link opens a tab by itself; a plain click opens the small window instead, where the browser allows it.
  document.addEventListener('click', event => {
    const link = event.target instanceof Element ? event.target.closest('a[data-rg-confirm-window][href]') : null;
    if (!link || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    if (openWindow(link.getAttribute('href'))) event.preventDefault();
  }, true);

  // The pairing page has no live connection: load it again when the window says it's done. Only Rigging's own pages
  // can post on this channel, and the page asks the server again whatever it says.
  if (document.querySelector('[data-rg-confirm-reload]') && 'BroadcastChannel' in window) {
    new BroadcastChannel('rigging-confirm').onmessage = () => window.location.reload();
  }
}
