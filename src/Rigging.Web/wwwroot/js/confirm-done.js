// On the last page of the small "Confirm it's you" window: says "check now" to Rigging's own pages, with nothing in it,
// and closes the window after a confirm.
if ('BroadcastChannel' in window) {
  const channel = new BroadcastChannel('rigging-confirm');
  channel.postMessage('check');
  channel.close();
}

if (document.querySelector('[data-rg-confirm-close]')) window.close();
