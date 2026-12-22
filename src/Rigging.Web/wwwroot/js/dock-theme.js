// Tells MainLayout which mode a Dock host chose. dock.js puts it on <html data-dock-theme>; dock/theme.css paints it
// at once, and MainLayout then switches MudBlazor's whole palette, which CSS alone can't reach. Nothing is saved: the
// person's own choice in the theme menu stays as it was.
let observer = null;

export function watch(layout) {
  const root = document.documentElement;
  const report = () => layout.invokeMethodAsync('OnDockTheme', root.dataset.dockTheme ?? null);
  observer?.disconnect();
  observer = new MutationObserver(report);
  observer.observe(root, { attributes: true, attributeFilter: ['data-dock-theme'] });
  report();
}

// The person picked a mode in Rigging's own menu: that wins until the host sends another one.
export function clear() {
  delete document.documentElement.dataset.dockTheme;
}

export function stop() {
  observer?.disconnect();
  observer = null;
}
