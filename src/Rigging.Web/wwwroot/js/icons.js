// App icons on the Apps page come from a CDN that doesn't have every icon. Each icon stays invisible over its letter
// avatar until it has loaded, so a missing one simply leaves the letter (app.css). Loaded here, in the head, so the
// listener is there before any image; load events don't bubble, hence the capture phase. No inline handlers: the CSP
// doesn't allow them.
document.addEventListener("load", (event) => {
  const target = event.target;
  if (target instanceof HTMLImageElement && target.classList.contains("rg-app-icon")) {
    target.classList.add("rg-loaded");
  }
}, true);
