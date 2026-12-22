// Whether this page is shown inside another page's frame. Token management only shows its controls at the top level.
export function isFramed() {
  return window.self !== window.top;
}
