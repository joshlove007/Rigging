// Where a Dock host may send Rigging's frame (protocol §8.1 and §9), as Rigging decides it. No DOM: dock.js uses it,
// and the tests run it in Node.

// Never, whatever the host may do: sign-in and its links (passwords, registration, resets), sign-out, the page that
// decides who may frame Rigging, and the pairing approval page.
export const NEVER = ['/signin', '/signout', '/settings/address', '/connect/dock'];

// Only for a host with full-app framing (§12.2, Settings > Address and framing): pages that take a password or make
// credentials, which otherwise never show inside that host. Rigging has no separate 1.1 account-pages exception, so
// the account page is in this list too.
export const FULL_APP_ONLY = ['/settings/tokens', '/settings/sign-in', '/settings/users', '/settings/alerts', '/account'];

// Query parameters that act by themselves or open a dialog: a link with one is never followed for the host.
export const ACTION_PARAMETERS = ['do', 'result', 'token', 'preview'];

// §9: a path from the host must stay on this origin, with no control characters, backslashes or a second slash.
export function safePath(path, origin) {
  if (typeof path !== 'string' || path.length < 1 || path.length > 2048) return null;
  if (path[0] !== '/' || path[1] === '/' || path[1] === '\\') return null;
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f || c === 0x5c) return null;
  }
  let url;
  try {
    url = new URL(path, origin);
  } catch {
    return null;
  }
  if (url.origin !== origin || url.pathname.startsWith('//')) return null;
  return url;
}

const under = (path, list) => list.some(p => path === p || path.startsWith(p + '/'));

// The URL for a path the host may send the frame to, or null. Rigging's own checks still run there: the page is
// routed and authorized as usual, and a change that asks you to confirm it's you still asks.
export function allowedPath(path, origin, fullApp) {
  const url = safePath(path, origin);
  if (url === null) return null;
  let lower;
  try {
    // Blazor routes the decoded path, so /settings/sign%2Din is /settings/sign-in. Trailing slashes don't hide a page.
    lower = decodeURIComponent(url.pathname).toLowerCase().replace(/\/+$/, '') || '/';
  } catch {
    return null;
  }
  if (under(lower, NEVER)) return null;
  if (!fullApp && under(lower, FULL_APP_ONLY)) return null;
  for (const name of url.searchParams.keys()) {
    if (ACTION_PARAMETERS.includes(name.toLowerCase())) return null;
  }
  return url;
}
