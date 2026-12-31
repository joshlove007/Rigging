// The browser's time zone, so admin pages can show times in the viewer's local time (Components/Parts/BrowserZone.razor).
export function zone() {
  let name = '';
  try {
    name = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
  } catch {
    name = '';
  }

  return { zone: name, offset: -new Date().getTimezoneOffset() };
}
