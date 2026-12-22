// Remembers the light or dark choice for a year; "system" forgets it. MainLayout imports this module.
export function save(choice) {
  const secure = location.protocol === 'https:' ? '; secure' : '';
  document.cookie = choice === 'light' || choice === 'dark'
    ? `rigging_theme=${choice}; path=/; max-age=31536000; samesite=strict${secure}`
    : `rigging_theme=; path=/; max-age=0; samesite=strict${secure}`;
}
