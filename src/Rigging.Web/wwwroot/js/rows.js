// Lists open an entry from anywhere in its row, not only from its link. The link stays the keyboard way in.
// A row follows its .rg-row-link (a link or button) or, in a table, the link in its first cell.
// Loaded as a module, so nothing here lands on window.
const INTERACTIVE = 'a, button, input, select, textarea, label, summary, [role="button"], .mud-input-control, .mud-menu';

function targetOf(row) {
  return row.querySelector('.rg-row-link')
    ?? (row.tagName === 'TR' && row.parentElement?.tagName === 'TBODY' ? row.cells[0]?.querySelector('a[href]') : null);
}

function openRow(event) {
  if (event.defaultPrevented || event.button > 1 || !(event.target instanceof Element)) return;
  if (event.target.closest(INTERACTIVE) || window.getSelection()?.toString()) return;
  const row = event.target.closest('tr, li, .rg-clickable');
  const target = row && targetOf(row);
  if (!target) return;
  const newTab = event.button === 1 || event.ctrlKey || event.metaKey || event.shiftKey;
  if (newTab && target.href) {
    window.open(target.href, '_blank', 'noopener');
  } else if (event.button === 0) {
    target.click();
  }
}

// "Skip to content" puts the focus on the page's main part. On window and capturing, so it runs before Blazor takes
// the link as navigation (with <base href="/">, "#main" alone would go to the overview).
window.addEventListener('click', event => {
  if (!(event.target instanceof Element) || !event.target.closest('a.rg-skip')) return;
  event.preventDefault();
  event.stopPropagation();
  document.getElementById('main')?.focus();
}, true);

document.addEventListener('click', openRow);
document.addEventListener('auxclick', event => { if (event.button === 1) openRow(event); });
