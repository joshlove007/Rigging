// The quick switcher (Components/Layout/QuickSwitcher.razor): Ctrl+K or Cmd+K anywhere, or the header's Search pill
// (a round button on narrow screens; on phones the switcher fills the screen). Ported from HomePort's
// wwwroot/js/palette.js at ae4644a4: names changed from hp- to rg-, HomePort's tab, launcher and docked-app handling
// left out, and Rigging's apps, containers and hosts added at the end of the list from POST /palette/search. Docked in
// HomePort, dock.js hands Ctrl+K to HomePort's palette before this sees it.
// There's no single-key shortcut (WCAG 2.1.4). Focus starts in the search box (a combobox); the arrow keys move the
// selection, Enter opens it by clicking its link (Blazor's router takes it from there), and Tab moves between the
// search box and the Close button. Escape, Close or a click outside closes it and puts focus back where it was. Plain
// JavaScript, no build step. Text from the server goes in with textContent only.
(() => {
  'use strict';

  const palette = document.getElementById('rg-palette');
  if (!palette) {
    return;
  }

  const input = palette.querySelector('input');
  // The round close button, or Cancel on phones (app.css shows one of them).
  const closeButtons = [...palette.querySelectorAll('button[data-rg-palette-close]')];
  const empty = palette.querySelector('.rg-palette-empty');
  const box = palette.querySelector('.rg-palette-box');
  const count = palette.querySelector('[data-rg-palette-count]');
  const list = palette.querySelector('[role="listbox"]');
  const options = [...list.querySelectorAll('[role="option"]')];
  let active = null;
  let opener = null;
  let ready = false;
  let openingAnnouncement = 0;

  const apple = /Mac|iPhone|iPad/.test(navigator.userAgentData?.platform || navigator.platform || '');
  // The header's pill says Ctrl K or ⌘K by this (app.css); the live page redraws the header, so it's not written into it.
  if (apple) {
    document.documentElement.dataset.rgApple = '';
  }

  const fold = text => text.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const entries = options.map((option, index) => ({
    option,
    index,
    name: fold(option.dataset.rgName || ''),
    detail: fold(option.dataset.rgDetail || ''),
    deeper: option.hasAttribute('data-rg-deeper'),
  }));

  // Lower is better; -1 is no match. The start of the name, the start of a word in it, anywhere in it, the detail
  // (a Settings group), and last the query's letters in order ("rvp" finds Reverse proxy). Search/RiggingSearch.cs
  // ranks the server's rows the same way.
  const score = (entry, query) => {
    if (!query) {
      return 0;
    }
    if (entry.name.startsWith(query)) {
      return 1;
    }
    if (entry.name.split(/[\s._\-/()]+/).some(word => word.startsWith(query))) {
      return 2;
    }
    if (entry.name.includes(query)) {
      return 3;
    }
    if (entry.detail.includes(query)) {
      return 4;
    }
    const letters = query.replace(/\s+/g, '');
    let next = 0;
    for (const char of entry.name) {
      if (char === letters[next]) {
        next++;
        if (next === letters.length) {
          return 5;
        }
      }
    }
    return -1;
  };

  // In the order shown: filter() moves the best matches to the top, and the server's rows come after them.
  const visible = () => [...list.querySelectorAll(':scope > li:not([hidden]) > [role="option"]')];

  const announceCount = () => {
    if (!count || !isOpen() || !ready) {
      return;
    }
    const total = visible().length;
    const message = total === 0 ? box.dataset.rgNoResults : total === 1 ? box.dataset.rgOneResult : box.dataset.rgManyResults;
    const text = message.replace('{0}', String(total));
    if (count.textContent !== text) {
      count.textContent = text;
    }
  };

  const setActive = option => {
    active?.setAttribute('aria-selected', 'false');
    active = option;
    if (option) {
      option.setAttribute('aria-selected', 'true');
      input.setAttribute('aria-activedescendant', option.id);
      option.scrollIntoView({ block: 'nearest' });
    } else {
      input.removeAttribute('aria-activedescendant');
    }
  };

  const clearRemote = () => list.querySelectorAll(':scope > li[data-rg-remote]').forEach(row => row.remove());

  const filter = () => {
    clearRemote();
    const query = fold(input.value.trim());
    const matches = entries
      .map(entry => ({ entry, rank: score(entry, query) }))
      // Settings pages wait for a query, so the empty list is the main menu.
      .filter(match => match.rank >= 0 && (query || !match.entry.deeper))
      .sort((a, b) => a.rank - b.rank || a.entry.index - b.entry.index);
    entries.forEach(entry => {
      entry.option.parentElement.hidden = true;
    });
    matches.forEach(({ entry }) => {
      entry.option.parentElement.hidden = false;
      list.appendChild(entry.option.parentElement);
    });
    empty.hidden = matches.length > 0;
    setActive(matches[0]?.entry.option ?? null);
    announceCount();
  };

  // Apps, containers and hosts, as the admin signed in here sees them: after a 200 ms pause, from two letters on.
  // Pages are already in the list. A late answer for an older query is dropped.
  const KINDS = { app: 'App', container: 'Container', host: 'Host' };
  let remoteTimer = 0;
  let remoteAbort = null;
  let remoteRows = 0;

  const localPath = path => typeof path === 'string' && path.startsWith('/') && !path.startsWith('//') && !path.includes('\\');

  const addRemote = (items, query) => {
    if (!isOpen() || input.value.trim() !== query) {
      return;
    }
    clearRemote();
    for (const item of items) {
      if (!item || !KINDS[item.kind] || typeof item.label !== 'string' || !localPath(item.path)) {
        continue;
      }
      const row = document.createElement('li');
      row.setAttribute('role', 'presentation');
      row.dataset.rgRemote = '';
      const link = document.createElement('a');
      link.id = `rg-palette-remote-${remoteRows++}`;
      link.className = 'rg-palette-option';
      link.setAttribute('role', 'option');
      link.setAttribute('aria-selected', 'false');
      link.tabIndex = -1;
      link.href = item.path;
      const name = document.createElement('span');
      name.className = 'rg-palette-name';
      name.textContent = item.label;
      const detail = document.createElement('span');
      detail.className = 'rg-palette-detail';
      detail.textContent = typeof item.detail === 'string' ? item.detail : KINDS[item.kind];
      link.append(name, detail);
      row.append(link);
      list.append(row);
    }
    const shown = visible();
    if (!active || !shown.includes(active)) {
      setActive(shown[0] ?? null);
    }
    empty.hidden = shown.length > 0;
    announceCount();
  };

  const searchRemote = () => {
    clearTimeout(remoteTimer);
    remoteAbort?.abort();
    remoteAbort = null;
    const query = input.value.trim();
    if (query.length < 2 || query.length > 100) {
      return;
    }
    remoteTimer = setTimeout(() => {
      const abort = new AbortController();
      remoteAbort = abort;
      fetch('/palette/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query }),
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        signal: abort.signal,
      })
        .then(response => (response.ok ? response.json() : { items: [] }))
        .then(body => addRemote(Array.isArray(body?.items) ? body.items : [], query), () => {});
    }, 200);
  };

  const isOpen = () => !palette.hidden;
  const setExpanded = open => {
    input.setAttribute('aria-expanded', String(open));
    document.querySelectorAll('[data-rg-palette-open]').forEach(button => button.setAttribute('aria-expanded', String(open)));
  };

  const focusable = element => element instanceof HTMLElement && element.isConnected &&
    !element.closest('[hidden], [inert]') && element.getClientRects().length > 0;

  // What opened the switcher can be gone after a navigation: then the header's Search pill.
  const restoreFocus = () => {
    if (!opener) {
      return;
    }
    [opener, document.querySelector('[data-rg-palette-open]')].find(focusable)?.focus();
  };

  // A MudBlazor dialog sits above the switcher (z-index 1400 over 1350) and owns focus and Escape, so the switcher
  // waits until it's closed instead of opening hidden behind it.
  const dialogOpen = () => document.querySelector('.mud-dialog-container') !== null;

  const open = () => {
    if (dialogOpen()) {
      return;
    }
    if (isOpen()) {
      input.focus();
      return;
    }
    opener = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null;
    palette.hidden = false;
    setExpanded(true);
    ready = false;
    input.value = '';
    filter();
    input.focus();
    // Let the modal and its live region enter the accessibility tree before the first count is written.
    openingAnnouncement = setTimeout(() => {
      ready = true;
      announceCount();
    }, 150);
  };

  const close = refocus => {
    if (!isOpen()) {
      return;
    }
    palette.hidden = true;
    setExpanded(false);
    clearTimeout(openingAnnouncement);
    clearTimeout(remoteTimer);
    remoteAbort?.abort();
    // Nothing found is kept once the switcher closes.
    clearRemote();
    ready = false;
    if (count) {
      count.textContent = '';
    }
    if (refocus) {
      restoreFocus();
    }
    opener = null;
  };

  const move = step => {
    const shown = visible();
    if (shown.length === 0) {
      return;
    }
    const index = shown.indexOf(active);
    setActive(shown[(index + step + shown.length) % shown.length]);
  };

  input.addEventListener('input', () => {
    filter();
    searchRemote();
  });

  palette.addEventListener('keydown', event => {
    // An input method is composing (Japanese, Chinese, ...): Enter, the arrows and Escape are its keys, not ours, and
    // nothing further up should act on them either.
    if (event.isComposing || event.keyCode === 229) {
      event.stopPropagation();
      return;
    }
    const inField = event.target === input;
    switch (event.key) {
      case 'ArrowDown':
      case 'ArrowUp':
        if (!inField) {
          return;
        }
        move(event.key === 'ArrowDown' ? 1 : -1);
        break;
      case 'Enter':
        if (!inField) {
          return;
        }
        if (active) {
          const chosen = active;
          close(false);
          chosen.click();
        }
        break;
      case 'Escape':
        close(true);
        // MudBlazor's dialogs and menus close on Escape too; there's nothing else open to close.
        event.stopPropagation();
        break;
      case 'Tab': {
        // Focus stays in the dialog: the search box and the Close button.
        const stops = [input, ...closeButtons.filter(button => button.getClientRects().length > 0)];
        const index = stops.indexOf(document.activeElement);
        stops[(index + (event.shiftKey ? -1 : 1) + stops.length) % stops.length].focus();
        break;
      }
      default:
        return;
    }
    event.preventDefault();
  });

  palette.addEventListener('mousemove', event => {
    const option = event.target instanceof Element ? event.target.closest('[role="option"]') : null;
    if (option && option !== active) {
      setActive(option);
    }
  });

  palette.addEventListener('click', event => {
    const target = event.target instanceof Element ? event.target : null;
    if (target?.closest('[data-rg-palette-close]')) {
      close(true);
    } else if (target?.closest('[role="option"]')) {
      close(false);
    }
  });

  const typing = element => element instanceof HTMLElement &&
    (element.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(element.tagName));

  // Ctrl+K, or Cmd+K on Apple systems. There Ctrl+K in a text field deletes to the end of the line, so it only opens
  // the switcher outside text fields.
  const isShortcut = event => {
    // Chrome sends keydown without a key when an autofill suggestion is picked.
    if (event.altKey || event.shiftKey || typeof event.key !== 'string' || event.key.toLowerCase() !== 'k') {
      return false;
    }
    if (!apple) {
      return event.ctrlKey && !event.metaKey;
    }
    return event.metaKey ? !event.ctrlKey : event.ctrlKey && !typing(event.target);
  };

  document.addEventListener('keydown', event => {
    if (event.isComposing || event.keyCode === 229) {
      return;
    }
    if (isShortcut(event)) {
      if (!isOpen() && dialogOpen()) {
        return;
      }
      event.preventDefault();
      if (isOpen()) {
        close(true);
      } else {
        open();
      }
    }
  });

  document.addEventListener('click', event => {
    if (event.target instanceof Element && event.target.closest('[data-rg-palette-open]')) {
      open();
    }
  });
})();
