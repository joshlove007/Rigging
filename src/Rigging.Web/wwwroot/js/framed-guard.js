// Dock protocol §12.2: a sensitive submit inside a frame. One guard for the whole app: a control counts when it sits in
// an element with data-rg-submit="the action" (which holds the control and the words saying what it does), or answers a
// confirmation dialog. In a frame it goes through only for a trusted event, in a focused document, after that element
// has been fully visible for 500 ms, and after the pointer (mouse) or the focus (keyboard) has been on the control for
// 500 ms. Where the browser can't report what covers the frame (no IntersectionObserver v2), it asks for a new second
// factor as well. Every one that goes through is reported to the server first, naming the action; the server changes
// nothing without that report (Framing/FramedSubmits.cs).
//
// A plain script, loaded before Blazor's, listening on window in the capture phase, so it runs before any handler.
(() => {
  if (window.rgGuard) return;

  const framed = window.self !== window.top;
  const HOLD = 500;
  const CLEAR = 24; // further than a shadow or focus ring reaches
  const REGION = '[data-rg-submit]';
  const ANSWERS = '.mud-message-box__yes-button, .mud-message-box__no-button';
  const PRESSABLE = 'input[type="submit"], input[type="button"], input[type="checkbox"], input[type="radio"]';
  // GuardPass in FramedSubmits.cs.
  const SEEN = 0, CONFIRMED = 1, WITH_CODE = 2;
  const CONTROLS = 'button, [role="button"], [role="menuitem"], .mud-menu-item, label, ' +
    'input[type="submit"], input[type="button"], input[type="checkbox"], input[type="radio"]';
  const occlusion = 'IntersectionObserverEntry' in window && 'isVisible' in IntersectionObserverEntry.prototype;

  let server = null;
  let bypass = null; // the control this script is about to click itself
  let forwarded = null; // the input a label is about to pass its click on to
  let asking = false;

  // The control an event is on, or null when it isn't a guarded one.
  function guarded(target) {
    if (!(target instanceof Element)) return null;
    let control = target.closest(CONTROLS);
    if (control?.tagName === 'LABEL') control = control.control ?? control.querySelector('input');
    if (!control || control.closest('[data-rg-safe]')) return null;
    // A field's label leads to the field, which submits nothing; so does choosing a file.
    if (control.matches('input, select, textarea') && !control.matches(PRESSABLE)) return null;
    return region(control) ? control : null;
  }

  // What has to be on screen: the control together with its explanation.
  function region(control) {
    if (control.matches(ANSWERS)) {
      const dialog = control.closest('.mud-dialog');
      return dialog?.querySelector('[data-rg-confirm]') ? dialog : null;
    }

    return control.closest(REGION);
  }

  // The action a control submits; the server's handler asks for the same one.
  const action = control => control.matches(ANSWERS) ? 'confirm' : region(control).dataset.rgSubmit;

  // Which watched elements are fully visible, and since when.
  const since = new WeakMap();
  const watched = new WeakSet();
  let shownAt = performance.now();
  const observer = framed
    ? new IntersectionObserver(entries => {
      for (const entry of entries) {
        const seen = entry.isIntersecting && entry.intersectionRatio >= 0.99 && (!occlusion || entry.isVisible);
        if (!seen) since.delete(entry.target);
        else if (!since.has(entry.target)) since.set(entry.target, performance.now());
      }
    }, { threshold: [0, 0.5, 0.99, 1], ...(occlusion ? { trackVisibility: true, delay: 100 } : {}) })
    : null;

  function watch(element) {
    if (observer && element && !watched.has(element)) {
      watched.add(element);
      observer.observe(element);
    }
  }

  function scan() {
    for (const element of document.querySelectorAll(REGION + ', .mud-dialog')) watch(element);
  }

  // Asks for a fresh reading of a control's region that isn't counted as visible: the browser may not send one on its
  // own when nothing redraws after, say, a dialog has finished opening. Only its answer counts.
  function recheck(control) {
    const element = region(control);
    watch(element);
    if (observer && !since.has(element)) {
      observer.unobserve(element);
      observer.observe(element);
    }
  }

  // The pointer: which guarded control it's on, and since when. It starts again if the frame moves under it.
  let over = null;
  let last = null;
  let pointerType = 'mouse';

  function pointed(event) {
    pointerType = event.pointerType || pointerType;
    if (event.pointerType === 'touch') return;
    const control = guarded(event.target);
    const at = { sx: event.screenX, sy: event.screenY, cx: event.clientX, cy: event.clientY };
    if (!over || over.control !== control || moved(last, at)) {
      over = { control, since: performance.now() };
      if (control) recheck(control);
    }
    last = at;
  }

  // On the screen and in the page the pointer moves together (scaled by the zoom). When they disagree, the frame moved.
  function moved(a, b) {
    if (!a) return false;
    const sx = b.sx - a.sx, sy = b.sy - a.sy, cx = b.cx - a.cx, cy = b.cy - a.cy;
    return Math.hypot(sx - cx, sy - cy) > 4 + Math.min(Math.hypot(sx, sy), Math.hypot(cx, cy));
  }

  // The focus: what has it, and since when, and since when the document has it at all.
  let focused = null;
  let documentFocus = document.hasFocus() ? performance.now() : null;

  // What the person last moved the focus with: Tab or the arrows, or a press on the control itself.
  let steeredAt = -HOLD;
  let pressed = null;

  // A dialog or a menu that puts the focus on a button would leave it one key from going ahead. A dialog's focus goes to
  // the dialog itself, and Tab moves on to the buttons. A menu's arrows need the focus on an item, so there it stays, but
  // doesn't count until the person moves it.
  const OPENS = '.mud-dialog, .mud-popover';

  function autofocused(control) {
    const now = performance.now();
    return !!control?.closest(OPENS) && now - steeredAt >= HOLD &&
      !(pressed && control.contains(pressed.target) && now - pressed.at < HOLD);
  }

  function check(control, keyboard, touch, event) {
    const now = performance.now();
    const element = region(control);
    watch(element);
    if (document.visibilityState !== 'visible' || !document.hasFocus()) return 'again';
    const seen = since.get(element);
    if (seen === undefined) {
      recheck(control);
      return 'seen';
    }
    if (now - Math.max(seen, shownAt) < HOLD) return 'seen';
    if (keyboard) {
      const held = focused && (focused.element === control || control.contains(focused.element) ||
        focused.element.closest?.('label')?.control === control);
      if (!held || now - focused.since < HOLD || documentFocus === null || now - documentFocus < HOLD) return 'focus';
    } else if (!touch) {
      const at = { sx: event.screenX, sy: event.screenY, cx: event.clientX, cy: event.clientY };
      if (!over || over.control !== control || now - over.since < HOLD || moved(last, at)) return 'hover';
    }
    return null;
  }

  const WHY = {
    seen: 'That didn\'t count: this part of the page has to be fully visible for a moment first. Wait, then press it again.',
    hover: 'That didn\'t count: rest the pointer on the button for a moment, then press it.',
    focus: 'That didn\'t count: move to the button with Tab or the arrow keys, wait a moment, then press it again.',
    again: 'That didn\'t count. Press it again.',
    loading: 'Rigging is still loading. Press it again in a moment.',
  };

  let hintTimer = 0;

  // IntersectionObserver v2 counts anything drawn over an element, this note included, as covering it: it goes where it's
  // clear of what was pressed, or out of sight, where screen readers still announce it.
  function place(note, element) {
    const rect = element.getBoundingClientRect();
    const clear = () => {
      const own = note.getBoundingClientRect();
      return own.bottom + CLEAR <= rect.top || own.top >= rect.bottom + CLEAR;
    };
    for (const where of ['', 'rg-guard-hint-top', 'rg-guard-hint-away']) {
      note.className = `rg-guard-hint ${where}`.trim();
      if (clear()) return;
    }
  }

  function hint(why, control) {
    let element = document.querySelector('.rg-guard-hint');
    if (!element) {
      element = document.createElement('div');
      element.className = 'rg-guard-hint';
      element.setAttribute('role', 'alert');
      document.body.appendChild(element);
    }
    element.textContent = `${WHY[why]} If it keeps happening, open Rigging in its own tab.`;
    place(element, region(control));
    clearTimeout(hintTimer);
    hintTimer = setTimeout(() => element.remove(), 6000);
  }

  function stop(event) {
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  // Tells the server (in order, before the event reaches it), or fills in a plain form's token.
  function report(control, pass) {
    const field = control.form?.querySelector('input[name="rg_guard"]');
    if (field) {
      field.value = field.dataset.rgToken;
      return;
    }

    server?.invokeMethodAsync('Report', action(control), pass).catch(() => { });
  }

  function press(control) {
    bypass = control;
    try {
      control.click();
    } finally {
      bypass = null;
    }
  }

  // The words next to the control, to say what the second factor is for.
  function describe(control) {
    const clean = text => (text ?? '').replace(/\s+/g, ' ').trim();
    const name = clean(control.getAttribute('aria-label') || control.textContent || control.closest('label')?.textContent);
    const words = clean((region(control)?.querySelector('[data-rg-confirm]') ?? region(control))?.innerText);
    return [name.slice(0, 80), words.slice(0, 400)];
  }

  // A check that passed: straight through, or, where covering can't be seen, after a new second factor.
  function ready(control) {
    const form = control.form?.querySelector('input[name="rg_guard"]');
    if (!server && !form) {
      hint('loading', control);
      return false;
    }
    // A click that sends a second factor is its own confirmation; signing out needs none.
    if (occlusion || form || region(control)?.hasAttribute('data-rg-code')) {
      report(control, occlusion || form ? SEEN : WITH_CODE);
      return true;
    }
    if (!asking) {
      asking = true;
      const [name, words] = describe(control);
      server.invokeMethodAsync('ConfirmForSubmitAsync', action(control), name, words)
        .then(ok => {
          if (ok && control.isConnected) {
            report(control, CONFIRMED);
            press(control);
          }
        })
        .catch(() => { })
        .finally(() => { asking = false; });
    }
    return false;
  }

  function clicked(event) {
    const control = guarded(event.target);
    if (!control) return;
    if (!framed) {
      report(control, SEEN);
      return;
    }
    if (control === bypass) return;
    if (control === forwarded) {
      forwarded = null;
      return;
    }
    if (!event.isTrusted) {
      stop(event);
      return;
    }
    const keyboard = event.detail === 0 && !event.pointerType;
    // A tap has no hover to time (Dock §12.2 leaves that as it is); a mouse and a pen do.
    const touch = !keyboard && (event.pointerType || pointerType) === 'touch';
    const why = check(control, keyboard, touch, event);
    if (why) {
      stop(event);
      hint(why, control);
      return;
    }
    if (!ready(control)) {
      stop(event);
      return;
    }
    // A label hands its click on to its input, at once.
    if (event.target !== control && event.target.closest('label')) {
      forwarded = control;
      setTimeout(() => { forwarded = null; }, 0);
    }
  }

  const besideSensitive = input => !input.readOnly && !input.closest('.mud-select, .mud-autocomplete') &&
    (!!input.closest(REGION) || !!input.closest('.mud-dialog')?.querySelector('[data-rg-confirm]'));

  // Keys that press or flip a control are decided here, before any handler sees them.
  function keyed(event) {
    if (!framed) return;
    const arrows = event.key.startsWith('Arrow');
    if (event.key !== 'Enter' && event.key !== ' ' && !arrows) return;
    const control = guarded(event.target);
    if (!control) {
      // No default button: Enter in a box next to sensitive buttons submits nothing. A list still opens and picks.
      if (event.key === 'Enter' && event.target instanceof HTMLInputElement && besideSensitive(event.target)) {
        stop(event);
      }
      return;
    }
    if (arrows && !control.matches('input[type="checkbox"], input[type="radio"]')) return;
    stop(event);
    if (event.type !== 'keydown' || arrows || !event.isTrusted || event.repeat) return;
    const why = check(control, true, false, event);
    if (why) {
      hint(why, control);
      return;
    }
    if (ready(control)) press(control);
  }

  window.addEventListener('click', clicked, true);
  // Without a frame there's nothing to hold back; the report above is all the server needs.
  if (framed) {
    window.addEventListener('keydown', keyed, true);
    window.addEventListener('keyup', keyed, true);
    for (const type of ['pointerover', 'pointermove', 'pointerdown']) window.addEventListener(type, pointed, true);
    window.addEventListener('pointerout', event => { if (!event.relatedTarget) over = null; }, true);
    window.addEventListener('focusin', event => {
      const control = guarded(event.target);
      if (autofocused(control)) {
        focused = null;
        const dialog = control.closest('.mud-dialog');
        if (dialog) {
          dialog.setAttribute('tabindex', '-1');
          dialog.focus();
        }
        return;
      }
      focused = { element: event.target, since: performance.now() };
      if (control) recheck(control);
    }, true);
    window.addEventListener('keydown', event => {
      if (event.isTrusted && (event.key === 'Tab' || event.key.startsWith('Arrow'))) steeredAt = performance.now();
    }, true);
    window.addEventListener('pointerdown', event => {
      if (event.isTrusted) pressed = { target: event.target, at: performance.now() };
    }, true);
    window.addEventListener('focus', event => { if (event.target === window) documentFocus = performance.now(); }, true);
    window.addEventListener('blur', event => { if (event.target === window) documentFocus = null; }, true);
    document.addEventListener('visibilitychange', () => { shownAt = performance.now(); });
    let pending = false;
    new MutationObserver(() => {
      if (!pending) {
        pending = true;
        setTimeout(() => {
          pending = false;
          scan();
        }, 0);
      }
    }).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['class', 'data-rg-submit'] });
    scan();
  }

  window.rgGuard = {
    // Answers whether this page is at the top level, for a browser that didn't say when it asked for it, and whether
    // this browser can report what covers a frame: where it can't, the server takes no click without a new factor.
    attach(reference) {
      server = reference;
      return { top: !framed, sees: occlusion };
    },
  };
})();
