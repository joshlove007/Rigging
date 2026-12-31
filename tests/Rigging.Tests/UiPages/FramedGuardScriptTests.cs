using System.Diagnostics;

namespace Rigging.Tests.UiPages;

/// <summary>
/// The browser half of the Dock §12.2 guard, wwwroot/js/framed-guard.js, run in Node with a small stand-in for a framed
/// page, as SHIP tests its own. Skipped where Node isn't installed.
/// </summary>
public class FramedGuardScriptTests
{
    // A page with one guarded region (an explanation and a button), framed unless said otherwise.
    private const string Page = """
        const fs = require('fs');
        const vm = require('vm');
        const assert = require('assert');
        const dir = process.argv[2];

        const flush = () => new Promise(resolve => setImmediate(resolve));

        const makePage = ({ framed = true, v2 = true, answer = true } = {}) => {
          let now = 0;
          const listeners = {};
          const observers = [];
          const calls = [];
          const clicks = [];
          class Element {
            constructor(tagName, attributes = {}, parent = null) {
              Object.assign(this, { tagName: tagName.toUpperCase(), attributes, parentElement: parent, isConnected: true, children: [] });
              parent?.children.push(this);
            }
            get dataset() {
              const data = {};
              for (const [name, value] of Object.entries(this.attributes)) {
                if (name.startsWith('data-')) data[name.slice(5).replace(/-(\w)/g, (_, c) => c.toUpperCase())] = value;
              }
              return data;
            }
            matches(selectors) {
              return selectors.split(',').some(selector => {
                const [, tag, rest] = selector.trim().match(/^([a-z]*)(.*)$/i);
                if (tag && tag.toUpperCase() !== this.tagName) return false;
                return [...rest.matchAll(/\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/g)].every(([, css, name, value]) =>
                  css ? (this.attributes.class ?? '').split(' ').includes(css)
                    : name in this.attributes && (value === undefined || this.attributes[name] === value));
              });
            }
            closest(selectors) {
              for (let at = this; at; at = at.parentElement) if (at.matches(selectors)) return at;
              return null;
            }
            contains(other) {
              for (let at = other; at; at = at.parentElement) if (at === this) return true;
              return false;
            }
            querySelector(selector) { return this.children.find(c => c.matches(selector)) ?? null; }
            getAttribute(name) { return this.attributes[name] ?? null; }
            setAttribute(name, value) { this.attributes[name] = value; }
            set className(value) { this.attributes.class = value; }
            remove() {}
            hasAttribute(name) { return name in this.attributes; }
            getBoundingClientRect() { return { top: 100, bottom: 200 }; }
            get textContent() { return this.text ?? ''; }
            set textContent(value) { this.text = value; }
            get innerText() { return 'Deletes the record for nas.example.com Delete'; }
            // What the script's own press of a control does: a click through the same listeners.
            click() { clicks.push(dispatch('click', { target: this, isTrusted: false, detail: 0 })); }
          }
          const region = new Element('div', { 'data-rg-submit': 'dns.delete' });
          const button = new Element('button', {}, region);
          const other = new Element('button', {}, region);
          const input = new Element('input', { type: 'text' }, region);
          const outside = new Element('button');
          const document = {
            visibilityState: 'visible',
            focused: true,
            documentElement: {},
            hasFocus() { return this.focused; },
            querySelector: () => null,
            querySelectorAll: () => [region],
            addEventListener() {},
            createElement: () => new Element('div'),
            body: { appendChild() {} },
          };
          const window = { addEventListener: (type, handler) => { (listeners[type] ||= []).push(handler); } };
          window.self = window;
          window.top = framed ? {} : window;
          class IntersectionObserver {
            constructor(callback) { this.callback = callback; observers.push(this); }
            observe() {}
            unobserve() {}
          }
          const context = {
            window, document, Element, HTMLInputElement: class { static [Symbol.hasInstance](e) { return e?.tagName === 'INPUT'; } },
            IntersectionObserver, MutationObserver: class { observe() {} }, performance: { now: () => now },
            setTimeout: () => 0, clearTimeout: () => {}, Math, WeakMap, WeakSet, Promise, Object,
          };
          if (v2) context.IntersectionObserverEntry = class { get isVisible() { return false; } };
          if (v2) window.IntersectionObserverEntry = context.IntersectionObserverEntry;
          vm.createContext(context);
          vm.runInContext(fs.readFileSync(`${dir}/framed-guard.js`, 'utf8'), context);

          function dispatch(type, event) {
            Object.assign(event, {
              type,
              prevented: false,
              preventDefault() { this.prevented = true; },
              stopImmediatePropagation() { this.stopped = true; },
            });
            (listeners[type] ?? []).forEach(handler => handler(event));
            return !(event.prevented || event.stopped);
          }

          const server = {
            invokeMethodAsync: (...call) => { calls.push(call); return Promise.resolve(answer); },
          };
          const attached = window.rgGuard.attach(server);
          const at = (x, y, sx = x, sy = y) => ({ clientX: x, clientY: y, screenX: sx, screenY: sy });
          const dialog = new Element('div', { class: 'mud-dialog' });
          new Element('span', { 'data-rg-confirm': '' }, dialog);
          const yes = new Element('button', { class: 'mud-message-box__yes-button' }, dialog);
          const focuses = [];
          dialog.focus = () => focuses.push('dialog');
          const menu = new Element('div', { class: 'mud-popover' });
          const item = new Element('div', { class: 'mud-menu-item' }, new Element('div', { 'data-rg-submit': 'users.change' }, menu));
          return {
            dialog, yes, focuses, item,
            seeAll: element => observers.forEach(o => o.callback([{ target: element, isIntersecting: true, intersectionRatio: 1, isVisible: true }])),
            arrow: () => dispatch('keydown', { target: outside, key: 'ArrowDown', isTrusted: true }),
            tab: () => dispatch('keydown', { target: outside, key: 'Tab', isTrusted: true }),
            attached, button, other, input, outside, calls, clicks, document, region,
            wait: ms => { now += ms; },
            see: (entry = {}) => observers.forEach(o => o.callback([{ target: region, isIntersecting: true, intersectionRatio: 1, isVisible: true, ...entry }])),
            point: (target = button, where = at(10, 10)) => dispatch('pointerover', { target, pointerType: 'mouse', ...where }),
            focus: (target = button) => dispatch('focusin', { target }),
            click: ({ target = button, trusted = true, pointerType = 'mouse', where = at(10, 10) } = {}) =>
              dispatch('click', { target, isTrusted: trusted, detail: 1, pointerType, ...where }),
            key: (key = 'Enter', target = button, type = 'keydown') => dispatch(type, { target, key, isTrusted: true }),
            reports: () => calls.filter(c => c[0] === 'Report').map(c => c.slice(1)),
            at,
          };
        };

        // Seen, pointed at and focused for long enough.
        const ready = options => {
          const page = makePage(options);
          page.see();
          page.point();
          page.focus();
          page.wait(600);
          return page;
        };

        """;

    [Fact]
    public void A_click_that_meets_every_rule_goes_through_and_is_reported_first() => Run("""
        const page = ready();
        assert.ok(page.click());
        assert.deepStrictEqual(page.reports(), [['dns.delete', 0]]);
        assert.deepStrictEqual({ ...page.attached }, { top: false, sees: true });
        """);

    [Theory]
    [InlineData("const page = ready(); page.see({ isVisible: false });")] // covered
    [InlineData("const page = ready(); page.see({ intersectionRatio: 0.8 });")] // the explanation is clipped
    [InlineData("const page = ready(); page.see({ isIntersecting: false, intersectionRatio: 0 });")]
    [InlineData("const page = makePage(); page.point(); page.wait(600); page.see(); page.wait(400);")] // visible too briefly
    [InlineData("const page = makePage(); page.see(); page.wait(600); page.point(); page.wait(400);")] // pointer too briefly
    [InlineData("const page = makePage(); page.see(); page.wait(600);")] // no pointer at all
    [InlineData("const page = ready(); page.document.focused = false;")]
    [InlineData("const page = ready(); page.document.visibilityState = 'hidden';")]
    public void A_click_that_breaks_a_rule_is_stopped_before_anything_hears_it(string page) => Run(page + """

        assert.ok(!page.click());
        assert.deepStrictEqual(page.reports(), []);
        """);

    [Fact]
    public void The_pointer_wait_starts_again_on_another_control_or_when_the_frame_moves_under_it() => Run("""
        let page = ready();
        page.point(page.other);
        assert.ok(!page.click());

        page = ready();
        // The screen position moved, the position in the page didn't as much: the frame moved.
        assert.ok(!page.click({ where: page.at(10, 10, 300, 10) }));

        page = ready();
        page.point(page.button, page.at(12, 11));
        assert.ok(page.click({ where: page.at(12, 11) }));
        """);

    [Fact]
    public void An_untrusted_event_is_stopped() => Run("""
        const page = ready();
        assert.ok(!page.click({ trusted: false }));
        assert.deepStrictEqual(page.reports(), []);
        """);

    [Fact]
    public void A_key_press_needs_the_focus_on_the_control_for_a_while() => Run("""
        let page = makePage();
        page.see();
        page.wait(600);
        page.focus();
        page.wait(400);
        assert.ok(!page.key());
        assert.deepStrictEqual(page.clicks, []);

        page.wait(200);
        assert.ok(!page.key(), 'the key itself never reaches the page');
        assert.deepStrictEqual(page.clicks, [true], 'the control is pressed by the guard');
        assert.deepStrictEqual(page.reports(), [['dns.delete', 0]]);
        """);

    [Fact]
    public void Enter_in_a_box_next_to_the_buttons_presses_nothing() => Run("""
        const page = ready();
        assert.ok(!page.key('Enter', page.input));
        assert.ok(page.key('a', page.input), 'typing still types');
        assert.deepStrictEqual(page.clicks, []);
        assert.ok(page.click({ target: page.outside }), 'a control outside any region is none of the guard\'s business');
        """);

    [Fact]
    public void A_touch_tap_has_no_hover_to_wait_for() => Run("""
        const page = makePage();
        page.see();
        page.wait(600);
        assert.ok(page.click({ pointerType: 'touch' }));
        """);

    [Fact]
    public void Without_sight_every_click_asks_the_server_for_a_new_factor_first() => Run("""
        (async () => {
          let page = ready({ v2: false });
          assert.deepStrictEqual({ ...page.attached }, { top: false, sees: false });
          assert.ok(!page.click(), 'held until the factor is given');
          assert.strictEqual(page.calls[0][0], 'ConfirmForSubmitAsync');
          assert.strictEqual(page.calls[0][1], 'dns.delete');
          await flush();
          assert.deepStrictEqual(page.reports(), [['dns.delete', 1]]);
          assert.deepStrictEqual(page.clicks, [true]);

          // And again for the next one.
          assert.ok(!page.click());
          assert.strictEqual(page.calls.filter(c => c[0] === 'ConfirmForSubmitAsync').length, 2);

          page = ready({ v2: false, answer: false });
          assert.ok(!page.click());
          await flush();
          assert.deepStrictEqual(page.reports(), []);
          assert.deepStrictEqual(page.clicks, []);
          console.log('passed');
        })().catch(error => { console.error(error); process.exit(1); });
        """, reportsItself: true);

    [Fact]
    public void A_dialog_cannot_leave_the_focus_on_an_answer() => Run("""
        const page = makePage();
        page.wait(1000);
        page.focus(page.yes);
        assert.deepStrictEqual(page.focuses, ['dialog'], 'focus nobody moved there goes to the dialog');

        page.tab();
        page.focus(page.yes);
        assert.deepStrictEqual(page.focuses, ['dialog'], 'Tab may put it on a button');
        """);

    [Fact]
    public void A_menu_item_focused_on_opening_cannot_be_pressed_from_the_keyboard_until_the_person_moves_there() => Run("""
        const page = makePage();
        page.seeAll(page.item.parentElement);
        page.wait(1000);
        page.focus(page.item);
        page.wait(1000);
        assert.ok(!page.key('Enter', page.item));
        assert.deepStrictEqual(page.clicks, []);

        page.arrow();
        page.focus(page.item);
        page.wait(600);
        page.key('Enter', page.item);
        assert.deepStrictEqual(page.reports(), [['users.change', 0]]);
        """);

    [Fact]
    public void At_the_top_level_nothing_is_held_back() => Run("""
        const page = makePage({ framed: false });
        assert.ok(page.click({ trusted: false }));
        assert.deepStrictEqual({ ...page.attached }, { top: true, sees: true });
        """);

    private static void Run(string steps, bool reportsItself = false)
    {
        var node = (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(directory => Path.Combine(directory, OperatingSystem.IsWindows() ? "node.exe" : "node"))
            .FirstOrDefault(File.Exists);
        Assert.SkipWhen(node is null, "Node isn't installed.");

        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root!.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        var scripts = Path.Combine(root.FullName, "src", "Rigging.Web", "wwwroot", "js");
        using var process = Process.Start(new ProcessStartInfo(node!, ["-", scripts])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new System.Text.UTF8Encoding(false),
        })!;
        process.StandardInput.Write(Page + steps + (reportsItself ? "" : "\nconsole.log('passed');\n"));
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var errors = process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        if (!process.WaitForExit(TimeSpan.FromMinutes(1)))
        {
            process.Kill(entireProcessTree: true);
            Assert.Fail("The script didn't finish within a minute.");
        }

        Assert.True(process.ExitCode == 0, errors.Result + output.Result);
        Assert.Contains("passed", output.Result, StringComparison.Ordinal);
    }
}
