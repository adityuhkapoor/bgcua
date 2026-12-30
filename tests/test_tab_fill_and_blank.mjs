import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bridgePath = path.resolve(__dirname, '..', 'c', 'macos_bridge.m');
const bridgeSrc = fs.readFileSync(bridgePath, 'utf8');

function extractTabActJsTemplate() {
  const fnStart = bridgeSrc.indexOf('uint64_t bgcua_sys_tab_act(');
  assert.ok(fnStart >= 0, 'bgcua_sys_tab_act not found in macos_bridge.m');
  const jsStart = bridgeSrc.indexOf('NSString *js = [NSString stringWithFormat:', fnStart);
  assert.ok(jsStart >= 0, 'js format string not found in bgcua_sys_tab_act');
  const argsMarker = bridgeSrc.indexOf('bg_js_literal(op),', jsStart);
  assert.ok(argsMarker >= 0, 'bg_js_literal(op) marker not found');
  const block = bridgeSrc.slice(jsStart, argsMarker);

  const literals = [];
  const re = /@"((?:[^"\\]|\\.)*)"/g;
  let m;
  while ((m = re.exec(block)) !== null) {
    literals.push(
      m[1]
        .replace(/\\\\/g, '\\')
        .replace(/\\"/g, '"')
        .replace(/\\n/g, '\n')
        .replace(/\\t/g, '\t')
    );
  }
  assert.ok(literals.length > 10, 'expected Objective-C JS string literals');
  return literals.join('\n');
}

const JS_TEMPLATE = extractTabActJsTemplate();

function renderTabActJs({
  op,
  role = '',
  text = '',
  exact = '',
  nth = 0,
  val = '',
  vx = 0,
  vy = 0,
  dx = 0,
  dy = 0,
  keyName = '',
}) {
  const slots = [
    JSON.stringify(op),
    JSON.stringify(role),
    JSON.stringify(text),
    JSON.stringify(exact),
    String(nth),
    JSON.stringify(val),
    String(vx),
    String(vy),
    String(dx),
    String(dy),
    JSON.stringify(keyName),
  ];
  let idx = 0;
  const code = JS_TEMPLATE.replace(/%[@df]/g, () => {
    assert.ok(idx < slots.length, `unexpected extra format slot at index ${idx}`);
    return slots[idx++];
  });
  assert.equal(idx, slots.length, 'format slot count mismatch');
  return code;
}

class FakeEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.bubbles = Boolean(init.bubbles);
    this.cancelable = Boolean(init.cancelable);
    this.composed = Boolean(init.composed);
    this.defaultPrevented = false;
    this.target = null;
    this.propagationStopped = false;
  }
  preventDefault() {
    if (this.cancelable) this.defaultPrevented = true;
  }
  stopPropagation() {
    this.propagationStopped = true;
  }
}

class FakeFocusEvent extends FakeEvent {
  constructor(type, init = {}) {
    super(type, init);
  }
}

class FakeKeyboardEvent extends FakeEvent {
  constructor(type, init = {}) {
    super(type, init);
    this.key = init.key || '';
  }
}

function matchSimpleSelector(el, sel) {
  sel = sel.trim();
  if (sel === '*') return true;
  if (sel === '[id]') return Boolean(el.getAttribute('id'));
  if (sel === 'base[target]') return el.tagName === 'BASE' && el.getAttribute('target') !== null;
  if (sel === 'label') return el.tagName === 'LABEL';
  const tags = sel.split(',').map((s) => s.trim().toLowerCase());
  return tags.includes(el.tagName.toLowerCase());
}

class FakeNodeContainer {
  constructor() {
    this.children = [];
  }
  appendChild(child) {
    child.parentElement = this instanceof FakeElement ? this : null;
    child._root = this instanceof FakeShadowRoot ? this : this._root || this;
    this._propagateRoot(child, child._root);
    this.children.push(child);
    return child;
  }
  _propagateRoot(node, root) {
    node._root = root;
    for (const ch of node.children) this._propagateRoot(ch, root);
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => {
      for (const ch of n.children) {
        if (matchSimpleSelector(ch, sel)) out.push(ch);
        walk(ch);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  getElementById(id) {
    const walk = (n) => {
      for (const ch of n.children) {
        if (ch.id === id || ch.getAttribute('id') === id) return ch;
        const found = walk(ch);
        if (found) return found;
      }
      return null;
    };
    return walk(this);
  }
}

class FakeShadowRoot extends FakeNodeContainer {
  constructor(host) {
    super();
    this.host = host;
    this._root = this;
  }
}

class FakeElement extends FakeNodeContainer {
  constructor(tag, attrs = {}, opts = {}) {
    super();
    this.tagName = tag.toUpperCase();
    this.attrs = { ...attrs };
    this.parentElement = null;
    this._root = null;
    this.shadowRoot = null;
    this.events = [];
    this.listeners = new Map();
    this.focused = false;
    this.scrolled = false;
    this.disabled = Boolean(opts.disabled || 'disabled' in attrs);
    this.isContentEditable = Boolean(opts.isContentEditable);
    this._textContent = opts.textContent ?? '';
    this._value = opts.value ?? attrs.value ?? '';
    this.control = opts.control ?? null;
    this.labels = opts.labels ?? null;
    this.onclick = opts.onclick ?? null;
    this.setterCalls = 0;
  }
  get id() {
    return this.attrs.id ?? '';
  }
  get type() {
    return this.attrs.type ?? 'text';
  }
  get htmlFor() {
    return this.attrs.for ?? '';
  }
  get target() {
    return this.attrs.target ?? '';
  }
  get href() {
    return this.attrs.href ?? '';
  }
  get innerText() {
    return this.textContent;
  }
  get textContent() {
    if (this._textContent) return this._textContent;
    return this.children.map((c) => c.textContent).join(' ').trim();
  }
  set textContent(v) {
    this._textContent = String(v);
    this.children = [];
  }
  get value() {
    return this._value;
  }
  set value(v) {
    this._value = String(v);
  }
  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }
  getRootNode() {
    return this._root;
  }
  attachShadow({ mode } = { mode: 'open' }) {
    if (mode !== 'open') return null;
    this.shadowRoot = new FakeShadowRoot(this);
    return this.shadowRoot;
  }
  closest(sel) {
    let cur = this;
    while (cur) {
      if (matchSimpleSelector(cur, sel)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  scrollIntoView() {
    this.scrolled = true;
  }
  focus() {
    this.focused = true;
    if (this._doc) this._doc.activeElement = this;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const arr = this.listeners.get(type);
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx >= 0) arr.splice(idx, 1);
  }
  dispatchEvent(ev) {
    ev.target = this;
    this.events.push({
      type: ev.type,
      bubbles: ev.bubbles,
      cancelable: ev.cancelable,
      composed: ev.composed,
      valueAtDispatch: this._value,
      textAtDispatch: this._textContent,
    });
    let cur = this;
    while (cur) {
      if (ev.type === 'click' && typeof cur.onclick === 'function') {
        cur.onclick(ev);
      }
      const arr = cur.listeners.get(ev.type) || [];
      for (const fn of [...arr]) fn(ev);
      if (!ev.bubbles || ev.propagationStopped) break;
      if (cur.parentElement) cur = cur.parentElement;
      else if (cur._root && cur._root instanceof FakeShadowRoot && ev.composed) cur = cur._root.host;
      else break;
    }
    return !ev.defaultPrevented;
  }
  click() {
    const ev = new FakeEvent('click', { bubbles: true, cancelable: true, composed: true });
    this.dispatchEvent(ev);
    return ev;
  }
}

class FakeHTMLInputElement extends FakeElement {
  constructor(attrs = {}, opts = {}) {
    super('input', attrs, opts);
  }
}
Object.defineProperty(FakeHTMLInputElement.prototype, 'value', {
  configurable: true,
  get() {
    return this._value;
  },
  set(v) {
    this.setterCalls += 1;
    this._value = String(v);
  },
});

class FakeHTMLTextAreaElement extends FakeElement {
  constructor(attrs = {}, opts = {}) {
    super('textarea', attrs, opts);
  }
}
Object.defineProperty(FakeHTMLTextAreaElement.prototype, 'value', {
  configurable: true,
  get() {
    return this._value;
  },
  set(v) {
    this.setterCalls += 1;
    this._value = String(v);
  },
});

function createEnv(href = 'https://sa.www4.irs.gov/icce-core/load/gettrans/pages/availableTranscripts.xhtml') {
  const doc = new FakeNodeContainer();
  doc._root = doc;
  doc.activeElement = null;
  doc.body = new FakeElement('body');
  doc.appendChild(doc.body);
  doc.elementFromPoint = () => doc._pointEl || null;

  const origWindowOpenCalls = [];
  const origWindowOpen = function (...args) {
    origWindowOpenCalls.push(args);
    return null;
  };
  const win = {
    open: origWindowOpen,
    scrollY: 0,
    scrollBy() {},
  };

  const sandbox = {
    window: win,
    document: doc,
    location: { href },
    URL,
    Event: FakeEvent,
    FocusEvent: FakeFocusEvent,
    KeyboardEvent: FakeKeyboardEvent,
    HTMLInputElement: FakeHTMLInputElement,
    HTMLTextAreaElement: FakeHTMLTextAreaElement,
    JSON,
    Object,
    Array,
    Set,
    String,
    Math,
    console,
  };
  const run = (params) => {
    const code = renderTabActJs(params);
    const raw = vm.runInNewContext(code, sandbox);
    return JSON.parse(raw);
  };
  const attach = (parent, el) => {
    el._doc = doc;
    parent.appendChild(el);
    return el;
  };
  return { doc, win, run, attach, origWindowOpen, origWindowOpenCalls };
}

// ============================================================================
// Test Suite 1: Shadow DOM & custom web-component fill (Chase MDS pattern)
// ============================================================================
{
  const { doc, run, attach } = createEnv('https://secure.chase.com/web/auth/dashboard');
  const form = attach(doc.body, new FakeElement('div', { class: 'date-range' }));

  const fromHost = attach(form, new FakeElement('mds-datepicker', { label: 'From' }));
  const fromSr = fromHost.attachShadow({ mode: 'open' });
  const fromHidden = attach(fromSr, new FakeHTMLInputElement({ type: 'hidden', name: 'fromRaw' }));
  const fromInput = attach(fromSr, new FakeHTMLInputElement({ type: 'text', placeholder: 'mm/dd/yyyy' }));

  const toHost = attach(form, new FakeElement('mds-datepicker', { label: 'To' }));
  const toSr = toHost.attachShadow({ mode: 'open' });
  const toInput = attach(toSr, new FakeHTMLInputElement({ type: 'text', placeholder: 'mm/dd/yyyy' }));

  const r1 = run({ op: 'fill', text: 'From', val: '01/01/2026' });
  assert.equal(r1.ok, true);
  assert.equal(r1.method, 'js_fill');
  assert.equal(r1.role, 'axtextfield');
  assert.equal(r1.tag, 'input');
  assert.equal('value' in r1, false, 'fill response must not echo raw filled value');
  assert.equal(fromHidden.value, '', 'must skip hidden input inside shadowRoot');
  assert.equal(fromInput.value, '01/01/2026');
  assert.equal(fromInput.setterCalls, 1, 'must use HTMLInputElement.prototype.value setter');
  assert.equal(fromInput.focused, true);
  assert.deepEqual(
    fromInput.events.map((e) => e.type),
    ['beforeinput', 'input', 'change', 'blur']
  );
  assert.equal(fromInput.events[0].valueAtDispatch, '', 'beforeinput must fire before value mutation');
  for (const ev of fromInput.events) {
    assert.equal(ev.bubbles, true, `${ev.type} must bubble`);
    assert.equal(ev.composed, true, `${ev.type} must be composed across shadowRoot`);
  }

  // Must fill "To" even though outer <div class="date-range"> wraps both From and To!
  const r2 = run({ op: 'fill', text: 'To', val: '12/30/2026' });
  assert.equal(r2.ok, true);
  assert.equal(toInput.value, '12/30/2026');
  assert.equal(fromInput.value, '01/01/2026', 'must not overwrite From when filling To');
}

// Nested shadow roots + role=textfield
{
  const { doc, run, attach } = createEnv('https://example.com');
  const outer = attach(doc.body, new FakeElement('chase-field', { 'aria-label': 'Account Nickname' }));
  const outerSr = outer.attachShadow({ mode: 'open' });
  const inner = attach(outerSr, new FakeElement('mds-input'));
  const innerSr = inner.attachShadow({ mode: 'open' });
  const input = attach(innerSr, new FakeHTMLInputElement({ type: 'text' }));

  const res = run({ op: 'fill', role: 'textfield', text: 'Account Nickname', val: 'IRA' });
  assert.equal(res.ok, true);
  assert.equal(input.value, 'IRA');
}

// <label for="...">, wrapping <label>, aria-labelledby, placeholder, name, id
{
  const { doc, run, attach } = createEnv('https://example.com');

  attach(doc.body, new FakeElement('label', { for: 'start-id' }, { textContent: 'Start Date' }));
  const startInput = attach(doc.body, new FakeHTMLInputElement({ id: 'start-id', type: 'text' }));

  const wrapLabel = attach(doc.body, new FakeElement('label', {}, { textContent: 'Email Address' }));
  const emailInput = attach(wrapLabel, new FakeHTMLInputElement({ type: 'email' }));
  wrapLabel.control = emailInput;

  attach(doc.body, new FakeElement('span', { id: 'lbl-note' }, { textContent: 'Memo Note' }));
  const noteArea = attach(doc.body, new FakeHTMLTextAreaElement({ 'aria-labelledby': 'lbl-note' }));

  const searchInput = attach(doc.body, new FakeHTMLInputElement({ placeholder: 'Search tickers' }));
  const acctInput = attach(doc.body, new FakeHTMLInputElement({ name: 'routingNumber' }));
  const zipInput = attach(doc.body, new FakeHTMLInputElement({ id: 'billing-zip' }));
  const ceDiv = attach(doc.body, new FakeElement('div', { contenteditable: 'true', 'aria-label': 'Rich Comment' }, { isContentEditable: true }));

  assert.equal(run({ op: 'fill', exact: 'Start Date', val: '02/02/2026' }).ok, true);
  assert.equal(startInput.value, '02/02/2026');

  assert.equal(run({ op: 'fill', text: 'Email Address', val: 'a@b.com' }).ok, true);
  assert.equal(emailInput.value, 'a@b.com');

  const rn = run({ op: 'fill', text: 'Memo Note', val: 'Tax lot 2025' });
  assert.equal(rn.ok, true);
  assert.equal(rn.tag, 'textarea');
  assert.equal(noteArea.value, 'Tax lot 2025');
  assert.equal(noteArea.setterCalls, 1, 'must use HTMLTextAreaElement.prototype.value setter');

  assert.equal(run({ op: 'fill', text: 'Search tickers', val: 'VTI' }).ok, true);
  assert.equal(searchInput.value, 'VTI');

  assert.equal(run({ op: 'fill', text: 'routingNumber', val: '021000021' }).ok, true);
  assert.equal(acctInput.value, '021000021');

  assert.equal(run({ op: 'fill', text: 'billing-zip', val: '10001' }).ok, true);
  assert.equal(zipInput.value, '10001');

  assert.equal(run({ op: 'fill', text: 'Rich Comment', val: 'Hello world' }).ok, true);
  assert.equal(ceDiv.textContent, 'Hello world');
  assert.deepEqual(ceDiv.events.map((e) => e.type), ['beforeinput', 'input', 'change', 'blur']);
}

// Never falsely return ok:true on non-editable <div>, orphan <label>, or hidden/button/checkbox/radio/disabled inputs
{
  const { doc, run, attach } = createEnv('https://example.com');
  attach(doc.body, new FakeElement('div', {}, { textContent: 'Static Label Only' }));
  attach(doc.body, new FakeElement('label', {}, { textContent: 'Orphan Field' }));
  attach(doc.body, new FakeElement('label', { for: 'cb-1' }, { textContent: 'Agree Box' }));
  attach(doc.body, new FakeHTMLInputElement({ id: 'cb-1', type: 'checkbox' }));
  attach(doc.body, new FakeElement('label', { for: 'rad-1' }, { textContent: 'Option Radio' }));
  attach(doc.body, new FakeHTMLInputElement({ id: 'rad-1', type: 'radio' }));
  attach(doc.body, new FakeHTMLInputElement({ type: 'button', 'aria-label': 'Fake Button' }));
  attach(doc.body, new FakeHTMLInputElement({ type: 'hidden', 'aria-label': 'Secret Hidden' }));
  attach(doc.body, new FakeHTMLInputElement({ type: 'text', 'aria-label': 'Locked Input' }, { disabled: true }));

  for (const label of ['Static Label Only', 'Orphan Field', 'Agree Box', 'Option Radio', 'Fake Button', 'Secret Hidden', 'Locked Input']) {
    const res = run({ op: 'fill', text: label, val: 'nope' });
    assert.equal(res.ok, false, `must refuse non-editable target: ${label}`);
    assert.equal(res.found, true, `should report found:true for matched non-editable target: ${label}`);
  }

  const missing = run({ op: 'fill', text: 'Does Not Exist', val: 'nope' });
  assert.equal(missing.ok, false);
  assert.equal(missing.found, false);
}

// ============================================================================
// Test Suite 2: <a target="_blank"> and window.open capture (IRS.gov pattern)
// ============================================================================
{
  const { doc, win, run, attach, origWindowOpen, origWindowOpenCalls } = createEnv();

  const absLink = attach(
    doc.body,
    new FakeElement('a', { href: 'https://sa.www4.irs.gov/transcript/2025.pdf', target: '_blank' }, { textContent: '2025 Wage & Income Transcript' })
  );
  let sawPrevented = false;
  absLink.addEventListener('click', (ev) => {
    setTimeout(() => {}, 0); // no-op
    sawPrevented = ev.defaultPrevented;
  });
  const rAbs = run({ op: 'press', text: '2025 Wage & Income Transcript' });
  assert.equal(rAbs.ok, true);
  assert.equal(rAbs.openInBgTabUrl, 'https://sa.www4.irs.gov/transcript/2025.pdf');
  assert.equal(rAbs.openedPopupUrl, undefined);
  assert.equal(win.open, origWindowOpen, 'window.open must be restored');
  assert.equal(sawPrevented, false, 'user listener runs before our bubble preventDefault');
  assert.equal(absLink.listeners.get('click')?.length, 1, 'temporary listener must be removed');

  // Relative URL resolved against location.href
  attach(doc.body, new FakeElement('a', { href: '/icce-core/load/transcript?year=2024', target: '_blank' }, { textContent: '2024 Transcript' }));
  const rRel = run({ op: 'press', text: '2024 Transcript' });
  assert.equal(rRel.ok, true);
  assert.equal(rRel.openInBgTabUrl, 'https://sa.www4.irs.gov/icce-core/load/transcript?year=2024');

  // Non-navigable hrefs ignored
  attach(doc.body, new FakeElement('a', { href: 'javascript:void(0)', target: '_blank' }, { textContent: 'JS Link' }));
  attach(doc.body, new FakeElement('a', { href: '#', target: '_blank' }, { textContent: 'Hash Link' }));
  attach(doc.body, new FakeElement('a', { href: '', target: '_blank' }, { textContent: 'Empty Link' }));
  for (const label of ['JS Link', 'Hash Link', 'Empty Link']) {
    const r = run({ op: 'press', text: label });
    assert.equal(r.ok, true);
    assert.equal(r.openInBgTabUrl, undefined, `${label} must not emit openInBgTabUrl`);
    assert.equal(r.openedPopupUrl, undefined, `${label} must not emit openedPopupUrl`);
  }

  // Synchronous window.open(url, '_blank') captured and original window.open restored
  attach(
    doc.body,
    new FakeElement('a', { href: 'javascript:void(0)' }, {
      textContent: 'Popup Transcript',
      onclick() {
        const w = win.open('https://sa.www4.irs.gov/popup/2025.pdf', '_blank');
        w.focus();
      },
    })
  );
  const rPop = run({ op: 'press', text: 'Popup Transcript' });
  assert.equal(rPop.ok, true);
  assert.equal(rPop.openedPopupUrl, 'https://sa.www4.irs.gov/popup/2025.pdf');
  assert.equal(win.open, origWindowOpen, 'window.open must be restored after popup capture');
  assert.equal(origWindowOpenCalls.length, 0, 'original window.open must not be invoked');

  // Delayed assignment: const w = window.open('', '_blank'); w.location.href = url;
  attach(
    doc.body,
    new FakeElement('button', {}, {
      textContent: 'Indirect Popup',
      onclick() {
        const w = win.open('', '_blank');
        w.location.href = 'https://sa.www4.irs.gov/indirect/2025.pdf';
      },
    })
  );
  const rInd = run({ op: 'press', text: 'Indirect Popup' });
  assert.equal(rInd.ok, true);
  assert.equal(rInd.openedPopupUrl, 'https://sa.www4.irs.gov/indirect/2025.pdf');
  assert.equal(win.open, origWindowOpen);

  // Custom preventDefault() without window.open must NOT spuriously emit openInBgTabUrl
  attach(
    doc.body,
    new FakeElement('a', { href: 'https://sa.www4.irs.gov/modal.pdf', target: '_blank' }, {
      textContent: 'Modal Preview',
      onclick(ev) {
        ev.preventDefault();
      },
    })
  );
  const rMod = run({ op: 'press', text: 'Modal Preview' });
  assert.equal(rMod.ok, true);
  assert.equal(rMod.openInBgTabUrl, undefined);
  assert.equal(rMod.openedPopupUrl, undefined);

  // Clicking a <span> nested inside an <a target="_blank"> resolves closest <a>
  const wrapA = attach(doc.body, new FakeElement('a', { href: 'https://example.com/nested.pdf', target: '_blank' }));
  attach(wrapA, new FakeElement('span', {}, { textContent: 'Nested Span Link' }));
  const rNest = run({ op: 'press', exact: 'Nested Span Link' });
  assert.equal(rNest.ok, true);
  assert.equal(rNest.openInBgTabUrl, 'https://example.com/nested.pdf');

  // click_at also captures <a target="_blank">
  doc._pointEl = absLink;
  const rAt = run({ op: 'click_at', vx: 10, vy: 10 });
  assert.equal(rAt.ok, true);
  assert.equal(rAt.method, 'js_click_at');
  assert.equal(rAt.openInBgTabUrl, 'https://sa.www4.irs.gov/transcript/2025.pdf');

  // Same-tab link does not emit popup/bg-tab URL
  attach(doc.body, new FakeElement('a', { href: 'https://example.com/same' }, { textContent: 'Same Tab' }));
  const rSame = run({ op: 'press', text: 'Same Tab' });
  assert.equal(rSame.ok, true);
  assert.equal(rSame.openInBgTabUrl, undefined);
  assert.equal(rSame.openedPopupUrl, undefined);
}

// window.open restored even when click handler throws
{
  const { doc, win, run, attach, origWindowOpen } = createEnv('https://example.com');
  attach(
    doc.body,
    new FakeElement('button', {}, {
      textContent: 'Boom',
      onclick() {
        win.open('https://example.com/thrown', '_blank');
        throw new Error('handler boom');
      },
    })
  );
  assert.throws(() => run({ op: 'press', text: 'Boom' }), /handler boom/);
  assert.equal(win.open, origWindowOpen, 'window.open must be restored even when handler throws');
}

console.log('PASS: all shadow DOM fill & target=_blank/window.open tests passed');
