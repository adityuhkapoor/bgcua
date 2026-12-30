import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bridgeSrc = fs.readFileSync(path.join(__dirname, '..', 'c', 'macos_bridge.m'), 'utf8');

function extractTabActJs(src, params) {
  const fnStart = src.indexOf('uint64_t bgcua_sys_tab_act(');
  assert.ok(fnStart >= 0, 'bgcua_sys_tab_act not found');
  const marker = 'NSString *js = [NSString stringWithFormat:';
  const start = src.indexOf(marker, fnStart);
  assert.ok(start >= 0, 'tab_act JS stringWithFormat not found');
  const end = src.indexOf('bg_js_literal(op),', start);
  assert.ok(end >= 0, 'tab_act JS format args not found');
  const block = src.slice(start + marker.length, end);

  const parts = [];
  const re = /@"((?:\\.|[^"\\])*)"/g;
  let m;
  while ((m = re.exec(block)) !== null) {
    parts.push(m[1].replace(/\\([nt"\\])/g, (_, ch) => {
      if (ch === 'n') return '\n';
      if (ch === 't') return '\t';
      return ch;
    }));
  }
  let js = parts.join('\n');
  const subs = [
    JSON.stringify(params.op || ''),
    JSON.stringify(params.role || ''),
    JSON.stringify(params.text || ''),
    JSON.stringify(params.exact || ''),
    String(params.nth ?? 0),
    JSON.stringify(params.val || ''),
    String(params.vx ?? 0),
    String(params.vy ?? 0),
    String(params.dx ?? 0),
    String(params.dy ?? 0),
    JSON.stringify(params.key || ''),
  ];
  let idx = 0;
  js = js.replace(/%[@df]/g, () => subs[idx++] ?? '""');
  return js;
}

function makeSelectHarness() {
  const events = [];
  const optEmpty = { value: '', textContent: 'Select state', label: 'Select state' };
  const optCA = { value: 'CA', textContent: 'California', label: 'California' };
  const optNY = { value: 'NY', textContent: 'New York', label: 'New York' };
  let clicked = false;
  const sel = {
    nodeType: 1,
    tagName: 'SELECT',
    value: '',
    selectedIndex: 0,
    options: [optEmpty, optCA, optNY],
    disabled: false,
    children: [],
    parentElement: null,
    getAttribute(k) {
      if (k === 'aria-label') return 'Select state';
      return '';
    },
    hasAttribute() { return false; },
    getBoundingClientRect() { return { left: 10, top: 10, width: 180, height: 32 }; },
    querySelectorAll(q) { return q === 'option' ? this.options : []; },
    querySelector() { return null; },
    scrollIntoView() {},
    focus() {},
    click() { clicked = true; },
    dispatchEvent(ev) { events.push(ev.type); },
    get wasClicked() { return clicked; },
  };
  const body = {
    nodeType: 1,
    tagName: 'BODY',
    children: [sel],
    querySelectorAll() { return [sel]; },
    querySelector() { return null; },
  };
  const document = {
    body,
    documentElement: body,
    title: 'Experian',
    activeElement: body,
    querySelector() { return null; },
    querySelectorAll() { return [sel]; },
  };
  function Event(type, opts) { this.type = type; this.bubbles = opts?.bubbles; this.composed = opts?.composed; }
  function run(params) {
    const js = extractTabActJs(bridgeSrc, params);
    const raw = vm.runInNewContext(js, {
      document,
      location: { href: 'https://usa.experian.com/registration' },
      window: {
        getComputedStyle() { return { display: 'block', visibility: 'visible' }; },
        scrollBy() {},
        scrollY: 0,
        open() { return null; },
      },
      Event,
      HTMLSelectElement: undefined,
      HTMLInputElement: undefined,
      HTMLTextAreaElement: undefined,
    });
    return JSON.parse(raw);
  }
  return { sel, events, run };
}

// 1. press on <select> WITHOUT value refuses native popup click (zero AppKit menu!)
{
  const h = makeSelectHarness();
  const res = h.run({ op: 'press', role: 'AXPopUpButton', text: 'Select state', val: '' });
  assert.equal(res.ok, false);
  assert.equal(res.popupMenuBlocked, true);
  assert.equal(h.sel.wasClicked, false, 'must never call .click() on <select> without value');
}

// 2. press/select on <select> WITH value sets option via DOM JS + fires input/change without clicking!
{
  const h = makeSelectHarness();
  const res = h.run({ op: 'select', role: 'AXPopUpButton', text: 'Select state', val: 'California' });
  assert.equal(res.ok, true);
  assert.equal(res.method, 'js_select_option');
  assert.equal(h.sel.value, 'CA');
  assert.equal(h.sel.selectedIndex, 1);
  assert.equal(h.sel.wasClicked, false, 'must never call .click() when selecting option via DOM JS');
  assert.deepEqual(h.events, ['input', 'change']);
}

// 3. fill on <select> with option value matches case-insensitively
{
  const h = makeSelectHarness();
  const res = h.run({ op: 'fill', role: 'AXPopUpButton', text: 'Select state', val: 'ny' });
  assert.equal(res.ok, true);
  assert.equal(res.method, 'js_select_option');
  assert.equal(h.sel.value, 'NY');
  assert.equal(h.sel.selectedIndex, 2);
  assert.deepEqual(h.events, ['input', 'change']);
}

// 4 & 5. <select> labeled ONLY via <label for="id"> (no aria-label) resolves via op=select and op=fill
function makeForLabeledSelectHarness() {
  const events = [];
  const optEmpty = { value: '', textContent: 'Select One', label: 'Select One' };
  const optNY = { value: 'NY', textContent: 'New York', label: 'New York' };
  const lbl = {
    nodeType: 1,
    tagName: 'LABEL',
    htmlFor: 'stateSelect',
    textContent: 'Your State',
    innerText: 'Your State',
    children: [],
    parentElement: null,
    getAttribute(k) { return k === 'for' ? 'stateSelect' : ''; },
    hasAttribute(k) { return k === 'for'; },
    getBoundingClientRect() { return { left: 10, top: 0, width: 120, height: 18 }; },
    querySelectorAll() { return []; },
    querySelector() { return null; },
  };
  const sel = {
    nodeType: 1,
    tagName: 'SELECT',
    id: 'stateSelect',
    value: '',
    selectedIndex: 0,
    options: [optEmpty, optNY],
    labels: [lbl],
    disabled: false,
    children: [],
    parentElement: null,
    getAttribute() { return ''; },
    hasAttribute() { return false; },
    getBoundingClientRect() { return { left: 10, top: 22, width: 180, height: 32 }; },
    querySelectorAll(q) { return q === 'option' ? this.options : []; },
    querySelector() { return null; },
    scrollIntoView() {},
    focus() {},
    click() {},
    dispatchEvent(ev) { events.push(ev.type); },
  };
  const body = {
    nodeType: 1,
    tagName: 'BODY',
    children: [lbl, sel],
    querySelectorAll(q) {
      if (q === 'label') return [lbl];
      return [lbl, sel];
    },
    querySelector() { return null; },
  };
  lbl.parentElement = body;
  sel.parentElement = body;
  const document = {
    body,
    documentElement: body,
    title: 'Employment Data Report',
    activeElement: body,
    getElementById(id) { return id === 'stateSelect' ? sel : null; },
    querySelector() { return null; },
    querySelectorAll(q) {
      if (q === 'label') return [lbl];
      return [lbl, sel];
    },
  };
  function Event(type, opts) { this.type = type; this.bubbles = opts?.bubbles; this.composed = opts?.composed; }
  function run(params) {
    const js = extractTabActJs(bridgeSrc, params);
    const raw = vm.runInNewContext(js, {
      document,
      location: { href: 'https://secure.employees.theworknumber.com/employment-data-report' },
      window: {
        getComputedStyle() { return { display: 'block', visibility: 'visible' }; },
        scrollBy() {},
        scrollY: 0,
        open() { return null; },
      },
      Event,
      HTMLSelectElement: undefined,
      HTMLInputElement: undefined,
      HTMLTextAreaElement: undefined,
    });
    return JSON.parse(raw);
  }
  return { sel, events, run };
}

{
  const h = makeForLabeledSelectHarness();
  const res = h.run({ op: 'select', role: 'AXPopUpButton', text: 'Your State', val: 'New York' });
  assert.equal(res.ok, true);
  assert.equal(res.method, 'js_select_option');
  assert.equal(h.sel.value, 'NY');
  assert.equal(h.sel.selectedIndex, 1);
  assert.deepEqual(h.events, ['input', 'change']);
}

{
  const h = makeForLabeledSelectHarness();
  const res = h.run({ op: 'fill', role: 'AXPopUpButton', text: 'Your State', val: 'New York' });
  assert.equal(res.ok, true);
  assert.equal(res.method, 'js_select_option');
  assert.equal(h.sel.value, 'NY');
  assert.equal(h.sel.selectedIndex, 1);
  assert.deepEqual(h.events, ['input', 'change']);
}

console.log('PASS: test_tab_select_popup.mjs (5/5 scenarios)');
