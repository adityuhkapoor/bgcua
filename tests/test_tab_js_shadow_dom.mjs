#!/usr/bin/env node
// Deterministic unit tests for the actual JS snippets embedded in c/macos_bridge.m
// (`bgcua_sys_tab_act` and `bgcua_sys_tab_read_text`).
// Tests SPA ancestor-div avoidance, open Shadow DOM piercing, slot text resolution,
// visibility filtering, non-interactive leaf promotion, deepElementFromPoint, and
// composed pointer/mouse event dispatching — with zero live browser interaction.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bridgePath = path.join(__dirname, '..', 'c', 'macos_bridge.m');
const bridgeSrc = fs.readFileSync(bridgePath, 'utf8');

function extractObjcFormatString(fnName) {
  const fnIdx = bridgeSrc.indexOf(fnName);
  assert(fnIdx !== -1, `Could not find ${fnName} in c/macos_bridge.m`);
  const fmtIdx = bridgeSrc.indexOf('[NSString stringWithFormat:', fnIdx);
  assert(fmtIdx !== -1, `Could not find stringWithFormat in ${fnName}`);
  const endIdx = bridgeSrc.indexOf('@"})()",', fmtIdx);
  assert(endIdx !== -1, `Could not find JS snippet end in ${fnName}`);
  const block = bridgeSrc.slice(fmtIdx, endIdx + '@"})()",'.length);
  const lines = [];
  const re = /@"((?:\\.|[^"\\])*)"/g;
  let m;
  while ((m = re.exec(block)) !== null) {
    // Unescape Objective-C string literal escapes
    const unescaped = m[1].replace(/\\(.)/g, (_, ch) => {
      if (ch === 'n') return '\n';
      if (ch === 't') return '\t';
      if (ch === 'r') return '\r';
      if (ch === '\\') return '\\';
      if (ch === '"') return '"';
      return ch;
    });
    lines.push(unescaped);
  }
  return lines.join('\n');
}

const tabReadTemplate = extractObjcFormatString('bgcua_sys_tab_read_text(');
const tabActTemplate = extractObjcFormatString('bgcua_sys_tab_act(');

function buildTabReadJs(maxChars) {
  return tabReadTemplate.replace('%d', String(maxChars));
}

function buildTabActJs({
  op = 'press',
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
  const args = [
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
  return tabActTemplate.replace(/%[@df]/g, () => args[idx++]);
}

// ---------------------------------------------------------------------------
// Minimal standards-faithful DOM + Shadow DOM + Event harness for Node
// ---------------------------------------------------------------------------
class MockEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.bubbles = Boolean(init.bubbles);
    this.cancelable = Boolean(init.cancelable);
    this.composed = Boolean(init.composed);
    this.clientX = init.clientX ?? 0;
    this.clientY = init.clientY ?? 0;
    this.button = init.button ?? 0;
    this.buttons = init.buttons ?? 0;
    this.key = init.key ?? '';
    this.target = null;
    this.currentTarget = null;
  }
}

class MockMouseEvent extends MockEvent {}
class MockPointerEvent extends MockMouseEvent {
  constructor(type, init = {}) {
    super(type, init);
    this.pointerId = init.pointerId ?? 1;
    this.pointerType = init.pointerType ?? 'mouse';
    this.isPrimary = Boolean(init.isPrimary);
  }
}
class MockKeyboardEvent extends MockEvent {}

class MockTextNode {
  constructor(text) {
    this.nodeType = 3;
    this.nodeValue = text;
    this.parentNode = null;
  }
  get textContent() {
    return this.nodeValue;
  }
}

class MockShadowRoot {
  constructor(host) {
    this.nodeType = 11;
    this.host = host;
    this.childNodes = [];
    this._pointMap = null;
  }
  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }
  appendChild(node) {
    node.parentNode = this;
    node._rootNode = this;
    this.childNodes.push(node);
    return node;
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (root) => {
      for (const el of root.children || []) {
        if (matchesSimpleSelectorList(el, sel)) out.push(el);
        walk(el);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  getElementById(id) {
    const stack = [...this.children];
    while (stack.length) {
      const cur = stack.shift();
      if (cur.getAttribute('id') === id) return cur;
      stack.push(...cur.children);
    }
    return null;
  }
  elementFromPoint(x, y) {
    if (typeof this._pointMap === 'function') return this._pointMap(x, y);
    return hitTestTree(this, x, y);
  }
}

function matchesSimpleSelector(el, sel) {
  sel = sel.trim();
  if (!sel) return false;
  const tag = el.tagName.toLowerCase();
  if (sel.startsWith('[') && sel.endsWith(']')) {
    const inner = sel.slice(1, -1);
    const eq = inner.indexOf('=');
    if (eq === -1) return el.hasAttribute(inner);
    const k = inner.slice(0, eq).trim();
    const v = inner.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    return (el.getAttribute(k) || '') === v;
  }
  return tag === sel.toLowerCase();
}

function matchesSimpleSelectorList(el, list) {
  return list.split(',').some((s) => matchesSimpleSelector(el, s));
}

function hitTestTree(root, x, y) {
  let hit = null;
  const walk = (node) => {
    for (const el of node.children || []) {
      const cs = el._style || {};
      if (cs.display === 'none' || cs.visibility === 'hidden') continue;
      const r = el.getBoundingClientRect();
      if (x >= r.left && x <= r.left + r.width && y >= r.top && y <= r.top + r.height) {
        hit = el;
      }
      walk(el);
    }
  };
  walk(root);
  return hit;
}

class MockElement {
  constructor(tagName, opts = {}) {
    this.nodeType = 1;
    this.tagName = tagName.toUpperCase();
    this._attrs = new Map(Object.entries(opts.attrs || {}));
    this._style = Object.assign({ display: 'block', visibility: 'visible', cursor: 'auto' }, opts.style || {});
    this._rect = opts.rect !== undefined ? opts.rect : { left: 10, top: 10, width: 100, height: 30 };
    this.childNodes = [];
    this.parentNode = null;
    this.shadowRoot = null;
    this._listeners = new Map();
    this.focused = false;
    this.scrolledIntoView = false;
    this.value = opts.value ?? '';
    this.type = opts.type ?? this._attrs.get('type') ?? '';
    this.isContentEditable = Boolean(opts.contentEditable);
    this.control = opts.control ?? null;
    this._assignedNodes = opts.assignedNodes ?? null;
    this._forceEmptyInnerText = Boolean(opts.forceEmptyInnerText);
  }
  get parentElement() {
    return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
  }
  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }
  getRootNode() {
    let cur = this;
    while (cur.parentNode) cur = cur.parentNode;
    return cur;
  }
  attachShadow() {
    this.shadowRoot = new MockShadowRoot(this);
    return this.shadowRoot;
  }
  appendChild(node) {
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }
  getAttribute(k) {
    return this._attrs.has(k) ? this._attrs.get(k) : null;
  }
  hasAttribute(k) {
    return this._attrs.has(k);
  }
  getBoundingClientRect() {
    return this._rect;
  }
  assignedNodes() {
    if (this._assignedNodes) return this._assignedNodes;
    const root = this.getRootNode();
    if (root && root.host) return root.host.childNodes;
    return [];
  }
  get textContent() {
    return this.childNodes.map((n) => (n.nodeType === 3 ? n.nodeValue : n.textContent)).join('');
  }
  set textContent(v) {
    this.childNodes = [new MockTextNode(String(v))];
  }
  get innerText() {
    if (this._forceEmptyInnerText) return '';
    // Simulate Chromium: light DOM innerText does NOT pierce into shadowRoot of descendants,
    // and skips display:none / visibility:hidden / script / style.
    const collect = (node) => {
      if (node.nodeType === 3) return node.nodeValue;
      if (node.nodeType !== 1) return '';
      if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE'].includes(node.tagName)) return '';
      if (node._style.display === 'none' || node._style.visibility === 'hidden') return '';
      if (node.tagName === 'SLOT') {
        return node.assignedNodes().map(collect).join(' ');
      }
      return node.childNodes.map(collect).join(' ');
    };
    return collect(this).replace(/\s+/g, ' ').trim();
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (root) => {
      for (const el of root.children || []) {
        if (matchesSimpleSelectorList(el, sel)) out.push(el);
        walk(el);
      }
    };
    walk(this);
    return out;
  }
  scrollIntoView() {
    this.scrolledIntoView = true;
  }
  focus() {
    this.focused = true;
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  dispatchEvent(ev) {
    ev.target = this;
    let cur = this;
    while (cur) {
      ev.currentTarget = cur;
      if (cur._listeners && cur._listeners.has(ev.type)) {
        for (const fn of cur._listeners.get(ev.type)) fn(ev);
      }
      if (!ev.bubbles) break;
      if (cur.parentNode) {
        if (cur.parentNode.nodeType === 11) {
          // ShadowRoot boundary: only cross if composed === true
          if (!ev.composed) break;
          cur = cur.parentNode.host;
        } else {
          cur = cur.parentNode;
        }
      } else {
        break;
      }
    }
    return true;
  }
  click() {
    this.dispatchEvent(new MockMouseEvent('click', { bubbles: true, cancelable: true, composed: true }));
  }
}

function runInSandbox(body, jsCode, extra = {}) {
  const doc = {
    body,
    documentElement: body,
    title: extra.title ?? 'Test Page',
    activeElement: extra.activeElement ?? body,
    elementFromPoint(x, y) {
      if (typeof extra.elementFromPoint === 'function') return extra.elementFromPoint(x, y);
      return hitTestTree(body, x, y);
    },
    getElementById(id) {
      const stack = [...body.children];
      while (stack.length) {
        const cur = stack.shift();
        if (cur.getAttribute('id') === id) return cur;
        stack.push(...cur.children);
      }
      return null;
    },
  };
  const win = {
    scrollY: 0,
    scrollBy(dx, dy) { this.scrollY += dy; },
    getComputedStyle(el) { return el._style || { display: 'block', visibility: 'visible' }; },
  };
  const HTMLInputElement = { prototype: Object.getOwnPropertyDescriptor({ get value() { return this._v; }, set value(v) { this._v = v; } }, 'value') ? {} : {} };
  const HTMLTextAreaElement = { prototype: {} };
  const ctx = vm.createContext({
    document: doc,
    window: win,
    location: { href: extra.url ?? 'https://secure.chase.test/investments' },
    Event: MockEvent,
    MouseEvent: MockMouseEvent,
    PointerEvent: MockPointerEvent,
    KeyboardEvent: MockKeyboardEvent,
    HTMLInputElement,
    HTMLTextAreaElement,
  });
  const raw = vm.runInContext(jsCode, ctx);
  return JSON.parse(raw);
}

// ---------------------------------------------------------------------------
// Test 1: SPA giant wrapper <div id="app"> NEVER steals clicks from inner link/button
// ---------------------------------------------------------------------------
{
  const body = new MockElement('body', { rect: { left: 0, top: 0, width: 1200, height: 800 } });
  const app = new MockElement('div', { attrs: { id: 'app' }, rect: { left: 0, top: 0, width: 1200, height: 800 } });
  const hiddenNav = new MockElement('a', {
    attrs: { href: '/hidden-inv' },
    style: { display: 'none' },
    rect: { left: 0, top: 0, width: 0, height: 0 },
  });
  hiddenNav.appendChild(new MockTextNode('Investments'));
  const zeroRectBtn = new MockElement('button', { rect: { left: 0, top: 0, width: 0, height: 0 } });
  zeroRectBtn.appendChild(new MockTextNode('Investments'));

  const card = new MockElement('div', { attrs: { class: 'account-card' } });
  const link = new MockElement('a', { attrs: { href: '/investments/managed-retirement' } });
  const span = new MockElement('span');
  span.appendChild(new MockTextNode('MANAGED RETIREMENT'));
  link.appendChild(span);
  card.appendChild(link);

  const navBtn = new MockElement('button', { attrs: { id: 'nav-inv' } });
  navBtn.appendChild(new MockTextNode('Investments'));

  app.appendChild(hiddenNav);
  app.appendChild(zeroRectBtn);
  app.appendChild(card);
  app.appendChild(navBtn);
  body.appendChild(app);

  let appClickedDirect = 0;
  let linkEvents = [];
  app.addEventListener('click', (e) => { if (e.target === app) appClickedDirect++; });
  for (const evName of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
    link.addEventListener(evName, () => linkEvents.push(evName));
  }

  const res = runInSandbox(body, buildTabActJs({ op: 'press', text: 'MANAGED RETIREMENT' }));
  assert.equal(res.ok, true);
  assert.equal(res.method, 'js_click');
  assert.equal(res.role, 'axlink');
  assert.equal(res.tag, 'A');
  assert.equal(appClickedDirect, 0, 'outer <div id="app"> must NOT be the click target');
  assert.deepEqual(linkEvents, ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']);

  let navClicked = 0;
  let hiddenClicked = 0;
  navBtn.addEventListener('click', () => navClicked++);
  hiddenNav.addEventListener('click', () => hiddenClicked++);
  const res2 = runInSandbox(body, buildTabActJs({ op: 'press', text: 'Investments' }));
  assert.equal(res2.ok, true);
  assert.equal(res2.role, 'axbutton');
  assert.equal(res2.tag, 'BUTTON');
  assert.equal(navClicked, 1);
  assert.equal(hiddenClicked, 0, 'display:none element must be skipped');
}

// ---------------------------------------------------------------------------
// Test 2: Chase MDS open Shadow DOM (<mds-button> both slotted and internal text)
// ---------------------------------------------------------------------------
{
  const body = new MockElement('body');
  const modal = new MockElement('div', { attrs: { role: 'dialog', tabindex: '0' } });

  // Pattern A: Slotted light DOM text inside <mds-button>
  const mdsStay = new MockElement('mds-button', { attrs: { id: 'stay-btn' } });
  mdsStay.appendChild(new MockTextNode('Stay signed in'));
  const sr1 = mdsStay.attachShadow();
  const shadowBtn1 = new MockElement('button', { attrs: { class: 'mds-button__btn' }, forceEmptyInnerText: true });
  const slot1 = new MockElement('slot', { rect: { left: 0, top: 0, width: 0, height: 0 } });
  shadowBtn1.appendChild(slot1);
  sr1.appendChild(shadowBtn1);

  // Pattern B: Text rendered purely inside Shadow DOM (light DOM empty!)
  const mdsCont = new MockElement('mds-button', { attrs: { id: 'cont-btn' } });
  const sr2 = mdsCont.attachShadow();
  const shadowBtn2 = new MockElement('button', { attrs: { class: 'mds-button__btn' } });
  const shadowSpan2 = new MockElement('span');
  shadowSpan2.appendChild(new MockTextNode('Continue to Chase'));
  shadowBtn2.appendChild(shadowSpan2);
  sr2.appendChild(shadowBtn2);

  modal.appendChild(mdsStay);
  modal.appendChild(mdsCont);
  body.appendChild(modal);

  const shadowBtn1Events = [];
  const host1Events = [];
  for (const evName of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
    shadowBtn1.addEventListener(evName, () => shadowBtn1Events.push(evName));
    mdsStay.addEventListener(evName, () => host1Events.push(evName));
  }

  const r1 = runInSandbox(body, buildTabActJs({ op: 'press', text: 'Stay signed in' }));
  assert.equal(r1.ok, true);
  assert.equal(r1.role, 'axbutton');
  assert.equal(r1.tag, 'BUTTON');
  assert.deepEqual(shadowBtn1Events, ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']);
  assert.deepEqual(host1Events, ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click'], 'composed events must cross shadow boundary to host');

  let shadowBtn2Clicked = 0;
  let host2Clicked = 0;
  shadowBtn2.addEventListener('click', () => shadowBtn2Clicked++);
  mdsCont.addEventListener('click', () => host2Clicked++);
  const r2 = runInSandbox(body, buildTabActJs({ op: 'press', text: 'Continue to Chase' }));
  assert.equal(r2.ok, true);
  assert.equal(r2.tag, 'BUTTON');
  assert.equal(shadowBtn2Clicked, 1);
  assert.equal(host2Clicked, 1);
}

// ---------------------------------------------------------------------------
// Test 3: Bank of America modal: click_at pierces Shadow DOM + promotes inner <span>
//         to clickable ancestor and dispatches composed pointer/mouse events
// ---------------------------------------------------------------------------
{
  const body = new MockElement('body', { rect: { left: 0, top: 0, width: 1000, height: 800 } });
  const modalHost = new MockElement('bofa-modal', { rect: { left: 200, top: 150, width: 400, height: 250 } });
  const sr = modalHost.attachShadow();
  const dismissBtn = new MockElement('div', {
    attrs: { role: 'button' },
    rect: { left: 260, top: 320, width: 160, height: 40 },
  });
  const labelSpan = new MockElement('span', { rect: { left: 280, top: 330, width: 120, height: 20 } });
  labelSpan.appendChild(new MockTextNode('Remind me later'));
  dismissBtn.appendChild(labelSpan);
  sr.appendChild(dismissBtn);
  body.appendChild(modalHost);

  const got = [];
  let hostSawMouseDown = false;
  for (const evName of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
    dismissBtn.addEventListener(evName, (e) => got.push(`${evName}@${Math.round(e.clientX)},${Math.round(e.clientY)}`));
  }
  modalHost.addEventListener('mousedown', () => { hostSawMouseDown = true; });

  const res = runInSandbox(body, buildTabActJs({ op: 'click_at', vx: 300, vy: 340 }));
  assert.equal(res.ok, true);
  assert.equal(res.method, 'js_click_at');
  assert.equal(res.role, 'axbutton');
  assert.equal(res.text, 'Remind me later');
  assert.equal(hostSawMouseDown, true);
  assert.deepEqual(got, [
    'pointerdown@300,340',
    'mousedown@300,340',
    'pointerup@300,340',
    'mouseup@300,340',
    'click@0,0',
  ]);
}

// ---------------------------------------------------------------------------
// Test 4: nth=1 picks 2nd matching interactive button (not inner <span> of 1st!)
// ---------------------------------------------------------------------------
{
  const body = new MockElement('body');
  const b1 = new MockElement('button', { attrs: { id: 'b1' } });
  const s1 = new MockElement('span'); s1.appendChild(new MockTextNode('View')); b1.appendChild(s1);
  const b2 = new MockElement('button', { attrs: { id: 'b2' } });
  const s2 = new MockElement('span'); s2.appendChild(new MockTextNode('View')); b2.appendChild(s2);
  body.appendChild(b1);
  body.appendChild(b2);

  let c1 = 0, c2 = 0;
  b1.addEventListener('click', () => c1++);
  b2.addEventListener('click', () => c2++);

  const res = runInSandbox(body, buildTabActJs({ op: 'press', text: 'View', nth: 1 }));
  assert.equal(res.ok, true);
  assert.equal(c1, 0);
  assert.equal(c2, 1);

  // Role-only query without text preserves DOM order for nth
  const bLong = new MockElement('button', { attrs: { id: 'b-long' } });
  bLong.appendChild(new MockTextNode('Much Longer First Button Label'));
  const bShort = new MockElement('button', { attrs: { id: 'b-short' } });
  bShort.appendChild(new MockTextNode('OK'));
  const roleBody = new MockElement('body');
  roleBody.appendChild(bLong);
  roleBody.appendChild(bShort);
  let longClicked = 0, shortClicked = 0;
  bLong.addEventListener('click', () => longClicked++);
  bShort.addEventListener('click', () => shortClicked++);
  const roleRes = runInSandbox(roleBody, buildTabActJs({ op: 'press', role: 'button', nth: 0 }));
  assert.equal(roleRes.ok, true);
  assert.equal(longClicked, 1);
  assert.equal(shortClicked, 0);
}

// ---------------------------------------------------------------------------
// Test 5: op="fill" prefers editable <input> inside Shadow DOM over passive wrapper
// ---------------------------------------------------------------------------
{
  const body = new MockElement('body');
  const field = new MockElement('mds-input');
  const sr = field.attachShadow();
  const lbl = new MockElement('label'); lbl.appendChild(new MockTextNode('Search ticker'));
  const inp = new MockElement('input', { attrs: { 'aria-label': 'Search ticker', type: 'text' } });
  sr.appendChild(lbl);
  sr.appendChild(inp);
  body.appendChild(field);

  let inputEvents = [];
  inp.addEventListener('input', () => inputEvents.push('input'));
  inp.addEventListener('change', () => inputEvents.push('change'));

  const res = runInSandbox(body, buildTabActJs({ op: 'fill', text: 'Search ticker', val: 'VTI' }));
  assert.equal(res.ok, true);
  assert.equal(res.method, 'js_fill');
  assert.equal(res.role, 'axtextfield');
  assert.equal(inp.value, 'VTI');
  assert.deepEqual(inputEvents, ['input', 'change']);
}

// ---------------------------------------------------------------------------
// Test 6: tab_read_text reads nested open Shadow DOM + slots without duplication,
//         skips hidden/script/style, respects maxC, and falls back when no shadowRoot
// ---------------------------------------------------------------------------
{
  // 6a. Page with nested Shadow DOM + slots + hidden nodes
  const body = new MockElement('body');
  const h1 = new MockElement('h1'); h1.appendChild(new MockTextNode('Investments'));
  const script = new MockElement('script'); script.appendChild(new MockTextNode('window.__secret = 1;'));
  const hidden = new MockElement('div', { style: { display: 'none' } }); hidden.appendChild(new MockTextNode('Hidden text'));
  const invVis = new MockElement('div', { style: { visibility: 'hidden' } }); invVis.appendChild(new MockTextNode('Invisible text'));

  const acctCard = new MockElement('mds-account-card');
  acctCard.appendChild(new MockTextNode('MANAGED RETIREMENT'));
  const srCard = acctCard.attachShadow();
  const titleSlot = new MockElement('slot');
  const nestedBalance = new MockElement('mds-currency');
  const srBal = nestedBalance.attachShadow();
  const balSpan = new MockElement('span'); balSpan.appendChild(new MockTextNode('$123,456.78'));
  srBal.appendChild(balSpan);
  srCard.appendChild(titleSlot);
  srCard.appendChild(nestedBalance);

  body.appendChild(h1);
  body.appendChild(script);
  body.appendChild(hidden);
  body.appendChild(invVis);
  body.appendChild(acctCard);

  const r = runInSandbox(body, buildTabReadJs(20000));
  assert.equal(r.ok, true);
  assert.equal(r.truncated, false);
  assert(r.text.includes('Investments'), `expected Investments in "${r.text}"`);
  assert(r.text.includes('MANAGED RETIREMENT'), `expected MANAGED RETIREMENT in "${r.text}"`);
  assert(r.text.includes('$123,456.78'), `expected $123,456.78 in "${r.text}"`);
  assert(!r.text.includes('__secret'), 'script contents must be excluded');
  assert(!r.text.includes('Hidden text'), 'display:none contents must be excluded');
  assert(!r.text.includes('Invisible text'), 'visibility:hidden contents must be excluded');
  // Verify slotted text is NOT duplicated
  assert.equal(r.text.split('MANAGED RETIREMENT').length - 1, 1, `slotted text must appear once, got: ${r.text}`);

  // Truncation check
  const rTrunc = runInSandbox(body, buildTabReadJs(15));
  assert.equal(rTrunc.ok, true);
  assert.equal(rTrunc.truncated, true);
  assert.equal(rTrunc.text.length, 15);

  // 6b. Plain light-DOM page (no shadowRoot) uses body.innerText directly
  const plainBody = new MockElement('body');
  const p = new MockElement('p'); p.appendChild(new MockTextNode('Plain page content'));
  plainBody.appendChild(p);
  const rPlain = runInSandbox(plainBody, buildTabReadJs(20000));
  assert.equal(rPlain.ok, true);
  assert.equal(rPlain.text, 'Plain page content');
}

console.log('ALL 6 tab_act & tab_read_text Shadow DOM + SPA JS tests passed!');
