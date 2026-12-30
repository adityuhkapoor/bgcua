import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bridgePath = path.join(__dirname, '..', 'c', 'macos_bridge.m');
const bridgeSrc = fs.readFileSync(bridgePath, 'utf8');

function extractTabReadTextJs(src, maxChars) {
  const fnStart = src.indexOf('uint64_t bgcua_sys_tab_read_text(');
  assert.ok(fnStart >= 0, 'bgcua_sys_tab_read_text not found');
  const marker = 'NSString *js = [NSString stringWithFormat:';
  const start = src.indexOf(marker, fnStart);
  assert.ok(start >= 0, 'JS stringWithFormat not found');
  const end = src.indexOf(', max_chars];', start);
  assert.ok(end >= 0, 'max_chars terminator not found');
  const block = src.slice(start + marker.length, end);

  // Concatenate ObjC @"..." string literals using standard C unescaping
  const parts = [];
  const re = /@"((?:\\.|[^"\\])*)"/g;
  let m;
  while ((m = re.exec(block)) !== null) {
    const unescaped = m[1].replace(/\\([nt"\\])/g, (_, ch) => {
      if (ch === 'n') return '\n';
      if (ch === 't') return '\t';
      return ch;
    });
    parts.push(unescaped);
  }
  assert.ok(parts.length > 0, 'No JS string fragments extracted');
  return parts.join('\n').replace('%d', String(maxChars));
}

function makeText(text) {
  return { nodeType: 3, nodeValue: text };
}

function makeEl(tag, opts = {}) {
  const el = {
    nodeType: 1,
    tagName: tag.toUpperCase(),
    childNodes: opts.children || [],
    hidden: Boolean(opts.hidden),
    style: opts.style || {},
    shadowRoot: opts.shadowRoot || null,
    assigned: opts.assigned || null,
    get innerText() {
      if (opts.innerText !== undefined) return opts.innerText;
      return '';
    },
    assignedNodes() {
      return this.assigned || [];
    },
  };
  return el;
}

function runExtractor(document, maxChars = 20000, location = { href: 'https://secure.chase.com/investments' }) {
  const js = extractTabReadTextJs(bridgeSrc, maxChars);
  const ctx = {
    document,
    location,
    getComputedStyle(el) {
      return {
        display: el.style?.display || 'block',
        visibility: el.style?.visibility || 'visible',
      };
    },
  };
  const rawJson = vm.runInNewContext(js, ctx);
  return JSON.parse(rawJson);
}

// 1. Light-DOM-only page falls back to document.body.innerText and reports hasShadowDom=false
{
  const body = makeEl('body', {
    innerText: 'Standard Light DOM\nLine Two',
    children: [makeEl('div', { children: [makeText('Standard Light DOM')] })],
  });
  const res = runExtractor({ title: 'Plain Page', body, documentElement: body });
  assert.equal(res.ok, true);
  assert.equal(res.hasShadowDom, false);
  assert.equal(res.shadowRootCount, 0);
  assert.equal(res.text, 'Standard Light DOM\nLine Two');
  assert.equal(res.truncated, false);
}

// 2. Open Shadow DOM + <slot> projection (no duplicate slotted text, unslotted excluded, empty slot fallback)
{
  const slottedHeading = makeEl('span', { children: [makeText('Portfolio Value')] });
  const unslottedLight = makeEl('span', { children: [makeText('UNSLOTTED_MUST_NOT_APPEAR')] });
  const headingSlot = makeEl('slot', {
    assigned: [slottedHeading],
    children: [makeText('Default Heading Should Not Appear')],
  });
  const fallbackSlot = makeEl('slot', {
    assigned: [],
    children: [makeText('Advisor Available')],
  });
  const shadow = {
    childNodes: [
      makeEl('div', {
        children: [
          makeEl('h2', { children: [headingSlot] }),
          makeEl('p', { children: [makeText('$125,400.00')] }),
          makeEl('p', { children: [fallbackSlot] }),
        ],
      }),
    ],
  };
  const host = makeEl('chase-panel', {
    children: [slottedHeading, unslottedLight],
    shadowRoot: shadow,
  });
  const body = makeEl('body', {
    innerText: 'Accounts',
    children: [
      makeEl('h1', { children: [makeText('Accounts')] }),
      host,
    ],
  });

  const res = runExtractor({ title: 'Chase Investments', body, documentElement: body });
  assert.equal(res.ok, true);
  assert.equal(res.hasShadowDom, true);
  assert.equal(res.shadowRootCount, 1);
  assert.equal(res.text, 'Accounts\nPortfolio Value\n$125,400.00\nAdvisor Available');
  assert.equal(res.text.split('Portfolio Value').length - 1, 1, 'slotted text must appear exactly once');
  assert.ok(!res.text.includes('UNSLOTTED_MUST_NOT_APPEAR'), 'unslotted light DOM must not be emitted');
  assert.ok(!res.text.includes('Default Heading Should Not Appear'), 'assigned slot must hide fallback');
}

// 3. Nested open Shadow DOM + hidden/script/style skipping
{
  const innerHost = makeEl('inner-widget', {
    shadowRoot: {
      childNodes: [
        makeEl('span', { children: [makeText('Nested Advisor Note')] }),
        makeEl('span', { style: { display: 'none' }, children: [makeText('DISPLAY_NONE')] }),
        makeEl('span', { style: { visibility: 'hidden' }, children: [makeText('VIS_HIDDEN')] }),
        makeEl('span', { hidden: true, children: [makeText('ATTR_HIDDEN')] }),
      ],
    },
  });
  const outerHost = makeEl('outer-shell', {
    shadowRoot: {
      childNodes: [
        makeEl('script', { children: [makeText('console.log(1)')] }),
        makeEl('style', { children: [makeText('.x { color: red; }')] }),
        makeEl('div', { children: [makeText('Outer Title')] }),
        innerHost,
      ],
    },
  });
  const body = makeEl('body', { children: [outerHost] });

  const res = runExtractor({ title: 'Nested Shadow', body, documentElement: body });
  assert.equal(res.ok, true);
  assert.equal(res.hasShadowDom, true);
  assert.equal(res.shadowRootCount, 2);
  assert.equal(res.text, 'Outer Title\nNested Advisor Note');
  assert.ok(!res.text.includes('DISPLAY_NONE'));
  assert.ok(!res.text.includes('VIS_HIDDEN'));
  assert.ok(!res.text.includes('ATTR_HIDDEN'));
  assert.ok(!res.text.includes('console.log'));
  assert.ok(!res.text.includes('color: red'));
}

// 4. Truncation respects maxChars
{
  const body = makeEl('body', {
    children: [
      makeEl('my-el', {
        shadowRoot: {
          childNodes: [makeEl('p', { children: [makeText('0123456789ABCDEF')] })],
        },
      }),
    ],
  });
  const res = runExtractor({ title: 'Trunc', body, documentElement: body }, 10);
  assert.equal(res.ok, true);
  assert.equal(res.hasShadowDom, true);
  assert.equal(res.shadowRootCount, 1);
  assert.equal(res.text, '0123456789');
  assert.equal(res.truncated, true);
}

// 5. Hidden shadow host is skipped and falls back to light DOM innerText
{
  const hiddenHost = makeEl('hidden-el', {
    style: { display: 'none' },
    shadowRoot: {
      childNodes: [makeEl('p', { children: [makeText('SHOULD_NOT_SEE')] })],
    },
  });
  const body = makeEl('body', {
    innerText: 'Visible Light Only',
    children: [hiddenHost, makeEl('p', { children: [makeText('Visible Light Only')] })],
  });
  const res = runExtractor({ title: 'Hidden Shadow', body, documentElement: body });
  assert.equal(res.ok, true);
  assert.equal(res.hasShadowDom, false);
  assert.equal(res.shadowRootCount, 0);
  assert.equal(res.text, 'Visible Light Only');
}

// 6. Financial/IRS table TD/TH tab separation + same-origin iframe extraction + cross-origin iframe skip
{
  const iframeBody = makeEl('body', {
    children: [
      makeEl('table', {
        children: [
          makeEl('tr', {
            children: [
              makeEl('th', { children: [makeText('Account')] }),
              makeEl('th', { children: [makeText('Balance')] }),
            ],
          }),
          makeEl('tr', {
            children: [
              makeEl('td', { children: [makeText('Checking')] }),
              makeEl('td', { children: [makeText('$12,345.67')] }),
            ],
          }),
        ],
      }),
    ],
  });
  const sameOriginIframe = makeEl('iframe', {});
  sameOriginIframe.contentDocument = { body: iframeBody };
  const crossOriginIframe = makeEl('iframe', {});
  Object.defineProperty(crossOriginIframe, 'contentDocument', {
    get() {
      throw new Error('SecurityError: blocked cross-origin frame');
    },
  });
  const body = makeEl('body', {
    innerText: 'Statement',
    children: [
      makeEl('h1', { children: [makeText('Statement')] }),
      sameOriginIframe,
      crossOriginIframe,
    ],
  });
  const res = runExtractor({ title: 'IRS / Bank Statement', body, documentElement: body });
  assert.equal(res.ok, true);
  assert.ok(res.text.includes('Statement'));
  assert.ok(res.text.includes('Account\tBalance'), `expected tab-separated headers, got: ${JSON.stringify(res.text)}`);
  assert.ok(res.text.includes('Checking\t$12,345.67'), `expected tab-separated row, got: ${JSON.stringify(res.text)}`);
}

// 7. Active React modal/dialog appended AFTER >25KB legal footer is hoisted to top before maxChars truncation!
{
  const longFooter = makeEl('div', {
    children: [makeText('Legal disclaimer sentence. '.repeat(1100))], // ~29.7 KB
  });
  const modalBtn = makeEl('button', { children: [makeText('Confirm Password')] });
  const modal = makeEl('div', {
    children: [
      makeEl('h2', { children: [makeText('Trading Password Required')] }),
      makeEl('p', { children: [makeText('Please enter your 6-digit trading PIN to view tax documents.')] }),
      modalBtn,
    ],
  });
  modal.getAttribute = (k) => (k === 'role' ? 'dialog' : k === 'aria-modal' ? 'true' : '');
  modal.hasAttribute = (k) => k === 'role' || k === 'aria-modal';

  const body = makeEl('body', {
    innerText: 'Legal disclaimer',
    children: [longFooter, modal],
  });
  const res = runExtractor({ title: 'Webull Portal', body, documentElement: body }, 1000);
  assert.equal(res.ok, true);
  assert.equal(res.hasActiveModal, true);
  assert.equal(res.activeModalCount, 1);
  assert.equal(res.truncated, true);
  assert.ok(res.text.startsWith('[ACTIVE MODAL]\n'), `expected modal hoisted to top, got: ${res.text.slice(0, 80)}`);
  assert.ok(res.text.includes('Trading Password Required'), 'modal heading must survive maxChars=1000');
  assert.ok(res.text.includes('Confirm Password'), 'modal button must survive maxChars=1000');
  assert.ok(res.text.includes('[END ACTIVE MODAL]'), 'modal end marker must be present');
  assert.equal(res.text.split('Trading Password Required').length - 1, 1, 'hoisted modal must be deduplicated from body');
  assert.ok(res.text.length <= 1000, 'truncated length must respect maxChars');
}

// 8. Native <dialog open> and fixed high-z-index portal overlay with form controls are hoisted; fixed nav/header is ignored
{
  const fixedNav = makeEl('nav', {
    style: { position: 'fixed', zIndex: '9999' },
    children: [makeEl('button', { children: [makeText('Menu')] })],
  });
  const fixedOverlay = makeEl('div', {
    style: { position: 'fixed', zIndex: '1050' },
    children: [
      makeEl('p', { children: [makeText('Session Timeout Warning')] }),
      makeEl('button', { children: [makeText('Stay Signed In')] }),
    ],
  });
  fixedOverlay.querySelector = () => ({ tagName: 'BUTTON' });
  const closedDialog = makeEl('dialog', {
    children: [makeText('CLOSED_DIALOG_IGNORED')],
  });
  closedDialog.open = false;
  const openDialog = makeEl('dialog', {
    children: [makeText('Two-Factor Verification Code')],
  });
  openDialog.open = true;

  const body = makeEl('body', {
    children: [fixedNav, closedDialog, makeEl('p', { children: [makeText('Body text '.repeat(400))] }), fixedOverlay, openDialog],
  });
  // Ensure runExtractor forwards position & zIndex
  const js = extractTabReadTextJs(bridgeSrc, 1200);
  const ctx = {
    document: { title: 'Experian', body, documentElement: body },
    location: { href: 'https://usa.experian.com/mfe/member/dashboard' },
    getComputedStyle(el) {
      return {
        display: el.style?.display || 'block',
        visibility: el.style?.visibility || 'visible',
        position: el.style?.position || 'static',
        zIndex: el.style?.zIndex || 'auto',
      };
    },
  };
  const res = JSON.parse(vm.runInNewContext(js, ctx));
  assert.equal(res.ok, true);
  assert.equal(res.hasActiveModal, true);
  assert.equal(res.activeModalCount, 2);
  assert.ok(res.text.includes('Session Timeout Warning'));
  assert.ok(res.text.includes('Two-Factor Verification Code'));
  assert.ok(!res.text.includes('CLOSED_DIALOG_IGNORED'));
  assert.ok(res.text.indexOf('Session Timeout Warning') < res.text.indexOf('Body text'));
  assert.ok(res.text.indexOf('Two-Factor Verification Code') < res.text.indexOf('Body text'));
  assert.ok(res.text.indexOf('Menu') > res.text.indexOf('[END ACTIVE MODAL]'), 'fixed nav must NOT be hoisted as a modal');
}

console.log('PASS: test_tab_isolated_read.mjs (8/8 scenarios)');
