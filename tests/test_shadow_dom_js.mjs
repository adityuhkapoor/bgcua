import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const bridgeSrc = fs.readFileSync(
  path.resolve(process.cwd(), "c/macos_bridge.m"),
  "utf8"
);

// Extract the Objective-C string body of bg_js_shadow_helpers() so this test always validates the real shipped JS.
const m = bridgeSrc.match(/static NSString \*bg_js_shadow_helpers\(void\)\s*\{\s*return([\s\S]*?);\s*\}/);
assert.ok(m, "bg_js_shadow_helpers() must exist in c/macos_bridge.m");
const helperJs = [...m[1].matchAll(/@"((?:\\.|[^"\\])*)"/g)]
  .map((g) => JSON.parse(`"${g[1]}"`))
  .join("\n");

// Build a minimal DOM + nested open Shadow DOM fixture matching Schwab/Chase components.
function makeEl(tag, { attrs = {}, text = "", value = "", visible = true, shadow = null, hit = null, active = null } = {}) {
  const el = {
    tagName: tag.toUpperCase(),
    innerText: text,
    textContent: text,
    value,
    shadowRoot: shadow,
    getAttribute: (k) => attrs[k] ?? null,
    checkVisibility: () => visible,
    getClientRects: () => (visible ? [{ x: 0, y: 0, width: 100, height: 24 }] : []),
    getBoundingClientRect: () => ({ x: 10, y: 20, width: 100, height: 24 }),
    __hit: hit,
    __active: active,
  };
  return el;
}

const hiddenMenuLink = makeEl("a", { attrs: { href: "/tx" }, text: "Transaction History", visible: false });
const shadowTxLink = makeEl("a", { attrs: { href: "/retail/accounts/history/", "aria-label": "Transaction History" }, text: "Transaction History", visible: true });
const innerInput = makeEl("input", { attrs: { type: "text", placeholder: "Search" }, value: "FXAIX", visible: true });
const innerShadow = {
  _els: [shadowTxLink, innerInput],
  querySelectorAll(sel) {
    if (sel === "*") return this._els;
    return this._els.filter((e) => sel.toLowerCase().includes(e.tagName.toLowerCase()));
  },
  elementFromPoint: () => shadowTxLink,
  activeElement: innerInput,
};
const host = makeEl("sdps-nav", { shadow: innerShadow, visible: true });
const lightShadow = {
  _els: [host],
  querySelectorAll(sel) {
    if (sel === "*") return this._els;
    return this._els.filter((e) => sel.toLowerCase().includes(e.tagName.toLowerCase()));
  },
  elementFromPoint: () => host,
  activeElement: host,
};
const topHost = makeEl("sdps-shell", { shadow: lightShadow, visible: true });
const lightEls = [hiddenMenuLink, topHost];
const mockDocument = {
  body: makeEl("body"),
  activeElement: topHost,
  querySelectorAll(sel) {
    if (sel === "*") return lightEls;
    return lightEls.filter((e) => sel.toLowerCase().includes(e.tagName.toLowerCase()));
  },
  elementFromPoint: () => topHost,
};

const ctx = vm.createContext({ document: mockDocument, Set });
const exportsObj = vm.runInContext(
  `(() => {\n${helperJs}\nreturn { collectAll, deepElementFromPoint, deepActiveElement, isRendered };\n})()`,
  ctx
);

// 1. collectAll pierces nested open shadow roots and skips duplicates safely.
const foundLinks = exportsObj.collectAll(mockDocument, "a", [], new Set());
assert.equal(foundLinks.length, 2, "should find both light and nested shadow <a> links");
assert.equal(foundLinks[0], hiddenMenuLink);
assert.equal(foundLinks[1], shadowTxLink);

// 2. isRendered filters display:none links while preserving visible shadow links.
const renderedLinks = foundLinks.filter((el) => exportsObj.isRendered(el));
assert.deepEqual(renderedLinks, [shadowTxLink]);

// 3. deepElementFromPoint drills through nested shadow hosts to the leaf link.
assert.equal(exportsObj.deepElementFromPoint(40, 40), shadowTxLink);

// 4. deepActiveElement drills through nested shadow hosts to the focused input.
assert.equal(exportsObj.deepActiveElement(), innerInput);

// 5. Cycle protection: cyclic shadowRoot reference does not infinite-loop.
const cyc = makeEl("div");
cyc.shadowRoot = {
  querySelectorAll: () => [cyc],
  elementFromPoint: () => cyc,
  activeElement: cyc,
};
const cycRes = exportsObj.collectAll(cyc.shadowRoot, "div", [], new Set());
assert.equal(cycRes.length, 1);
assert.equal(exportsObj.deepElementFromPoint.length, 2);

// 6. Verify c/macos_bridge.m no longer falls back to kAXShowMenuAction in ax_press or ignores explicit snapshotId in ax_lookup.
const pressFn = bridgeSrc.match(/bgcua_sys_ax_press[\s\S]*?\n\}/)?.[0] || "";
assert.ok(pressFn.length > 0 && !pressFn.includes("kAXShowMenuAction"), "ax_press must not fall back to kAXShowMenuAction");

const lookupFn = bridgeSrc.match(/bgcua_sys_ax_lookup[\s\S]*?\n\}/)?.[0] || "";
assert.ok(lookupFn.includes("} else if (g_snapshot_order.count > 0)"), "ax_lookup must not ignore explicit snapshotId");

// 7. Verify bg_match_cg_wid normalizes Incognito/audio suffixes and prefers exact title match before hits[0].
assert.ok(bridgeSrc.includes("bg_normalize_win_title"), "bg_match_cg_wid must normalize Chrome/Incognito titles");
assert.ok(bridgeSrc.includes("[ct isEqualToString:tl]"), "bg_match_cg_wid must prefer exact normalized title match");

console.log("PASS: 7/7 Shadow DOM & bridge regression checks");
