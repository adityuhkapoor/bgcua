// First-party Native Messaging MV3 service worker for bgcua.
// Uses standard chrome.windows, chrome.tabs, and chrome.scripting APIs with ZERO
// chrome.debugger attachment and ZERO third-party dependencies.

const HOST_NAME = "com.bgcua.host";
const KEEPALIVE_ALARM = "bgcua-native-keepalive";

let port = null;
let reconnectTimer = null;

function connectHost() {
  if (port) return;
  try {
    port = chrome.runtime.connectNative(HOST_NAME);
  } catch (err) {
    port = null;
    scheduleReconnect(3000);
    return;
  }

  port.onMessage.addListener((msg) => {
    handleRequest(msg).then((reply) => {
      try {
        if (port) port.postMessage(reply);
      } catch (_) {}
    });
  });

  port.onDisconnect.addListener(() => {
    port = null;
    scheduleReconnect(1500);
  });
}

function scheduleReconnect(delayMs) {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectHost();
  }, delayMs);
}

chrome.runtime.onStartup.addListener(() => connectHost());
chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.4 });
  connectHost();
});
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm && alarm.name === KEEPALIVE_ALARM) connectHost();
});

connectHost();

async function getActiveTab(windowId) {
  const tabs = await chrome.tabs.query({ windowId, active: true });
  if (!tabs || !tabs[0]) throw new Error(`no active tab in window ${windowId}`);
  return tabs[0];
}

async function execInTab(tabId, func, args) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func,
    args: args || [],
  });
  return results && results[0] ? results[0].result : null;
}

// ============================================================================
// Page-context DOM/ARIA helpers (injected via chrome.scripting.executeScript)
// ============================================================================

function pageReadText(maxChars) {
  const root = document.body || document.documentElement;
  if (!root) return { text: "", truncated: false };
  const raw = (root.innerText || "").replace(/\r\n/g, "\n");
  const lines = [];
  const seen = new Set();
  for (const ln of raw.split("\n")) {
    const s = ln.replace(/\s+/g, " ").trim();
    if (s) {
      lines.push(s);
      seen.add(s);
    }
  }
  const leafSel = 'button, a[href], [role="button"], [role="link"], [role="menuitem"], [role="checkbox"], [role="radio"], [role="heading"]';
  const walkRoot = (node) => {
    if (!node || !node.querySelectorAll) return;
    for (const el of node.querySelectorAll(leafSel)) {
      const st = getComputedStyle(el);
      if (!st || st.display === "none" || st.visibility === "hidden") continue;
      const r = el.getBoundingClientRect();
      if (r.width <= 0 && r.height <= 0) continue;
      const inner = (el.innerText || "").trim();
      if (!inner) {
        const lbl = (el.getAttribute("aria-label") || el.getAttribute("title") || "").replace(/\s+/g, " ").trim();
        if (lbl && !seen.has(lbl)) {
          lines.push(lbl);
          seen.add(lbl);
        }
      }
    }
    for (const el of node.querySelectorAll("*")) {
      if (el.shadowRoot) walkRoot(el.shadowRoot);
    }
  };
  walkRoot(root);
  const full = lines.join("\n");
  const truncated = full.length > maxChars;
  return { text: truncated ? full.slice(0, maxChars) : full, truncated };
}

function pageDomOp(op, cfg) {
  const mapRole = (el) => {
    const ar = (el.getAttribute && (el.getAttribute("role") || "").trim().toLowerCase()) || "";
    const roleMap = {
      button: "AXButton", link: "AXLink", checkbox: "AXCheckBox", radio: "AXRadioButton",
      textbox: "AXTextField", searchbox: "AXSearchField", combobox: "AXComboBox",
      menuitem: "AXMenuItem", menuitemcheckbox: "AXMenuItem", menuitemradio: "AXMenuItem",
      tab: "AXTab", switch: "AXSwitch", slider: "AXSlider", heading: "AXHeading",
      row: "AXRow", cell: "AXCell", gridcell: "AXCell", listbox: "AXPopUpButton",
      option: "AXMenuItem", spinbutton: "AXIncrementor",
    };
    if (ar && roleMap[ar]) return roleMap[ar];
    const tag = (el.tagName || "").toLowerCase();
    if (tag === "button") return "AXButton";
    if (tag === "a" && el.hasAttribute("href")) return "AXLink";
    if (tag === "textarea") return "AXTextArea";
    if (tag === "select") return "AXPopUpButton";
    if (tag === "input") {
      const tp = (el.type || "text").toLowerCase();
      if (tp === "checkbox") return "AXCheckBox";
      if (tp === "radio") return "AXRadioButton";
      if (tp === "submit" || tp === "button" || tp === "reset") return "AXButton";
      if (tp === "password") return "AXSecureTextField";
      if (tp === "search") return "AXSearchField";
      if (tp === "range") return "AXSlider";
      if (tp === "hidden") return "";
      return "AXTextField";
    }
    if (/^h[1-6]$/.test(tag)) return "AXHeading";
    if (tag === "tr") return "AXRow";
    if (tag === "td" || tag === "th") return "AXCell";
    return "AXStaticText";
  };

  const interactiveRoles = new Set([
    "AXButton", "AXLink", "AXCheckBox", "AXRadioButton", "AXTextField",
    "AXTextArea", "AXComboBox", "AXPopUpButton", "AXMenuButton", "AXMenuItem",
    "AXTab", "AXSwitch", "AXSlider", "AXDisclosureTriangle", "AXIncrementor",
    "AXSearchField", "AXSecureTextField",
  ]);

  const trimStr = (s) => {
    if (typeof s !== "string") return null;
    const t = s.replace(/\s+/g, " ").trim();
    if (!t) return null;
    return t.length > 260 ? t.slice(0, 260) + "..." : t;
  };

  const labelFor = (el) => {
    const al = el.getAttribute && el.getAttribute("aria-label");
    if (al && al.trim()) return trimStr(al);
    const lby = el.getAttribute && el.getAttribute("aria-labelledby");
    if (lby) {
      const parts = lby.split(/\s+/).map((id) => {
        const ref = document.getElementById(id);
        return ref ? (ref.innerText || ref.textContent || "").trim() : "";
      }).filter(Boolean);
      if (parts.length) return trimStr(parts.join(" "));
    }
    if (el.id) {
      try {
        const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
        if (lbl) {
          const lt = (lbl.innerText || lbl.textContent || "").trim();
          if (lt) return trimStr(lt);
        }
      } catch (_) {}
    }
    if (el.closest) {
      const wrap = el.closest("label");
      if (wrap) {
        const wt = (wrap.innerText || wrap.textContent || "").trim();
        if (wt) return trimStr(wt);
      }
    }
    if ((el.tagName || "").toLowerCase() === "input" && (el.type === "checkbox" || el.type === "radio")) {
      let p = el.parentElement;
      for (let hop = 0; hop < 3 && p; hop++) {
        const lbl = p.querySelector && p.querySelector("label");
        if (lbl) {
          const lt = (lbl.innerText || lbl.textContent || "").trim();
          if (lt) return trimStr(lt);
        }
        p = p.parentElement;
      }
    }
    if (el.placeholder) return trimStr(el.placeholder);
    if (el.title) return trimStr(el.title);
    const tag = (el.tagName || "").toLowerCase();
    if (tag === "input" && (el.type === "submit" || el.type === "button")) return trimStr(el.value);
    if (tag === "input" || tag === "textarea" || tag === "select") return trimStr(el.name || "");
    return trimStr((el.innerText || el.textContent || "").trim());
  };

  const isSensitiveEl = (el, title, desc) => {
    if (!el || el.nodeType !== 1) return false;
    if (el.getAttribute && el.getAttribute("data-bgcua-redacted") === "1") return true;
    const tag = (el.tagName || "").toLowerCase();
    if (tag === "input" && (el.type || "").toLowerCase() === "password") return true;
    const ac = ((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
    if (ac && /(password|cc-number|cc-csc|one-time-code)/.test(ac)) return true;
    if (tag !== "input" && tag !== "textarea" && !el.isContentEditable) return false;
    const hay = [
      title || "", desc || "",
      el.name || "", el.id || "", el.placeholder || "",
      (el.getAttribute && el.getAttribute("aria-label")) || "",
    ].join(" ").toLowerCase();
    if (!hay.trim()) return false;
    if (/(password|passcode|passphrase|social security|security code|card number|credit card|debit card|routing number|account number|tax id|one-time|verification code|secret key|api key|private key)/.test(hay)) return true;
    return /(?:^|[^a-z0-9])(ssn|cvv|cvc|pin|otp|2fa|totp|ein|itin)(?:[^a-z0-9]|$)/.test(hay);
  };

  const valueFor = (el, role, title, desc) => {
    const tag = (el.tagName || "").toLowerCase();
    if (tag === "input" && (el.type === "checkbox" || el.type === "radio")) return el.checked ? "1" : "0";
    let rawVal = null;
    if (tag === "input" || tag === "textarea" || tag === "select") rawVal = trimStr(String(el.value ?? ""));
    else if (el.isContentEditable) rawVal = trimStr(el.innerText || "");
    else if (role === "AXStaticText" || role === "AXHeading") rawVal = trimStr(el.innerText || "");
    if (rawVal && isSensitiveEl(el, title, desc)) return "[REDACTED]";
    return rawVal;
  };

  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    if (el.hidden || el.getAttribute("aria-hidden") === "true") return false;
    const st = getComputedStyle(el);
    if (!st || st.display === "none" || st.visibility === "hidden") return false;
    const tag = (el.tagName || "").toLowerCase();
    const isOverlayInput =
      (tag === "input" && (el.type === "checkbox" || el.type === "radio")) ||
      tag === "select";
    if (!isOverlayInput && parseFloat(st.opacity) === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const collectElements = (root) => {
    const out = [];
    const stack = [root];
    while (stack.length && out.length < 6000) {
      const cur = stack.pop();
      if (!cur) continue;
      if (cur.nodeType === 1) {
        const tag = (cur.tagName || "").toLowerCase();
        if (tag === "script" || tag === "style" || tag === "noscript" || tag === "svg") continue;
        out.push(cur);
        if (cur.shadowRoot) stack.push(cur.shadowRoot);
      }
      const ch = cur.children;
      if (ch) {
        for (let i = ch.length - 1; i >= 0; i--) stack.push(ch[i]);
      }
    }
    return out;
  };

  const syntheticFocus = (el) => {
    if (!el || el.nodeType !== 1) return;
    window.__bgcuaLastTarget = el;
    try { el.dispatchEvent(new FocusEvent("focus", { bubbles: false, composed: true })); } catch (_) {}
    try { el.dispatchEvent(new FocusEvent("focusin", { bubbles: true, composed: true })); } catch (_) {}
  };

  const syntheticBlur = (el) => {
    if (!el || el.nodeType !== 1) return;
    try { el.dispatchEvent(new FocusEvent("blur", { bubbles: false, composed: true })); } catch (_) {}
    try { el.dispatchEvent(new FocusEvent("focusout", { bubbles: true, composed: true })); } catch (_) {}
  };

  const mayTriggerAutofillPopup = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const tag = (el.tagName || "").toLowerCase();
    if (tag === "input") {
      const tp = (el.type || "text").toLowerCase();
      return tp !== "checkbox" && tp !== "radio" && tp !== "button" && tp !== "submit" && tp !== "reset";
    }
    return tag === "textarea";
  };

  const setNativeValue = (el, val) => {
    const tag = (el.tagName || "").toLowerCase();
    if (tag === "select") {
      const want = String(val ?? "").trim();
      const wantLow = want.toLowerCase();
      const opts = Array.from(el.options || []);
      let idx = opts.findIndex((o) => String(o.value ?? "") === want);
      if (idx < 0) idx = opts.findIndex((o) => String(o.value ?? "").toLowerCase() === wantLow);
      if (idx < 0) idx = opts.findIndex((o) => String(o.text ?? "").trim().toLowerCase() === wantLow);
      if (idx < 0 && wantLow) idx = opts.findIndex((o) => String(o.text ?? "").trim().toLowerCase().includes(wantLow));
      if (idx >= 0) {
        const desc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
        if (desc && typeof desc.set === "function") desc.set.call(el, opts[idx].value);
        else el.value = opts[idx].value;
        el.selectedIndex = idx;
        el.dispatchEvent(new Event("input", { bubbles: true, cancelable: true, composed: true }));
        el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
      }
      return;
    }
    if (tag === "input" || tag === "textarea") {
      const sVal = String(val ?? "");
      const proto = tag === "textarea" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const desc = Object.getOwnPropertyDescriptor(proto, "value");
      try {
        el.dispatchEvent(new InputEvent("beforeinput", {
          bubbles: true, cancelable: true, composed: true,
          inputType: "insertReplacementText", data: sVal,
        }));
      } catch (_) {}
      if (el._valueTracker && typeof el._valueTracker.setValue === "function") {
        try { el._valueTracker.setValue(sVal ? "" : " "); } catch (_) {}
      }
      if (desc && typeof desc.set === "function") desc.set.call(el, sVal);
      else el.value = sVal;
      try {
        el.dispatchEvent(new InputEvent("input", {
          bubbles: true, cancelable: true, composed: true,
          inputType: "insertText", data: sVal,
        }));
      } catch (_) {
        el.dispatchEvent(new Event("input", { bubbles: true, cancelable: true, composed: true }));
      }
      const lastCh = sVal.length > 0 ? sVal[sVal.length - 1] : "Unidentified";
      try {
        el.dispatchEvent(new KeyboardEvent("keyup", {
          bubbles: true, cancelable: true, composed: true, key: lastCh,
        }));
      } catch (_) {}
      el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    } else if (el.isContentEditable) {
      el.textContent = val;
      try {
        el.dispatchEvent(new InputEvent("input", {
          bubbles: true, cancelable: true, composed: true,
          inputType: "insertText", data: String(val ?? ""),
        }));
      } catch (_) {
        el.dispatchEvent(new Event("input", { bubbles: true, cancelable: true, composed: true }));
      }
    }
  };

  const dispatchClick = (el, cx, cy, right, doubleClick) => {
    const r = el.getBoundingClientRect();
    const x = typeof cx === "number" ? cx : r.left + r.width / 2;
    const y = typeof cy === "number" ? cy : r.top + r.height / 2;
    const common = {
      bubbles: true,
      cancelable: true,
      composed: true,
      view: window,
      clientX: x,
      clientY: y,
    };
    const emitPtr = (type, button, buttons) => {
      try {
        el.dispatchEvent(new PointerEvent(type, Object.assign({}, common, {
          pointerId: 1,
          pointerType: "mouse",
          isPrimary: true,
          button,
          buttons,
        })));
      } catch (_) {}
    };
    const emitMouse = (type, button, buttons, detail) => {
      el.dispatchEvent(new MouseEvent(type, Object.assign({}, common, {
        button,
        buttons,
        detail: detail || 1,
      })));
    };
    emitPtr("pointerover", 0, 0);
    emitMouse("mouseover", 0, 0, 0);
    if (right) {
      emitPtr("pointerdown", 2, 2);
      emitMouse("mousedown", 2, 2, 1);
      if (mayTriggerAutofillPopup(el)) syntheticFocus(el);
      else if (typeof el.focus === "function") el.focus({ preventScroll: true });
      emitPtr("pointerup", 2, 0);
      emitMouse("mouseup", 2, 0, 1);
      emitMouse("contextmenu", 2, 0, 1);
      return;
    }
    emitPtr("pointerdown", 0, 1);
    emitMouse("mousedown", 0, 1, 1);
    if (mayTriggerAutofillPopup(el)) syntheticFocus(el);
    else if (typeof el.focus === "function") el.focus({ preventScroll: true });
    emitPtr("pointerup", 0, 0);
    emitMouse("mouseup", 0, 0, 1);
    el.click();
    if (doubleClick) {
      emitPtr("pointerdown", 0, 1);
      emitMouse("mousedown", 0, 1, 2);
      emitPtr("pointerup", 0, 0);
      emitMouse("mouseup", 0, 0, 2);
      emitMouse("dblclick", 0, 0, 2);
    }
  };

  const resolveFillTarget = (el) => {
    if (!el) return null;
    const isCtrl = (n) => {
      if (!n || n.nodeType !== 1) return false;
      const t = (n.tagName || "").toLowerCase();
      return t === "input" || t === "textarea" || t === "select" || !!n.isContentEditable;
    };
    if (isCtrl(el)) return el;
    const anc = el.closest && el.closest("select, input, textarea, [contenteditable='true']");
    if (anc) return anc;
    const desc = el.querySelector && el.querySelector("select, input:not([type='hidden']), textarea, [contenteditable='true']");
    if (desc) return desc;
    if (!mayTriggerAutofillPopup(el) && typeof el.focus === "function") el.focus({ preventScroll: true });
    return document.activeElement && document.activeElement !== document.body ? document.activeElement : el;
  };

  const verifyElementValue = (el, expected, digitsOnly) => {
    const exp = typeof expected === "string" ? expected : String(expected ?? "");
    const tag = (el && el.tagName ? el.tagName : "").toLowerCase();
    let act = null;
    if (tag === "select") {
      const selOpt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      const selText = selOpt ? String(selOpt.text ?? "").trim() : "";
      const selVal = String(el.value ?? "");
      const expLow = exp.trim().toLowerCase();
      if (selVal === exp || selVal.toLowerCase() === expLow || selText.toLowerCase() === expLow) {
        return { verified: true, mode: "exact", expectedLen: exp.length, actualLen: selText.length || selVal.length };
      }
      return { verified: false, mode: "mismatch", expectedLen: exp.length, actualLen: selText.length || selVal.length };
    }
    if (tag === "input" || tag === "textarea") act = String(el.value ?? "");
    else if (el && el.isContentEditable) act = String(el.textContent ?? "");
    if (act === null) {
      return { verified: false, mode: "unavailable", expectedLen: exp.length, actualLen: 0 };
    }
    if (act === exp) {
      return { verified: true, mode: "exact", expectedLen: exp.length, actualLen: act.length };
    }
    const digitFormattable = /[0-9]/.test(exp) && /^[0-9\s\-().+/]+$/.test(exp);
    const tryDigits = !!digitsOnly || (digitFormattable && !/[a-zA-Z]/.test(act));
    if (tryDigits) {
      const ed = exp.replace(/\D/g, "");
      const ad = act.replace(/\D/g, "");
      if (ed.length > 0 && ed === ad) {
        return { verified: true, mode: "digits", expectedLen: exp.length, actualLen: act.length };
      }
    }
    return { verified: false, mode: "mismatch", expectedLen: exp.length, actualLen: act.length };
  };

  const root = document.body || document.documentElement;
  if (!root) return null;

  if (op === "viewport") {
    return { w: window.innerWidth || 0, h: window.innerHeight || 0 };
  }

  if (op === "sensitive_rects") {
    const all = collectElements(root);
    const rects = [];
    const vw = window.innerWidth || 0;
    const vhRaw = window.innerHeight || 0;
    const vh = vhRaw * (cfg.zoom || 1);
    const vpOffY = (cfg.winH || 0) - vh;
    for (const el of all) {
      if (!isVisible(el)) continue;
      const title = labelFor(el);
      const desc = trimStr(el.getAttribute && el.getAttribute("aria-description"));
      if (!isSensitiveEl(el, title, desc)) continue;
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) continue;
      if (r.bottom <= 0 || r.right <= 0 || r.top >= vhRaw || r.left >= vw) continue;
      const x1 = Math.max(0, r.left);
      const y1 = Math.max(0, r.top);
      const x2 = Math.min(vw, r.right);
      const y2 = Math.min(vhRaw, r.bottom);
      if (x2 <= x1 || y2 <= y1) continue;
      if (cfg.windowRelative) {
        rects.push({
          x: x1 * cfg.zoom,
          y: vpOffY + y1 * cfg.zoom,
          w: (x2 - x1) * cfg.zoom,
          h: (y2 - y1) * cfg.zoom,
        });
      } else {
        rects.push({ x: x1, y: y1, w: x2 - x1, h: y2 - y1 });
      }
    }
    return { rects, vw, vh: vhRaw };
  }

  if (op === "snapshot_tree") {
    const all = collectElements(root);
    const filterParts = (cfg.filter || "").toLowerCase().split("|").map((s) => s.trim()).filter(Boolean);
    const nodes = [];
    let walked = 0;
    const vh = (window.innerHeight || 0) * cfg.zoom;
    const vpY = cfg.winY + (cfg.winH - vh);
    for (const el of all) {
      if (nodes.length >= cfg.maxNodes) break;
      walked++;
      const role = mapRole(el);
      if (!role) continue;
      const roleInteractive = interactiveRoles.has(role);
      const isRow = role === "AXRow" || role === "AXOutlineRow";
      const isLeafText = role === "AXStaticText" && el.children.length === 0 && (el.textContent || "").trim().length > 0;
      const isHeading = role === "AXHeading";
      if (!roleInteractive && !isRow && !isLeafText && !isHeading) continue;
      if (!isVisible(el)) continue;
      const title = labelFor(el);
      const desc = trimStr(el.getAttribute && el.getAttribute("aria-description"));
      const val = valueFor(el, role, title, desc);
      const hasContent = !!(title || desc || val);
      if (!roleInteractive && !hasContent && !isRow) continue;

      let filterPassed = true;
      let roleMatchedFilter = false;
      if (filterParts.length > 0) {
        const rLow = role.toLowerCase();
        roleMatchedFilter = filterParts.some((p) => rLow.includes(p));
        const hay = [rLow, (title || "").toLowerCase(), (desc || "").toLowerCase(), (val || "").toLowerCase()].join(" ");
        filterPassed = roleMatchedFilter || filterParts.some((p) => hay.includes(p));
      }
      if (!filterPassed) continue;
      const include = cfg.interactiveOnly
        ? (roleInteractive || (isRow && roleMatchedFilter))
        : (roleInteractive || hasContent || (isRow && roleMatchedFilter));
      if (!include) continue;

      const r = el.getBoundingClientRect();
      const cx = (r.left + r.width / 2) * cfg.zoom;
      const cy = (r.top + r.height / 2) * cfg.zoom;
      const id = "e" + (nodes.length + 1);
      const disabled = !!el.disabled || el.getAttribute("aria-disabled") === "true";
      const selectedAttr = el.getAttribute("aria-selected") || el.getAttribute("aria-checked");
      const selected = selectedAttr === "true" ? true : (selectedAttr === "false" ? false : (typeof el.checked === "boolean" ? el.checked : null));
      const info = {
        id,
        role,
        enabled: !disabled,
        focused: document.activeElement === el,
        actions: roleInteractive ? ["AXPress"] : [],
        rect: {
          x: Math.round(cfg.winX + r.left * cfg.zoom),
          y: Math.round(vpY + r.top * cfg.zoom),
          w: Math.round(r.width * cfg.zoom),
          h: Math.round(r.height * cfg.zoom),
        },
      };
      if (title) info.title = title;
      if (desc) info.desc = desc;
      if (val !== null) info.value = val;
      if (selected !== null) info.selected = selected;
      nodes.push({ info, vx: cx, vy: cy });
    }
    return { walked, nodes };
  }

  if (op === "find_live" || op === "click_live" || op === "fill_live") {
    const fillableRoles = new Set([
      "AXTextField", "AXSecureTextField", "AXTextArea", "AXSearchField",
      "AXComboBox", "AXPopUpButton",
    ]);
    const roleLow = (cfg.role || "").toLowerCase();
    const textLow = (cfg.text || "").toLowerCase();
    const exactLow = (cfg.exactText || "").toLowerCase();
    const textParts = textLow.includes("|") ? textLow.split("|").map((s) => s.trim()).filter(Boolean) : [];
    const all = collectElements(root);
    let matchIdx = 0;
    const vh = (window.innerHeight || 0) * cfg.zoom;
    const vpY = cfg.winY + (cfg.winH - vh);
    for (const el of all) {
      const role = mapRole(el);
      if (!role) continue;
      if (op === "fill_live" && !roleLow && !fillableRoles.has(role) && !el.isContentEditable) continue;
      const roleInteractive = interactiveRoles.has(role);
      const isRow = role === "AXRow" || role === "AXOutlineRow";
      const isLeafText = role === "AXStaticText" && el.children.length === 0 && (el.textContent || "").trim().length > 0;
      const isHeading = role === "AXHeading";
      if (!roleInteractive && !isRow && !isLeafText && !isHeading) continue;
      if (!isVisible(el)) continue;

      const title = labelFor(el);
      const desc = trimStr(el.getAttribute && el.getAttribute("aria-description"));
      const val = valueFor(el, role, title, desc);

      let ok = true;
      if (roleLow && !role.toLowerCase().includes(roleLow)) ok = false;
      if (ok && exactLow) {
        const cands = [title, desc, val].filter(Boolean).map((s) => s.toLowerCase());
        if (!cands.includes(exactLow)) ok = false;
      }
      if (ok && textLow) {
        const hay = [title || "", desc || "", val || ""].join(" ").toLowerCase();
        if (!hay.includes(textLow)) {
          if (textParts.length <= 1 || !textParts.some((p) => hay.includes(p))) ok = false;
        }
      }
      if (!ok) continue;

      if (matchIdx === (cfg.nth || 0)) {
        if ((cfg.scroll || op !== "find_live") && typeof el.scrollIntoView === "function") {
          el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        }
        let verification = null;
        let openBlankUrl = null;
        if (op === "click_live") {
          if (!cfg.right) {
            const anchor = el.closest ? el.closest("a[href]") : null;
            if (anchor && (anchor.getAttribute("target") || "").toLowerCase() === "_blank") {
              const href = anchor.href || "";
              if (/^https?:\/\//i.test(href)) openBlankUrl = href;
            }
          }
          dispatchClick(el, null, null, !!cfg.right, !!cfg.doubleClick);
        } else if (op === "fill_live") {
          if (cfg.secretB64 !== undefined) {
            if (el.setAttribute) el.setAttribute("data-bgcua-redacted", "1");
            const decoded = cfg.secretB64
              ? new TextDecoder().decode(Uint8Array.from(atob(cfg.secretB64), (c) => c.charCodeAt(0)))
              : "";
            syntheticFocus(el);
            setNativeValue(el, decoded);
            if (cfg.verify) verification = verifyElementValue(el, decoded, !!cfg.verifyDigitsOnly);
          } else {
            const plainVal = cfg.value ?? "";
            syntheticFocus(el);
            setNativeValue(el, plainVal);
            if (cfg.verify) verification = verifyElementValue(el, plainVal, !!cfg.verifyDigitsOnly);
          }
        }
        const r = el.getBoundingClientRect();
        const cx = (r.left + r.width / 2) * cfg.zoom;
        const cy = (r.top + r.height / 2) * cfg.zoom;
        const disabled = !!el.disabled || el.getAttribute("aria-disabled") === "true";
        const info = {
          id: "live",
          role,
          enabled: !disabled,
          focused: document.activeElement === el,
          actions: roleInteractive ? ["AXPress"] : [],
          rect: {
            x: Math.round(cfg.winX + r.left * cfg.zoom),
            y: Math.round(vpY + r.top * cfg.zoom),
            w: Math.round(r.width * cfg.zoom),
            h: Math.round(r.height * cfg.zoom),
          },
        };
        if (title) info.title = title;
        if (desc) info.desc = desc;
        const postVal = valueFor(el, role, title, desc);
        if (cfg.secretB64 !== undefined) info.value = "[REDACTED]";
        else if (postVal !== null) info.value = postVal;
        const res = { vx: cx, vy: cy, info };
        if (verification) res.verification = verification;
        if (openBlankUrl) res.openBlankUrl = openBlankUrl;
        return res;
      }
      matchIdx++;
    }
    return null;
  }

  if (op === "click_at") {
    const px = cfg.x / cfg.zoom;
    const py = cfg.y / cfg.zoom;
    const el = document.elementFromPoint(px, py);
    if (!el) return false;
    let openBlankUrl = null;
    if (!cfg.right) {
      const anchor = el.closest ? el.closest("a[href]") : null;
      if (anchor && (anchor.getAttribute("target") || "").toLowerCase() === "_blank") {
        const href = anchor.href || "";
        if (/^https?:\/\//i.test(href)) openBlankUrl = href;
      }
    }
    dispatchClick(el, px, py, !!cfg.right, !!cfg.doubleClick);
    return openBlankUrl ? { ok: true, openBlankUrl } : true;
  }

  if (op === "fill_at") {
    const px = cfg.x / cfg.zoom;
    const py = cfg.y / cfg.zoom;
    const el = document.elementFromPoint(px, py);
    if (!el) return false;
    const target = resolveFillTarget(el);
    if (!target) return false;
    syntheticFocus(target);
    let verification = null;
    if (cfg.secretB64 !== undefined) {
      if (target.setAttribute) target.setAttribute("data-bgcua-redacted", "1");
      const decoded = cfg.secretB64
        ? new TextDecoder().decode(Uint8Array.from(atob(cfg.secretB64), (c) => c.charCodeAt(0)))
        : "";
      setNativeValue(target, decoded);
      if (cfg.verify) verification = verifyElementValue(target, decoded, !!cfg.verifyDigitsOnly);
    } else {
      const plainVal = cfg.value ?? "";
      setNativeValue(target, plainVal);
      if (cfg.verify) verification = verifyElementValue(target, plainVal, !!cfg.verifyDigitsOnly);
    }
    return verification ? { ok: true, verification } : true;
  }

  if (op === "scroll") {
    const px = cfg.x / cfg.zoom;
    const py = cfg.y / cfg.zoom;
    let el = document.elementFromPoint(px, py);
    while (el && el !== document.body && el !== document.documentElement) {
      const st = getComputedStyle(el);
      const canY = cfg.dy !== 0 && el.scrollHeight > el.clientHeight && (st.overflowY === "auto" || st.overflowY === "scroll");
      const canX = cfg.dx !== 0 && el.scrollWidth > el.clientWidth && (st.overflowX === "auto" || st.overflowX === "scroll");
      if (canY || canX) {
        el.scrollBy(cfg.dx, cfg.dy);
        return true;
      }
      el = el.parentElement;
    }
    window.scrollBy(cfg.dx, cfg.dy);
    return true;
  }

  if (op === "key") {
    const active = document.activeElement && document.activeElement !== document.body && document.activeElement !== document.documentElement
      ? document.activeElement
      : null;
    const target = active || (window.__bgcuaLastTarget && window.__bgcuaLastTarget.isConnected ? window.__bgcuaLastTarget : null) || document.body || document.documentElement;
    const init = {
      key: cfg.key,
      code: cfg.code || cfg.key,
      keyCode: cfg.vk || 0,
      which: cfg.vk || 0,
      altKey: !!(cfg.modMask & 1),
      ctrlKey: !!(cfg.modMask & 2),
      metaKey: !!(cfg.modMask & 4),
      shiftKey: !!(cfg.modMask & 8),
      bubbles: true,
      cancelable: true,
      composed: true,
    };
    target.dispatchEvent(new KeyboardEvent("keydown", init));
    if (cfg.key === "Enter" && target.form && typeof target.form.requestSubmit === "function") {
      try { target.form.requestSubmit(); } catch (_) {}
    }
    target.dispatchEvent(new KeyboardEvent("keyup", init));
    if (cfg.key === "Tab" && target && target !== document.body) {
      syntheticBlur(target);
      if (typeof target.blur === "function") {
        try { target.blur(); } catch (_) {}
      }
    }
    return true;
  }

  return null;
}

// ============================================================================
// Command Dispatcher
// ============================================================================

async function handleRequest(msg) {
  const id = msg && msg.id !== undefined ? msg.id : 0;
  const cmd = msg && typeof msg.cmd === "string" ? msg.cmd : "";
  const isSecret = !!(msg && (msg.secretB64 !== undefined || msg.isSecret));
  try {
    let value = null;
    if (cmd === "ping") {
      value = { extensionId: chrome.runtime.id, version: chrome.runtime.getManifest().version };
    } else if (cmd === "reload") {
      setTimeout(() => { try { chrome.runtime.reload(); } catch (_) {} }, 50);
      value = true;
    } else if (cmd === "make_window") {
      const made = await chrome.windows.create({
        url: msg.url,
        focused: false,
        state: "normal",
        left: Math.round(msg.left || 40),
        top: Math.round(msg.top || 60),
        width: Math.round(msg.width || 1200),
        height: Math.round(msg.height || 800),
      });
      value = [made.id, made.tabs && made.tabs[0] ? made.tabs[0].id : -1];
    } else if (cmd === "load") {
      const tab = await getActiveTab(msg.windowId);
      await chrome.tabs.update(tab.id, { url: msg.url });
      const end = Date.now() + (msg.timeoutMs || 15000);
      let done = false;
      while (!done && Date.now() < end) {
        await new Promise((r) => setTimeout(r, 150));
        const cur = await chrome.tabs.get(tab.id);
        done = cur.status === "complete" && !cur.pendingUrl;
      }
      value = done;
    } else if (cmd === "close_window") {
      await chrome.windows.remove(msg.windowId);
      value = true;
    } else if (cmd === "find_window") {
      const wins = await chrome.windows.getAll({ populate: true });
      const near = (a, b) => typeof a === "number" && Math.abs(a - b) <= 6;
      const wantTitle = String(msg.title || "").toLowerCase();
      let hits = (wins || []).filter(
        (w) =>
          w.state !== "minimized" &&
          near(w.left, msg.bx) &&
          near(w.top, msg.by) &&
          near(w.width, msg.bw) &&
          near(w.height, msg.bh)
      );
      if (hits.length > 1 && wantTitle) {
        const byTitle = hits.filter((w) => {
          const t = (w.tabs || []).find((x) => x.active);
          const tt = (t && t.title ? t.title : "").toLowerCase();
          return tt && (wantTitle.includes(tt) || tt.includes(wantTitle));
        });
        if (byTitle.length > 0) hits = byTitle;
      }
      value = hits.length === 1 ? hits[0].id : null;
    } else if (cmd === "viewport") {
      const tab = await getActiveTab(msg.windowId);
      const zoom = (await chrome.tabs.getZoom(tab.id)) || 1;
      const m = await execInTab(tab.id, pageDomOp, ["viewport", {}]);
      value = { w: (m && m.w ? m.w : 0) * zoom, h: (m && m.h ? m.h : 0) * zoom };
    } else if (cmd === "read_text") {
      const tab = await getActiveTab(msg.windowId);
      value = (await execInTab(tab.id, pageReadText, [msg.maxChars || 20000])) || { text: "", truncated: false };
    } else if (cmd === "capture_tab") {
      const tab = await getActiveTab(msg.windowId);
      const meta = (await execInTab(tab.id, pageDomOp, ["sensitive_rects", { windowRelative: false }])) || {
        rects: [],
        vw: 0,
        vh: 0,
      };
      const dataUrl = await chrome.tabs.captureVisibleTab(msg.windowId, { format: "png" });
      const prefix = "data:image/png;base64,";
      const data = dataUrl && dataUrl.startsWith(prefix) ? dataUrl.slice(prefix.length) : "";
      value = { data, rects: meta.rects || [], vw: meta.vw || 0, vh: meta.vh || 0 };
    } else if (cmd === "sensitive_rects") {
      const tab = await getActiveTab(msg.windowId);
      const zoom = (await chrome.tabs.getZoom(tab.id)) || 1;
      const meta = await execInTab(tab.id, pageDomOp, [
        "sensitive_rects",
        { windowRelative: true, winH: msg.winH || 0, zoom },
      ]);
      value = meta && Array.isArray(meta.rects) ? meta.rects : [];
    } else if (
      cmd === "snapshot_tree" ||
      cmd === "find_live" ||
      cmd === "click_live" ||
      cmd === "fill_live" ||
      cmd === "click_at" ||
      cmd === "fill_at" ||
      cmd === "scroll" ||
      cmd === "key"
    ) {
      const tab = await getActiveTab(msg.windowId);
      const zoom = (await chrome.tabs.getZoom(tab.id)) || 1;
      const cfg = Object.assign({}, msg, { zoom });
      const beforeTabs = (cmd === "click_live" || cmd === "click_at")
        ? await chrome.tabs.query({ windowId: msg.windowId })
        : null;
      value = await execInTab(tab.id, pageDomOp, [cmd, cfg]);
      if (beforeTabs && value && typeof value === "object" && typeof value.openBlankUrl === "string") {
        const blankUrl = value.openBlankUrl;
        delete value.openBlankUrl;
        if (cmd === "click_at") value = true;
        const afterTabs = await chrome.tabs.query({ windowId: msg.windowId });
        if (afterTabs.length <= beforeTabs.length) {
          await chrome.tabs.create({ windowId: msg.windowId, url: blankUrl, active: true });
        }
      }
    } else {
      return { id, ok: false, error: `unknown cmd: ${cmd}` };
    }
    return { id, ok: true, value };
  } catch (err) {
    return {
      id,
      ok: false,
      error: isSecret ? "secret operation failed (details redacted)" : String(err && err.message ? err.message : err),
    };
  }
}
