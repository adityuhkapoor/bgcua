#include "win_bridge_internal.h"

#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <oleacc.h>
#include <uiautomation.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

// ============================================================================
// RAII COM & BSTR / VARIANT helpers (zero external deps beyond ole32/oleaut32)
// ============================================================================

template <typename T>
struct ComPtr {
    T *ptr = nullptr;

    ComPtr() = default;
    explicit ComPtr(T *p) : ptr(p) {}
    ComPtr(const ComPtr &o) : ptr(o.ptr) {
        if (ptr) ptr->AddRef();
    }
    ComPtr(ComPtr &&o) noexcept : ptr(o.ptr) { o.ptr = nullptr; }
    ComPtr &operator=(const ComPtr &o) {
        if (this != &o) {
            if (ptr) ptr->Release();
            ptr = o.ptr;
            if (ptr) ptr->AddRef();
        }
        return *this;
    }
    ComPtr &operator=(ComPtr &&o) noexcept {
        if (this != &o) {
            if (ptr) ptr->Release();
            ptr = o.ptr;
            o.ptr = nullptr;
        }
        return *this;
    }
    ~ComPtr() {
        if (ptr) ptr->Release();
    }

    T *get() const { return ptr; }
    T *operator->() const { return ptr; }
    explicit operator bool() const { return ptr != nullptr; }
    T **put() {
        reset();
        return &ptr;
    }
    T *detach() {
        T *p = ptr;
        ptr = nullptr;
        return p;
    }
    void reset(T *p = nullptr) {
        if (ptr) ptr->Release();
        ptr = p;
    }
};

struct ScopedBstr {
    BSTR b = nullptr;
    ScopedBstr() = default;
    explicit ScopedBstr(BSTR s) : b(s) {}
    explicit ScopedBstr(const std::wstring &ws) : b(SysAllocStringLen(ws.data(), static_cast<UINT>(ws.size()))) {}
    ~ScopedBstr() {
        if (b) SysFreeString(b);
    }
    ScopedBstr(const ScopedBstr &) = delete;
    ScopedBstr &operator=(const ScopedBstr &) = delete;
    BSTR get() const { return b; }
    BSTR *put() {
        if (b) SysFreeString(b);
        b = nullptr;
        return &b;
    }
    std::wstring to_wstr() const {
        if (!b) return std::wstring();
        return std::wstring(b, SysStringLen(b));
    }
};

struct ScopedVariant {
    VARIANT v;
    ScopedVariant() { VariantInit(&v); }
    ~ScopedVariant() { VariantClear(&v); }
    ScopedVariant(const ScopedVariant &) = delete;
    ScopedVariant &operator=(const ScopedVariant &) = delete;
};

static std::string trim_utf8(const std::string &s) {
    size_t a = 0;
    size_t b = s.size();
    while (a < b && static_cast<unsigned char>(s[a]) <= 0x20) ++a;
    while (b > a && static_cast<unsigned char>(s[b - 1]) <= 0x20) --b;
    return s.substr(a, b - a);
}

static std::string trim_bstr_utf8(const ScopedBstr &bs) {
    if (!bs.b) return std::string();
    return trim_utf8(bgcua_wstr_to_utf8(bs.to_wstr()));
}

static bool contains_ci(const std::string &hay_low, const std::string &needle_low) {
    if (needle_low.empty()) return true;
    return hay_low.find(needle_low) != std::string::npos;
}

static std::vector<std::string> split_pipe_lower(const std::string &s) {
    std::vector<std::string> out;
    if (s.empty()) return out;
    std::string low = bgcua_to_lower_ascii(s);
    size_t start = 0;
    while (start <= low.size()) {
        size_t pos = low.find('|', start);
        std::string part = (pos == std::string::npos) ? low.substr(start) : low.substr(start, pos - start);
        part = trim_utf8(part);
        if (!part.empty()) out.push_back(std::move(part));
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return out;
}

static std::string format_f64(double v) {
    if (!std::isfinite(v)) return "0";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.1f", v);
    return std::string(buf);
}

static std::string rect_to_json(const RECT &r) {
    long long x = r.left;
    long long y = r.top;
    long long w = r.right - r.left;
    long long h = r.bottom - r.top;
    return "{\"x\":" + std::to_string(x) +
           ",\"y\":" + std::to_string(y) +
           ",\"w\":" + std::to_string(w) +
           ",\"h\":" + std::to_string(h) + "}";
}

static bool rect_is_valid(const RECT &r) {
    return (r.right - r.left) > 0 && (r.bottom - r.top) > 0;
}

static bool get_el_rect(IUIAutomationElement *el, RECT *out) {
    if (!el || !out) return false;
    RECT r{};
    if (FAILED(el->get_CurrentBoundingRectangle(&r))) return false;
    *out = r;
    return rect_is_valid(r);
}

static int32_t get_el_pid(IUIAutomationElement *el) {
    if (!el) return 0;
    int pid = 0;
    if (FAILED(el->get_CurrentProcessId(&pid)) || pid <= 0) return 0;
    return static_cast<int32_t>(pid);
}

static double get_elapsed_ms(LARGE_INTEGER t0) {
    LARGE_INTEGER freq{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t1);
    if (freq.QuadPart <= 0) return 0.0;
    double ms = (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);
    return std::round(ms * 10.0) / 10.0;
}

static double parse_json_f64_or(const std::string &json, const std::string &key, double def_val) {
    double v = def_val;
    if (bgcua_json_get_f64(json, key, v)) return v;
    int64_t iv = 0;
    if (bgcua_json_get_i64(json, key, iv)) return static_cast<double>(iv);
    return def_val;
}

static int32_t rpc_i32(const std::string &fn, const std::string &args_json, int32_t def_val) {
    std::string resp;
    if (!bgcua_s1_rpc(fn, args_json, resp)) return def_val;
    int64_t v = def_val;
    if (bgcua_json_get_i64(resp, "result", v)) return static_cast<int32_t>(v);
    if (bgcua_json_get_i64(resp, "value", v)) return static_cast<int32_t>(v);
    bool b = false;
    if (bgcua_json_get_bool(resp, "ok", b)) return b ? 1 : 0;
    std::string t = trim_utf8(resp);
    if (t == "1" || t == "true") return 1;
    if (t == "0" || t == "false") return 0;
    return def_val;
}

// ============================================================================
// Lazy thread-safe IUIAutomation singleton
// ============================================================================

static std::mutex g_uia_mu;
static IUIAutomation *g_uia = nullptr;
static IUIAutomationTreeWalker *g_walker = nullptr;

static void ensure_com_init() {
    thread_local bool tl_inited = false;
    if (tl_inited) return;
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    // S_OK, S_FALSE (already MTA), or RPC_E_CHANGED_MODE (already STA) are all usable.
    if (SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE) {
        tl_inited = true;
    }
}

static IUIAutomation *get_uia(IUIAutomationTreeWalker **out_walker = nullptr) {
    ensure_com_init();
    std::lock_guard<std::mutex> lock(g_uia_mu);
    if (!g_uia) {
        IUIAutomation *uia = nullptr;
        HRESULT hr = CoCreateInstance(
            CLSID_CUIAutomation,
            nullptr,
            CLSCTX_INPROC_SERVER,
            IID_IUIAutomation,
            reinterpret_cast<void **>(&uia));
        if (FAILED(hr) || !uia) return nullptr;
        g_uia = uia;
        IUIAutomationTreeWalker *walker = nullptr;
        if (SUCCEEDED(g_uia->get_ControlViewWalker(&walker)) && walker) {
            g_walker = walker;
        }
    }
    if (g_uia && !g_walker) {
        IUIAutomationTreeWalker *walker = nullptr;
        if (SUCCEEDED(g_uia->get_ControlViewWalker(&walker)) && walker) {
            g_walker = walker;
        }
    }
    if (out_walker) *out_walker = g_walker;
    return g_uia;
}

// ============================================================================
// 12-Snapshot Ring Cache & Live Handle Table
// ============================================================================

struct SnapshotEntry {
    IUIAutomationElement *el = nullptr; // AddRef'd
    std::string info_json;
};

struct HandleEntry {
    IUIAutomationElement *el = nullptr; // AddRef'd
    int32_t pid = 0;
    RECT rect{};
    bool has_rect = false;
};

static std::mutex g_cache_mu;
static uint64_t g_snapshot_seq = 0;
static std::vector<std::string> g_snapshot_order;
static std::unordered_map<std::string, std::unordered_map<std::string, SnapshotEntry>> g_snapshots;
static uint64_t g_handle_seq = 0;
static std::unordered_map<uint64_t, HandleEntry> g_handles;

static void release_snapshot_map(std::unordered_map<std::string, SnapshotEntry> &m) {
    for (auto &kv : m) {
        if (kv.second.el) {
            kv.second.el->Release();
            kv.second.el = nullptr;
        }
    }
    m.clear();
}

static std::string store_snapshot(std::unordered_map<std::string, SnapshotEntry> &&entries) {
    std::lock_guard<std::mutex> lock(g_cache_mu);
    ++g_snapshot_seq;
    std::string snap_id = "s" + std::to_string(g_snapshot_seq);
    g_snapshots.emplace(snap_id, std::move(entries));
    g_snapshot_order.push_back(snap_id);
    while (g_snapshot_order.size() > 12) {
        std::string old_id = std::move(g_snapshot_order.front());
        g_snapshot_order.erase(g_snapshot_order.begin());
        auto it = g_snapshots.find(old_id);
        if (it != g_snapshots.end()) {
            release_snapshot_map(it->second);
            g_snapshots.erase(it);
        }
    }
    return snap_id;
}

static uint64_t retain_handle(IUIAutomationElement *el) {
    if (!el) return 0;
    el->AddRef();
    HandleEntry entry;
    entry.el = el;
    entry.pid = get_el_pid(el);
    entry.has_rect = get_el_rect(el, &entry.rect);

    std::lock_guard<std::mutex> lock(g_cache_mu);
    ++g_handle_seq;
    uint64_t h = g_handle_seq;
    g_handles.emplace(h, entry);
    return h;
}

static ComPtr<IUIAutomationElement> get_handle_el(uint64_t handle, HandleEntry *out_meta = nullptr) {
    if (handle == 0) return ComPtr<IUIAutomationElement>();
    std::lock_guard<std::mutex> lock(g_cache_mu);
    auto it = g_handles.find(handle);
    if (it == g_handles.end() || !it->second.el) return ComPtr<IUIAutomationElement>();
    it->second.el->AddRef();
    if (out_meta) *out_meta = it->second;
    return ComPtr<IUIAutomationElement>(it->second.el);
}

// ============================================================================
// UIA property helpers & role mapping
// ============================================================================

static std::string get_el_aria_role(IUIAutomationElement *el) {
    if (!el) return std::string();
    ScopedBstr bs;
    if (SUCCEEDED(el->get_CurrentAriaRole(bs.put()))) {
        return trim_bstr_utf8(bs);
    }
    return std::string();
}

static std::string get_el_aria_props(IUIAutomationElement *el) {
    if (!el) return std::string();
    ScopedBstr bs;
    if (SUCCEEDED(el->get_CurrentAriaProperties(bs.put()))) {
        return trim_bstr_utf8(bs);
    }
    return std::string();
}

static std::string get_el_name(IUIAutomationElement *el) {
    if (!el) return std::string();
    ScopedBstr bs;
    if (SUCCEEDED(el->get_CurrentName(bs.put()))) {
        return trim_bstr_utf8(bs);
    }
    return std::string();
}

static std::string get_el_help(IUIAutomationElement *el) {
    if (!el) return std::string();
    ScopedBstr bs;
    if (SUCCEEDED(el->get_CurrentHelpText(bs.put()))) {
        return trim_bstr_utf8(bs);
    }
    return std::string();
}

static std::string get_el_value(IUIAutomationElement *el, bool *out_selected = nullptr) {
    if (!el) return std::string();

    // 1. ValuePattern
    ComPtr<IUIAutomationValuePattern> vp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(vp.put()))) && vp) {
        ScopedBstr bs;
        if (SUCCEEDED(vp->get_CurrentValue(bs.put()))) {
            std::string s = trim_bstr_utf8(bs);
            if (!s.empty()) return s;
        }
    }

    // 2. TogglePattern -> "1" / "0"
    ComPtr<IUIAutomationTogglePattern> tp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(tp.put()))) && tp) {
        ToggleState st = ToggleState_Off;
        if (SUCCEEDED(tp->get_CurrentToggleState(&st))) {
            bool on = (st == ToggleState_On);
            if (out_selected) *out_selected = on;
            return on ? "1" : "0";
        }
    }

    // 3. SelectionItemPattern -> "1" / "0"
    ComPtr<IUIAutomationSelectionItemPattern> sip;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(sip.put()))) && sip) {
        BOOL sel = FALSE;
        if (SUCCEEDED(sip->get_CurrentIsSelected(&sel))) {
            bool is_sel = (sel != FALSE);
            if (out_selected) *out_selected = is_sel;
            return is_sel ? "1" : "0";
        }
    }

    return std::string();
}

static bool get_el_selected_opt(IUIAutomationElement *el, bool &out_sel) {
    if (!el) return false;
    ComPtr<IUIAutomationSelectionItemPattern> sip;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(sip.put()))) && sip) {
        BOOL sel = FALSE;
        if (SUCCEEDED(sip->get_CurrentIsSelected(&sel))) {
            out_sel = (sel != FALSE);
            return true;
        }
    }
    ComPtr<IUIAutomationTogglePattern> tp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(tp.put()))) && tp) {
        ToggleState st = ToggleState_Off;
        if (SUCCEEDED(tp->get_CurrentToggleState(&st))) {
            out_sel = (st == ToggleState_On);
            return true;
        }
    }
    return false;
}

static std::string get_el_value_raw_url(IUIAutomationElement *el) {
    if (!el) return std::string();
    ComPtr<IUIAutomationValuePattern> vp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(vp.put()))) && vp) {
        ScopedBstr bs;
        if (SUCCEEDED(vp->get_CurrentValue(bs.put()))) {
            return trim_bstr_utf8(bs);
        }
    }
    return std::string();
}

static std::string control_type_to_ax_role(CONTROLTYPEID ct, IUIAutomationElement *el, const RECT *rect_opt) {
    switch (ct) {
        case UIA_ButtonControlTypeId:      return "AXButton";
        case UIA_HyperlinkControlTypeId:   return "AXLink";
        case UIA_EditControlTypeId: {
            if (el) {
                BOOL is_pw = FALSE;
                if (SUCCEEDED(el->get_CurrentIsPassword(&is_pw)) && is_pw) {
                    return "AXSecureTextField";
                }
                std::string aria = bgcua_to_lower_ascii(get_el_aria_role(el));
                if (aria == "searchbox") return "AXSearchField";
                RECT r{};
                bool have_r = false;
                if (rect_opt) {
                    r = *rect_opt;
                    have_r = rect_is_valid(r);
                } else {
                    have_r = get_el_rect(el, &r);
                }
                if (have_r && (r.bottom - r.top) > 44) {
                    return "AXTextArea";
                }
            }
            return "AXTextField";
        }
        case UIA_ComboBoxControlTypeId:    return "AXPopUpButton";
        case UIA_CheckBoxControlTypeId:    return "AXCheckBox";
        case UIA_RadioButtonControlTypeId: return "AXRadioButton";
        case UIA_TextControlTypeId: {
            if (el) {
                std::string aria = bgcua_to_lower_ascii(get_el_aria_role(el));
                if (aria == "heading") return "AXHeading";
            }
            return "AXStaticText";
        }
        case UIA_DocumentControlTypeId:    return "AXWebArea";
        case UIA_TabItemControlTypeId:     return "AXTab";
        case UIA_TabControlTypeId:         return "AXTabGroup";
        case UIA_MenuBarControlTypeId:     return "AXMenuBar";
        case UIA_MenuItemControlTypeId:    return "AXMenuItem";
        case UIA_ToolBarControlTypeId:     return "AXToolbar";
        case UIA_ListControlTypeId:        return "AXList";
        case UIA_ListItemControlTypeId:    return "AXRow";
        case UIA_TableControlTypeId:       return "AXTable";
        case UIA_DataItemControlTypeId:    return "AXRow";
        case UIA_TreeItemControlTypeId:    return "AXOutlineRow";
        case UIA_HeaderItemControlTypeId:  return "AXHeading";
        case UIA_ImageControlTypeId:       return "AXImage";
        case UIA_SliderControlTypeId:      return "AXSlider";
        case UIA_WindowControlTypeId:      return "AXWindow";
        default:                           return "AXGroup";
    }
}

static bool is_interactive_role(const std::string &role) {
    static const std::unordered_set<std::string> kInteractive = {
        "AXButton", "AXLink", "AXCheckBox", "AXRadioButton", "AXTextField",
        "AXTextArea", "AXComboBox", "AXPopUpButton", "AXMenuButton", "AXMenuItem",
        "AXTab", "AXSwitch", "AXSlider", "AXDisclosureTriangle", "AXIncrementor",
        "AXSearchField", "AXSecureTextField"
    };
    return kInteractive.find(role) != kInteractive.end();
}

static bool element_has_action(IUIAutomationElement *el) {
    if (!el) return false;
    ComPtr<IUIAutomationInvokePattern> ip;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_InvokePatternId, IID_PPV_ARGS(ip.put()))) && ip) return true;
    ComPtr<IUIAutomationTogglePattern> tp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(tp.put()))) && tp) return true;
    ComPtr<IUIAutomationSelectionItemPattern> sip;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(sip.put()))) && sip) return true;
    ComPtr<IUIAutomationExpandCollapsePattern> ecp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_PPV_ARGS(ecp.put()))) && ecp) return true;
    return false;
}

static std::string build_actions_json(IUIAutomationElement *el, const std::string &role) {
    std::string out = "[";
    bool first = true;
    auto push_act = [&](const char *name) {
        if (!first) out += ',';
        first = false;
        out += '"';
        out += name;
        out += '"';
    };
    ComPtr<IUIAutomationInvokePattern> ip;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_InvokePatternId, IID_PPV_ARGS(ip.put()))) && ip) {
        push_act("AXPress");
    } else if (role == "AXButton" || role == "AXLink" || role == "AXMenuItem" || role == "AXTab") {
        push_act("AXPress");
    }
    ComPtr<IUIAutomationTogglePattern> tp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(tp.put()))) && tp) {
        push_act("UIAToggle");
    }
    ComPtr<IUIAutomationSelectionItemPattern> sip;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(sip.put()))) && sip) {
        push_act("UIASelectionItem");
    }
    ComPtr<IUIAutomationExpandCollapsePattern> ecp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_PPV_ARGS(ecp.put()))) && ecp) {
        push_act("UIAExpandCollapse");
    }
    ComPtr<IUIAutomationValuePattern> vp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(vp.put()))) && vp) {
        BOOL ro = TRUE;
        if (SUCCEEDED(vp->get_CurrentIsReadOnly(&ro)) && !ro) {
            push_act("AXSetValue");
        }
    }
    out += ']';
    return out;
}

static std::string build_node_info_json(
    IUIAutomationElement *el,
    const std::string &node_id,
    const std::string &role,
    const std::string &title,
    const std::string &desc,
    const std::string &val,
    const RECT &rect,
    bool has_rect,
    int depth
) {
    BOOL en_b = TRUE;
    BOOL foc_b = FALSE;
    (void)el->get_CurrentIsEnabled(&en_b);
    (void)el->get_CurrentHasKeyboardFocus(&foc_b);
    bool sel_val = false;
    bool has_sel = get_el_selected_opt(el, sel_val);

    std::string out = "{";
    out += "\"id\":\"" + bgcua_json_escape(node_id) + "\"";
    out += ",\"role\":\"" + bgcua_json_escape(role) + "\"";
    if (!title.empty()) out += ",\"title\":\"" + bgcua_json_escape(title) + "\"";
    if (!desc.empty()) out += ",\"description\":\"" + bgcua_json_escape(desc) + "\"";
    if (!val.empty()) out += ",\"value\":\"" + bgcua_json_escape(val) + "\"";
    out += ",\"enabled\":";
    out += (en_b ? "true" : "false");
    out += ",\"focused\":";
    out += (foc_b ? "true" : "false");
    if (has_sel) {
        out += ",\"selected\":";
        out += (sel_val ? "true" : "false");
    }
    out += ",\"depth\":" + std::to_string(depth);
    out += ",\"actions\":" + build_actions_json(el, role);
    if (has_rect) {
        out += ",\"rect\":" + rect_to_json(rect);
    }
    out += "}";
    return out;
}

// ============================================================================
// Chromium lazy UIA wakeup & Document root discovery
// ============================================================================

static bool is_chromium_window(HWND hwnd) {
    if (!hwnd || !IsWindow(hwnd)) return false;
    wchar_t cls[128] = {};
    if (GetClassNameW(hwnd, cls, 128) > 0) {
        if (wcsncmp(cls, L"Chrome_WidgetWin_", 17) == 0) return true;
    }
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return false;
    std::string exe = bgcua_to_lower_ascii(win_process_name(pid));
    return exe == "chrome.exe" || exe == "msedge.exe" || exe == "brave.exe" ||
           exe == "opera.exe" || exe == "vivaldi.exe" || exe == "chromium.exe" ||
           exe == "arc.exe";
}

static void nudge_chromium_uia(HWND hwnd) {
    if (!hwnd || !IsWindow(hwnd)) return;
    DWORD_PTR res = 0;
    SendMessageTimeoutW(
        hwnd,
        WM_GETOBJECT,
        0,
        static_cast<LPARAM>(OBJID_CLIENT),
        SMTO_ABORTIFHUNG,
        200,
        &res);
}

static bool has_any_uia_child(IUIAutomationTreeWalker *walker, IUIAutomationElement *el) {
    if (!walker || !el) return false;
    ComPtr<IUIAutomationElement> child;
    if (SUCCEEDED(walker->GetFirstChildElement(el, child.put())) && child) {
        return true;
    }
    return false;
}

static bool is_web_url(const std::string &u) {
    std::string low = bgcua_to_lower_ascii(u);
    return low.rfind("http://", 0) == 0 ||
           low.rfind("https://", 0) == 0 ||
           low.rfind("file://", 0) == 0 ||
           low.rfind("chrome://", 0) == 0 ||
           low.rfind("edge://", 0) == 0 ||
           low.rfind("about:", 0) == 0;
}

static ComPtr<IUIAutomationElement> find_best_document(IUIAutomation *uia, IUIAutomationElement *win_el) {
    if (!uia || !win_el) return ComPtr<IUIAutomationElement>();
    VARIANT var_doc;
    VariantInit(&var_doc);
    var_doc.vt = VT_I4;
    var_doc.lVal = UIA_DocumentControlTypeId;
    ComPtr<IUIAutomationCondition> cond;
    HRESULT hr = uia->CreatePropertyCondition(UIA_ControlTypePropertyId, var_doc, cond.put());
    VariantClear(&var_doc);
    if (FAILED(hr) || !cond) return ComPtr<IUIAutomationElement>();

    ComPtr<IUIAutomationElementArray> arr;
    if (SUCCEEDED(win_el->FindAll(TreeScope_Descendants, cond.get(), arr.put())) && arr) {
        int len = 0;
        if (SUCCEEDED(arr->get_Length(&len)) && len > 0) {
            ComPtr<IUIAutomationElement> best;
            double best_score = -1.0;
            for (int i = 0; i < len; ++i) {
                ComPtr<IUIAutomationElement> cand;
                if (FAILED(arr->GetElement(i, cand.put())) || !cand) continue;
                BOOL offscreen = FALSE;
                (void)cand->get_CurrentIsOffscreen(&offscreen);
                RECT r{};
                bool valid_r = get_el_rect(cand.get(), &r);
                double area = valid_r ? static_cast<double>(r.right - r.left) * static_cast<double>(r.bottom - r.top) : 0.0;
                std::string url = get_el_value_raw_url(cand.get());
                double score = area;
                if (valid_r && (r.right - r.left) > 1 && (r.bottom - r.top) > 1) {
                    score += 1e9;
                }
                if (!offscreen) {
                    score += 2e9;
                }
                if (is_web_url(url)) {
                    score += 4e9;
                }
                if (score > best_score) {
                    best_score = score;
                    best = cand;
                }
            }
            if (best) return best;
        }
    }

    ComPtr<IUIAutomationElement> first;
    if (SUCCEEDED(win_el->FindFirst(TreeScope_Descendants, cond.get(), first.put())) && first) {
        return first;
    }
    return ComPtr<IUIAutomationElement>();
}

static ComPtr<IUIAutomationElement> find_content_root(
    HWND hwnd,
    const std::string &scope,
    IUIAutomation *uia,
    IUIAutomationTreeWalker *walker,
    ComPtr<IUIAutomationElement> *out_win = nullptr
) {
    if (!hwnd || !IsWindow(hwnd) || !uia) return ComPtr<IUIAutomationElement>();
    bool chromium = is_chromium_window(hwnd);

    ComPtr<IUIAutomationElement> win_el;
    if (FAILED(uia->ElementFromHandle(hwnd, win_el.put())) || !win_el) {
        if (chromium) {
            nudge_chromium_uia(hwnd);
            Sleep(80);
            if (FAILED(uia->ElementFromHandle(hwnd, win_el.put())) || !win_el) {
                return ComPtr<IUIAutomationElement>();
            }
        } else {
            return ComPtr<IUIAutomationElement>();
        }
    }
    if (out_win) *out_win = win_el;

    if (scope == "window") {
        return win_el;
    }

    ComPtr<IUIAutomationElement> last_doc;
    int max_attempts = chromium ? 6 : 1; // initial + up to 5 retries with Sleep(80)
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        ComPtr<IUIAutomationElement> doc = find_best_document(uia, win_el.get());
        if (doc) {
            if (!chromium || has_any_uia_child(walker, doc.get())) {
                return doc;
            }
            last_doc = doc;
        }
        if (!chromium) break;
        if (attempt + 1 < max_attempts) {
            nudge_chromium_uia(hwnd);
            Sleep(80);
        }
    }

    if (last_doc) return last_doc;
    return win_el;
}

// ============================================================================
// Flexible role matching (handles AX aliases + HTML-ish role names)
// ============================================================================

static std::string canonical_role_group(const std::string &r_low) {
    if (r_low == "button" || r_low == "btn" || r_low == "axbutton" || r_low == "axmenubutton") {
        return "button";
    }
    if (r_low == "link" || r_low == "a" || r_low == "hyperlink" || r_low == "axlink") {
        return "link";
    }
    if (r_low == "textbox" || r_low == "input" || r_low == "text" || r_low == "textfield" ||
        r_low == "textarea" || r_low == "edit" || r_low == "searchbox" || r_low == "password" ||
        r_low == "axtextfield" || r_low == "axtextarea" || r_low == "axsearchfield" ||
        r_low == "axsecuretextfield") {
        return "textbox";
    }
    if (r_low == "combobox" || r_low == "select" || r_low == "popup" || r_low == "popupbutton" ||
        r_low == "dropdown" || r_low == "axcombobox" || r_low == "axpopupbutton") {
        return "combobox";
    }
    if (r_low == "checkbox" || r_low == "check" || r_low == "axcheckbox") {
        return "checkbox";
    }
    if (r_low == "radio" || r_low == "radiobutton" || r_low == "axradiobutton") {
        return "radio";
    }
    if (r_low == "heading" || r_low == "header" || r_low == "axheading") {
        return "heading";
    }
    if (r_low == "tab" || r_low == "tabitem" || r_low == "axtab") {
        return "tab";
    }
    if (r_low == "menuitem" || r_low == "axmenuitem") {
        return "menuitem";
    }
    if (r_low == "row" || r_low == "listitem" || r_low == "option" || r_low == "dataitem" ||
        r_low == "axrow" || r_low == "axoutlinerow") {
        return "row";
    }
    if (r_low == "list" || r_low == "listbox" || r_low == "axlist") {
        return "list";
    }
    if (r_low == "table" || r_low == "grid" || r_low == "axtable") {
        return "table";
    }
    if (r_low == "image" || r_low == "img" || r_low == "aximage") {
        return "image";
    }
    if (r_low == "statictext" || r_low == "label" || r_low == "axstatictext") {
        return "statictext";
    }
    if (r_low == "webarea" || r_low == "document" || r_low == "axwebarea") {
        return "webarea";
    }
    return std::string();
}

static bool role_matches(const std::string &query_low, const std::string &ax_role, const std::string &aria_role) {
    if (query_low.empty()) return true;
    std::string ax_low = bgcua_to_lower_ascii(ax_role);
    std::string aria_low = bgcua_to_lower_ascii(aria_role);

    std::string q_group = canonical_role_group(query_low);
    if (!q_group.empty()) {
        if (canonical_role_group(ax_low) == q_group) return true;
        if (!aria_low.empty() && canonical_role_group(aria_low) == q_group) return true;
    }

    if (ax_low.find(query_low) != std::string::npos) return true;
    if (!aria_low.empty() && aria_low.find(query_low) != std::string::npos) return true;
    return false;
}

// ============================================================================
// Element action helpers (zero focus steal)
// ============================================================================

struct PressResult {
    bool ok = false;
    std::string action_used = "none";
    int64_t error = -1;
};

static PressResult invoke_element(IUIAutomationElement *el) {
    PressResult res;
    if (!el) return res;
    HRESULT last_hr = E_FAIL;

    // 1. InvokePattern
    {
        ComPtr<IUIAutomationInvokePattern> ip;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_InvokePatternId, IID_PPV_ARGS(ip.put()))) && ip) {
            HRESULT hr = ip->Invoke();
            if (SUCCEEDED(hr)) {
                res.ok = true;
                res.action_used = "UIAInvoke";
                res.error = 0;
                return res;
            }
            last_hr = hr;
        }
    }

    // 2. TogglePattern
    {
        ComPtr<IUIAutomationTogglePattern> tp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(tp.put()))) && tp) {
            HRESULT hr = tp->Toggle();
            if (SUCCEEDED(hr)) {
                res.ok = true;
                res.action_used = "UIAToggle";
                res.error = 0;
                return res;
            }
            last_hr = hr;
        }
    }

    // 3. SelectionItemPattern
    {
        ComPtr<IUIAutomationSelectionItemPattern> sip;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(sip.put()))) && sip) {
            HRESULT hr = sip->Select();
            if (SUCCEEDED(hr)) {
                res.ok = true;
                res.action_used = "UIASelectionItem";
                res.error = 0;
                return res;
            }
            last_hr = hr;
        }
    }

    // 4. ExpandCollapsePattern
    {
        ComPtr<IUIAutomationExpandCollapsePattern> ecp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_PPV_ARGS(ecp.put()))) && ecp) {
            ExpandCollapseState st = ExpandCollapseState_Collapsed;
            (void)ecp->get_CurrentExpandCollapseState(&st);
            HRESULT hr = (st == ExpandCollapseState_Expanded) ? ecp->Collapse() : ecp->Expand();
            if (SUCCEEDED(hr)) {
                res.ok = true;
                res.action_used = (st == ExpandCollapseState_Expanded) ? "UIACollapse" : "UIAExpand";
                res.error = 0;
                return res;
            }
            last_hr = hr;
        }
    }

    // 5. LegacyIAccessiblePattern::DoDefaultAction
    {
        ComPtr<IUIAutomationLegacyIAccessiblePattern> leg;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_LegacyIAccessiblePatternId, IID_PPV_ARGS(leg.put()))) && leg) {
            HRESULT hr = leg->DoDefaultAction();
            if (SUCCEEDED(hr)) {
                res.ok = true;
                res.action_used = "UIALegacyDefaultAction";
                res.error = 0;
                return res;
            }
            last_hr = hr;
        }
    }

    res.ok = false;
    res.action_used = "none";
    res.error = FAILED(last_hr) ? static_cast<int64_t>(last_hr) : -1;
    return res;
}

static bool select_matching_option_in(IUIAutomation *uia, IUIAutomationElement *container, const std::string &want_low) {
    if (!uia || !container || want_low.empty()) return false;

    ComPtr<IUIAutomationCondition> true_cond;
    if (FAILED(uia->CreateTrueCondition(true_cond.put())) || !true_cond) return false;

    ComPtr<IUIAutomationElementArray> arr;
    if (FAILED(container->FindAll(TreeScope_Descendants, true_cond.get(), arr.put())) || !arr) return false;
    int len = 0;
    if (FAILED(arr->get_Length(&len)) || len <= 0) return false;

    ComPtr<IUIAutomationElement> exact_hit;
    ComPtr<IUIAutomationElement> substr_hit;

    for (int i = 0; i < len && i < 2000; ++i) {
        ComPtr<IUIAutomationElement> cand;
        if (FAILED(arr->GetElement(i, cand.put())) || !cand) continue;
        CONTROLTYPEID ct = 0;
        if (FAILED(cand->get_CurrentControlType(&ct))) continue;
        if (ct != UIA_ListItemControlTypeId &&
            ct != UIA_MenuItemControlTypeId &&
            ct != UIA_DataItemControlTypeId &&
            ct != UIA_RadioButtonControlTypeId) {
            continue;
        }
        std::string name_low = bgcua_to_lower_ascii(get_el_name(cand.get()));
        if (name_low.empty()) continue;
        if (name_low == want_low) {
            exact_hit = cand;
            break;
        }
        if (!substr_hit && name_low.find(want_low) != std::string::npos) {
            substr_hit = cand;
        }
    }

    ComPtr<IUIAutomationElement> hit = exact_hit ? exact_hit : substr_hit;
    if (!hit) return false;

    ComPtr<IUIAutomationSelectionItemPattern> sip;
    if (SUCCEEDED(hit->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(sip.put()))) && sip) {
        if (SUCCEEDED(sip->Select())) return true;
    }
    ComPtr<IUIAutomationInvokePattern> ip;
    if (SUCCEEDED(hit->GetCurrentPatternAs(UIA_InvokePatternId, IID_PPV_ARGS(ip.put()))) && ip) {
        if (SUCCEEDED(ip->Invoke())) return true;
    }
    ComPtr<IUIAutomationLegacyIAccessiblePattern> leg;
    if (SUCCEEDED(hit->GetCurrentPatternAs(UIA_LegacyIAccessiblePatternId, IID_PPV_ARGS(leg.put()))) && leg) {
        if (SUCCEEDED(leg->DoDefaultAction())) return true;
    }
    return false;
}

static bool try_select_combo_option(IUIAutomation *uia, IUIAutomationElement *el, const std::string &val) {
    std::string want_low = bgcua_to_lower_ascii(trim_utf8(val));
    if (want_low.empty()) return false;

    if (select_matching_option_in(uia, el, want_low)) return true;

    ComPtr<IUIAutomationExpandCollapsePattern> ecp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_PPV_ARGS(ecp.put()))) && ecp) {
        ExpandCollapseState st = ExpandCollapseState_Collapsed;
        (void)ecp->get_CurrentExpandCollapseState(&st);
        bool did_expand = false;
        if (st != ExpandCollapseState_Expanded) {
            if (SUCCEEDED(ecp->Expand())) {
                did_expand = true;
                Sleep(60);
            }
        }
        bool ok = select_matching_option_in(uia, el, want_low);
        if (did_expand) {
            (void)ecp->Collapse();
        }
        if (ok) return true;
    }
    return false;
}

static bool try_value_pattern_set(IUIAutomationElement *el, const std::wstring &wval) {
    ComPtr<IUIAutomationValuePattern> vp;
    if (FAILED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(vp.put()))) || !vp) {
        return false;
    }
    BOOL ro = FALSE;
    if (SUCCEEDED(vp->get_CurrentIsReadOnly(&ro)) && ro) {
        return false;
    }
    ScopedBstr bs(wval);
    return SUCCEEDED(vp->SetValue(bs.get()));
}

static bool try_legacy_pattern_set(IUIAutomationElement *el, const std::wstring &wval) {
    ComPtr<IUIAutomationLegacyIAccessiblePattern> leg;
    if (FAILED(el->GetCurrentPatternAs(UIA_LegacyIAccessiblePatternId, IID_PPV_ARGS(leg.put()))) || !leg) {
        return false;
    }
    ScopedBstr bs(wval);
    return SUCCEEDED(leg->SetValue(bs.get()));
}

static HWND get_el_top_hwnd(IUIAutomationElement *el) {
    if (!el) return nullptr;
    UIA_HWND raw = nullptr;
    if (SUCCEEDED(el->get_CurrentNativeWindowHandle(&raw)) && raw) {
        HWND h = reinterpret_cast<HWND>(raw);
        if (IsWindow(h)) {
            HWND root = GetAncestor(h, GA_ROOT);
            return root ? root : h;
        }
    }
    return nullptr;
}

static HWND find_deepest_child_at_screen_pt(HWND top, POINT screen_pt) {
    if (!top || !IsWindow(top)) return top;
    HWND cur = top;
    for (int depth = 0; depth < 12; ++depth) {
        POINT cpt = screen_pt;
        if (!ScreenToClient(cur, &cpt)) break;
        HWND child = ChildWindowFromPointEx(cur, cpt, CWP_SKIPINVISIBLE | CWP_SKIPTRANSPARENT);
        if (!child || child == cur) break;
        cur = child;
    }
    return cur;
}

static BOOL CALLBACK find_chromium_render_child_cb(HWND child, LPARAM lp) {
    if (!IsWindowVisible(child)) return TRUE;
    wchar_t cls[128] = {};
    if (GetClassNameW(child, cls, 128) > 0 && wcscmp(cls, L"Chrome_RenderWidgetHostHWND") == 0) {
        RECT r{};
        if (GetClientRect(child, &r) && (r.right - r.left) > 1 && (r.bottom - r.top) > 1) {
            *reinterpret_cast<HWND *>(lp) = child;
            return FALSE;
        }
    }
    return TRUE;
}

static HWND find_preferred_input_hwnd(HWND top) {
    if (!top || !IsWindow(top)) return top;
    if (is_chromium_window(top)) {
        HWND render = nullptr;
        EnumChildWindows(top, find_chromium_render_child_cb, reinterpret_cast<LPARAM>(&render));
        if (render) return render;
    }
    return top;
}

// ============================================================================
// macOS Carbon keycode -> Win32 VK_* translation (matches src/macos.blood)
// ============================================================================

static UINT carbon_keycode_to_vk(uint16_t keycode, bool *out_extended = nullptr) {
    if (out_extended) *out_extended = false;
    switch (keycode) {
        case 36:  return VK_RETURN;   // Return
        case 76:  return VK_RETURN;   // Numpad Enter
        case 48:  return VK_TAB;      // Tab
        case 49:  return VK_SPACE;    // Space
        case 51:  return VK_BACK;     // Backspace / Delete
        case 53:  return VK_ESCAPE;   // Escape
        case 117: if (out_extended) *out_extended = true; return VK_DELETE;
        case 123: if (out_extended) *out_extended = true; return VK_LEFT;
        case 124: if (out_extended) *out_extended = true; return VK_RIGHT;
        case 125: if (out_extended) *out_extended = true; return VK_DOWN;
        case 126: if (out_extended) *out_extended = true; return VK_UP;
        case 115: if (out_extended) *out_extended = true; return VK_HOME;
        case 119: if (out_extended) *out_extended = true; return VK_END;
        case 116: if (out_extended) *out_extended = true; return VK_PRIOR;
        case 121: if (out_extended) *out_extended = true; return VK_NEXT;
        // Letters (from src/macos.blood)
        case 0:   return 'A';
        case 11:  return 'B';
        case 8:   return 'C';
        case 2:   return 'D';
        case 14:  return 'E';
        case 3:   return 'F';
        case 5:   return 'G';
        case 4:   return 'H';
        case 34:  return 'I';
        case 38:  return 'J';
        case 40:  return 'K';
        case 37:  return 'L';
        case 46:  return 'M';
        case 45:  return 'N';
        case 31:  return 'O';
        case 35:  return 'P';
        case 12:  return 'Q';
        case 15:  return 'R';
        case 1:   return 'S';
        case 17:  return 'T';
        case 32:  return 'U';
        case 9:   return 'V';
        case 13:  return 'W';
        case 7:   return 'X';
        case 16:  return 'Y';
        case 6:   return 'Z';
        // Digits
        case 29:  return '0';
        case 18:  return '1';
        case 19:  return '2';
        case 20:  return '3';
        case 21:  return '4';
        case 23:  return '5';
        case 22:  return '6';
        case 26:  return '7';
        case 28:  return '8';
        case 25:  return '9';
        // Function keys
        case 122: return VK_F1;
        case 120: return VK_F2;
        case 99:  return VK_F3;
        case 118: return VK_F4;
        case 96:  return VK_F5;
        case 97:  return VK_F6;
        case 98:  return VK_F7;
        case 100: return VK_F8;
        case 101: return VK_F9;
        case 109: return VK_F10;
        case 103: return VK_F11;
        case 111: return VK_F12;
        default:  return 0;
    }
}

static LPARAM make_key_lparam(UINT vk, bool key_up, bool extended) {
    UINT scan = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    LPARAM lp = 1 | (static_cast<LPARAM>(scan & 0xFF) << 16);
    if (extended) lp |= (1LL << 24);
    if (key_up) lp |= (1LL << 30) | (1LL << 31);
    return lp;
}

static int32_t post_key_to_hwnd(HWND hwnd, uint16_t keycode, uint64_t flags_mask) {
    if (!hwnd || !IsWindow(hwnd)) return 0;
    bool extended = false;
    UINT vk = carbon_keycode_to_vk(keycode, &extended);
    if (vk == 0) return 0;

    bool want_shift = (flags_mask & 0x20000ULL) != 0;
    bool want_ctrl  = (flags_mask & 0x40000ULL) != 0 || (flags_mask & 0x100000ULL) != 0;
    bool want_alt   = (flags_mask & 0x80000ULL) != 0;

    std::vector<UINT> mods;
    if (want_ctrl)  mods.push_back(VK_CONTROL);
    if (want_alt)   mods.push_back(VK_MENU);
    if (want_shift) mods.push_back(VK_SHIFT);

    for (UINT mvk : mods) {
        PostMessageW(hwnd, WM_KEYDOWN, mvk, make_key_lparam(mvk, false, false));
    }
    BOOL ok1 = PostMessageW(hwnd, want_alt ? WM_SYSKEYDOWN : WM_KEYDOWN, vk, make_key_lparam(vk, false, extended));
    Sleep(10);
    BOOL ok2 = PostMessageW(hwnd, want_alt ? WM_SYSKEYUP : WM_KEYUP, vk, make_key_lparam(vk, true, extended));
    for (auto it = mods.rbegin(); it != mods.rend(); ++it) {
        PostMessageW(hwnd, WM_KEYUP, *it, make_key_lparam(*it, true, false));
    }
    return (ok1 && ok2) ? 1 : 0;
}

} // namespace

// ============================================================================
// Direct UIA & background input implementations (win_direct_*)
// ============================================================================

int32_t win_direct_ax_web_area_rect(
    uint32_t wid, int32_t pid, const std::string &title,
    double *out_x, double *out_y, double *out_w, double *out_h
) {
    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd) return 0;
    IUIAutomationTreeWalker *walker = nullptr;
    IUIAutomation *uia = get_uia(&walker);
    if (!uia || !walker) return 0;

    ComPtr<IUIAutomationElement> win_el;
    ComPtr<IUIAutomationElement> doc = find_content_root(hwnd, "content", uia, walker, &win_el);
    if (!doc) return 0;

    // If find_content_root fell back to the window itself and it's a Chromium window,
    // double-check we actually found a Document control.
    CONTROLTYPEID ct = 0;
    if (SUCCEEDED(doc->get_CurrentControlType(&ct)) && ct != UIA_DocumentControlTypeId && is_chromium_window(hwnd)) {
        return 0;
    }

    RECT r{};
    if (!get_el_rect(doc.get(), &r)) return 0;
    if (out_x) *out_x = static_cast<double>(r.left);
    if (out_y) *out_y = static_cast<double>(r.top);
    if (out_w) *out_w = static_cast<double>(r.right - r.left);
    if (out_h) *out_h = static_cast<double>(r.bottom - r.top);
    return 1;
}

std::string win_direct_ax_tree(
    uint32_t wid, int32_t pid, const std::string &title,
    const std::string &scope_in, int32_t interactive_only,
    const std::string &filter, int32_t max_depth, int32_t max_nodes
) {
    LARGE_INTEGER t0{};
    QueryPerformanceCounter(&t0);

    std::string scope = scope_in.empty() ? "content" : scope_in;
    if (max_depth <= 0) max_depth = 28;
    if (max_nodes <= 0) max_nodes = 400;

    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd) return std::string();

    IUIAutomationTreeWalker *walker = nullptr;
    IUIAutomation *uia = get_uia(&walker);
    if (!uia || !walker) return std::string();

    ComPtr<IUIAutomationElement> root = find_content_root(hwnd, scope, uia, walker);
    if (!root) return std::string();

    std::vector<std::string> filter_parts = split_pipe_lower(filter);
    std::unordered_map<std::string, SnapshotEntry> snap_entries;
    std::vector<std::string> node_jsons;
    node_jsons.reserve(static_cast<size_t>(std::min(max_nodes, 256)));

    int walked = 0;
    int id_counter = 0;

    struct WalkCtx {
        IUIAutomationTreeWalker *walker;
        const std::vector<std::string> &filter_parts;
        int32_t interactive_only;
        int32_t max_depth;
        int32_t max_nodes;
        int &walked;
        int &id_counter;
        std::unordered_map<std::string, SnapshotEntry> &snap_entries;
        std::vector<std::string> &node_jsons;

        void visit(IUIAutomationElement *el, int depth) {
            if (!el || depth > max_depth || static_cast<int>(node_jsons.size()) >= max_nodes || walked > 6000) {
                return;
            }
            ++walked;

            CONTROLTYPEID ct = 0;
            (void)el->get_CurrentControlType(&ct);
            RECT r{};
            bool has_r = get_el_rect(el, &r);
            std::string role = control_type_to_ax_role(ct, el, has_r ? &r : nullptr);
            if (role == "AXMenuBar") return;

            std::string name = get_el_name(el);
            std::string help = get_el_help(el);
            std::string val = get_el_value(el);

            bool has_content = !name.empty() || !help.empty() || !val.empty();
            bool role_inter = is_interactive_role(role);
            bool is_row_role = (role == "AXRow" || role == "AXOutlineRow");

            bool filter_passed = true;
            bool role_matched_filter = false;
            if (!filter_parts.empty()) {
                std::string role_low = bgcua_to_lower_ascii(role);
                std::string aria_low = bgcua_to_lower_ascii(get_el_aria_role(el));
                for (const auto &p : filter_parts) {
                    if (contains_ci(role_low, p) || (!aria_low.empty() && contains_ci(aria_low, p))) {
                        role_matched_filter = true;
                        break;
                    }
                }
                if (!role_matched_filter) {
                    std::string hay = role_low + " " + aria_low + " " +
                                      bgcua_to_lower_ascii(name) + " " +
                                      bgcua_to_lower_ascii(help) + " " +
                                      bgcua_to_lower_ascii(val);
                    filter_passed = false;
                    for (const auto &p : filter_parts) {
                        if (contains_ci(hay, p)) {
                            filter_passed = true;
                            break;
                        }
                    }
                }
            }

            if (filter_passed) {
                bool is_inter = role_inter;
                if (!is_inter && (interactive_only || !has_content)) {
                    is_inter = element_has_action(el);
                }
                bool include = false;
                if (interactive_only) {
                    include = is_inter || (is_row_role && role_matched_filter);
                } else {
                    include = is_inter || (has_content && role != "AXGroup") || (is_row_role && role_matched_filter);
                }
                if (include) {
                    ++id_counter;
                    std::string nid = "n" + std::to_string(id_counter);
                    std::string info = build_node_info_json(el, nid, role, name, help, val, r, has_r, depth);
                    node_jsons.push_back(info);
                    el->AddRef();
                    snap_entries.emplace(nid, SnapshotEntry{el, std::move(info)});
                }
            }

            if (depth < max_depth && static_cast<int>(node_jsons.size()) < max_nodes) {
                ComPtr<IUIAutomationElement> child;
                if (SUCCEEDED(walker->GetFirstChildElement(el, child.put())) && child) {
                    while (child && static_cast<int>(node_jsons.size()) < max_nodes && walked <= 6000) {
                        visit(child.get(), depth + 1);
                        ComPtr<IUIAutomationElement> next;
                        if (FAILED(walker->GetNextSiblingElement(child.get(), next.put()))) break;
                        child = std::move(next);
                    }
                }
            }
        }
    };

    WalkCtx ctx{walker, filter_parts, interactive_only, max_depth, max_nodes, walked, id_counter, snap_entries, node_jsons};
    ctx.visit(root.get(), 0);

    std::string snap_id = store_snapshot(std::move(snap_entries));
    double elapsed = get_elapsed_ms(t0);

    std::string out = "{\"snapshotId\":\"" + bgcua_json_escape(snap_id) + "\"";
    out += ",\"wid\":" + std::to_string(wid);
    out += ",\"pid\":" + std::to_string(pid);
    out += ",\"title\":\"" + bgcua_json_escape(title) + "\"";
    out += ",\"scope\":\"" + bgcua_json_escape(scope) + "\"";
    out += ",\"elapsedMs\":" + format_f64(elapsed);
    out += ",\"totalWalked\":" + std::to_string(walked);
    out += ",\"nodeCount\":" + std::to_string(node_jsons.size());
    out += ",\"returned\":" + std::to_string(node_jsons.size());
    out += ",\"nodes\":[";
    for (size_t i = 0; i < node_jsons.size(); ++i) {
        if (i > 0) out += ',';
        out += node_jsons[i];
    }
    out += "]}";
    return out;
}

std::string win_direct_ax_read_text(
    uint32_t wid, int32_t pid, const std::string &title,
    const std::string &scope_in, int32_t max_chars
) {
    std::string scope = scope_in.empty() ? "content" : scope_in;
    if (max_chars < 1) max_chars = 1;

    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd) return std::string();

    IUIAutomationTreeWalker *walker = nullptr;
    IUIAutomation *uia = get_uia(&walker);
    if (!uia || !walker) return std::string();

    ComPtr<IUIAutomationElement> root = find_content_root(hwnd, scope, uia, walker);
    if (!root) return std::string();

    std::string out_text;
    out_text.reserve(static_cast<size_t>(std::min(max_chars, 8192)));
    int walked = 0;
    bool truncated = false;

    auto emit_line = [&](const std::string &raw_line) {
        std::string line = trim_utf8(raw_line);
        if (line.empty()) return;
        // Collapse internal runs of ASCII whitespace
        std::string clean;
        clean.reserve(line.size());
        bool prev_ws = false;
        for (char c : line) {
            unsigned char uc = static_cast<unsigned char>(c);
            if (uc == ' ' || uc == '\t' || uc == '\r' || uc == '\n') {
                if (!prev_ws && !clean.empty()) {
                    clean.push_back(' ');
                    prev_ws = true;
                }
            } else {
                clean.push_back(c);
                prev_ws = false;
            }
        }
        if (clean.empty()) return;
        if (!out_text.empty()) {
            if (static_cast<int>(out_text.size()) + 1 >= max_chars) {
                truncated = true;
                return;
            }
            out_text.push_back('\n');
        }
        int avail = max_chars - static_cast<int>(out_text.size());
        if (avail <= 0) {
            truncated = true;
            return;
        }
        if (static_cast<int>(clean.size()) > avail) {
            out_text.append(clean.data(), static_cast<size_t>(avail));
            truncated = true;
        } else {
            out_text.append(clean);
        }
    };

    struct TextCtx {
        IUIAutomationTreeWalker *walker;
        int32_t max_chars;
        int &walked;
        bool &truncated;
        const std::string &out_text;
        decltype(emit_line) &emit;

        void visit(IUIAutomationElement *el, int depth) {
            if (!el || truncated || depth > 80) return;
            ++walked;
            if (static_cast<int>(out_text.size()) >= max_chars || walked > 40000) {
                truncated = true;
                return;
            }

            CONTROLTYPEID ct = 0;
            (void)el->get_CurrentControlType(&ct);
            if (ct == UIA_MenuBarControlTypeId) return;

            std::string role = control_type_to_ax_role(ct, el, nullptr);

            // Form inputs & selects: always emit Name: Value (or Value / Name) so Quickbase forms are completely readable!
            if (ct == UIA_EditControlTypeId || ct == UIA_ComboBoxControlTypeId ||
                ct == UIA_CheckBoxControlTypeId || ct == UIA_RadioButtonControlTypeId ||
                ct == UIA_SpinnerControlTypeId) {
                std::string name = get_el_name(el);
                std::string val;
                if (role == "AXSecureTextField") {
                    val = "";
                } else {
                    val = get_el_value(el);
                }
                if (!name.empty() && !val.empty()) {
                    emit(name + ": " + val);
                } else if (!val.empty()) {
                    emit(val);
                } else if (!name.empty()) {
                    emit(name);
                }
                // Still skip ComboBox popup child noise unless needed
                if (ct == UIA_EditControlTypeId || ct == UIA_ComboBoxControlTypeId ||
                    ct == UIA_CheckBoxControlTypeId || ct == UIA_RadioButtonControlTypeId) {
                    return;
                }
            }

            if (ct == UIA_TextControlTypeId || ct == UIA_HeaderItemControlTypeId) {
                std::string name = get_el_name(el);
                if (name.empty()) name = get_el_value(el);
                if (!name.empty()) emit(name);
                return;
            }

            // Recurse children first to preserve reading order
            size_t before_len = out_text.size();
            ComPtr<IUIAutomationElement> child;
            bool had_children = false;
            if (SUCCEEDED(walker->GetFirstChildElement(el, child.put())) && child) {
                had_children = true;
                while (child && !truncated && walked <= 40000) {
                    visit(child.get(), depth + 1);
                    ComPtr<IUIAutomationElement> next;
                    if (FAILED(walker->GetNextSiblingElement(child.get(), next.put()))) break;
                    child = std::move(next);
                }
            }

            // Leaf label / button / link / tab / menu item / heading fallback
            if (out_text.size() == before_len && !truncated) {
                if (ct == UIA_ButtonControlTypeId || ct == UIA_HyperlinkControlTypeId ||
                    ct == UIA_TabItemControlTypeId || ct == UIA_MenuItemControlTypeId ||
                    ct == UIA_ListItemControlTypeId || ct == UIA_DataItemControlTypeId ||
                    (ct == UIA_ImageControlTypeId && !had_children)) {
                    std::string name = get_el_name(el);
                    if (!name.empty()) emit(name);
                }
            }
        }
    };

    TextCtx ctx{walker, max_chars, walked, truncated, out_text, emit_line};
    ctx.visit(root.get(), 0);

    std::string out = "{\"ok\":true,\"text\":\"" + bgcua_json_escape(out_text) +
                      "\",\"truncated\":" + (truncated ? "true" : "false") + "}";
    return out;
}

std::string win_direct_ax_lookup(const std::string &snapshot_id, const std::string &node_id) {
    if (node_id.empty()) return "{\"found\":false}";
    ComPtr<IUIAutomationElement> el;
    std::string info_json;
    {
        std::lock_guard<std::mutex> lock(g_cache_mu);
        auto try_snap = [&](const std::string &sid) -> bool {
            auto sit = g_snapshots.find(sid);
            if (sit == g_snapshots.end()) return false;
            auto nit = sit->second.find(node_id);
            if (nit == sit->second.end() || !nit->second.el) return false;
            nit->second.el->AddRef();
            el.reset(nit->second.el);
            info_json = nit->second.info_json;
            return true;
        };

        bool found = false;
        if (!snapshot_id.empty()) {
            found = try_snap(snapshot_id);
        }
        if (!found && !g_snapshot_order.empty()) {
            found = try_snap(g_snapshot_order.back());
        }
        if (!found) {
            return "{\"found\":false}";
        }
    }

    uint64_t h = retain_handle(el.get());
    return "{\"found\":true,\"handle\":" + std::to_string(h) + ",\"info\":" + info_json + "}";
}

std::string win_direct_ax_find_live(
    uint32_t wid, int32_t pid, const std::string &title,
    const std::string &scope_in, const std::string &role_q,
    const std::string &text_q, const std::string &exact_q, int32_t nth
) {
    std::string scope = scope_in.empty() ? "content" : scope_in;
    if (nth < 0) nth = 0;

    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd) return "{\"found\":false}";

    IUIAutomationTreeWalker *walker = nullptr;
    IUIAutomation *uia = get_uia(&walker);
    if (!uia || !walker) return "{\"found\":false}";

    ComPtr<IUIAutomationElement> root = find_content_root(hwnd, scope, uia, walker);
    if (!root) return "{\"found\":false}";

    std::string role_low = bgcua_to_lower_ascii(trim_utf8(role_q));
    std::string text_low = bgcua_to_lower_ascii(text_q);
    std::string exact_low = bgcua_to_lower_ascii(exact_q);
    std::vector<std::string> text_parts = (text_low.find('|') != std::string::npos)
        ? split_pipe_lower(text_low)
        : std::vector<std::string>();

    int match_index = 0;
    int walked = 0;
    ComPtr<IUIAutomationElement> found_el;
    std::string found_info;

    struct FindCtx {
        IUIAutomationTreeWalker *walker;
        const std::string &role_low;
        const std::string &text_low;
        const std::string &exact_low;
        const std::vector<std::string> &text_parts;
        int32_t nth;
        int &match_index;
        int &walked;
        ComPtr<IUIAutomationElement> &found_el;
        std::string &found_info;

        void visit(IUIAutomationElement *el, int depth) {
            if (!el || found_el || depth > 28 || walked > 6000) return;
            ++walked;

            CONTROLTYPEID ct = 0;
            (void)el->get_CurrentControlType(&ct);
            if (ct == UIA_MenuBarControlTypeId) return;

            RECT r{};
            bool has_r = get_el_rect(el, &r);
            std::string ax_role = control_type_to_ax_role(ct, el, has_r ? &r : nullptr);
            std::string aria_role = get_el_aria_role(el);

            bool ok = true;
            if (!role_low.empty() && !role_matches(role_low, ax_role, aria_role)) {
                ok = false;
            }

            std::string name, help, val;
            bool loaded_strs = false;
            auto load_strs = [&]() {
                if (loaded_strs) return;
                loaded_strs = true;
                name = get_el_name(el);
                help = get_el_help(el);
                val = get_el_value(el);
            };

            if (ok && !exact_low.empty()) {
                load_strs();
                bool matched_exact = false;
                if (!name.empty() && bgcua_to_lower_ascii(name) == exact_low) matched_exact = true;
                if (!matched_exact && !help.empty() && bgcua_to_lower_ascii(help) == exact_low) matched_exact = true;
                if (!matched_exact && !val.empty() && bgcua_to_lower_ascii(val) == exact_low) matched_exact = true;
                if (!matched_exact) ok = false;
            }

            if (ok && !text_low.empty()) {
                load_strs();
                std::string aria_props = get_el_aria_props(el);
                std::string hay = bgcua_to_lower_ascii(name) + " " +
                                  bgcua_to_lower_ascii(val) + " " +
                                  bgcua_to_lower_ascii(help) + " " +
                                  bgcua_to_lower_ascii(aria_props);
                if (!contains_ci(hay, text_low)) {
                    bool any_part = false;
                    if (text_parts.size() > 1) {
                        for (const auto &p : text_parts) {
                            if (contains_ci(hay, p)) {
                                any_part = true;
                                break;
                            }
                        }
                    }
                    if (!any_part) ok = false;
                }
            }

            if (ok) {
                if (match_index == nth) {
                    load_strs();
                    el->AddRef();
                    found_el.reset(el);
                    found_info = build_node_info_json(el, "live", ax_role, name, help, val, r, has_r, depth);
                    return;
                }
                ++match_index;
            }

            ComPtr<IUIAutomationElement> child;
            if (SUCCEEDED(walker->GetFirstChildElement(el, child.put())) && child) {
                while (child && !found_el && walked <= 6000) {
                    visit(child.get(), depth + 1);
                    if (found_el) return;
                    ComPtr<IUIAutomationElement> next;
                    if (FAILED(walker->GetNextSiblingElement(child.get(), next.put()))) break;
                    child = std::move(next);
                }
            }
        }
    };

    FindCtx ctx{walker, role_low, text_low, exact_low, text_parts, nth, match_index, walked, found_el, found_info};
    ctx.visit(root.get(), 0);

    if (!found_el) return "{\"found\":false}";
    uint64_t h = retain_handle(found_el.get());
    return "{\"found\":true,\"handle\":" + std::to_string(h) + ",\"info\":" + found_info + "}";
}

void win_direct_ax_release(uint64_t el_handle) {
    if (el_handle == 0) return;
    IUIAutomationElement *to_release = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_cache_mu);
        auto it = g_handles.find(el_handle);
        if (it != g_handles.end()) {
            to_release = it->second.el;
            g_handles.erase(it);
        }
    }
    if (to_release) to_release->Release();
}

std::string win_direct_ax_press(uint64_t el_handle) {
    ComPtr<IUIAutomationElement> el = get_handle_el(el_handle);
    if (!el) return "{\"ok\":false,\"actionUsed\":\"none\",\"error\":-1}";
    PressResult pr = invoke_element(el.get());
    return "{\"ok\":" + std::string(pr.ok ? "true" : "false") +
           ",\"actionUsed\":\"" + bgcua_json_escape(pr.action_used) +
           "\",\"error\":" + std::to_string(pr.error) + "}";
}

std::string win_direct_ax_select(uint64_t el_handle, int32_t selected) {
    ComPtr<IUIAutomationElement> el = get_handle_el(el_handle);
    if (!el) return "{\"ok\":false,\"method\":\"uia:none\",\"error\":-1}";

    // 1. SelectionItemPattern
    {
        ComPtr<IUIAutomationSelectionItemPattern> sip;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(sip.put()))) && sip) {
            HRESULT hr = selected ? sip->Select() : sip->RemoveFromSelection();
            if (SUCCEEDED(hr)) {
                return "{\"ok\":true,\"method\":\"uia:SelectionItem\",\"error\":0}";
            }
        }
    }

    // 2. TogglePattern (check current state vs requested `selected`)
    {
        ComPtr<IUIAutomationTogglePattern> tp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(tp.put()))) && tp) {
            ToggleState st = ToggleState_Off;
            if (SUCCEEDED(tp->get_CurrentToggleState(&st))) {
                bool is_on = (st == ToggleState_On);
                bool want_on = (selected != 0);
                if (is_on == want_on) {
                    return "{\"ok\":true,\"method\":\"uia:Toggle\",\"error\":0}";
                }
                HRESULT hr = tp->Toggle();
                if (SUCCEEDED(hr)) {
                    return "{\"ok\":true,\"method\":\"uia:Toggle\",\"error\":0}";
                }
            }
        }
    }

    return "{\"ok\":false,\"method\":\"uia:none\",\"error\":-1}";
}

// Note: Matches src/executor.blood & src/vcard_vault.blood & macos_bridge.m contract:
// returns 0 on success (kAXErrorSuccess), non-zero (-1) on failure!
int32_t win_direct_ax_set_value(uint64_t el_handle, const std::string &val) {
    ComPtr<IUIAutomationElement> el = get_handle_el(el_handle);
    if (!el) return -1;
    IUIAutomation *uia = get_uia();
    std::wstring wval = bgcua_utf8_to_wstr(val);

    CONTROLTYPEID ct = 0;
    (void)el->get_CurrentControlType(&ct);

    if (ct == UIA_ComboBoxControlTypeId) {
        if (uia && try_select_combo_option(uia, el.get(), val)) return 0;
        if (try_value_pattern_set(el.get(), wval)) return 0;
        if (try_legacy_pattern_set(el.get(), wval)) return 0;
        return -1;
    }

    // Primary: ValuePattern::SetValue (updates DOM input/textarea + fires input/change with zero focus steal)
    if (try_value_pattern_set(el.get(), wval)) return 0;

    // Secondary: option selection (custom ARIA combobox/listbox)
    if (uia && try_select_combo_option(uia, el.get(), val)) return 0;

    // Fallback: LegacyIAccessiblePattern::SetValue
    if (try_legacy_pattern_set(el.get(), wval)) return 0;

    return -1;
}

int32_t win_direct_ax_focus(uint64_t el_handle) {
    ComPtr<IUIAutomationElement> el = get_handle_el(el_handle);
    if (!el) return 0;
    // NEVER steal focus: only call SetFocus() if element's top-level window is already foreground.
    HWND top = get_el_top_hwnd(el.get());
    HWND fg = GetForegroundWindow();
    if (top && fg && top == fg) {
        return SUCCEEDED(el->SetFocus()) ? 1 : 0;
    }
    return 1;
}

int32_t win_direct_ax_focus_in_web(uint32_t wid, int32_t pid, const std::string &title, uint64_t el_handle) {
    ComPtr<IUIAutomationElement> el = get_handle_el(el_handle);
    if (!el) return 0;
    // NEVER steal focus: only call SetFocus() if target window is already foreground.
    HWND hwnd = win_find_hwnd(wid, pid, title);
    HWND fg = GetForegroundWindow();
    if (hwnd && fg && hwnd == fg) {
        return SUCCEEDED(el->SetFocus()) ? 1 : 0;
    }
    return 1;
}

int32_t win_direct_ax_element_pid(uint64_t el_handle) {
    HandleEntry meta;
    ComPtr<IUIAutomationElement> el = get_handle_el(el_handle, &meta);
    if (!el) return 0;
    int32_t live_pid = get_el_pid(el.get());
    return live_pid > 0 ? live_pid : meta.pid;
}

int32_t win_direct_ax_element_rect(
    uint64_t el_handle, double *out_x, double *out_y, double *out_w, double *out_h
) {
    HandleEntry meta;
    ComPtr<IUIAutomationElement> el = get_handle_el(el_handle, &meta);
    if (!el) return 0;
    RECT r{};
    if (!get_el_rect(el.get(), &r)) {
        if (!meta.has_rect) return 0;
        r = meta.rect;
    }
    if (out_x) *out_x = static_cast<double>(r.left);
    if (out_y) *out_y = static_cast<double>(r.top);
    if (out_w) *out_w = static_cast<double>(r.right - r.left);
    if (out_h) *out_h = static_cast<double>(r.bottom - r.top);
    return 1;
}

int32_t win_direct_ax_pid_at_point(int32_t win_pid, double x, double y) {
    IUIAutomation *uia = get_uia();
    if (!uia) return win_pid;
    POINT pt{static_cast<LONG>(llround(x)), static_cast<LONG>(llround(y))};
    ComPtr<IUIAutomationElement> el;
    if (SUCCEEDED(uia->ElementFromPoint(pt, el.put())) && el) {
        int32_t pid = get_el_pid(el.get());
        if (pid > 0) return pid;
    }
    return win_pid;
}

int32_t win_direct_ax_close_window(uint32_t wid, int32_t pid, const std::string &title) {
    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd || !IsWindow(hwnd)) return 0;
    return PostMessageW(hwnd, WM_CLOSE, 0, 0) ? 1 : 0;
}

std::string win_direct_ax_web_status(uint32_t wid, int32_t pid, const std::string &title) {
    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd) return "{\"found\":false,\"loading\":false,\"loaded\":false,\"url\":\"\",\"title\":\"\"}";
    IUIAutomationTreeWalker *walker = nullptr;
    IUIAutomation *uia = get_uia(&walker);
    if (!uia || !walker) return "{\"found\":false,\"loading\":false,\"loaded\":false,\"url\":\"\",\"title\":\"\"}";

    ComPtr<IUIAutomationElement> doc = find_content_root(hwnd, "content", uia, walker);
    if (!doc) return "{\"found\":false,\"loading\":false,\"loaded\":false,\"url\":\"\",\"title\":\"\"}";

    CONTROLTYPEID ct = 0;
    if (SUCCEEDED(doc->get_CurrentControlType(&ct)) && ct != UIA_DocumentControlTypeId) {
        return "{\"found\":false,\"loading\":false,\"loaded\":false,\"url\":\"\",\"title\":\"\"}";
    }

    std::string url = get_el_value_raw_url(doc.get());
    std::string doc_title = get_el_name(doc.get());
    if (doc_title.empty()) doc_title = title;

    return "{\"found\":true,\"loading\":false,\"loaded\":true,\"url\":\"" +
           bgcua_json_escape(url) + "\",\"title\":\"" +
           bgcua_json_escape(doc_title) + "\"}";
}

int32_t win_direct_ax_scroll(
    uint32_t wid, int32_t pid, const std::string &title, int32_t delta_y, int32_t delta_x
) {
    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd || !IsWindow(hwnd)) return 0;

    IUIAutomationTreeWalker *walker = nullptr;
    IUIAutomation *uia = get_uia(&walker);
    if (uia && walker) {
        ComPtr<IUIAutomationElement> root = find_content_root(hwnd, "content", uia, walker);
        if (root) {
            auto try_scroll_el = [&](IUIAutomationElement *el) -> bool {
                ComPtr<IUIAutomationScrollPattern> sp;
                if (FAILED(el->GetCurrentPatternAs(UIA_ScrollPatternId, IID_PPV_ARGS(sp.put()))) || !sp) {
                    return false;
                }
                ScrollAmount v_amt = ScrollAmount_NoAmount;
                ScrollAmount h_amt = ScrollAmount_NoAmount;
                if (delta_y < 0) {
                    v_amt = (delta_y <= -300) ? ScrollAmount_LargeIncrement : ScrollAmount_SmallIncrement;
                } else if (delta_y > 0) {
                    v_amt = (delta_y >= 300) ? ScrollAmount_LargeDecrement : ScrollAmount_SmallDecrement;
                }
                if (delta_x < 0) {
                    h_amt = (delta_x <= -300) ? ScrollAmount_LargeIncrement : ScrollAmount_SmallIncrement;
                } else if (delta_x > 0) {
                    h_amt = (delta_x >= 300) ? ScrollAmount_LargeDecrement : ScrollAmount_SmallDecrement;
                }
                if (v_amt == ScrollAmount_NoAmount && h_amt == ScrollAmount_NoAmount) return true;
                return SUCCEEDED(sp->Scroll(h_amt, v_amt));
            };

            if (try_scroll_el(root.get())) return 1;

            // Search for a scrollable descendant (bounded)
            VARIANT var_scroll;
            VariantInit(&var_scroll);
            var_scroll.vt = VT_BOOL;
            var_scroll.boolVal = VARIANT_TRUE;
            ComPtr<IUIAutomationCondition> cond;
            if (SUCCEEDED(uia->CreatePropertyCondition(UIA_IsScrollPatternAvailablePropertyId, var_scroll, cond.put())) && cond) {
                ComPtr<IUIAutomationElement> sc;
                if (SUCCEEDED(root->FindFirst(TreeScope_Descendants, cond.get(), sc.put())) && sc) {
                    if (try_scroll_el(sc.get())) return 1;
                }
            }
            VariantClear(&var_scroll);
        }
    }

    // Fallback: PostMessageW WM_MOUSEWHEEL / WM_MOUSEHWHEEL to deepest child at window center
    RECT wr{};
    if (!GetWindowRect(hwnd, &wr)) return 0;
    POINT pt{(wr.left + wr.right) / 2, (wr.top + wr.bottom) / 2};
    HWND target = find_deepest_child_at_screen_pt(hwnd, pt);
    LPARAM lp = MAKELPARAM(static_cast<SHORT>(pt.x), static_cast<SHORT>(pt.y));
    BOOL ok = TRUE;
    if (delta_y != 0) {
        int wheel = std::max(-32000, std::min(32000, delta_y));
        ok = PostMessageW(target, WM_MOUSEWHEEL, MAKEWPARAM(0, static_cast<SHORT>(wheel)), lp);
    }
    if (delta_x != 0) {
        int hwheel = std::max(-32000, std::min(32000, delta_x));
        ok = PostMessageW(target, WM_MOUSEHWHEEL, MAKEWPARAM(0, static_cast<SHORT>(hwheel)), lp) && ok;
    }
    return ok ? 1 : 0;
}

std::string win_direct_ax_click_at(
    uint32_t wid, int32_t pid, const std::string &title, double gx, double gy
) {
    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd || !IsWindow(hwnd)) return "{\"ok\":false}";

    POINT pt{static_cast<LONG>(llround(gx)), static_cast<LONG>(llround(gy))};
    DWORD target_pid = 0;
    GetWindowThreadProcessId(hwnd, &target_pid);

    IUIAutomation *uia = get_uia();
    if (uia) {
        ComPtr<IUIAutomationElement> hit;
        if (SUCCEEDED(uia->ElementFromPoint(pt, hit.put())) && hit) {
            int32_t hit_pid = get_el_pid(hit.get());
            HWND hit_top = get_el_top_hwnd(hit.get());
            bool same_win = (hit_top == hwnd) || (hit_top == nullptr && hit_pid == static_cast<int32_t>(target_pid));
            if (same_win) {
                CONTROLTYPEID ct = 0;
                (void)hit->get_CurrentControlType(&ct);
                if (ct != UIA_DocumentControlTypeId && ct != UIA_WindowControlTypeId) {
                    PressResult pr = invoke_element(hit.get());
                    if (pr.ok) {
                        std::string role = control_type_to_ax_role(ct, hit.get(), nullptr);
                        return "{\"ok\":true,\"role\":\"" + bgcua_json_escape(role) +
                               "\",\"actionUsed\":\"" + bgcua_json_escape(pr.action_used) +
                               "\",\"error\":0}";
                    }
                }
            }
        }
    }

    // Fallback: PostMessageW left click at client coords (zero focus steal)
    HWND target = find_deepest_child_at_screen_pt(hwnd, pt);
    POINT cpt = pt;
    if (!ScreenToClient(target, &cpt)) return "{\"ok\":false}";
    LPARAM lp = MAKELPARAM(static_cast<SHORT>(cpt.x), static_cast<SHORT>(cpt.y));
    PostMessageW(target, WM_MOUSEMOVE, 0, lp);
    BOOL ok1 = PostMessageW(target, WM_LBUTTONDOWN, MK_LBUTTON, lp);
    Sleep(15);
    BOOL ok2 = PostMessageW(target, WM_LBUTTONUP, 0, lp);
    if (ok1 && ok2) {
        return "{\"ok\":true,\"role\":\"AXElement\",\"actionUsed\":\"PostMessageClick\",\"error\":0}";
    }
    return "{\"ok\":false}";
}

int32_t win_direct_click_at(
    int32_t pid, uint32_t wid, double x, double y,
    int32_t right, int32_t double_click, int32_t primer
) {
    HWND hwnd = win_find_hwnd(wid, pid, "");
    if (!hwnd || !IsWindow(hwnd)) return 0;

    POINT pt{static_cast<LONG>(llround(x)), static_cast<LONG>(llround(y))};
    HWND target = find_deepest_child_at_screen_pt(hwnd, pt);
    POINT cpt = pt;
    if (!ScreenToClient(target, &cpt)) return 0;
    LPARAM lp = MAKELPARAM(static_cast<SHORT>(cpt.x), static_cast<SHORT>(cpt.y));

    UINT down_msg = right ? WM_RBUTTONDOWN : WM_LBUTTONDOWN;
    UINT up_msg   = right ? WM_RBUTTONUP   : WM_LBUTTONUP;
    UINT dbl_msg  = right ? WM_RBUTTONDBLCLK : WM_LBUTTONDBLCLK;
    WPARAM btn_flag = right ? MK_RBUTTON : MK_LBUTTON;

    (void)primer;
    PostMessageW(target, WM_MOUSEMOVE, 0, lp);
    Sleep(8);
    BOOL ok1 = PostMessageW(target, down_msg, btn_flag, lp);
    Sleep(18);
    BOOL ok2 = PostMessageW(target, up_msg, 0, lp);
    if (double_click) {
        Sleep(30);
        ok1 = PostMessageW(target, dbl_msg, btn_flag, lp) && ok1;
        Sleep(18);
        ok2 = PostMessageW(target, up_msg, 0, lp) && ok2;
    }
    return (ok1 && ok2) ? 1 : 0;
}

int32_t win_direct_scroll_at(
    int32_t pid, uint32_t wid, double x, double y, int32_t delta_y, int32_t delta_x
) {
    HWND hwnd = win_find_hwnd(wid, pid, "");
    if (!hwnd || !IsWindow(hwnd)) return 0;

    POINT pt{static_cast<LONG>(llround(x)), static_cast<LONG>(llround(y))};
    HWND target = find_deepest_child_at_screen_pt(hwnd, pt);
    LPARAM lp = MAKELPARAM(static_cast<SHORT>(pt.x), static_cast<SHORT>(pt.y));
    BOOL ok = TRUE;
    if (delta_y != 0) {
        int wheel = std::max(-32000, std::min(32000, delta_y));
        ok = PostMessageW(target, WM_MOUSEWHEEL, MAKEWPARAM(0, static_cast<SHORT>(wheel)), lp);
    }
    if (delta_x != 0) {
        int hwheel = std::max(-32000, std::min(32000, delta_x));
        ok = PostMessageW(target, WM_MOUSEHWHEEL, MAKEWPARAM(0, static_cast<SHORT>(hwheel)), lp) && ok;
    }
    return ok ? 1 : 0;
}

int32_t win_direct_type_text(int32_t pid, uint32_t wid, const std::string &text) {
    HWND hwnd = win_find_hwnd(wid, pid, "");
    if (!hwnd || !IsWindow(hwnd)) return 0;
    HWND target = find_preferred_input_hwnd(hwnd);
    std::wstring ws = bgcua_utf8_to_wstr(text);
    for (wchar_t ch : ws) {
        if (ch == L'\n') {
            if (!PostMessageW(target, WM_CHAR, static_cast<WPARAM>(L'\r'), 1)) return 0;
        } else {
            if (!PostMessageW(target, WM_CHAR, static_cast<WPARAM>(ch), 1)) return 0;
        }
        Sleep(2);
    }
    return 1;
}

int32_t win_direct_press_key(int32_t pid, uint32_t wid, uint16_t keycode, uint64_t flags_mask) {
    HWND hwnd = win_find_hwnd(wid, pid, "");
    return post_key_to_hwnd(find_preferred_input_hwnd(hwnd), keycode, flags_mask);
}

int32_t win_direct_press_key_bg(
    int32_t pid, uint32_t wid, const std::string &title, uint16_t keycode, uint64_t flags_mask
) {
    HWND hwnd = win_find_hwnd(wid, pid, title);
    if (!hwnd || !IsWindow(hwnd)) return 0;

    // Never disrupt the user if they are actively working in a DIFFERENT window of the same PID!
    HWND fg = GetForegroundWindow();
    if (fg && fg != hwnd) {
        DWORD fg_pid = 0;
        GetWindowThreadProcessId(fg, &fg_pid);
        if (fg_pid != 0 && static_cast<int32_t>(fg_pid) == pid) {
            return -2;
        }
    }

    return post_key_to_hwnd(find_preferred_input_hwnd(hwnd), keycode, flags_mask);
}

// ============================================================================
// Public C ABI wrappers (bgcua_sys_*) with Session-0 -> Session-1 RPC forwarding
// ============================================================================

extern "C" {

int32_t bgcua_sys_ax_web_area_rect(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    double *out_x, double *out_y, double *out_w, double *out_h
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) + "\"}";
        std::string resp;
        if (!bgcua_s1_rpc("ax_web_area_rect", args, resp)) return 0;
        bool ok = false;
        if (!bgcua_json_get_bool(resp, "ok", ok) || !ok) return 0;
        if (out_x) *out_x = parse_json_f64_or(resp, "x", 0.0);
        if (out_y) *out_y = parse_json_f64_or(resp, "y", 0.0);
        if (out_w) *out_w = parse_json_f64_or(resp, "w", 0.0);
        if (out_h) *out_h = parse_json_f64_or(resp, "h", 0.0);
        return 1;
    }
    return win_direct_ax_web_area_rect(wid, pid, title, out_x, out_y, out_w, out_h);
}

uint64_t bgcua_sys_ax_tree(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *scope_ptr, size_t scope_len,
    int32_t interactive_only,
    const uint8_t *filter_ptr, size_t filter_len,
    int32_t max_depth, int32_t max_nodes
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string scope = bgcua_slice_to_str(scope_ptr, scope_len);
    std::string filter = bgcua_slice_to_str(filter_ptr, filter_len);
    std::string res;
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) +
                           "\",\"scope\":\"" + bgcua_json_escape(scope) +
                           "\",\"interactive_only\":" + std::to_string(interactive_only) +
                           ",\"filter\":\"" + bgcua_json_escape(filter) +
                           "\",\"max_depth\":" + std::to_string(max_depth) +
                           ",\"max_nodes\":" + std::to_string(max_nodes) + "}";
        if (!bgcua_s1_rpc("ax_tree", args, res)) return 0;
    } else {
        res = win_direct_ax_tree(wid, pid, title, scope, interactive_only, filter, max_depth, max_nodes);
    }
    return res.empty() ? 0 : bgcua_alloc_str(res);
}

uint64_t bgcua_sys_ax_read_text(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *scope_ptr, size_t scope_len,
    int32_t max_chars
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string scope = bgcua_slice_to_str(scope_ptr, scope_len);
    std::string res;
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) +
                           "\",\"scope\":\"" + bgcua_json_escape(scope) +
                           "\",\"max_chars\":" + std::to_string(max_chars) + "}";
        if (!bgcua_s1_rpc("ax_read_text", args, res)) return 0;
    } else {
        res = win_direct_ax_read_text(wid, pid, title, scope, max_chars);
    }
    return res.empty() ? 0 : bgcua_alloc_str(res);
}

uint64_t bgcua_sys_ax_lookup(
    const uint8_t *snap_ptr, size_t snap_len,
    const uint8_t *node_ptr, size_t node_len
) {
    std::string snap = bgcua_slice_to_str(snap_ptr, snap_len);
    std::string node = bgcua_slice_to_str(node_ptr, node_len);
    std::string res;
    if (bgcua_is_session0()) {
        std::string args = "{\"snapshot_id\":\"" + bgcua_json_escape(snap) +
                           "\",\"node_id\":\"" + bgcua_json_escape(node) + "\"}";
        if (!bgcua_s1_rpc("ax_lookup", args, res)) return 0;
    } else {
        res = win_direct_ax_lookup(snap, node);
    }
    return res.empty() ? 0 : bgcua_alloc_str(res);
}

uint64_t bgcua_sys_ax_find_live(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *scope_ptr, size_t scope_len,
    const uint8_t *role_ptr, size_t role_len,
    const uint8_t *text_ptr, size_t text_len,
    const uint8_t *exact_ptr, size_t exact_len,
    int32_t nth
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string scope = bgcua_slice_to_str(scope_ptr, scope_len);
    std::string role = bgcua_slice_to_str(role_ptr, role_len);
    std::string text = bgcua_slice_to_str(text_ptr, text_len);
    std::string exact = bgcua_slice_to_str(exact_ptr, exact_len);
    std::string res;
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) +
                           "\",\"scope\":\"" + bgcua_json_escape(scope) +
                           "\",\"role\":\"" + bgcua_json_escape(role) +
                           "\",\"text\":\"" + bgcua_json_escape(text) +
                           "\",\"exact_text\":\"" + bgcua_json_escape(exact) +
                           "\",\"nth\":" + std::to_string(nth) + "}";
        if (!bgcua_s1_rpc("ax_find_live", args, res)) return 0;
    } else {
        res = win_direct_ax_find_live(wid, pid, title, scope, role, text, exact, nth);
    }
    return res.empty() ? 0 : bgcua_alloc_str(res);
}

void bgcua_sys_ax_release(uint64_t el_handle) {
    if (bgcua_is_session0()) {
        std::string args = "{\"el_handle\":" + std::to_string(el_handle) + "}";
        std::string resp;
        (void)bgcua_s1_rpc("ax_release", args, resp);
        return;
    }
    win_direct_ax_release(el_handle);
}

uint64_t bgcua_sys_ax_press(uint64_t el_handle) {
    std::string res;
    if (bgcua_is_session0()) {
        std::string args = "{\"el_handle\":" + std::to_string(el_handle) + "}";
        if (!bgcua_s1_rpc("ax_press", args, res)) return 0;
    } else {
        res = win_direct_ax_press(el_handle);
    }
    return res.empty() ? 0 : bgcua_alloc_str(res);
}

uint64_t bgcua_sys_ax_select(uint64_t el_handle, int32_t selected) {
    std::string res;
    if (bgcua_is_session0()) {
        std::string args = "{\"el_handle\":" + std::to_string(el_handle) +
                           ",\"selected\":" + std::to_string(selected) + "}";
        if (!bgcua_s1_rpc("ax_select", args, res)) return 0;
    } else {
        res = win_direct_ax_select(el_handle, selected);
    }
    return res.empty() ? 0 : bgcua_alloc_str(res);
}

int32_t bgcua_sys_ax_set_value(uint64_t el_handle, const uint8_t *val_ptr, size_t val_len) {
    std::string val = bgcua_slice_to_str(val_ptr, val_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"el_handle\":" + std::to_string(el_handle) +
                           ",\"val\":\"" + bgcua_json_escape(val) + "\"}";
        return rpc_i32("ax_set_value", args, -1);
    }
    return win_direct_ax_set_value(el_handle, val);
}

int32_t bgcua_sys_ax_focus(uint64_t el_handle) {
    if (bgcua_is_session0()) {
        std::string args = "{\"el_handle\":" + std::to_string(el_handle) + "}";
        return rpc_i32("ax_focus", args, 0);
    }
    return win_direct_ax_focus(el_handle);
}

int32_t bgcua_sys_ax_focus_in_web(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    uint64_t el_handle
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) +
                           "\",\"el_handle\":" + std::to_string(el_handle) + "}";
        return rpc_i32("ax_focus_in_web", args, 0);
    }
    return win_direct_ax_focus_in_web(wid, pid, title, el_handle);
}

int32_t bgcua_sys_ax_element_pid(uint64_t el_handle) {
    if (bgcua_is_session0()) {
        std::string args = "{\"el_handle\":" + std::to_string(el_handle) + "}";
        return rpc_i32("ax_element_pid", args, 0);
    }
    return win_direct_ax_element_pid(el_handle);
}

int32_t bgcua_sys_ax_element_rect(
    uint64_t el_handle, double *out_x, double *out_y, double *out_w, double *out_h
) {
    if (bgcua_is_session0()) {
        std::string args = "{\"el_handle\":" + std::to_string(el_handle) + "}";
        std::string resp;
        if (!bgcua_s1_rpc("ax_element_rect", args, resp)) return 0;
        bool ok = false;
        if (!bgcua_json_get_bool(resp, "ok", ok) || !ok) return 0;
        if (out_x) *out_x = parse_json_f64_or(resp, "x", 0.0);
        if (out_y) *out_y = parse_json_f64_or(resp, "y", 0.0);
        if (out_w) *out_w = parse_json_f64_or(resp, "w", 0.0);
        if (out_h) *out_h = parse_json_f64_or(resp, "h", 0.0);
        return 1;
    }
    return win_direct_ax_element_rect(el_handle, out_x, out_y, out_w, out_h);
}

int32_t bgcua_sys_ax_pid_at_point(int32_t win_pid, double x, double y) {
    if (bgcua_is_session0()) {
        std::string args = "{\"win_pid\":" + std::to_string(win_pid) +
                           ",\"x\":" + format_f64(x) +
                           ",\"y\":" + format_f64(y) + "}";
        return rpc_i32("ax_pid_at_point", args, win_pid);
    }
    return win_direct_ax_pid_at_point(win_pid, x, y);
}

int32_t bgcua_sys_ax_close_window(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) + "\"}";
        return rpc_i32("ax_close_window", args, 0);
    }
    return win_direct_ax_close_window(wid, pid, title);
}

uint64_t bgcua_sys_ax_web_status(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string res;
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) + "\"}";
        if (!bgcua_s1_rpc("ax_web_status", args, res)) return 0;
    } else {
        res = win_direct_ax_web_status(wid, pid, title);
    }
    return res.empty() ? 0 : bgcua_alloc_str(res);
}

int32_t bgcua_sys_ax_scroll(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    int32_t delta_y, int32_t delta_x
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) +
                           "\",\"delta_y\":" + std::to_string(delta_y) +
                           ",\"delta_x\":" + std::to_string(delta_x) + "}";
        return rpc_i32("ax_scroll", args, 0);
    }
    return win_direct_ax_scroll(wid, pid, title, delta_y, delta_x);
}

uint64_t bgcua_sys_ax_click_at(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    double gx, double gy
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string res;
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"title\":\"" + bgcua_json_escape(title) +
                           "\",\"gx\":" + format_f64(gx) +
                           ",\"gy\":" + format_f64(gy) + "}";
        if (!bgcua_s1_rpc("ax_click_at", args, res)) return 0;
    } else {
        res = win_direct_ax_click_at(wid, pid, title, gx, gy);
    }
    return res.empty() ? 0 : bgcua_alloc_str(res);
}

int32_t bgcua_sys_click_at(
    int32_t pid, uint32_t wid, double x, double y,
    int32_t right, int32_t double_click, int32_t primer
) {
    if (bgcua_is_session0()) {
        std::string args = "{\"pid\":" + std::to_string(pid) +
                           ",\"wid\":" + std::to_string(wid) +
                           ",\"x\":" + format_f64(x) +
                           ",\"y\":" + format_f64(y) +
                           ",\"right\":" + std::to_string(right) +
                           ",\"double_click\":" + std::to_string(double_click) +
                           ",\"primer\":" + std::to_string(primer) + "}";
        return rpc_i32("click_at", args, 0);
    }
    return win_direct_click_at(pid, wid, x, y, right, double_click, primer);
}

int32_t bgcua_sys_scroll_at(
    int32_t pid, uint32_t wid, double x, double y, int32_t delta_y, int32_t delta_x
) {
    if (bgcua_is_session0()) {
        std::string args = "{\"pid\":" + std::to_string(pid) +
                           ",\"wid\":" + std::to_string(wid) +
                           ",\"x\":" + format_f64(x) +
                           ",\"y\":" + format_f64(y) +
                           ",\"delta_y\":" + std::to_string(delta_y) +
                           ",\"delta_x\":" + std::to_string(delta_x) + "}";
        return rpc_i32("scroll_at", args, 0);
    }
    return win_direct_scroll_at(pid, wid, x, y, delta_y, delta_x);
}

int32_t bgcua_sys_type_text(
    int32_t pid, uint32_t wid,
    const uint8_t *text_ptr, size_t text_len
) {
    std::string text = bgcua_slice_to_str(text_ptr, text_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"pid\":" + std::to_string(pid) +
                           ",\"wid\":" + std::to_string(wid) +
                           ",\"text\":\"" + bgcua_json_escape(text) + "\"}";
        return rpc_i32("type_text", args, 0);
    }
    return win_direct_type_text(pid, wid, text);
}

int32_t bgcua_sys_press_key(int32_t pid, uint32_t wid, uint16_t keycode, uint64_t flags_mask) {
    if (bgcua_is_session0()) {
        std::string args = "{\"pid\":" + std::to_string(pid) +
                           ",\"wid\":" + std::to_string(wid) +
                           ",\"keycode\":" + std::to_string(keycode) +
                           ",\"flags_mask\":" + std::to_string(flags_mask) + "}";
        return rpc_i32("press_key", args, 0);
    }
    return win_direct_press_key(pid, wid, keycode, flags_mask);
}

int32_t bgcua_sys_press_key_bg(
    int32_t pid, uint32_t wid,
    const uint8_t *title_ptr, size_t title_len,
    uint16_t keycode, uint64_t flags_mask
) {
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"pid\":" + std::to_string(pid) +
                           ",\"wid\":" + std::to_string(wid) +
                           ",\"title\":\"" + bgcua_json_escape(title) +
                           "\",\"keycode\":" + std::to_string(keycode) +
                           ",\"flags_mask\":" + std::to_string(flags_mask) + "}";
        return rpc_i32("press_key_bg", args, 0);
    }
    return win_direct_press_key_bg(pid, wid, title, keycode, flags_mask);
}

} // extern "C"
