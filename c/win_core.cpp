// Native Windows core bridge for bgcua (C++17).
// Implements:
//   1. Thread-safe opaque handle registry, UTF-8/UTF-16 helpers, JSON escape/extractors.
//   2. Session-0 <-> Session-1 zero-console-flash named-pipe daemon & RPC client.
//   3. Window enumeration, Chrome/Edge/Brave/Vivaldi/Firefox mapping, profile inference,
//      z-order / foreground leak guard, GDI+ PrintWindow capture, DPAPI vault keychain.
//   4. Core extern "C" bgcua_sys_* C ABI entrypoints (no UIA/browser C ABI duplicates).

#include "win_bridge_internal.h"

#include <objbase.h>
#include <objidl.h>
#include <ole2.h>
#include <gdiplus.h>
#include <dwmapi.h>
#include <sddl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <psapi.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#ifndef DWMWA_CLOAKED
#define DWMWA_CLOAKED 14
#endif

#ifndef PW_CLIENTONLY
#define PW_CLIENTONLY 0x00000001
#endif

#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif

#ifndef CRYPTPROTECT_UI_FORBIDDEN
#define CRYPTPROTECT_UI_FORBIDDEN 0x1
#endif

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ole32.lib")

namespace {

// ============================================================================
// Constants & Globals
// ============================================================================

constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\bgcua-win-s1";
constexpr wchar_t kDaemonTaskName[] = L"bgcua-s1-daemon";
constexpr wchar_t kLaunchDir[] = L"C:\\ProgramData\\bgcua";
constexpr wchar_t kLaunchVbsPath[] = L"C:\\ProgramData\\bgcua\\launch_s1.vbs";
constexpr uint32_t kMaxRpcBytes = 64u * 1024u * 1024u; // 64 MB

std::mutex g_buf_mu;
std::unordered_map<uint64_t, std::vector<uint8_t>> g_bufs;
uint64_t g_buf_seq = 1;

std::mutex g_com_mu; // Serializes COM/UIA & direct calls inside the S1 daemon
std::atomic<int32_t> g_fg_guard_interventions{0};

std::once_flag g_gdiplus_once;
ULONG_PTR g_gdiplus_token = 0;

void win_ensure_gdiplus() {
    std::call_once(g_gdiplus_once, []() {
        Gdiplus::GdiplusStartupInput input;
        Gdiplus::GdiplusStartup(&g_gdiplus_token, &input, nullptr);
    });
}

// ============================================================================
// Internal JSON & Formatting Helpers
// ============================================================================

std::string json_num_i64(int64_t v) {
    return std::to_string(v);
}

std::string json_num_u64(uint64_t v) {
    return std::to_string(v);
}

std::string json_num_f64(double v) {
    if (!std::isfinite(v)) return "0";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.6g", v);
    return std::string(buf);
}

std::string json_num_f64_full(double v) {
    if (!std::isfinite(v)) return "0";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.10g", v);
    return std::string(buf);
}

std::string json_bool(bool b) {
    return b ? "true" : "false";
}

std::string json_quote(const std::string &s) {
    return "\"" + bgcua_json_escape(s) + "\"";
}

void skip_ws(const std::string &s, size_t &i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
        ++i;
    }
}

void append_utf8_codepoint(std::string &out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

bool parse_hex4(const std::string &s, size_t pos, uint32_t &out) {
    if (pos + 4 > s.size()) return false;
    uint32_t val = 0;
    for (int k = 0; k < 4; ++k) {
        char c = s[pos + k];
        val <<= 4;
        if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(10 + c - 'a');
        else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(10 + c - 'A');
        else return false;
    }
    out = val;
    return true;
}

// Parses a JSON string starting at s[i] == '"', advancing i past the closing '"'.
bool parse_json_string(const std::string &s, size_t &i, std::string &out) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    out.clear();
    while (i < s.size()) {
        char c = s[i++];
        if (c == '"') return true;
        if (c == '\\') {
            if (i >= s.size()) return false;
            char esc = s[i++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!parse_hex4(s, i, cp)) return false;
                    i += 4;
                    if (cp >= 0xD800u && cp <= 0xDBFFu && i + 6 <= s.size() &&
                        s[i] == '\\' && s[i + 1] == 'u') {
                        uint32_t low = 0;
                        if (parse_hex4(s, i + 2, low) && low >= 0xDC00u && low <= 0xDFFFu) {
                            i += 6;
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                        }
                    }
                    append_utf8_codepoint(out, cp);
                    break;
                }
                default:
                    out.push_back(esc);
                    break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

// Advances i past any single JSON value starting at s[i].
bool skip_json_value(const std::string &s, size_t &i) {
    skip_ws(s, i);
    if (i >= s.size()) return false;
    char c = s[i];
    if (c == '"') {
        std::string tmp;
        return parse_json_string(s, i, tmp);
    }
    if (c == '{' || c == '[') {
        char open_ch = c;
        char close_ch = (c == '{') ? '}' : ']';
        int depth = 1;
        ++i;
        while (i < s.size() && depth > 0) {
            char ch = s[i];
            if (ch == '"') {
                std::string tmp;
                if (!parse_json_string(s, i, tmp)) return false;
                continue;
            }
            if (ch == open_ch) ++depth;
            else if (ch == close_ch) --depth;
            ++i;
        }
        return depth == 0;
    }
    // primitive (number, true, false, null)
    while (i < s.size()) {
        char ch = s[i];
        if (ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            break;
        }
        ++i;
    }
    return true;
}

// Finds a top-level key in a JSON object string and returns [val_start, val_end).
bool find_json_top_level_value(const std::string &json, const std::string &key, size_t &val_start, size_t &val_end) {
    size_t i = 0;
    skip_ws(json, i);
    if (i >= json.size() || json[i] != '{') return false;
    ++i;
    while (i < json.size()) {
        skip_ws(json, i);
        if (i >= json.size() || json[i] == '}') return false;
        if (json[i] != '"') return false;
        std::string cur_key;
        if (!parse_json_string(json, i, cur_key)) return false;
        skip_ws(json, i);
        if (i >= json.size() || json[i] != ':') return false;
        ++i;
        skip_ws(json, i);
        size_t vs = i;
        if (!skip_json_value(json, i)) return false;
        size_t ve = i;
        if (cur_key == key) {
            val_start = vs;
            val_end = ve;
            return true;
        }
        skip_ws(json, i);
        if (i < json.size() && json[i] == ',') {
            ++i;
            continue;
        }
        if (i < json.size() && json[i] == '}') return false;
        return false;
    }
    return false;
}

bool json_get_raw(const std::string &json, const std::string &key, std::string &out) {
    size_t vs = 0, ve = 0;
    if (!find_json_top_level_value(json, key, vs, ve)) return false;
    out = json.substr(vs, ve - vs);
    return true;
}

// ============================================================================
// Pipe I/O Helpers
// ============================================================================

bool pipe_write_exact(HANDLE h, const void *data, size_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t sent = 0;
    while (sent < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - sent, 1024u * 1024u));
        DWORD written = 0;
        if (!WriteFile(h, p + sent, chunk, &written, nullptr) || written == 0) {
            return false;
        }
        sent += written;
    }
    return true;
}

bool pipe_read_exact(HANDLE h, void *data, size_t len) {
    uint8_t *p = static_cast<uint8_t *>(data);
    size_t got = 0;
    while (got < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - got, 1024u * 1024u));
        DWORD nread = 0;
        if (!ReadFile(h, p + got, chunk, &nread, nullptr) || nread == 0) {
            return false;
        }
        got += nread;
    }
    return true;
}

bool pipe_write_msg(HANDLE h, const std::string &msg) {
    if (msg.size() > kMaxRpcBytes) return false;
    uint32_t len = static_cast<uint32_t>(msg.size());
    if (!pipe_write_exact(h, &len, sizeof(len))) return false;
    if (len > 0 && !pipe_write_exact(h, msg.data(), len)) return false;
    return true;
}

bool pipe_read_msg(HANDLE h, std::string &out) {
    uint32_t len = 0;
    if (!pipe_read_exact(h, &len, sizeof(len))) return false;
    if (len > kMaxRpcBytes) return false;
    out.assign(len, '\0');
    if (len > 0 && !pipe_read_exact(h, &out[0], len)) return false;
    return true;
}

bool run_hidden_process(const std::wstring &cmdline, DWORD timeout_ms) {
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(L'\0');
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(
        nullptr,
        buf.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW | DETACHED_PROCESS,
        nullptr,
        nullptr,
        &si,
        &pi
    );
    if (!ok) {
        // Retry without DETACHED_PROCESS in case Session 0 rejects combination.
        ok = CreateProcessW(
            nullptr,
            buf.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi
        );
    }
    if (!ok) return false;
    WaitForSingleObject(pi.hProcess, timeout_ms);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

std::wstring escape_vbs_str(const std::wstring &s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        if (c == L'"') out.append(L"\"\"");
        else out.push_back(c);
    }
    return out;
}

void launch_s1_daemon_zero_flash() {
    wchar_t exe_buf[MAX_PATH * 2]{};
    DWORD exe_len = GetModuleFileNameW(nullptr, exe_buf, static_cast<DWORD>(std::size(exe_buf)));
    if (exe_len == 0 || exe_len >= std::size(exe_buf)) return;
    std::wstring exe_path(exe_buf, exe_len);

    CreateDirectoryW(kLaunchDir, nullptr);

    std::string vbs = "CreateObject(\"WScript.Shell\").Run Chr(34) & \"" +
                      bgcua_wstr_to_utf8(escape_vbs_str(exe_path)) +
                      "\" & Chr(34) & \" --s1-daemon\", 0, False\r\n";

    HANDLE hf = CreateFileW(
        kLaunchVbsPath, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hf, vbs.data(), static_cast<DWORD>(vbs.size()), &written, nullptr);
        CloseHandle(hf);
    }

    std::wstring create_cmd =
        std::wstring(L"schtasks.exe /Create /TN \"") + kDaemonTaskName +
        L"\" /TR \"wscript.exe //B //Nologo \\\"C:\\ProgramData\\bgcua\\launch_s1.vbs\\\"\" "
        L"/SC ONLOGON /RL HIGHEST /IT /F";
    run_hidden_process(create_cmd, 5000);

    std::wstring run_cmd = std::wstring(L"schtasks.exe /Run /TN \"") + kDaemonTaskName + L"\"";
    run_hidden_process(run_cmd, 5000);
}

// ============================================================================
// Daemon Request Dispatcher
// ============================================================================

std::string dispatch_rpc_request(const std::string &req_json) {
    std::string fn;
    if (!bgcua_json_get_str(req_json, "fn", fn)) {
        return "{\"ok\":false,\"error\":\"missing fn\"}";
    }

    if (fn == "ping") {
        DWORD sid = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &sid);
        return "{\"ok\":true,\"session\":" + json_num_u64(sid) + "}";
    }

    std::string args = "{}";
    json_get_raw(req_json, "args", args);

    auto arg_str = [&](const char *k) -> std::string {
        std::string v;
        bgcua_json_get_str(args, k, v);
        return v;
    };
    auto arg_i64 = [&](const char *k, int64_t def = 0) -> int64_t {
        int64_t v = def;
        bgcua_json_get_i64(args, k, v);
        return v;
    };
    auto arg_i32 = [&](const char *k, int32_t def = 0) -> int32_t {
        return static_cast<int32_t>(arg_i64(k, def));
    };
    auto arg_u32 = [&](const char *k, uint32_t def = 0) -> uint32_t {
        return static_cast<uint32_t>(arg_i64(k, def));
    };
    auto arg_u64 = [&](const char *k, uint64_t def = 0) -> uint64_t {
        return static_cast<uint64_t>(arg_i64(k, static_cast<int64_t>(def)));
    };
    auto arg_f64 = [&](const char *k, double def = 0.0) -> double {
        double v = def;
        bgcua_json_get_f64(args, k, v);
        return v;
    };

    std::lock_guard<std::mutex> lock(g_com_mu);

    // ---- Core / Window / Foreground / Capture ----
    if (fn == "list_windows") {
        return win_direct_list_windows();
    }
    if (fn == "is_occluded_by_same_pid") {
        int32_t r = win_direct_is_occluded_by_same_pid(
            arg_u32("wid"), arg_i32("pid"), arg_f64("gx"), arg_f64("gy"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "front_window") {
        int32_t pid = 0;
        uint32_t wid = 0;
        int32_t ok = win_direct_front_window(&pid, &wid);
        return "{\"ok\":" + json_bool(ok != 0) +
               ",\"pid\":" + json_num_i64(pid) +
               ",\"wid\":" + json_num_u64(wid) + "}";
    }
    if (fn == "dock_frame") {
        double x = 0, y = 0, w = 0, h = 0;
        int32_t ok = win_direct_dock_frame(&x, &y, &w, &h);
        return "{\"ok\":" + json_bool(ok != 0) +
               ",\"x\":" + json_num_f64(x) +
               ",\"y\":" + json_num_f64(y) +
               ",\"w\":" + json_num_f64(w) +
               ",\"h\":" + json_num_f64(h) + "}";
    }
    if (fn == "fg_guard_reset") {
        win_direct_fg_guard_reset();
        return "{\"ok\":true}";
    }
    if (fn == "fg_guard_interventions") {
        return "{\"result\":" + json_num_i64(win_direct_fg_guard_interventions()) + "}";
    }
    if (fn == "fg_check") {
        int32_t after_pid = 0, target_above = 0;
        uint32_t after_wid = 0;
        int32_t mask = win_direct_fg_check(
            arg_i32("before_pid"), arg_u32("before_wid"),
            arg_i32("target_pid"), arg_u32("target_wid"),
            &after_pid, &after_wid, &target_above);
        return "{\"mask\":" + json_num_i64(mask) +
               ",\"after_pid\":" + json_num_i64(after_pid) +
               ",\"after_wid\":" + json_num_u64(after_wid) +
               ",\"target_above\":" + json_num_i64(target_above) + "}";
    }
    if (fn == "fg_restore") {
        int32_t r = win_direct_fg_restore(
            arg_i32("before_pid"), arg_u32("before_wid"), arg_i32("target_pid"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "capture") {
        return win_direct_capture(arg_u32("wid"), arg_str("out_path"), arg_i32("max_width"));
    }

    // ---- UIA & Background Input ----
    if (fn == "ax_web_area_rect") {
        double x = 0, y = 0, w = 0, h = 0;
        int32_t ok = win_direct_ax_web_area_rect(
            arg_u32("wid"), arg_i32("pid"), arg_str("title"), &x, &y, &w, &h);
        return "{\"ok\":" + json_bool(ok != 0) +
               ",\"x\":" + json_num_f64(x) +
               ",\"y\":" + json_num_f64(y) +
               ",\"w\":" + json_num_f64(w) +
               ",\"h\":" + json_num_f64(h) + "}";
    }
    if (fn == "ax_tree") {
        return win_direct_ax_tree(
            arg_u32("wid"), arg_i32("pid"), arg_str("title"), arg_str("scope"),
            arg_i32("interactive_only"), arg_str("filter"),
            arg_i32("max_depth"), arg_i32("max_nodes"));
    }
    if (fn == "ax_read_text") {
        return win_direct_ax_read_text(
            arg_u32("wid"), arg_i32("pid"), arg_str("title"), arg_str("scope"),
            arg_i32("max_chars"));
    }
    if (fn == "ax_lookup") {
        return win_direct_ax_lookup(arg_str("snapshot_id"), arg_str("node_id"));
    }
    if (fn == "ax_find_live") {
        return win_direct_ax_find_live(
            arg_u32("wid"), arg_i32("pid"), arg_str("title"), arg_str("scope"),
            arg_str("role"), arg_str("text"), arg_str("exact_text"), arg_i32("nth"));
    }
    if (fn == "ax_release") {
        win_direct_ax_release(arg_u64("el_handle"));
        return "{\"ok\":true}";
    }
    if (fn == "ax_press") {
        return win_direct_ax_press(arg_u64("el_handle"));
    }
    if (fn == "ax_select") {
        return win_direct_ax_select(arg_u64("el_handle"), arg_i32("selected"));
    }
    if (fn == "ax_set_value") {
        int32_t r = win_direct_ax_set_value(arg_u64("el_handle"), arg_str("val"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "ax_focus") {
        int32_t r = win_direct_ax_focus(arg_u64("el_handle"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "ax_focus_in_web") {
        int32_t r = win_direct_ax_focus_in_web(
            arg_u32("wid"), arg_i32("pid"), arg_str("title"), arg_u64("el_handle"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "ax_element_pid") {
        return "{\"result\":" + json_num_i64(win_direct_ax_element_pid(arg_u64("el_handle"))) + "}";
    }
    if (fn == "ax_element_rect") {
        double x = 0, y = 0, w = 0, h = 0;
        int32_t ok = win_direct_ax_element_rect(arg_u64("el_handle"), &x, &y, &w, &h);
        return "{\"ok\":" + json_bool(ok != 0) +
               ",\"x\":" + json_num_f64(x) +
               ",\"y\":" + json_num_f64(y) +
               ",\"w\":" + json_num_f64(w) +
               ",\"h\":" + json_num_f64(h) + "}";
    }
    if (fn == "ax_pid_at_point") {
        int32_t r = win_direct_ax_pid_at_point(arg_i32("win_pid"), arg_f64("x"), arg_f64("y"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "ax_close_window") {
        int32_t r = win_direct_ax_close_window(arg_u32("wid"), arg_i32("pid"), arg_str("title"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "ax_web_status") {
        return win_direct_ax_web_status(arg_u32("wid"), arg_i32("pid"), arg_str("title"));
    }
    if (fn == "ax_scroll") {
        int32_t r = win_direct_ax_scroll(
            arg_u32("wid"), arg_i32("pid"), arg_str("title"),
            arg_i32("delta_y"), arg_i32("delta_x"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "ax_click_at") {
        return win_direct_ax_click_at(
            arg_u32("wid"), arg_i32("pid"), arg_str("title"),
            arg_f64("gx"), arg_f64("gy"));
    }
    if (fn == "click_at") {
        int32_t r = win_direct_click_at(
            arg_i32("pid"), arg_u32("wid"), arg_f64("x"), arg_f64("y"),
            arg_i32("right"), arg_i32("double_click"), arg_i32("primer"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "scroll_at") {
        int32_t r = win_direct_scroll_at(
            arg_i32("pid"), arg_u32("wid"), arg_f64("x"), arg_f64("y"),
            arg_i32("delta_y"), arg_i32("delta_x"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "type_text") {
        int32_t r = win_direct_type_text(arg_i32("pid"), arg_u32("wid"), arg_str("text"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "press_key") {
        int32_t r = win_direct_press_key(
            arg_i32("pid"), arg_u32("wid"),
            static_cast<uint16_t>(arg_i32("keycode")), arg_u64("flags_mask"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }
    if (fn == "press_key_bg") {
        int32_t r = win_direct_press_key_bg(
            arg_i32("pid"), arg_u32("wid"), arg_str("title"),
            static_cast<uint16_t>(arg_i32("keycode")), arg_u64("flags_mask"));
        return "{\"result\":" + json_num_i64(r) + "}";
    }

    // ---- Browser / Profile / Tab ----
    if (fn == "list_profiles") {
        return win_direct_list_profiles(arg_str("browser"));
    }
    if (fn == "list_tabs") {
        return win_direct_list_tabs(
            arg_str("browser"), arg_str("profile"), arg_u32("wid_filter"),
            arg_str("title_filter"), arg_str("url_filter"));
    }
    if (fn == "browser_open") {
        return win_direct_browser_open(
            arg_str("url"), arg_str("browser"), arg_str("profile"), arg_str("mode"),
            arg_u32("target_wid"), arg_f64("x"), arg_f64("y"), arg_f64("w"), arg_f64("h"),
            arg_i64("timeout_ms"));
    }
    if (fn == "browser_navigate") {
        return win_direct_browser_navigate(
            arg_u32("wid"), arg_i32("pid"), arg_str("bundle"), arg_str("title"),
            arg_str("as_win"), arg_str("tab_id"), arg_str("url"), arg_i64("timeout_ms"));
    }
    if (fn == "browser_close") {
        return win_direct_browser_close(
            arg_u32("wid"), arg_i32("pid"), arg_str("bundle"), arg_str("title"),
            arg_str("as_win"), arg_str("tab_id"));
    }
    if (fn == "tab_read_text") {
        return win_direct_tab_read_text(
            arg_u32("wid"), arg_i32("pid"), arg_str("bundle"), arg_str("title"),
            arg_str("as_win"), arg_str("tab_id"), arg_i32("max_chars"));
    }
    if (fn == "tab_act") {
        return win_direct_tab_act(
            arg_u32("wid"), arg_i32("pid"), arg_str("bundle"), arg_str("title"),
            arg_str("as_win"), arg_str("tab_id"), arg_str("op"), arg_str("role"),
            arg_str("text"), arg_str("exact"), arg_i32("nth"), arg_str("val"),
            arg_f64("vx"), arg_f64("vy"), arg_i32("delta_x"), arg_i32("delta_y"),
            arg_str("key"));
    }
    if (fn == "tab_vcard_read") {
        return win_direct_tab_vcard_read(
            arg_u32("wid"), arg_i32("pid"), arg_str("bundle"), arg_str("title"),
            arg_str("as_win"), arg_str("tab_id"),
            arg_str("pan_sel"), arg_str("cvv_sel"), arg_str("exp_sel"), arg_str("name_sel"));
    }
    if (fn == "tab_vcard_fill") {
        return win_direct_tab_vcard_fill(
            arg_u32("wid"), arg_i32("pid"), arg_str("bundle"), arg_str("title"),
            arg_str("as_win"), arg_str("tab_id"),
            arg_str("pan"), arg_str("exp_mm"), arg_str("exp_yyyy"),
            arg_str("cvv"), arg_str("name"));
    }

    return "{\"ok\":false,\"error\":\"unknown fn: " + bgcua_json_escape(fn) + "\"}";
}

void handle_pipe_client(HANDLE hpipe) {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool did_coinit = (hr == S_OK || hr == S_FALSE);
    // Handle requests on this connection until client disconnects.
    std::string req;
    while (pipe_read_msg(hpipe, req)) {
        std::string resp = dispatch_rpc_request(req);
        if (!pipe_write_msg(hpipe, resp)) break;
        FlushFileBuffers(hpipe);
    }
    DisconnectNamedPipe(hpipe);
    CloseHandle(hpipe);
    if (did_coinit) CoUninitialize();
}

// ============================================================================
// Window & Profile Helpers
// ============================================================================

bool is_known_browser_exe(const std::string &exe_lower) {
    return exe_lower == "chrome.exe" ||
           exe_lower == "msedge.exe" ||
           exe_lower == "brave.exe" ||
           exe_lower == "vivaldi.exe" ||
           exe_lower == "firefox.exe";
}

bool is_window_cloaked(HWND hwnd) {
    DWORD cloaked = 0;
    HRESULT hr = DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked));
    return SUCCEEDED(hr) && cloaked != 0;
}

std::string get_hwnd_title(HWND hwnd) {
    int len = GetWindowTextLengthW(hwnd);
    if (len <= 0) return "";
    std::wstring ws(static_cast<size_t>(len) + 1, L'\0');
    int copied = GetWindowTextW(hwnd, &ws[0], len + 1);
    if (copied <= 0) return "";
    ws.resize(static_cast<size_t>(copied));
    return bgcua_wstr_to_utf8(ws);
}

std::wstring get_local_app_data_dir() {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, static_cast<DWORD>(std::size(buf)));
    if (n > 0 && n < std::size(buf)) {
        return std::wstring(buf, n);
    }
    return L"";
}

struct ProfileCache {
    std::mutex mu;
    std::unordered_map<std::string, std::pair<FILETIME, std::vector<std::string>>> entries;
};

ProfileCache &get_profile_cache() {
    static ProfileCache cache;
    return cache;
}

std::vector<std::string> extract_profile_names_from_local_state(const std::wstring &path) {
    std::vector<std::string> names;
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return names;
    LARGE_INTEGER li{};
    if (!GetFileSizeEx(hf, &li) || li.QuadPart <= 0 || li.QuadPart > 8 * 1024 * 1024) {
        CloseHandle(hf);
        return names;
    }
    std::string content(static_cast<size_t>(li.QuadPart), '\0');
    DWORD nread = 0;
    BOOL ok = ReadFile(hf, &content[0], static_cast<DWORD>(li.QuadPart), &nread, nullptr);
    CloseHandle(hf);
    if (!ok || nread == 0) return names;
    content.resize(nread);

    std::string profile_obj;
    if (!json_get_raw(content, "profile", profile_obj)) return names;
    std::string info_cache;
    if (!json_get_raw(profile_obj, "info_cache", info_cache)) return names;

    // Walk top-level entries of info_cache and collect each profile's "name" field.
    size_t i = 0;
    skip_ws(info_cache, i);
    if (i >= info_cache.size() || info_cache[i] != '{') return names;
    ++i;
    while (i < info_cache.size()) {
        skip_ws(info_cache, i);
        if (i >= info_cache.size() || info_cache[i] == '}') break;
        std::string dir_key;
        if (!parse_json_string(info_cache, i, dir_key)) break;
        skip_ws(info_cache, i);
        if (i >= info_cache.size() || info_cache[i] != ':') break;
        ++i;
        skip_ws(info_cache, i);
        size_t vs = i;
        if (!skip_json_value(info_cache, i)) break;
        std::string entry_json = info_cache.substr(vs, i - vs);
        std::string disp_name;
        if (bgcua_json_get_str(entry_json, "name", disp_name) && !disp_name.empty()) {
            names.push_back(disp_name);
        }
        skip_ws(info_cache, i);
        if (i < info_cache.size() && info_cache[i] == ',') ++i;
        else break;
    }
    return names;
}

std::vector<std::string> cached_profile_names(const std::string &exe_lower) {
    std::wstring local_app = get_local_app_data_dir();
    if (local_app.empty()) return {};

    std::wstring rel;
    if (exe_lower == "chrome.exe") {
        rel = L"\\Google\\Chrome\\User Data\\Local State";
    } else if (exe_lower == "msedge.exe") {
        rel = L"\\Microsoft\\Edge\\User Data\\Local State";
    } else if (exe_lower == "brave.exe") {
        rel = L"\\BraveSoftware\\Brave-Browser\\User Data\\Local State";
    } else if (exe_lower == "vivaldi.exe") {
        rel = L"\\Vivaldi\\User Data\\Local State";
    } else {
        return {};
    }

    std::wstring full_path = local_app + rel;
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(full_path.c_str(), GetFileExInfoStandard, &fad)) {
        return {};
    }

    auto &cache = get_profile_cache();
    std::lock_guard<std::mutex> lock(cache.mu);
    auto it = cache.entries.find(exe_lower);
    if (it != cache.entries.end() &&
        it->second.first.dwLowDateTime == fad.ftLastWriteTime.dwLowDateTime &&
        it->second.first.dwHighDateTime == fad.ftLastWriteTime.dwHighDateTime) {
        return it->second.second;
    }
    auto names = extract_profile_names_from_local_state(full_path);
    cache.entries[exe_lower] = {fad.ftLastWriteTime, names};
    return names;
}

std::string vault_file_path_for(const std::string &service, const std::string &account) {
    std::wstring base = get_local_app_data_dir();
    if (base.empty()) return "";
    std::wstring dir = base + L"\\bgcua\\vault";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    // Deterministic SHA-256 hash via BCrypt so service/account never cause path traversal.
    std::string combined = service;
    combined.push_back('\0');
    combined.append(account);
    uint8_t digest[32]{};
    bool hashed = false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0) {
        if (BCryptHash(alg, nullptr, 0,
                       reinterpret_cast<PUCHAR>(const_cast<char *>(combined.data())),
                       static_cast<ULONG>(combined.size()),
                       digest, sizeof(digest)) >= 0) {
            hashed = true;
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    if (!hashed) {
        // FNV-1a 64-bit x2 fallback
        uint64_t h1 = 14695981039346656037ULL;
        uint64_t h2 = 1099511628211ULL;
        for (unsigned char c : combined) {
            h1 ^= c; h1 *= 1099511628211ULL;
            h2 ^= static_cast<uint64_t>(c) + 0x9e3779b97f4a7c15ULL; h2 *= 14695981039346656037ULL;
        }
        std::memcpy(digest, &h1, 8);
        std::memcpy(digest + 8, &h2, 8);
    }
    char hex[65]{};
    for (int i = 0; i < 32; ++i) {
        std::snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    return bgcua_wstr_to_utf8(dir) + "\\" + hex + ".dpapi";
}

bool get_png_encoder_clsid(CLSID &out_clsid) {
    // Standard GDI+ PNG encoder CLSID: {557CF406-1A04-11D3-9A73-0000F81EF32E}
    out_clsid = {0x557CF406, 0x1A04, 0x11D3, {0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E}};
    return true;
}

bool is_top_level_target_candidate(HWND hwnd, DWORD pid) {
    if (!IsWindowVisible(hwnd)) return false;
    if (is_window_cloaked(hwnd)) return false;
    DWORD wp = 0;
    GetWindowThreadProcessId(hwnd, &wp);
    if (wp != pid) return false;
    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) return false;
    if ((rc.right - rc.left) < 50 || (rc.bottom - rc.top) < 50) return false;
    return true;
}

void inspect_z_order(
    DWORD target_pid, HWND before_hwnd, HWND target_hwnd,
    uint32_t *out_top_target_wid, int32_t *out_target_above)
{
    if (out_top_target_wid) *out_top_target_wid = 0;
    if (out_target_above) *out_target_above = 0;

    bool found_before = false;
    bool found_target = false;
    uint32_t top_target = 0;
    int32_t target_above = 0;

    for (HWND cur = GetTopWindow(nullptr); cur != nullptr; cur = GetWindow(cur, GW_HWNDNEXT)) {
        if (cur == before_hwnd) {
            found_before = true;
            if (found_target) {
                target_above = 1;
                break;
            }
        }
        if (cur == target_hwnd) {
            found_target = true;
            if (!found_before && before_hwnd != nullptr && before_hwnd != target_hwnd) {
                target_above = 1;
            }
        }
        if (top_target == 0 && target_pid > 0 && is_top_level_target_candidate(cur, target_pid)) {
            top_target = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(cur));
        }
        if (found_before && found_target && top_target != 0) break;
    }

    // Fallback check via GW_HWNDPREV from before_hwnd
    if (!target_above && before_hwnd && target_hwnd && before_hwnd != target_hwnd &&
        IsWindow(before_hwnd) && IsWindow(target_hwnd)) {
        for (HWND cur = GetWindow(before_hwnd, GW_HWNDPREV); cur != nullptr; cur = GetWindow(cur, GW_HWNDPREV)) {
            if (cur == target_hwnd) {
                target_above = 1;
                break;
            }
        }
    }

    if (out_top_target_wid) *out_top_target_wid = top_target;
    if (out_target_above) *out_target_above = target_above;
}

} // namespace

// ============================================================================
// 1. Buffer & String Utilities
// ============================================================================

uint64_t bgcua_alloc_bytes(const uint8_t *data, size_t len) {
    std::vector<uint8_t> vec;
    if (len > 0 && data != nullptr) {
        vec.assign(data, data + len);
    } else if (len > 0) {
        vec.assign(len, 0);
    }
    std::lock_guard<std::mutex> lock(g_buf_mu);
    uint64_t id = g_buf_seq++;
    if (id == 0) id = g_buf_seq++;
    g_bufs.emplace(id, std::move(vec));
    return id;
}

uint64_t bgcua_alloc_str(const std::string &s) {
    return bgcua_alloc_bytes(reinterpret_cast<const uint8_t *>(s.data()), s.size());
}

std::string bgcua_slice_to_str(const uint8_t *ptr, size_t len) {
    if (!ptr || len == 0) return "";
    return std::string(reinterpret_cast<const char *>(ptr), len);
}

std::string bgcua_wstr_to_utf8(const std::wstring &ws) {
    if (ws.empty()) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "";
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), &out[0], needed, nullptr, nullptr);
    return out;
}

std::wstring bgcua_utf8_to_wstr(const std::string &s) {
    if (s.empty()) return L"";
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return L"";
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], needed);
    return out;
}

std::string bgcua_json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string bgcua_to_lower_ascii(const std::string &s) {
    std::string out = s;
    for (char &c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    }
    return out;
}

bool bgcua_json_get_str(const std::string &json, const std::string &key, std::string &out) {
    size_t vs = 0, ve = 0;
    if (!find_json_top_level_value(json, key, vs, ve)) return false;
    if (vs >= ve || json[vs] != '"') return false;
    size_t pos = vs;
    return parse_json_string(json, pos, out);
}

bool bgcua_json_get_i64(const std::string &json, const std::string &key, int64_t &out) {
    std::string raw;
    if (!json_get_raw(json, key, raw) || raw.empty()) return false;
    if (raw == "null" || raw == "true" || raw == "false" || raw[0] == '"' || raw[0] == '{' || raw[0] == '[') {
        return false;
    }
    char *endptr = nullptr;
    errno = 0;
    long long v = std::strtoll(raw.c_str(), &endptr, 10);
    if (endptr != raw.c_str() && errno == 0 && (endptr == raw.c_str() + raw.size())) {
        out = static_cast<int64_t>(v);
        return true;
    }
    // Accept integral/floating JSON numbers by converting.
    endptr = nullptr;
    errno = 0;
    double dv = std::strtod(raw.c_str(), &endptr);
    if (endptr != raw.c_str() && errno == 0 && std::isfinite(dv)) {
        out = static_cast<int64_t>(dv);
        return true;
    }
    return false;
}

bool bgcua_json_get_f64(const std::string &json, const std::string &key, double &out) {
    std::string raw;
    if (!json_get_raw(json, key, raw) || raw.empty()) return false;
    if (raw == "null" || raw == "true" || raw == "false" || raw[0] == '"' || raw[0] == '{' || raw[0] == '[') {
        return false;
    }
    char *endptr = nullptr;
    errno = 0;
    double dv = std::strtod(raw.c_str(), &endptr);
    if (endptr != raw.c_str() && errno == 0 && std::isfinite(dv)) {
        out = dv;
        return true;
    }
    return false;
}

bool bgcua_json_get_bool(const std::string &json, const std::string &key, bool &out) {
    std::string raw;
    if (!json_get_raw(json, key, raw)) return false;
    if (raw == "true") { out = true; return true; }
    if (raw == "false") { out = false; return true; }
    return false;
}

// ============================================================================
// 2. Session-0 <-> Session-1 Transparent Named-Pipe RPC
// ============================================================================

bool bgcua_is_session0() {
    DWORD sid = 0;
    return ProcessIdToSessionId(GetCurrentProcessId(), &sid) && sid == 0;
}

bool bgcua_s1_rpc(const std::string &fn, const std::string &args_json, std::string &out_resp) {
    out_resp.clear();
    std::string req = "{\"fn\":" + json_quote(fn) +
                      ",\"args\":" + (args_json.empty() ? std::string("{}") : args_json) + "}";

    HANDLE hpipe = INVALID_HANDLE_VALUE;
    bool launched = false;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

    while (true) {
        hpipe = CreateFileW(
            kPipeName,
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr
        );
        if (hpipe != INVALID_HANDLE_VALUE) break;

        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            if (std::chrono::steady_clock::now() >= deadline) return false;
            WaitNamedPipeW(kPipeName, 200);
            continue;
        }
        if (err == ERROR_FILE_NOT_FOUND) {
            if (!launched) {
                launched = true;
                launch_s1_daemon_zero_flash();
            }
            if (std::chrono::steady_clock::now() >= deadline) return false;
            WaitNamedPipeW(kPipeName, 200);
            if (GetLastError() == ERROR_FILE_NOT_FOUND) {
                Sleep(100);
            }
            continue;
        }
        return false;
    }

    DWORD mode = PIPE_READMODE_BYTE;
    SetNamedPipeHandleState(hpipe, &mode, nullptr, nullptr);

    bool ok = pipe_write_msg(hpipe, req) && pipe_read_msg(hpipe, out_resp);
    CloseHandle(hpipe);
    return ok;
}

// ============================================================================
// 3. Window Enumeration, Profile Inference, Foreground Guard, Capture
// ============================================================================

std::string win_process_name(DWORD pid) {
    if (pid == 0) return "";
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return "";
    wchar_t path_buf[MAX_PATH * 2]{};
    DWORD sz = static_cast<DWORD>(std::size(path_buf));
    std::string result;
    if (QueryFullProcessImageNameW(hp, 0, path_buf, &sz) && sz > 0) {
        std::wstring full(path_buf, sz);
        size_t slash = full.find_last_of(L"\\/");
        std::wstring base = (slash == std::wstring::npos) ? full : full.substr(slash + 1);
        result = bgcua_wstr_to_utf8(base);
    }
    CloseHandle(hp);
    return result;
}

std::string win_bundle_id_for_exe(const std::string &exe_lower) {
    if (exe_lower == "chrome.exe")  return "com.google.Chrome";
    if (exe_lower == "msedge.exe")  return "com.microsoft.Edge";
    if (exe_lower == "brave.exe")   return "com.brave.Browser";
    if (exe_lower == "vivaldi.exe") return "com.vivaldi.Vivaldi";
    if (exe_lower == "firefox.exe") return "org.mozilla.firefox";
    std::string stem = exe_lower;
    if (stem.size() > 4 && stem.substr(stem.size() - 4) == ".exe") {
        stem.resize(stem.size() - 4);
    }
    return stem;
}

std::string win_app_name_for_exe(const std::string &exe_lower) {
    if (exe_lower == "chrome.exe")  return "Google Chrome";
    if (exe_lower == "msedge.exe")  return "Microsoft Edge";
    if (exe_lower == "brave.exe")   return "Brave Browser";
    if (exe_lower == "vivaldi.exe") return "Vivaldi";
    if (exe_lower == "firefox.exe") return "Firefox";
    std::string stem = exe_lower;
    if (stem.size() > 4 && stem.substr(stem.size() - 4) == ".exe") {
        stem.resize(stem.size() - 4);
    }
    return stem;
}

std::string win_infer_chrome_profile(HWND hwnd, DWORD pid, const std::string &title) {
    (void)hwnd;
    if (title.empty()) return "";

    std::string exe_lower = bgcua_to_lower_ascii(win_process_name(pid));
    if (!is_known_browser_exe(exe_lower)) return "";

    // Check explicit suffix patterns like " - Google Chrome - <Profile>"
    static const char *kSuffixMarkers[] = {
        " - Google Chrome - ",
        " - Microsoft Edge - ",
        " - Brave - ",
        " - Vivaldi - ",
    };
    for (const char *marker : kSuffixMarkers) {
        size_t pos = title.rfind(marker);
        if (pos != std::string::npos) {
            std::string prof = title.substr(pos + std::strlen(marker));
            if (!prof.empty()) return prof;
        }
    }

    // Check known profile display names from browser's Local State
    auto names = cached_profile_names(exe_lower);
    for (const std::string &name : names) {
        if (name.empty()) continue;
        std::string tail = " - " + name;
        if (title.size() >= tail.size() &&
            title.compare(title.size() - tail.size(), tail.size(), tail) == 0) {
            return name;
        }
        std::string mid = " - " + name + " - ";
        if (title.find(mid) != std::string::npos) {
            return name;
        }
    }
    return "";
}

std::string win_direct_list_windows() {
    struct EnumCtx {
        std::string out;
        int count = 0;
    } ctx;
    ctx.out.reserve(2048);
    ctx.out.push_back('[');

    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto *c = reinterpret_cast<EnumCtx *>(lp);
        if (!IsWindowVisible(hwnd)) return TRUE;
        if (is_window_cloaked(hwnd)) return TRUE;

        RECT rc{};
        if (!GetWindowRect(hwnd, &rc)) return TRUE;
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (w < 50 || h < 50) return TRUE;

        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        std::string exe = win_process_name(pid);
        std::string exe_lower = bgcua_to_lower_ascii(exe);
        bool is_browser = is_known_browser_exe(exe_lower);

        LONG_PTR ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        if ((ex_style & WS_EX_TOOLWINDOW) != 0 && !is_browser) return TRUE;

        std::string app = win_app_name_for_exe(exe_lower);
        std::string bundle = win_bundle_id_for_exe(exe_lower);
        std::string title = get_hwnd_title(hwnd);
        std::string profile = is_browser ? win_infer_chrome_profile(hwnd, pid, title) : "";
        uint32_t wid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(hwnd));
        bool on_screen = !IsIconic(hwnd);

        if (c->count > 0) c->out.push_back(',');
        ++c->count;

        c->out.append("{\"wid\":");
        c->out.append(json_num_u64(wid));
        c->out.append(",\"pid\":");
        c->out.append(json_num_i64(static_cast<int64_t>(pid)));
        c->out.append(",\"app\":");
        c->out.append(json_quote(app));
        c->out.append(",\"bundleId\":");
        c->out.append(json_quote(bundle));
        c->out.append(",\"profile\":");
        c->out.append(json_quote(profile));
        c->out.append(",\"title\":");
        c->out.append(json_quote(title));
        // Flat x/y/w/h for bgcua.types.parse_window_info AND nested bounds object.
        c->out.append(",\"x\":");
        c->out.append(json_num_i64(rc.left));
        c->out.append(",\"y\":");
        c->out.append(json_num_i64(rc.top));
        c->out.append(",\"w\":");
        c->out.append(json_num_i64(w));
        c->out.append(",\"h\":");
        c->out.append(json_num_i64(h));
        c->out.append(",\"bounds\":{\"x\":");
        c->out.append(json_num_i64(rc.left));
        c->out.append(",\"y\":");
        c->out.append(json_num_i64(rc.top));
        c->out.append(",\"w\":");
        c->out.append(json_num_i64(w));
        c->out.append(",\"h\":");
        c->out.append(json_num_i64(h));
        c->out.append("},\"onScreen\":");
        c->out.append(json_bool(on_screen));
        c->out.append(",\"layer\":0}");
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    ctx.out.push_back(']');
    return ctx.out;
}

HWND win_find_hwnd(uint32_t wid, int32_t pid, const std::string &title) {
    if (wid != 0) {
        HWND hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(wid));
        if (IsWindow(hwnd)) return hwnd;
        return nullptr;
    }

    struct FindCtx {
        DWORD pid;
        std::string title_lower;
        HWND found = nullptr;
    } ctx{pid > 0 ? static_cast<DWORD>(pid) : 0, bgcua_to_lower_ascii(title), nullptr};

    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto *c = reinterpret_cast<FindCtx *>(lp);
        if (!IsWindowVisible(hwnd)) return TRUE;
        if (is_window_cloaked(hwnd)) return TRUE;
        DWORD wp = 0;
        GetWindowThreadProcessId(hwnd, &wp);
        if (c->pid != 0 && wp != c->pid) return TRUE;
        if (!c->title_lower.empty()) {
            std::string t = bgcua_to_lower_ascii(get_hwnd_title(hwnd));
            if (t.find(c->title_lower) == std::string::npos) return TRUE;
        }
        RECT rc{};
        if (!GetWindowRect(hwnd, &rc)) return TRUE;
        if ((rc.right - rc.left) < 50 || (rc.bottom - rc.top) < 50) return TRUE;
        c->found = hwnd;
        return FALSE;
    }, reinterpret_cast<LPARAM>(&ctx));

    return ctx.found;
}

int32_t win_direct_is_occluded_by_same_pid(uint32_t wid, int32_t pid, double gx, double gy) {
    if (wid == 0 || pid <= 0) return 0;
    HWND target = reinterpret_cast<HWND>(static_cast<uintptr_t>(wid));
    if (!IsWindow(target)) return 0;

    for (HWND cur = GetTopWindow(nullptr); cur != nullptr; cur = GetWindow(cur, GW_HWNDNEXT)) {
        if (cur == target) return 0; // reached target before any occluding same-PID window
        if (!IsWindowVisible(cur) || IsIconic(cur) || is_window_cloaked(cur)) continue;
        DWORD wp = 0;
        GetWindowThreadProcessId(cur, &wp);
        if (static_cast<int32_t>(wp) != pid) continue;
        RECT rc{};
        if (!GetWindowRect(cur, &rc)) continue;
        if ((rc.right - rc.left) < 50 || (rc.bottom - rc.top) < 50) continue;
        if (gx >= rc.left && gx <= rc.right && gy >= rc.top && gy <= rc.bottom) {
            return 1;
        }
    }
    return 0;
}

int32_t win_direct_front_window(int32_t *out_pid, uint32_t *out_wid) {
    HWND fg = GetForegroundWindow();
    if (!fg || !IsWindow(fg)) return 0;
    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    if (pid == 0) return 0;
    if (out_pid) *out_pid = static_cast<int32_t>(pid);
    if (out_wid) *out_wid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(fg));
    return 1;
}

int32_t win_direct_dock_frame(double *out_x, double *out_y, double *out_w, double *out_h) {
    POINT origin{0, 0};
    HMONITOR hmon = MonitorFromPoint(origin, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (hmon && GetMonitorInfoW(hmon, &mi)) {
        const RECT &m = mi.rcMonitor;
        const RECT &w = mi.rcWork;
        RECT task{};
        bool found = false;
        if (w.bottom < m.bottom) { // bottom taskbar
            task = {m.left, w.bottom, m.right, m.bottom};
            found = true;
        } else if (w.top > m.top) { // top taskbar
            task = {m.left, m.top, m.right, w.top};
            found = true;
        } else if (w.left > m.left) { // left taskbar
            task = {m.left, m.top, w.left, m.bottom};
            found = true;
        } else if (w.right < m.right) { // right taskbar
            task = {w.right, m.top, m.right, m.bottom};
            found = true;
        }
        if (found) {
            if (out_x) *out_x = static_cast<double>(task.left);
            if (out_y) *out_y = static_cast<double>(task.top);
            if (out_w) *out_w = static_cast<double>(task.right - task.left);
            if (out_h) *out_h = static_cast<double>(task.bottom - task.top);
            return 1;
        }
    }
    HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
    if (tray) {
        RECT tr{};
        if (GetWindowRect(tray, &tr)) {
            if (out_x) *out_x = static_cast<double>(tr.left);
            if (out_y) *out_y = static_cast<double>(tr.top);
            if (out_w) *out_w = static_cast<double>(tr.right - tr.left);
            if (out_h) *out_h = static_cast<double>(tr.bottom - tr.top);
            return 1;
        }
    }
    return 0;
}

void win_direct_fg_guard_reset() {
    g_fg_guard_interventions.store(0, std::memory_order_relaxed);
}

int32_t win_direct_fg_guard_interventions() {
    return g_fg_guard_interventions.load(std::memory_order_relaxed);
}

int32_t win_direct_fg_check(
    int32_t before_pid, uint32_t before_wid,
    int32_t target_pid, uint32_t target_wid,
    int32_t *out_after_pid, uint32_t *out_after_wid, int32_t *out_target_above)
{
    int32_t after_pid = 0;
    uint32_t after_wid = 0;
    win_direct_front_window(&after_pid, &after_wid);

    uint32_t top_target_wid = 0;
    int32_t target_above = 0;
    if (target_pid > 0 && target_wid > 0 && before_wid > 0 && before_wid != target_wid) {
        HWND before_hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(before_wid));
        HWND target_hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(target_wid));
        inspect_z_order(static_cast<DWORD>(target_pid), before_hwnd, target_hwnd,
                        &top_target_wid, &target_above);
    }

    if (out_after_pid) *out_after_pid = after_pid;
    if (out_after_wid) *out_after_wid = after_wid;
    if (out_target_above) *out_target_above = target_above ? 1 : 0;

    int32_t mask = 0;
    if (before_pid > 0 && target_pid > 0 && before_pid != target_pid && after_pid == target_pid) {
        mask |= 1;
    }
    if (before_pid > 0 && before_pid == target_pid && before_wid > 0 &&
        target_wid > 0 && before_wid != target_wid) {
        if ((after_pid == target_pid && after_wid == target_wid) ||
            top_target_wid == target_wid || target_above) {
            mask |= 2;
        }
    }
    if (before_wid > 0 && target_wid > 0 && before_wid != target_wid && target_above) {
        mask |= 4;
    }
    return mask;
}

int32_t win_direct_fg_restore(int32_t before_pid, uint32_t before_wid, int32_t target_pid) {
    (void)target_pid;
    if (before_wid == 0 && before_pid <= 0) return 0;

    HWND target = nullptr;
    if (before_wid != 0) {
        HWND h = reinterpret_cast<HWND>(static_cast<uintptr_t>(before_wid));
        if (IsWindow(h)) target = h;
    }
    if (!target && before_pid > 0) {
        target = win_find_hwnd(0, before_pid, "");
    }
    if (!target) return 0;

    HWND cur_fg = GetForegroundWindow();
    if (cur_fg == target) return 1;

    DWORD fg_tid = cur_fg ? GetWindowThreadProcessId(cur_fg, nullptr) : 0;
    DWORD cur_tid = GetCurrentThreadId();
    DWORD tgt_tid = GetWindowThreadProcessId(target, nullptr);

    bool attached_fg = (fg_tid != 0 && fg_tid != cur_tid) ? (AttachThreadInput(cur_tid, fg_tid, TRUE) != 0) : false;
    bool attached_tgt = (tgt_tid != 0 && tgt_tid != cur_tid && tgt_tid != fg_tid)
                            ? (AttachThreadInput(cur_tid, tgt_tid, TRUE) != 0)
                            : false;

    BOOL ok = SetForegroundWindow(target);
    BringWindowToTop(target);

    if (attached_tgt) AttachThreadInput(cur_tid, tgt_tid, FALSE);
    if (attached_fg) AttachThreadInput(cur_tid, fg_tid, FALSE);

    if (ok) {
        g_fg_guard_interventions.fetch_add(1, std::memory_order_relaxed);
        return 1;
    }
    return 0;
}

std::string win_direct_capture(uint32_t wid, const std::string &out_path, int32_t max_width) {
    auto t0 = std::chrono::steady_clock::now();
    if (out_path.empty()) {
        return "{\"ok\":false,\"error\":\"Empty out_path\"}";
    }
    HWND hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(wid));
    if (wid == 0 || !IsWindow(hwnd)) {
        return "{\"ok\":false,\"error\":\"Window not found\"}";
    }

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) {
        return "{\"ok\":false,\"error\":\"GetWindowRect failed\"}";
    }
    int src_w = std::max<int>(1, rc.right - rc.left);
    int src_h = std::max<int>(1, rc.bottom - rc.top);

    HDC screen_dc = GetDC(nullptr);
    HDC mem_dc = CreateCompatibleDC(screen_dc);
    if (!mem_dc) {
        if (screen_dc) ReleaseDC(nullptr, screen_dc);
        return "{\"ok\":false,\"error\":\"CreateCompatibleDC failed\"}";
    }

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = src_w;
    bmi.bmiHeader.biHeight = -src_h; // top-down
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void *bits = nullptr;
    HBITMAP hbmp = CreateDIBSection(screen_dc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!hbmp) {
        DeleteDC(mem_dc);
        if (screen_dc) ReleaseDC(nullptr, screen_dc);
        return "{\"ok\":false,\"error\":\"CreateDIBSection failed\"}";
    }

    HGDIOBJ old_obj = SelectObject(mem_dc, hbmp);

    BOOL captured = PrintWindow(hwnd, mem_dc, PW_RENDERFULLCONTENT);
    if (!captured) {
        captured = PrintWindow(hwnd, mem_dc, 0);
    }
    if (!captured) {
        captured = PrintWindow(hwnd, mem_dc, PW_CLIENTONLY | PW_RENDERFULLCONTENT);
    }
    if (!captured && screen_dc) {
        captured = BitBlt(mem_dc, 0, 0, src_w, src_h, screen_dc, rc.left, rc.top, SRCCOPY | CAPTUREBLT);
    }

    SelectObject(mem_dc, old_obj);
    GdiFlush();
    DeleteDC(mem_dc);
    if (screen_dc) ReleaseDC(nullptr, screen_dc);

    if (!captured) {
        DeleteObject(hbmp);
        return "{\"ok\":false,\"error\":\"PrintWindow and BitBlt capture failed\"}";
    }

    // Ensure parent directory exists.
    std::wstring wout = bgcua_utf8_to_wstr(out_path);
    std::error_code ec;
    std::filesystem::path p(wout);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }

    win_ensure_gdiplus();

    int dst_w = src_w;
    int dst_h = src_h;
    if (max_width > 0 && src_w > max_width) {
        double scale = static_cast<double>(max_width) / static_cast<double>(src_w);
        dst_w = max_width;
        dst_h = std::max<int>(1, static_cast<int>(std::llround(static_cast<double>(src_h) * scale)));
    }

    CLSID png_clsid{};
    get_png_encoder_clsid(png_clsid);
    Gdiplus::Status save_status = Gdiplus::GenericError;
    {
        // Copy via Graphics into 24bpp RGB to strip stray zero alpha from PrintWindow.
        Gdiplus::Bitmap src_bmp(hbmp, nullptr);
        Gdiplus::Bitmap dst_bmp(dst_w, dst_h, PixelFormat24bppRGB);
        {
            Gdiplus::Graphics g(&dst_bmp);
            g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
            g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
            g.DrawImage(&src_bmp, Gdiplus::Rect(0, 0, dst_w, dst_h), 0, 0, src_w, src_h, Gdiplus::UnitPixel);
        }
        save_status = dst_bmp.Save(wout.c_str(), &png_clsid, nullptr);
    }

    DeleteObject(hbmp);

    if (save_status != Gdiplus::Ok) {
        return "{\"ok\":false,\"error\":\"GDI+ PNG save failed (status " +
               json_num_i64(static_cast<int64_t>(save_status)) + ")\"}";
    }

    auto t1 = std::chrono::steady_clock::now();
    double elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    return "{\"ok\":true,\"path\":" + json_quote(out_path) +
           ",\"width\":" + json_num_i64(dst_w) +
           ",\"height\":" + json_num_i64(dst_h) +
           ",\"elapsedMs\":" + json_num_f64_full(elapsed_ms) + "}";
}

// ============================================================================
// 4. Public C ABI Entrypoints (Core + Daemon)
// ============================================================================

extern "C" {

uint64_t bgcua_sys_buf_len(uint64_t handle) {
    if (handle == 0) return 0;
    std::lock_guard<std::mutex> lock(g_buf_mu);
    auto it = g_bufs.find(handle);
    if (it == g_bufs.end()) return 0;
    return static_cast<uint64_t>(it->second.size());
}

void bgcua_sys_buf_copy(uint64_t handle, uint8_t *dst, size_t dst_len) {
    if (handle == 0 || !dst || dst_len == 0) return;
    std::lock_guard<std::mutex> lock(g_buf_mu);
    auto it = g_bufs.find(handle);
    if (it == g_bufs.end()) return;
    size_t n = std::min(dst_len, it->second.size());
    if (n > 0) {
        std::memcpy(dst, it->second.data(), n);
    }
}

void bgcua_sys_buf_free(uint64_t handle) {
    if (handle == 0) return;
    std::lock_guard<std::mutex> lock(g_buf_mu);
    auto it = g_bufs.find(handle);
    if (it == g_bufs.end()) return;
    if (!it->second.empty()) {
        SecureZeroMemory(it->second.data(), it->second.size());
    }
    g_bufs.erase(it);
}

int32_t bgcua_sys_is_executable(const uint8_t *path_ptr, size_t path_len) {
    std::string path = bgcua_slice_to_str(path_ptr, path_len);
    if (path.empty()) return 0;
    std::wstring wpath = bgcua_utf8_to_wstr(path);
    DWORD attr = GetFileAttributesW(wpath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return 0;
    if ((attr & FILE_ATTRIBUTE_DIRECTORY) != 0) return 0;
    return 1;
}

uint64_t bgcua_sys_uuid8(void) {
    uint32_t r = 0;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&r), sizeof(r), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        FILETIME ft{};
        GetSystemTimeAsFileTime(&ft);
        r = ft.dwLowDateTime ^ ft.dwHighDateTime ^ GetCurrentProcessId() ^ GetTickCount();
    }
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "%08x", r);
    return bgcua_alloc_str(std::string(buf, 8));
}

int32_t bgcua_sys_win_daemon_run(void) {
    HANDLE hSingle = CreateMutexW(nullptr, TRUE, L"Global\\bgcua-win-s1-daemon");
    if (hSingle && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(hSingle);
        return 0;
    }
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool did_coinit = (hr == S_OK || hr == S_FALSE);
    win_ensure_gdiplus();

    PSECURITY_DESCRIPTOR sd = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)",
        SDDL_REVISION_1, &sd, nullptr);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    while (true) {
        HANDLE hpipe = CreateNamedPipeW(
            kPipeName,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            1024 * 1024,
            1024 * 1024,
            0,
            sd ? &sa : nullptr
        );
        if (hpipe == INVALID_HANDLE_VALUE) {
            Sleep(50);
            continue;
        }

        BOOL connected = ConnectNamedPipe(hpipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            std::thread(handle_pipe_client, hpipe).detach();
        } else {
            CloseHandle(hpipe);
        }
    }

    if (sd) LocalFree(sd);
    if (did_coinit) CoUninitialize();
    return 0;
}

uint64_t bgcua_sys_list_windows(void) {
    if (bgcua_is_session0()) {
        std::string resp;
        if (bgcua_s1_rpc("list_windows", "{}", resp) && !resp.empty()) {
            return bgcua_alloc_str(resp);
        }
        return bgcua_alloc_str("[]");
    }
    return bgcua_alloc_str(win_direct_list_windows());
}

int32_t bgcua_sys_is_occluded_by_same_pid(uint32_t wid, int32_t pid, double gx, double gy) {
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + json_num_u64(wid) +
                           ",\"pid\":" + json_num_i64(pid) +
                           ",\"gx\":" + json_num_f64_full(gx) +
                           ",\"gy\":" + json_num_f64_full(gy) + "}";
        std::string resp;
        int64_t val = 0;
        if (bgcua_s1_rpc("is_occluded_by_same_pid", args, resp) &&
            bgcua_json_get_i64(resp, "result", val)) {
            return static_cast<int32_t>(val);
        }
        return 0;
    }
    return win_direct_is_occluded_by_same_pid(wid, pid, gx, gy);
}

int32_t bgcua_sys_front_window(int32_t *out_pid, uint32_t *out_wid) {
    if (bgcua_is_session0()) {
        std::string resp;
        if (!bgcua_s1_rpc("front_window", "{}", resp)) return 0;
        bool ok = false;
        if (!bgcua_json_get_bool(resp, "ok", ok) || !ok) return 0;
        int64_t pid = 0, wid = 0;
        bgcua_json_get_i64(resp, "pid", pid);
        bgcua_json_get_i64(resp, "wid", wid);
        if (out_pid) *out_pid = static_cast<int32_t>(pid);
        if (out_wid) *out_wid = static_cast<uint32_t>(wid);
        return 1;
    }
    return win_direct_front_window(out_pid, out_wid);
}

int32_t bgcua_sys_dock_frame(double *out_x, double *out_y, double *out_w, double *out_h) {
    if (bgcua_is_session0()) {
        std::string resp;
        if (!bgcua_s1_rpc("dock_frame", "{}", resp)) return 0;
        bool ok = false;
        if (!bgcua_json_get_bool(resp, "ok", ok) || !ok) return 0;
        double x = 0, y = 0, w = 0, h = 0;
        bgcua_json_get_f64(resp, "x", x);
        bgcua_json_get_f64(resp, "y", y);
        bgcua_json_get_f64(resp, "w", w);
        bgcua_json_get_f64(resp, "h", h);
        if (out_x) *out_x = x;
        if (out_y) *out_y = y;
        if (out_w) *out_w = w;
        if (out_h) *out_h = h;
        return 1;
    }
    return win_direct_dock_frame(out_x, out_y, out_w, out_h);
}

void bgcua_sys_fg_guard_reset(void) {
    if (bgcua_is_session0()) {
        std::string resp;
        bgcua_s1_rpc("fg_guard_reset", "{}", resp);
        return;
    }
    win_direct_fg_guard_reset();
}

int32_t bgcua_sys_fg_guard_interventions(void) {
    if (bgcua_is_session0()) {
        std::string resp;
        int64_t val = 0;
        if (bgcua_s1_rpc("fg_guard_interventions", "{}", resp) &&
            bgcua_json_get_i64(resp, "result", val)) {
            return static_cast<int32_t>(val);
        }
        return 0;
    }
    return win_direct_fg_guard_interventions();
}

int32_t bgcua_sys_fg_check(
    int32_t before_pid, uint32_t before_wid,
    int32_t target_pid, uint32_t target_wid,
    int32_t *out_after_pid, uint32_t *out_after_wid, int32_t *out_target_above)
{
    if (bgcua_is_session0()) {
        std::string args = "{\"before_pid\":" + json_num_i64(before_pid) +
                           ",\"before_wid\":" + json_num_u64(before_wid) +
                           ",\"target_pid\":" + json_num_i64(target_pid) +
                           ",\"target_wid\":" + json_num_u64(target_wid) + "}";
        std::string resp;
        if (!bgcua_s1_rpc("fg_check", args, resp)) return 0;
        int64_t mask = 0, ap = 0, aw = 0, ta = 0;
        bgcua_json_get_i64(resp, "mask", mask);
        bgcua_json_get_i64(resp, "after_pid", ap);
        bgcua_json_get_i64(resp, "after_wid", aw);
        bgcua_json_get_i64(resp, "target_above", ta);
        if (out_after_pid) *out_after_pid = static_cast<int32_t>(ap);
        if (out_after_wid) *out_after_wid = static_cast<uint32_t>(aw);
        if (out_target_above) *out_target_above = static_cast<int32_t>(ta);
        return static_cast<int32_t>(mask);
    }
    return win_direct_fg_check(
        before_pid, before_wid, target_pid, target_wid,
        out_after_pid, out_after_wid, out_target_above);
}

int32_t bgcua_sys_fg_restore(int32_t before_pid, uint32_t before_wid, int32_t target_pid) {
    if (bgcua_is_session0()) {
        std::string args = "{\"before_pid\":" + json_num_i64(before_pid) +
                           ",\"before_wid\":" + json_num_u64(before_wid) +
                           ",\"target_pid\":" + json_num_i64(target_pid) + "}";
        std::string resp;
        int64_t val = 0;
        if (bgcua_s1_rpc("fg_restore", args, resp) &&
            bgcua_json_get_i64(resp, "result", val)) {
            return static_cast<int32_t>(val);
        }
        return 0;
    }
    return win_direct_fg_restore(before_pid, before_wid, target_pid);
}

uint64_t bgcua_sys_capture(uint32_t wid, const uint8_t *out_ptr, size_t out_len, int32_t max_width) {
    std::string out_path = bgcua_slice_to_str(out_ptr, out_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + json_num_u64(wid) +
                           ",\"out_path\":" + json_quote(out_path) +
                           ",\"max_width\":" + json_num_i64(max_width) + "}";
        std::string resp;
        if (bgcua_s1_rpc("capture", args, resp) && !resp.empty()) {
            return bgcua_alloc_str(resp);
        }
        return bgcua_alloc_str("{\"ok\":false,\"error\":\"S1 capture RPC failed\"}");
    }
    return bgcua_alloc_str(win_direct_capture(wid, out_path, max_width));
}

int32_t bgcua_sys_biometric_available(void) {
    return 0;
}

int32_t bgcua_sys_biometric_prompt(const uint8_t *reason_ptr, size_t reason_len) {
    (void)reason_ptr;
    (void)reason_len;
    return 0;
}

int32_t bgcua_sys_keychain_set(
    const uint8_t *service_ptr, size_t service_len,
    const uint8_t *account_ptr, size_t account_len,
    const uint8_t *secret_ptr, size_t secret_len)
{
    if (!service_ptr || service_len == 0 || !account_ptr || account_len == 0) return -1;
    if (secret_len > 0 && !secret_ptr) return -1;

    std::string service = bgcua_slice_to_str(service_ptr, service_len);
    std::string account = bgcua_slice_to_str(account_ptr, account_len);
    std::string fpath = vault_file_path_for(service, account);
    if (fpath.empty()) return -2;

    DATA_BLOB in_blob{};
    in_blob.cbData = static_cast<DWORD>(secret_len);
    in_blob.pbData = secret_len > 0 ? const_cast<BYTE *>(reinterpret_cast<const BYTE *>(secret_ptr)) : nullptr;

    DATA_BLOB out_blob{};
    if (!CryptProtectData(&in_blob, L"bgcua", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return -2;
    }

    std::wstring wf = bgcua_utf8_to_wstr(fpath);
    HANDLE hf = CreateFileW(wf.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    bool ok = false;
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        ok = WriteFile(hf, out_blob.pbData, out_blob.cbData, &written, nullptr) && written == out_blob.cbData;
        CloseHandle(hf);
    }
    LocalFree(out_blob.pbData);
    return ok ? 1 : -2;
}

uint64_t bgcua_sys_keychain_get(
    const uint8_t *service_ptr, size_t service_len,
    const uint8_t *account_ptr, size_t account_len)
{
    if (!service_ptr || service_len == 0 || !account_ptr || account_len == 0) return 0;

    std::string service = bgcua_slice_to_str(service_ptr, service_len);
    std::string account = bgcua_slice_to_str(account_ptr, account_len);
    std::string fpath = vault_file_path_for(service, account);
    if (fpath.empty()) return 0;

    std::wstring wf = bgcua_utf8_to_wstr(fpath);
    HANDLE hf = CreateFileW(wf.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return 0;

    LARGE_INTEGER li{};
    if (!GetFileSizeEx(hf, &li) || li.QuadPart <= 0 || li.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(hf);
        return 0;
    }

    std::vector<uint8_t> enc(static_cast<size_t>(li.QuadPart));
    DWORD nread = 0;
    BOOL ok = ReadFile(hf, enc.data(), static_cast<DWORD>(enc.size()), &nread, nullptr);
    CloseHandle(hf);
    if (!ok || nread != enc.size()) return 0;

    DATA_BLOB in_blob{};
    in_blob.cbData = static_cast<DWORD>(enc.size());
    in_blob.pbData = enc.data();

    DATA_BLOB out_blob{};
    if (!CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return 0;
    }

    uint64_t handle = bgcua_alloc_bytes(out_blob.pbData, out_blob.cbData);
    if (out_blob.pbData && out_blob.cbData > 0) {
        SecureZeroMemory(out_blob.pbData, out_blob.cbData);
    }
    LocalFree(out_blob.pbData);
    return handle;
}

int32_t bgcua_sys_keychain_delete(
    const uint8_t *service_ptr, size_t service_len,
    const uint8_t *account_ptr, size_t account_len)
{
    if (!service_ptr || service_len == 0 || !account_ptr || account_len == 0) return -1;

    std::string service = bgcua_slice_to_str(service_ptr, service_len);
    std::string account = bgcua_slice_to_str(account_ptr, account_len);
    std::string fpath = vault_file_path_for(service, account);
    if (fpath.empty()) return -1;

    std::wstring wf = bgcua_utf8_to_wstr(fpath);
    if (DeleteFileW(wf.c_str())) return 1;
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND) return 0;
    return -1;
}

} // extern "C"
