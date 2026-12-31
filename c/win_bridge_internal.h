#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>

// Shared internal declarations across c/win_core.cpp, c/win_uia.cpp, c/win_browser.cpp.
// All public C ABI symbols are extern "C" bgcua_sys_* matching src/macos.blood.

// ---- Buffer & string utilities (implemented in c/win_core.cpp) ----
uint64_t bgcua_alloc_bytes(const uint8_t *data, size_t len);
uint64_t bgcua_alloc_str(const std::string &s);
std::string bgcua_slice_to_str(const uint8_t *ptr, size_t len);
std::string bgcua_wstr_to_utf8(const std::wstring &ws);
std::wstring bgcua_utf8_to_wstr(const std::string &s);
std::string bgcua_json_escape(const std::string &s);
std::string bgcua_to_lower_ascii(const std::string &s);

// ---- Tiny JSON field extraction for internal Session-0 <-> Session-1 RPC ----
bool bgcua_json_get_str(const std::string &json, const std::string &key, std::string &out);
bool bgcua_json_get_i64(const std::string &json, const std::string &key, int64_t &out);
bool bgcua_json_get_f64(const std::string &json, const std::string &key, double &out);
bool bgcua_json_get_bool(const std::string &json, const std::string &key, bool &out);

// ---- Session-0 <-> Session-1 transparent named-pipe RPC (implemented in c/win_core.cpp) ----
bool bgcua_is_session0();
bool bgcua_s1_rpc(const std::string &fn, const std::string &args_json, std::string &out_resp);

// ---- Window & foreground helpers (implemented in c/win_core.cpp) ----
std::string win_direct_list_windows();
int32_t win_direct_is_occluded_by_same_pid(uint32_t wid, int32_t pid, double gx, double gy);
int32_t win_direct_front_window(int32_t *out_pid, uint32_t *out_wid);
int32_t win_direct_dock_frame(double *out_x, double *out_y, double *out_w, double *out_h);
void win_direct_fg_guard_reset();
int32_t win_direct_fg_guard_interventions();
int32_t win_direct_fg_check(
    int32_t before_pid, uint32_t before_wid,
    int32_t target_pid, uint32_t target_wid,
    int32_t *out_after_pid, uint32_t *out_after_wid, int32_t *out_target_above);
int32_t win_direct_fg_restore(int32_t before_pid, uint32_t before_wid, int32_t target_pid);
std::string win_direct_capture(uint32_t wid, const std::string &out_path, int32_t max_width);
HWND win_find_hwnd(uint32_t wid, int32_t pid, const std::string &title);
std::string win_process_name(DWORD pid);
std::string win_bundle_id_for_exe(const std::string &exe_lower);
std::string win_app_name_for_exe(const std::string &exe_lower);
std::string win_infer_chrome_profile(HWND hwnd, DWORD pid, const std::string &title);

// ---- UIA & background input direct functions (implemented in c/win_uia.cpp) ----
int32_t win_direct_ax_web_area_rect(
    uint32_t wid, int32_t pid, const std::string &title,
    double *out_x, double *out_y, double *out_w, double *out_h);
std::string win_direct_ax_tree(
    uint32_t wid, int32_t pid, const std::string &title,
    const std::string &scope, int32_t interactive_only,
    const std::string &filter, int32_t max_depth, int32_t max_nodes);
std::string win_direct_ax_read_text(
    uint32_t wid, int32_t pid, const std::string &title,
    const std::string &scope, int32_t max_chars);
std::string win_direct_ax_lookup(const std::string &snapshot_id, const std::string &node_id);
std::string win_direct_ax_find_live(
    uint32_t wid, int32_t pid, const std::string &title,
    const std::string &scope, const std::string &role,
    const std::string &text, const std::string &exact_text, int32_t nth);
void win_direct_ax_release(uint64_t el_handle);
std::string win_direct_ax_press(uint64_t el_handle);
std::string win_direct_ax_select(uint64_t el_handle, int32_t selected);
int32_t win_direct_ax_set_value(uint64_t el_handle, const std::string &val);
int32_t win_direct_ax_focus(uint64_t el_handle);
int32_t win_direct_ax_focus_in_web(uint32_t wid, int32_t pid, const std::string &title, uint64_t el_handle);
int32_t win_direct_ax_element_pid(uint64_t el_handle);
int32_t win_direct_ax_element_rect(
    uint64_t el_handle, double *out_x, double *out_y, double *out_w, double *out_h);
int32_t win_direct_ax_pid_at_point(int32_t win_pid, double x, double y);
int32_t win_direct_ax_close_window(uint32_t wid, int32_t pid, const std::string &title);
std::string win_direct_ax_web_status(uint32_t wid, int32_t pid, const std::string &title);
int32_t win_direct_ax_scroll(
    uint32_t wid, int32_t pid, const std::string &title, int32_t delta_y, int32_t delta_x);
std::string win_direct_ax_click_at(
    uint32_t wid, int32_t pid, const std::string &title, double gx, double gy);
int32_t win_direct_click_at(
    int32_t pid, uint32_t wid, double x, double y,
    int32_t right, int32_t double_click, int32_t primer);
int32_t win_direct_scroll_at(
    int32_t pid, uint32_t wid, double x, double y, int32_t delta_y, int32_t delta_x);
int32_t win_direct_type_text(int32_t pid, uint32_t wid, const std::string &text);
int32_t win_direct_press_key(int32_t pid, uint32_t wid, uint16_t keycode, uint64_t flags_mask);
int32_t win_direct_press_key_bg(
    int32_t pid, uint32_t wid, const std::string &title, uint16_t keycode, uint64_t flags_mask);

// ---- Browser, Profile, Tab & CDP+UIA direct functions (implemented in c/win_browser.cpp) ----
std::string win_direct_list_profiles(const std::string &browser);
std::string win_direct_list_tabs(
    const std::string &browser, const std::string &profile,
    uint32_t wid_filter, const std::string &title_filter, const std::string &url_filter);
std::string win_direct_browser_open(
    const std::string &url, const std::string &browser, const std::string &profile,
    const std::string &mode, uint32_t target_wid,
    double x, double y, double w, double h, int64_t timeout_ms);
std::string win_direct_browser_navigate(
    uint32_t wid, int32_t pid, const std::string &bundle, const std::string &title,
    const std::string &as_win, const std::string &tab_id, const std::string &url, int64_t timeout_ms);
std::string win_direct_browser_close(
    uint32_t wid, int32_t pid, const std::string &bundle, const std::string &title,
    const std::string &as_win, const std::string &tab_id);
std::string win_direct_tab_read_text(
    uint32_t wid, int32_t pid, const std::string &bundle, const std::string &title,
    const std::string &as_win, const std::string &tab_id, int32_t max_chars);
std::string win_direct_tab_act(
    uint32_t wid, int32_t pid, const std::string &bundle, const std::string &title,
    const std::string &as_win, const std::string &tab_id,
    const std::string &op, const std::string &role, const std::string &text,
    const std::string &exact, int32_t nth, const std::string &val,
    double vx, double vy, int32_t delta_x, int32_t delta_y, const std::string &key);
std::string win_direct_tab_vcard_read(
    uint32_t wid, int32_t pid, const std::string &bundle, const std::string &title,
    const std::string &as_win, const std::string &tab_id,
    const std::string &pan_sel, const std::string &cvv_sel,
    const std::string &exp_sel, const std::string &name_sel);
std::string win_direct_tab_vcard_fill(
    uint32_t wid, int32_t pid, const std::string &bundle, const std::string &title,
    const std::string &as_win, const std::string &tab_id,
    const std::string &pan, const std::string &exp_mm, const std::string &exp_yyyy,
    const std::string &cvv, const std::string &name);

// ---- Public C ABI entrypoints exported to Blood ----
extern "C" {
    uint64_t bgcua_sys_buf_len(uint64_t handle);
    void bgcua_sys_buf_copy(uint64_t handle, uint8_t *dst, size_t dst_len);
    void bgcua_sys_buf_free(uint64_t handle);
    int32_t bgcua_sys_is_executable(const uint8_t *path_ptr, size_t path_len);
    uint64_t bgcua_sys_uuid8(void);
    int32_t bgcua_sys_win_daemon_run(void);
}
