//! Isolated Windows WebView2 COM helpers:
//! - Native WebView2 Tracking Prevention (`BALANCED`)
//! - Automatic loading of all unpacked MV3 extensions in
//!   `%LOCALAPPDATA%\FeriBrowser\extensions\` (e.g. AdGuard MV3 v5.6.3)
//! - Returns the loaded extension ID so clicking the AdGuard button opens
//!   its real popup (`chrome-extension://<id>/pages/popup.html`).
//!
//! No `WebResourceRequested("*")` COM hook is registered so page loads run at
//! full native Chromium speed with zero lag.
//!
//! This is the ONLY module in the entire workspace permitted to use `unsafe`.
#![allow(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use tracing::{info, warn};
use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2Profile2, ICoreWebView2Profile3, ICoreWebView2Profile7, ICoreWebView2_13,
    ICoreWebView2_15, ICoreWebView2_3, ICoreWebView2_4, COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED,
    COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED, COREWEBVIEW2_PERMISSION_STATE_DENY,
    COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BALANCED,
};
use webview2_com::{
    ClearBrowsingDataCompletedHandler, ContainsFullScreenElementChangedEventHandler,
    DownloadStartingEventHandler, FaviconChangedEventHandler, PermissionRequestedEventHandler,
    ProcessFailedEventHandler, ProfileAddBrowserExtensionCompletedHandler,
    StateChangedEventHandler, TrySuspendCompletedHandler,
};
use windows::core::{Interface, HSTRING, PWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindowLongPtrW, SetWindowLongPtrW, ShowWindow, GWL_EXSTYLE, SW_HIDE, SW_SHOWNOACTIVATE,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
};
use wry::WebViewExtWindows;

use crate::UserEvent;

/// Applies `WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW` so the omnibox popup floats
/// above the webpage without ever stealing keyboard focus or showing in Alt-Tab
/// (matches Chromium/Brave `OmniboxPopupViewViews` on Windows).
pub fn make_window_no_activate(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_style = style | (WS_EX_NOACTIVATE.0 as isize) | (WS_EX_TOOLWINDOW.0 as isize);
        let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_style);
    }
}

/// Shows a popup window WITHOUT activating or stealing focus from typing.
pub fn show_window_no_activate(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    }
}

/// Hides a popup window cleanly.
pub fn hide_window_no_activate(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
}

/// Suspends a background tab's renderer process to reclaim RAM (Chrome/Brave Memory Saver).
pub fn suspend_webview(webview: &wry::WebView) {
    let controller = webview.controller();
    if let Ok(core) = unsafe { controller.CoreWebView2() } {
        if let Ok(wv3) = core.cast::<ICoreWebView2_3>() {
            let cb = TrySuspendCompletedHandler::create(Box::new(|_res, _ok| Ok(())));
            let _ = unsafe { wv3.TrySuspend(&cb) };
        }
    }
}

/// Resumes a previously suspended tab when the user switches back to it.
pub fn resume_webview(webview: &wry::WebView) {
    let controller = webview.controller();
    if let Ok(core) = unsafe { controller.CoreWebView2() } {
        if let Ok(wv3) = core.cast::<ICoreWebView2_3>() {
            let _ = unsafe { wv3.Resume() };
        }
    }
}

/// Clears WebView2 cookies, cache, and browsing data across the active profile.
pub fn clear_webview_browsing_data(webview: &wry::WebView) {
    let controller = webview.controller();
    if let Ok(core) = unsafe { controller.CoreWebView2() } {
        if let Ok(wv13) = core.cast::<ICoreWebView2_13>() {
            if let Ok(profile) = unsafe { wv13.Profile() } {
                if let Ok(p2) = profile.cast::<ICoreWebView2Profile2>() {
                    let cb = ClearBrowsingDataCompletedHandler::create(Box::new(|res| {
                        if res.is_ok() {
                            info!("Cleared WebView2 browsing data (cookies/cache)");
                        }
                        Ok(())
                    }));
                    let _ = unsafe { p2.ClearBrowsingDataAll(&cb) };
                }
            }
        }
    }
}

fn take_pwstr(raw: PWSTR) -> String {
    if raw.is_null() {
        return String::new();
    }
    unsafe {
        let s = raw.to_string().unwrap_or_default();
        windows::Win32::System::Com::CoTaskMemFree(Some(raw.0.cast()));
        s
    }
}

pub fn default_downloads_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Downloads")
}

fn unique_download_path(dir: &Path, sanitized_name: &str) -> PathBuf {
    let candidate = dir.join(sanitized_name);
    if !candidate.exists() {
        return candidate;
    }
    let p = Path::new(sanitized_name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("download");
    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
    for idx in 1..1000 {
        let next_name = if ext.is_empty() {
            format!("{stem} ({idx})")
        } else {
            format!("{stem} ({idx}).{ext}")
        };
        let next = dir.join(next_name);
        if !next.exists() {
            return next;
        }
    }
    candidate
}

/// Discovers all unpacked MV3 extension folders (containing `manifest.json`)
/// inside `%LOCALAPPDATA%\FeriBrowser\extensions\`.
pub fn discover_extension_dirs(base_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Ok(entries) = fs::read_dir(base_dir) else {
        return dirs;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.join("manifest.json").exists() {
            dirs.push(path);
        }
    }
    dirs.sort();
    dirs
}

/// Enables native Tracking Prevention, hardens DevTools in release builds,
/// denies unsolicited permission prompts, handles renderer crashes, and loads
/// all unpacked MV3 extensions from `extensions_dir`.
pub fn attach_webview2_extensions(
    webview: &wry::WebView,
    tab_id: u64,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
    extensions_dir: &Path,
    load_extensions: bool,
) {
    let controller = webview.controller();
    let core = match unsafe { controller.CoreWebView2() } {
        Ok(c) => c,
        Err(err) => {
            warn!("WebView2 CoreWebView2 unavailable: {err}");
            return;
        }
    };

    // #7: Disable DevTools in release builds; always enable native zoom control (Ctrl +/- / Ctrl+Wheel).
    if let Ok(settings) = unsafe { core.Settings() } {
        let _ = unsafe { settings.SetIsZoomControlEnabled(true) };
        #[cfg(not(debug_assertions))]
        let _ = unsafe { settings.SetAreDevToolsEnabled(false) };
    }

    // #3: Default sensitive permission prompts (camera/mic/geo/notifications/clipboard) to DENY.
    let perm_handler = PermissionRequestedEventHandler::create(Box::new(|_sender, args| {
        if let Some(args) = args {
            let _ = unsafe { args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY) };
            info!("Denied unsolicited site permission request");
        }
        Ok(())
    }));
    let mut perm_token = 0i64;
    let _ = unsafe { core.add_PermissionRequested(&perm_handler, &mut perm_token) };

    // #12: Handle crashed/hung renderer processes gracefully instead of leaving a dead tab.
    let crash_proxy = proxy.clone();
    let crash_handler = ProcessFailedEventHandler::create(Box::new(move |_sender, _args| {
        warn!(tab_id, "Renderer process failed; triggering recovery");
        let _ = crash_proxy.send_event(UserEvent::ProcessCrashed { tab_id });
        Ok(())
    }));
    let mut crash_token = 0i64;
    let _ = unsafe { core.add_ProcessFailed(&crash_handler, &mut crash_token) };

    // Fullscreen video support (e.g. YouTube fullscreen button).
    let fs_proxy = proxy.clone();
    let fs_handler =
        ContainsFullScreenElementChangedEventHandler::create(Box::new(move |sender, _args| {
            let mut is_fs = windows::core::BOOL::from(false);
            if let Some(wv) = sender {
                let _ = unsafe { wv.ContainsFullScreenElement(&mut is_fs) };
            }
            let _ = fs_proxy.send_event(UserEvent::SetFullscreen(is_fs.as_bool()));
            Ok(())
        }));
    let mut fs_token = 0i64;
    let _ = unsafe { core.add_ContainsFullScreenElementChanged(&fs_handler, &mut fs_token) };

    // Tab favicons via ICoreWebView2_15::add_FaviconChanged.
    if let Ok(wv15) = core.cast::<ICoreWebView2_15>() {
        let fav_proxy = proxy.clone();
        let fav_handler = FaviconChangedEventHandler::create(Box::new(move |sender, _args| {
            let Some(wv) = sender else {
                return Ok(());
            };
            if let Ok(wv15_inner) = wv.cast::<ICoreWebView2_15>() {
                let mut raw_uri = PWSTR::null();
                if unsafe { wv15_inner.FaviconUri(&mut raw_uri) }.is_ok() {
                    let uri = take_pwstr(raw_uri);
                    let _ = fav_proxy.send_event(UserEvent::ContentFaviconChanged {
                        tab_id,
                        favicon: uri,
                    });
                }
            }
            Ok(())
        }));
        let mut fav_token = 0i64;
        let _ = unsafe { wv15.add_FaviconChanged(&fav_handler, &mut fav_token) };
    }

    // Safe downloads handler via ICoreWebView2_4::add_DownloadStarting.
    if let Ok(wv4) = core.cast::<ICoreWebView2_4>() {
        let dl_proxy = proxy.clone();
        let dl_handler = DownloadStartingEventHandler::create(Box::new(move |_sender, args| {
            let Some(args) = args else {
                return Ok(());
            };
            let mut raw_path = PWSTR::null();
            let proposed = if unsafe { args.ResultFilePath(&mut raw_path) }.is_ok() {
                take_pwstr(raw_path)
            } else {
                "download".to_string()
            };
            let sanitized = feri_security::sanitize_download_filename(&proposed);
            let dl_dir = default_downloads_dir();
            let _ = fs::create_dir_all(&dl_dir);
            let final_path = unique_download_path(&dl_dir, &sanitized);
            let final_str = final_path.to_string_lossy().into_owned();
            let final_name = final_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(sanitized);

            let _ = unsafe { args.SetResultFilePath(&HSTRING::from(final_str.as_str())) };
            let _ = unsafe { args.SetHandled(true) };

            let mut uri = String::new();
            if let Ok(op) = unsafe { args.DownloadOperation() } {
                let mut raw_uri = PWSTR::null();
                if unsafe { op.Uri(&mut raw_uri) }.is_ok() {
                    uri = take_pwstr(raw_uri);
                }
                let fin_proxy = dl_proxy.clone();
                let fin_path = final_str.clone();
                let state_handler =
                    StateChangedEventHandler::create(Box::new(move |op_sender, _| {
                        let Some(op_inner) = op_sender else {
                            return Ok(());
                        };
                        let mut st = COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED;
                        if unsafe { op_inner.State(&mut st) }.is_ok() {
                            if st == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED {
                                let _ = fin_proxy.send_event(UserEvent::DownloadFinished {
                                    path: fin_path.clone(),
                                    completed: true,
                                });
                            } else if st == COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED {
                                let _ = fin_proxy.send_event(UserEvent::DownloadFinished {
                                    path: fin_path.clone(),
                                    completed: false,
                                });
                            }
                        }
                        Ok(())
                    }));
                let mut st_token = 0i64;
                let _ = unsafe { op.add_StateChanged(&state_handler, &mut st_token) };
            }

            let _ = dl_proxy.send_event(UserEvent::DownloadStarted {
                filename: final_name,
                path: final_str,
                uri,
            });
            Ok(())
        }));
        let mut dl_token = 0i64;
        let _ = unsafe { wv4.add_DownloadStarting(&dl_handler, &mut dl_token) };
    }

    if let Ok(wv13) = core.cast::<ICoreWebView2_13>() {
        if let Ok(profile) = unsafe { wv13.Profile() } {
            if let Ok(p3) = profile.cast::<ICoreWebView2Profile3>() {
                let _ = unsafe {
                    p3.SetPreferredTrackingPreventionLevel(
                        COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BALANCED,
                    )
                };
            }
            if load_extensions {
                if let Ok(p7) = profile.cast::<ICoreWebView2Profile7>() {
                    for ext_dir in discover_extension_dirs(extensions_dir) {
                        let ext_str = HSTRING::from(ext_dir.to_string_lossy().as_ref());
                        let folder_name = ext_dir
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let cb_proxy = proxy.clone();
                        let cb = ProfileAddBrowserExtensionCompletedHandler::create(Box::new(
                            move |result, ext| {
                                if let Err(err) = result {
                                    warn!(extension = %folder_name, "Failed to load MV3 extension: {err}");
                                    return Ok(());
                                }
                                let mut id = String::new();
                                if let Some(ext) = ext {
                                    let mut id_raw = PWSTR::null();
                                    if unsafe { ext.Id(&mut id_raw) }.is_ok() {
                                        id = take_pwstr(id_raw);
                                    }
                                }
                                info!(extension = %folder_name, id = %id, "Loaded native MV3 extension");
                                if !id.is_empty()
                                    && folder_name.to_ascii_lowercase().contains("adguard")
                                {
                                    let _ = cb_proxy.send_event(UserEvent::AdguardReady { id });
                                }
                                Ok(())
                            },
                        ));
                        let _ = unsafe { p7.AddBrowserExtension(&ext_str, &cb) };
                    }
                }
            }
        }
    }
}
