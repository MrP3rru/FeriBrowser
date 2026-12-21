//! Isolated Windows WebView2 COM hooks:
//! - 3-arg `AddWebResourceRequestedFilterWithRequestSourceKinds("*", ALL, SOURCE_KINDS_ALL)`
//!   so cross-origin `<iframe>`s and workers are intercepted by `adblock-rust`
//! - `SetPreferredTrackingPreventionLevel(BALANCED)` inside Chromium
//! - Optional unpacked MV3 extension loading (e.g. uBlock Origin Lite / AdGuard)
//!
//! This is the ONLY module in the entire workspace permitted to use `unsafe`.
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use feri_adblock::ResourceKind;
use feri_engine::InterceptOutcome;
use tracing::{info, warn};
use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2Environment, ICoreWebView2Profile3, ICoreWebView2Profile7, ICoreWebView2_13,
    ICoreWebView2_2, ICoreWebView2_22, COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BALANCED,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST,
    COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
};
use webview2_com::{ProfileAddBrowserExtensionCompletedHandler, WebResourceRequestedEventHandler};
use windows::core::{w, Interface, HSTRING, PWSTR};
use wry::WebViewExtWindows;

use crate::{AppState, UserEvent};

fn map_resource_kind(ctx: COREWEBVIEW2_WEB_RESOURCE_CONTEXT) -> ResourceKind {
    if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT {
        ResourceKind::MainFrame
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT {
        ResourceKind::Script
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET {
        ResourceKind::Stylesheet
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE {
        ResourceKind::Image
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT {
        ResourceKind::Font
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA {
        ResourceKind::Media
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST {
        ResourceKind::XmlHttpRequest
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET {
        ResourceKind::WebSocket
    } else {
        ResourceKind::Other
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

/// Attaches the 3-arg `WebResourceRequested` interceptor, native tracking prevention,
/// and optional unpacked MV3 extension to the content WebView2 instance.
pub fn attach_webview2_shields(
    webview: &wry::WebView,
    state: Rc<RefCell<AppState>>,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
    mv3_extension_dir: Option<&Path>,
) {
    let controller = webview.controller();
    let core = match unsafe { controller.CoreWebView2() } {
        Ok(c) => c,
        Err(err) => {
            warn!("WebView2 CoreWebView2 unavailable: {err}");
            return;
        }
    };

    // 1. Register filter covering ALL resource contexts AND cross-origin iframes/workers.
    let filter_ok = if let Ok(wv22) = core.cast::<ICoreWebView2_22>() {
        unsafe {
            wv22.AddWebResourceRequestedFilterWithRequestSourceKinds(
                w!("*"),
                COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
            )
            .is_ok()
        }
    } else {
        false
    };
    if filter_ok {
        info!("Attached 3-arg WebView2 filter (all contexts + cross-origin iframes/workers)");
    } else {
        let _ = unsafe {
            core.AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
        };
        info!("Attached fallback 2-arg WebView2 filter");
    }

    // 2. Get environment to build CORS-safe blocked responses.
    let env: Option<ICoreWebView2Environment> = core
        .cast::<ICoreWebView2_2>()
        .ok()
        .and_then(|wv2| unsafe { wv2.Environment().ok() });

    // 3. Intercept every resource request and run our pure-Rust `RequestPipeline`.
    let handler = WebResourceRequestedEventHandler::create(Box::new(move |_sender, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let Ok(req) = (unsafe { args.Request() }) else {
            return Ok(());
        };

        let mut uri_raw = PWSTR::null();
        if unsafe { req.Uri(&mut uri_raw) }.is_err() {
            return Ok(());
        }
        let url = take_pwstr(uri_raw);

        let mut ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL;
        let _ = unsafe { args.ResourceContext(&mut ctx) };
        let kind = map_resource_kind(ctx);

        let (outcome, new_blocked) = {
            let mut app = state.borrow_mut();
            let before = app.pipeline.adblock.blocked_total();
            let source_url = app.active_url();
            let out = app.pipeline.on_resource_request(&url, 0, &source_url, kind);
            let after = app.pipeline.adblock.blocked_total();
            (out, after > before)
        };

        if let InterceptOutcome::Block {
            status_code,
            reason,
            ..
        } = outcome
        {
            if let Some(env_ref) = env.as_ref() {
                let reason_h = HSTRING::from(reason);
                let headers_h = w!(
                    "Access-Control-Allow-Origin: *\r\nContent-Type: text/plain\r\nCache-Control: no-store"
                );
                if let Ok(resp) = unsafe {
                    env_ref.CreateWebResourceResponse(
                        None,
                        i32::from(status_code),
                        &reason_h,
                        headers_h,
                    )
                } {
                    let _ = unsafe { args.SetResponse(&resp) };
                }
            }
            if new_blocked {
                let _ = proxy.send_event(UserEvent::RefreshUi);
            }
        }
        Ok(())
    }));

    let mut token = 0i64;
    if let Err(err) = unsafe { core.add_WebResourceRequested(&handler, &mut token) } {
        warn!("Failed to register WebResourceRequested handler: {err}");
    }

    // 4. Enable native WebView2 tracking prevention & optional unpacked MV3 extension.
    if let Ok(wv13) = core.cast::<ICoreWebView2_13>() {
        if let Ok(profile) = unsafe { wv13.Profile() } {
            if let Ok(p3) = profile.cast::<ICoreWebView2Profile3>() {
                let _ = unsafe {
                    p3.SetPreferredTrackingPreventionLevel(
                        COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BALANCED,
                    )
                };
                info!("Enabled native WebView2 Tracking Prevention (Balanced)");
            }
            if let Some(ext_dir) = mv3_extension_dir.filter(|p| p.exists()) {
                if let Ok(p7) = profile.cast::<ICoreWebView2Profile7>() {
                    let ext_str = HSTRING::from(ext_dir.to_string_lossy().as_ref());
                    let cb = ProfileAddBrowserExtensionCompletedHandler::create(Box::new(
                        |result, _ext| {
                            if result.is_ok() {
                                info!("Loaded native MV3 browser extension");
                            } else {
                                warn!("Failed to load MV3 browser extension: {result:?}");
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
