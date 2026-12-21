//! Feri Browser desktop app (frameless Liquid Glass UI + tao + wry / WebView2).
//! All privacy/adblock/storage/update logic runs in pure Rust (`#![forbid(unsafe_code)]`).
//! Only `webview2_hooks.rs` isolates minimal Windows COM interop.

mod updater;
#[cfg(windows)]
mod webview2_hooks;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use feri_adblock::{AdblockEngine, ResourceKind};
use feri_engine::{InterceptOutcome, RequestPipeline, WebView2Config};
use feri_security::{PhishingBlocklist, PopupDecision};
use feri_storage::{ShieldRule, Storage};
use serde::{Deserialize, Serialize};
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use tracing::{info, warn};
use updater::UpdatedFilters;
use url::Url;
use wry::{Rect, WebViewBuilder};

const CHROME_BAR_COMPACT: f64 = 78.0;
const CHROME_BAR_WITH_BOOKMARKS: f64 = 106.0;
const CHROME_BAR_EXPANDED: f64 = 342.0;
const HOME_URL: &str = "feri://newtab";
const CHROME_HTML: &str = include_str!("../../../assets/chrome_ui.html");
const NEWTAB_HTML: &str = include_str!("../../../assets/newtab.html");
const SHIELD_BRIDGE_JS: &str = include_str!("../../../assets/shield_bridge.js");

#[derive(Debug, Clone, Serialize)]
struct TabState {
    id: u64,
    title: String,
    url: String,
}

#[derive(Debug, Clone, Serialize)]
struct BookmarkView {
    title: String,
    url: String,
}

#[derive(Debug, Clone, Serialize)]
struct BlockedItemView {
    url: String,
    kind: String,
}

#[derive(Debug, Clone, Serialize)]
struct SuggestionItem {
    title: String,
    url: String,
}

#[derive(Debug, Clone, Serialize)]
struct UiState {
    tabs: Vec<TabState>,
    active_tab_id: u64,
    active_url: String,
    active_domain: String,
    active_bookmarked: bool,
    shields_enabled: bool,
    aggressive_mode: bool,
    blocked_total: u64,
    incognito: bool,
    bookmarks: Vec<BookmarkView>,
    recent_blocked: Vec<BlockedItemView>,
    recent_history: Vec<SuggestionItem>,
    notice: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ChromeCommand {
    UiReady,
    GoHome,
    Navigate {
        input: String,
    },
    Back,
    Forward,
    Reload,
    NewTab,
    SwitchTab {
        id: u64,
    },
    CloseTab {
        id: u64,
    },
    ToggleShields,
    ToggleAggressive,
    ToggleBookmark,
    ToggleIncognito,
    SearchSuggestions {
        query: String,
    },
    SetChromeMode {
        overlay_open: bool,
        show_bookmarks: bool,
    },
    DragWindow,
    Minimize,
    ToggleMaximize,
    CloseWindow,
}

#[derive(Debug)]
enum UserEvent {
    Chrome(ChromeCommand),
    ContentTitleChanged(String),
    NavigationBlocked(String),
    PopupBlocked(String),
    FiltersUpdated(Box<UpdatedFilters>),
    UpdateAvailable(String),
    RefreshUi,
}

pub(crate) struct AppState {
    tabs: Vec<TabState>,
    active_tab_id: u64,
    next_tab_id: u64,
    pub(crate) pipeline: RequestPipeline,
    storage: Storage,
    incognito: bool,
    aggressive_mode: bool,
    overlay_open: bool,
    show_bookmarks: bool,
    last_notice: Option<String>,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn domain_of(raw_url: &str) -> String {
    Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default()
}

impl AppState {
    fn active_tab(&self) -> Option<&TabState> {
        let id = self.active_tab_id;
        self.tabs.iter().find(|t| t.id == id)
    }

    fn active_tab_mut(&mut self) -> Option<&mut TabState> {
        let id = self.active_tab_id;
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    pub(crate) fn active_url(&self) -> String {
        self.active_tab().map(|t| t.url.clone()).unwrap_or_default()
    }

    fn sync_shields_for_domain(&mut self, domain: &str) {
        if domain.is_empty() {
            return;
        }
        if let Ok(Some(rule)) = self.storage.get_shield_rule(domain) {
            self.pipeline.shields_enabled = rule.shields_enabled;
            self.aggressive_mode = rule.aggressive_mode;
        } else {
            self.pipeline.shields_enabled = true;
            self.aggressive_mode = false;
        }
    }

    fn take_ui_state(&mut self) -> UiState {
        let active_url = self.active_url();
        let active_domain = domain_of(&active_url);
        let bookmarks_raw = self.storage.list_bookmarks().unwrap_or_default();
        let active_bookmarked =
            active_url != HOME_URL && bookmarks_raw.iter().any(|b| b.url == active_url);
        let bookmarks = bookmarks_raw
            .into_iter()
            .take(12)
            .map(|b| BookmarkView {
                title: b.title,
                url: b.url,
            })
            .collect();

        let recent_history = self
            .storage
            .search_history("", 20)
            .unwrap_or_default()
            .into_iter()
            .map(|h| SuggestionItem {
                title: h.title,
                url: h.url,
            })
            .collect();

        let recent_blocked = self
            .pipeline
            .adblock
            .recent_log()
            .iter()
            .rev()
            .filter(|e| e.blocked)
            .take(25)
            .map(|e| BlockedItemView {
                url: e.url.clone(),
                kind: e.resource_kind.as_adblock_str().to_string(),
            })
            .collect();

        UiState {
            tabs: self.tabs.clone(),
            active_tab_id: self.active_tab_id,
            active_url,
            active_domain,
            active_bookmarked,
            shields_enabled: self.pipeline.shields_enabled,
            aggressive_mode: self.aggressive_mode,
            blocked_total: self.pipeline.adblock.blocked_total(),
            incognito: self.incognito,
            bookmarks,
            recent_blocked,
            recent_history,
            notice: self.last_notice.take(),
        }
    }
}

fn normalize_omnibox_input(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    if !trimmed.contains(' ') && trimmed.contains('.') {
        return format!("https://{trimmed}");
    }
    let mut search = Url::parse("https://duckduckgo.com/")
        .unwrap_or_else(|_| Url::parse(HOME_URL).unwrap_or_else(|_| unreachable!()));
    search.query_pairs_mut().append_pair("q", trimmed);
    search.into()
}

fn base_chrome_height(show_bookmarks: bool) -> f64 {
    if show_bookmarks {
        CHROME_BAR_WITH_BOOKMARKS
    } else {
        CHROME_BAR_COMPACT
    }
}

fn apply_layout(
    window: &tao::window::Window,
    chrome: &wry::WebView,
    content: &wry::WebView,
    overlay_open: bool,
    show_bookmarks: bool,
) {
    let size = window.inner_size().to_logical::<f64>(window.scale_factor());
    let base_h = base_chrome_height(show_bookmarks);
    let top_h = if overlay_open {
        CHROME_BAR_EXPANDED
    } else {
        base_h
    }
    .min(size.height);
    let _ = chrome.set_bounds(Rect {
        position: LogicalPosition::new(0.0, 0.0).into(),
        size: LogicalSize::new(size.width, top_h).into(),
    });
    let _ = content.set_bounds(Rect {
        position: LogicalPosition::new(0.0, base_h).into(),
        size: LogicalSize::new(size.width, (size.height - base_h).max(1.0)).into(),
    });
}

fn load_tab_content(content: &wry::WebView, url: &str, state: &AppState) {
    if url == HOME_URL {
        let _ = content.load_html(NEWTAB_HTML);
        let tiles: Vec<SuggestionItem> = state
            .storage
            .search_history("", 8)
            .unwrap_or_default()
            .into_iter()
            .map(|h| SuggestionItem {
                title: h.title,
                url: h.url,
            })
            .collect();
        let payload = serde_json::json!({
            "blocked_total": state.pipeline.adblock.blocked_total(),
            "tiles": tiles,
        });
        let js = format!("setTimeout(() => window.__feriSetNewTabData && window.__feriSetNewTabData({payload}), 60);");
        let _ = content.evaluate_script(&js);
    } else {
        let _ = content.load_url(url);
    }
}

fn push_ui_state(chrome: &wry::WebView, state: &mut AppState) {
    if let Ok(json) = serde_json::to_string(&state.take_ui_state()) {
        let script = format!("window.__feriUpdateState && window.__feriUpdateState({json});");
        let _ = chrome.evaluate_script(&script);
    }
}

fn open_persistent_storage() -> Storage {
    let path = updater::profile_db_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    Storage::open(&path).unwrap_or_else(|err| {
        warn!("falling back to in-memory storage: {err}");
        Storage::in_memory().unwrap_or_else(|_| unreachable!())
    })
}

fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();

    let mut webview_cfg = WebView2Config::default();
    if let Ok(ext) = std::env::var("FERI_EXTENSION_DIR") {
        let p = PathBuf::from(ext);
        if p.exists() {
            webview_cfg.mv3_extension_dir = Some(p);
        }
    }

    let storage = open_persistent_storage();
    let adblock = updater::load_cached_snapshot()
        .and_then(|bytes| AdblockEngine::from_snapshot(&bytes).ok())
        .unwrap_or_else(|| {
            AdblockEngine::from_filter_lists(&[
                "||doubleclick.net^$third-party",
                "||googlesyndication.com^$third-party",
                "||google-analytics.com^$third-party",
                "||googletagmanager.com^$third-party",
                "||adservice.google.com^",
                "||taboola.com^$third-party",
                "||outbrain.com^$third-party",
            ])
        });
    let phishing =
        updater::load_cached_phishing().unwrap_or_else(|| PhishingBlocklist::from_domain_lines(""));
    let pipeline = RequestPipeline::new(adblock, phishing, true);

    info!(
        ephemeral = storage.is_ephemeral(),
        all_source_kinds = webview_cfg.intercept_all_source_kinds,
        tracking_prevention = webview_cfg.tracking_prevention_enabled,
        "Feri Browser starting (version {})",
        env!("CARGO_PKG_VERSION")
    );

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    // Frameless window with custom Liquid Glass top bar & rounded-square colored controls.
    let window = match WindowBuilder::new()
        .with_title("Feri Browser")
        .with_decorations(false)
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(640.0, 480.0))
        .build(&event_loop)
    {
        Ok(w) => w,
        Err(err) => {
            warn!("failed to create main window: {err}");
            return;
        }
    };

    let initial_size = window.inner_size().to_logical::<f64>(window.scale_factor());
    let chrome_rect = Rect {
        position: LogicalPosition::new(0.0, 0.0).into(),
        size: LogicalSize::new(initial_size.width, CHROME_BAR_COMPACT).into(),
    };
    let content_rect = Rect {
        position: LogicalPosition::new(0.0, CHROME_BAR_COMPACT).into(),
        size: LogicalSize::new(
            initial_size.width,
            (initial_size.height - CHROME_BAR_COMPACT).max(1.0),
        )
        .into(),
    };

    let chrome_proxy = proxy.clone();
    let chrome_webview = match WebViewBuilder::new()
        .with_bounds(chrome_rect)
        .with_html(CHROME_HTML)
        .with_ipc_handler(move |msg| {
            if let Ok(cmd) = serde_json::from_str::<ChromeCommand>(msg.body()) {
                let _ = chrome_proxy.send_event(UserEvent::Chrome(cmd));
            }
        })
        .build_as_child(&window)
    {
        Ok(wv) => wv,
        Err(err) => {
            warn!("failed to create chrome webview: {err}");
            return;
        }
    };

    let state = Rc::new(RefCell::new(AppState {
        tabs: vec![TabState {
            id: 1,
            title: "Feri Start".to_string(),
            url: HOME_URL.to_string(),
        }],
        active_tab_id: 1,
        next_tab_id: 2,
        pipeline,
        storage,
        incognito: false,
        aggressive_mode: false,
        overlay_open: false,
        show_bookmarks: false,
        last_notice: None,
    }));

    let nav_state = Rc::clone(&state);
    let nav_proxy = proxy.clone();
    let popup_state = Rc::clone(&state);
    let popup_proxy = proxy.clone();
    let bg_proxy = proxy.clone();
    let title_proxy = proxy.clone();

    std::thread::spawn(move || {
        if let Some(updated) = updater::refresh_filters() {
            let _ = bg_proxy.send_event(UserEvent::FiltersUpdated(Box::new(updated)));
        }
        if let Some(notice) = updater::check_app_update(env!("CARGO_PKG_VERSION")) {
            let _ = bg_proxy.send_event(UserEvent::UpdateAvailable(notice));
        }
    });

    let content_webview = match WebViewBuilder::new()
        .with_bounds(content_rect)
        .with_html(NEWTAB_HTML)
        .with_initialization_script(SHIELD_BRIDGE_JS)
        .with_document_title_changed_handler(move |title| {
            let _ = title_proxy.send_event(UserEvent::ContentTitleChanged(title));
        })
        .with_navigation_handler(move |url| {
            let mut app = nav_state.borrow_mut();
            let current = app.active_url();
            let outcome =
                app.pipeline
                    .on_resource_request(&url, 1, &current, ResourceKind::MainFrame);
            if matches!(outcome, InterceptOutcome::Block { .. }) {
                let _ = nav_proxy
                    .send_event(UserEvent::NavigationBlocked(format!("Zablokowano: {url}")));
                return false;
            }
            if let Err(err) = app.pipeline.prepare_navigation(&url) {
                let _ = nav_proxy.send_event(UserEvent::NavigationBlocked(err.to_string()));
                return false;
            }
            let dom = domain_of(&url);
            app.sync_shields_for_domain(&dom);
            if let Some(tab) = app.active_tab_mut() {
                tab.url = url.clone();
            }
            let _ = app.storage.record_visit(&url, "", unix_now());
            true
        })
        .with_new_window_req_handler(move |target_url, _features| {
            let app = popup_state.borrow();
            let source = app.active_url();
            match app
                .pipeline
                .on_new_window_request(&source, &target_url, false)
            {
                PopupDecision::Allow => wry::NewWindowResponse::Allow,
                PopupDecision::BlockThirdParty => {
                    let _ = popup_proxy.send_event(UserEvent::PopupBlocked(format!(
                        "Popup zablokowany: {target_url}"
                    )));
                    wry::NewWindowResponse::Deny
                }
            }
        })
        .build_as_child(&window)
    {
        Ok(wv) => wv,
        Err(err) => {
            warn!("failed to create content webview: {err}");
            return;
        }
    };

    // Attach real WebView2 3-arg request interception, native tracking prevention & optional MV3 ext.
    #[cfg(windows)]
    webview2_hooks::attach_webview2_shields(
        &content_webview,
        Rc::clone(&state),
        proxy.clone(),
        webview_cfg.mv3_extension_dir.as_deref(),
    );

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *control_flow = ControlFlow::Exit,

            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            } => {
                let (overlay_open, show_bookmarks) = {
                    let app = state.borrow();
                    (app.overlay_open, app.show_bookmarks)
                };
                apply_layout(
                    &window,
                    &chrome_webview,
                    &content_webview,
                    overlay_open,
                    show_bookmarks,
                );
            }

            Event::UserEvent(user_event) => {
                let mut app = state.borrow_mut();
                match user_event {
                    UserEvent::RefreshUi => {}
                    UserEvent::ContentTitleChanged(title) => {
                        let url = app.active_url();
                        if let Some(tab) = app.active_tab_mut() {
                            tab.title = title.clone();
                        }
                        if !url.is_empty() {
                            let _ = app.storage.record_visit(&url, &title, unix_now());
                        }
                    }
                    UserEvent::NavigationBlocked(msg)
                    | UserEvent::PopupBlocked(msg)
                    | UserEvent::UpdateAvailable(msg) => {
                        app.last_notice = Some(msg);
                    }
                    UserEvent::FiltersUpdated(updated) => {
                        if let Ok(new_engine) =
                            AdblockEngine::from_snapshot(&updated.adblock_snapshot)
                        {
                            app.pipeline.adblock = new_engine;
                            app.pipeline.phishing = updated.phishing;
                            app.last_notice = Some(format!(
                                "Filtry OK ({} list, {} CERT PL)",
                                updated.loaded_count, updated.phishing_count
                            ));
                        }
                    }
                    UserEvent::Chrome(cmd) => match cmd {
                        ChromeCommand::UiReady => {
                            load_tab_content(&content_webview, HOME_URL, &app);
                        }
                        ChromeCommand::GoHome => {
                            if let Some(tab) = app.active_tab_mut() {
                                tab.title = "Feri Start".to_string();
                                tab.url = HOME_URL.to_string();
                            }
                            load_tab_content(&content_webview, HOME_URL, &app);
                        }
                        ChromeCommand::DragWindow => {
                            let _ = window.drag_window();
                            return;
                        }
                        ChromeCommand::Minimize => {
                            window.set_minimized(true);
                            return;
                        }
                        ChromeCommand::ToggleMaximize => {
                            window.set_maximized(!window.is_maximized());
                            return;
                        }
                        ChromeCommand::CloseWindow => {
                            *control_flow = ControlFlow::Exit;
                            return;
                        }
                        ChromeCommand::SetChromeMode {
                            overlay_open,
                            show_bookmarks,
                        } => {
                            app.overlay_open = overlay_open;
                            app.show_bookmarks = show_bookmarks;
                            apply_layout(
                                &window,
                                &chrome_webview,
                                &content_webview,
                                overlay_open,
                                show_bookmarks,
                            );
                            return;
                        }
                        ChromeCommand::SearchSuggestions { query } => {
                            let items: Vec<SuggestionItem> = app
                                .storage
                                .search_history(&query, 6)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|h| SuggestionItem {
                                    title: h.title,
                                    url: h.url,
                                })
                                .collect();
                            if let Ok(json) = serde_json::to_string(&items) {
                                let script = format!(
                                    "window.__feriUpdateSuggestions && window.__feriUpdateSuggestions({json});"
                                );
                                let _ = chrome_webview.evaluate_script(&script);
                            }
                            return;
                        }
                        ChromeCommand::Navigate { input } => {
                            let target = normalize_omnibox_input(&input);
                            match app.pipeline.prepare_navigation(&target) {
                                Ok(cleaned) => {
                                    let dom = domain_of(&cleaned);
                                    app.sync_shields_for_domain(&dom);
                                    if let Some(tab) = app.active_tab_mut() {
                                        tab.url = cleaned.clone();
                                    }
                                    let _ = content_webview.load_url(&cleaned);
                                }
                                Err(err) => {
                                    app.last_notice = Some(err.to_string());
                                }
                            }
                        }
                        ChromeCommand::Back => {
                            let _ = content_webview.evaluate_script("history.back()");
                        }
                        ChromeCommand::Forward => {
                            let _ = content_webview.evaluate_script("history.forward()");
                        }
                        ChromeCommand::Reload => {
                            let _ = content_webview.reload();
                        }
                        ChromeCommand::NewTab => {
                            let id = app.next_tab_id;
                            app.next_tab_id += 1;
                            app.tabs.push(TabState {
                                id,
                                title: "Feri Start".to_string(),
                                url: HOME_URL.to_string(),
                            });
                            app.active_tab_id = id;
                            load_tab_content(&content_webview, HOME_URL, &app);
                        }
                        ChromeCommand::SwitchTab { id } => {
                            if let Some(tab) = app.tabs.iter().find(|t| t.id == id) {
                                let url = tab.url.clone();
                                app.active_tab_id = id;
                                let dom = domain_of(&url);
                                app.sync_shields_for_domain(&dom);
                                load_tab_content(&content_webview, &url, &app);
                            }
                        }
                        ChromeCommand::CloseTab { id } => {
                            if app.tabs.len() > 1 {
                                app.tabs.retain(|t| t.id != id);
                                if app.active_tab_id == id {
                                    if let Some(first) = app.tabs.first() {
                                        let next_id = first.id;
                                        let url = first.url.clone();
                                        app.active_tab_id = next_id;
                                        let dom = domain_of(&url);
                                        app.sync_shields_for_domain(&dom);
                                        load_tab_content(&content_webview, &url, &app);
                                    }
                                }
                            }
                        }
                        ChromeCommand::ToggleBookmark => {
                            let url = app.active_url();
                            let title = app
                                .active_tab()
                                .map(|t| t.title.clone())
                                .unwrap_or_default();
                            let exists = app
                                .storage
                                .list_bookmarks()
                                .unwrap_or_default()
                                .iter()
                                .any(|b| b.url == url);
                            if exists {
                                let _ = app.storage.delete_bookmark(&url);
                                app.last_notice = Some("Usunięto zakładkę".to_string());
                            } else {
                                let _ = app
                                    .storage
                                    .upsert_bookmark(&url, &title, "default", unix_now());
                                app.last_notice = Some("Dodano zakładkę".to_string());
                            }
                        }
                        ChromeCommand::ToggleIncognito => {
                            app.incognito = !app.incognito;
                            if app.incognito {
                                if let Ok(mem) = Storage::in_memory() {
                                    app.storage = mem;
                                }
                                app.last_notice =
                                    Some("Tryb Incognito ON (baza w RAM)".to_string());
                            } else {
                                app.storage = open_persistent_storage();
                                app.last_notice = Some("Tryb Incognito OFF".to_string());
                            }
                        }
                        ChromeCommand::ToggleShields => {
                            app.pipeline.shields_enabled = !app.pipeline.shields_enabled;
                            let dom = domain_of(&app.active_url());
                            if !dom.is_empty() {
                                let _ = app.storage.set_shield_rule(&ShieldRule {
                                    domain: dom,
                                    shields_enabled: app.pipeline.shields_enabled,
                                    block_scripts: false,
                                    aggressive_mode: app.aggressive_mode,
                                    updated_at: unix_now(),
                                });
                            }
                            let _ = content_webview.reload();
                        }
                        ChromeCommand::ToggleAggressive => {
                            app.aggressive_mode = !app.aggressive_mode;
                            let dom = domain_of(&app.active_url());
                            if !dom.is_empty() {
                                let _ = app.storage.set_shield_rule(&ShieldRule {
                                    domain: dom,
                                    shields_enabled: app.pipeline.shields_enabled,
                                    block_scripts: app.aggressive_mode,
                                    aggressive_mode: app.aggressive_mode,
                                    updated_at: unix_now(),
                                });
                            }
                            app.last_notice = Some(if app.aggressive_mode {
                                "Tryb agresywny ON".to_string()
                            } else {
                                "Tryb agresywny OFF".to_string()
                            });
                        }
                    },
                }
                push_ui_state(&chrome_webview, &mut app);
            }
            _ => {}
        }
    });
}
