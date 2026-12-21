//! Feri Browser desktop app (FeriCore Liquid Glass UI + real multi-WebView Chrome-like tabs).
//! All privacy/adblock/storage/update logic runs in pure Rust (`#![forbid(unsafe_code)]`).
//! Only `webview2_hooks.rs` isolates minimal Windows COM interop.

mod popups;
mod tabs;
mod updater;
#[cfg(windows)]
mod webview2_hooks;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use feri_adblock::AdblockEngine;
use feri_engine::{RequestPipeline, WebView2Config};
use feri_security::{PhishingBlocklist, PopupDecision};
use feri_storage::{ShieldRule, Storage};
use popups::FloatingPopup;
use serde::{Deserialize, Serialize};
use tabs::{cycle_index, pick_next_active_index, ClosedTabsStack};
use tao::dpi::{LogicalPosition, LogicalSize, PhysicalPosition};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
#[cfg(windows)]
use tao::platform::windows::WindowExtWindows;
use tao::window::{Fullscreen, Window, WindowBuilder};
use tracing::{info, warn};
use url::Url;
#[cfg(windows)]
use wry::WebViewBuilderExtWindows;
use wry::{Rect, WebContext, WebView, WebViewBuilder};

const CHROME_BAR_COMPACT: f64 = 106.0;
const CHROME_BAR_WITH_BOOKMARKS: f64 = 136.0;
const CHROME_BAR_EXPANDED: f64 = 376.0;
const HOME_URL: &str = "feri://newtab";
const CHROME_HTML: &str = include_str!("../../../assets/chrome_ui.html");
const NEWTAB_HTML: &str = include_str!("../../../assets/newtab.html");
const SECURITY_WARNING_HTML: &str = include_str!("../../../assets/security-warning.html");
const SHIELD_BRIDGE_JS: &str = include_str!("../../../assets/shield_bridge.js");

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TabState {
    id: u64,
    title: String,
    url: String,
    #[serde(default)]
    favicon: String,
}

#[derive(Debug, Clone, Serialize)]
struct DownloadItemView {
    filename: String,
    path: String,
    uri: String,
    status: String, // "downloading" | "done" | "error"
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
    shield_status: String,
    aggressive_mode: bool,
    https_only: bool,
    safe_search: bool,
    restore_session: bool,
    search_engine: String,
    blocked_total: u64,
    loaded_lists: usize,
    threat_domains: usize,
    extensions_count: usize,
    adguard_ready: bool,
    incognito: bool,
    bookmarks: Vec<BookmarkView>,
    recent_blocked: Vec<BlockedItemView>,
    recent_history: Vec<SuggestionItem>,
    downloads: Vec<DownloadItemView>,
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
    ReopenClosedTab,
    CycleTab {
        delta: i32,
    },
    SwitchTab {
        id: u64,
    },
    ReorderTab {
        from_index: usize,
        to_index: usize,
    },
    CloseTab {
        id: u64,
    },
    ToggleShields,
    ToggleAggressive,
    ToggleHttpsOnly,
    ToggleSafeSearch,
    ToggleRestoreSession,
    ToggleFullscreen,
    Zoom {
        delta: f64,
    },
    ZoomReset,
    SetSearchEngine {
        engine: String,
    },
    RefreshFilters,
    CheckUpdate,
    ClearHistory,
    OpenExtensionsFolder,
    OpenDownloadsFolder,
    OpenAdguardPopup,
    FindInPage {
        query: String,
        backward: bool,
    },
    FindClear,
    ToggleBookmark,
    ToggleIncognito,
    SearchSuggestions {
        query: String,
    },
    SuggestionMove {
        delta: i32,
    },
    SetChromeMode {
        overlay_open: bool,
        show_bookmarks: bool,
        #[serde(default)]
        overlay_height: f64,
    },
    DragWindow,
    Minimize,
    ToggleMaximize,
    CloseWindow,
}

#[derive(Debug)]
enum UserEvent {
    Chrome(ChromeCommand),
    ContentTitleChanged {
        tab_id: u64,
        title: String,
    },
    ContentFaviconChanged {
        tab_id: u64,
        favicon: String,
    },
    DownloadStarted {
        filename: String,
        path: String,
        uri: String,
    },
    DownloadFinished {
        path: String,
        completed: bool,
    },
    ProcessCrashed {
        tab_id: u64,
    },
    OpenPopupTab {
        url: String,
    },
    SetFullscreen(bool),
    NavigationBlocked(String),
    PopupBlocked(String),
    PhishingUpdated(PhishingBlocklist),
    FiltersFailed,
    AdguardReady {
        id: String,
    },
    WebSuggestionsReady {
        seq: u64,
        suggestions: Vec<String>,
    },
    UpdateAvailable(String),
}

pub(crate) struct AppState {
    tabs: Vec<TabState>,
    closed_tabs: ClosedTabsStack,
    downloads: Vec<DownloadItemView>,
    active_tab_id: u64,
    next_tab_id: u64,
    pub(crate) pipeline: RequestPipeline,
    storage: Storage,
    incognito: bool,
    aggressive_mode: bool,
    shield_updating: bool,
    shield_error: bool,
    loaded_lists: usize,
    extensions_count: usize,
    adguard_ext_id: Option<String>,
    safe_search: bool,
    restore_session: bool,
    zoom_level: f64,
    is_fullscreen: bool,
    search_engine: String,
    suggestion_seq: u64,
    last_suggestion_query: String,
    suggestion_items: Vec<SuggestionItem>,
    suggestion_selected: Option<usize>,
    overlay_open: bool,
    overlay_height: f64,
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

fn is_internal_url(url: &str) -> bool {
    url == HOME_URL
        || url.starts_with("data:")
        || url.contains("/goto?url=")
        || url.contains("google.com/url?")
}

fn search_base_url(engine: &str, safe_search: bool) -> String {
    match (engine, safe_search) {
        ("brave", true) => "https://search.brave.com/search?safesearch=strict&q=".to_string(),
        ("brave", false) => "https://search.brave.com/search?q=".to_string(),
        ("google", true) => "https://www.google.com/search?safe=active&q=".to_string(),
        ("google", false) => "https://www.google.com/search?q=".to_string(),
        (_, true) => "https://duckduckgo.com/?kp=1&q=".to_string(),
        (_, false) => "https://duckduckgo.com/?q=".to_string(),
    }
}

impl AppState {
    fn active_tab(&self) -> Option<&TabState> {
        let id = self.active_tab_id;
        self.tabs.iter().find(|t| t.id == id)
    }

    fn tab_mut(&mut self, id: u64) -> Option<&mut TabState> {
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
        let display_url = if is_internal_url(&active_url) {
            HOME_URL.to_string()
        } else {
            active_url.clone()
        };
        let active_domain = domain_of(&display_url);
        let bookmarks_raw = self.storage.list_bookmarks().unwrap_or_default();
        let active_bookmarked =
            !is_internal_url(&active_url) && bookmarks_raw.iter().any(|b| b.url == active_url);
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
            .filter(|h| !is_internal_url(&h.url))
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

        let shield_status = if self.shield_error {
            "error"
        } else if self.shield_updating {
            "updating"
        } else if !self.pipeline.shields_enabled {
            "off"
        } else {
            "ok"
        }
        .to_string();

        UiState {
            tabs: self.tabs.clone(),
            active_tab_id: self.active_tab_id,
            active_url: display_url,
            active_domain,
            active_bookmarked,
            shields_enabled: self.pipeline.shields_enabled,
            shield_status,
            aggressive_mode: self.aggressive_mode,
            https_only: self.pipeline.https_only,
            safe_search: self.safe_search,
            restore_session: self.restore_session,
            search_engine: self.search_engine.clone(),
            blocked_total: self.pipeline.adblock.blocked_total(),
            loaded_lists: self.loaded_lists,
            threat_domains: self.pipeline.phishing.len(),
            extensions_count: self.extensions_count,
            adguard_ready: self.adguard_ext_id.is_some(),
            incognito: self.incognito,
            bookmarks,
            recent_blocked,
            recent_history,
            downloads: self.downloads.clone(),
            notice: self.last_notice.take(),
        }
    }
}

fn normalize_omnibox_input(raw: &str, engine: &str, safe_search: bool) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:") || lower.starts_with("vbscript:") {
        return HOME_URL.to_string();
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return trimmed.to_string();
    }
    if !trimmed.contains(' ') && trimmed.contains('.') {
        return format!("https://{trimmed}");
    }
    let mut query_url = search_base_url(engine, safe_search);
    for byte in trimmed.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                query_url.push(byte as char);
            }
            b' ' => query_url.push('+'),
            b => query_url.push_str(&format!("%{b:02X}")),
        }
    }
    query_url
}

fn base_chrome_height(show_bookmarks: bool) -> f64 {
    if show_bookmarks {
        CHROME_BAR_WITH_BOOKMARKS
    } else {
        CHROME_BAR_COMPACT
    }
}

fn content_rect_for(window: &Window, top_h: f64) -> Rect {
    let size = window.inner_size().to_logical::<f64>(window.scale_factor());
    Rect {
        position: LogicalPosition::new(0.0, top_h).into(),
        size: LogicalSize::new(size.width, (size.height - top_h).max(1.0)).into(),
    }
}

fn save_session_tabs(storage: &Storage, tabs: &[TabState], enabled: bool, incognito: bool) {
    if incognito || !enabled {
        return;
    }
    let real_tabs: Vec<&TabState> = tabs.iter().filter(|t| !is_internal_url(&t.url)).collect();
    if let Ok(json) = serde_json::to_string(&real_tabs) {
        let _ = storage.set_setting("session_tabs", &json);
    }
}

fn load_session_tabs(storage: &Storage, enabled: bool) -> Vec<TabState> {
    if !enabled {
        return Vec::new();
    }
    let Ok(Some(json)) = storage.get_setting("session_tabs") else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<TabState>>(&json)
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !is_internal_url(&t.url))
        .take(16)
        .collect()
}

fn apply_layout(
    window: &Window,
    chrome: &WebView,
    tab_views: &HashMap<u64, WebView>,
    active_tab_id: u64,
    overlay_open: bool,
    overlay_height: f64,
    show_bookmarks: bool,
) {
    let size = window.inner_size().to_logical::<f64>(window.scale_factor());
    let base_h = base_chrome_height(show_bookmarks);
    let fullscreen_modal = overlay_open && overlay_height < 0.0;
    let top_h = if overlay_open {
        if fullscreen_modal {
            size.height
        } else if overlay_height > base_h {
            overlay_height.min(size.height)
        } else {
            CHROME_BAR_EXPANDED.min(size.height)
        }
    } else {
        base_h
    }
    .min(size.height);

    let _ = chrome.set_bounds(Rect {
        position: LogicalPosition::new(0.0, 0.0).into(),
        size: LogicalSize::new(size.width, top_h).into(),
    });

    let c_rect = content_rect_for(window, top_h);
    for (id, wv) in tab_views {
        if *id == active_tab_id && !fullscreen_modal {
            let _ = wv.set_bounds(c_rect);
            let _ = wv.set_visible(true);
        } else {
            let _ = wv.set_visible(false);
        }
    }
}

fn push_newtab_data(wv: &WebView, state: &AppState) {
    let tiles: Vec<SuggestionItem> = state
        .storage
        .search_history("", 8)
        .unwrap_or_default()
        .into_iter()
        .filter(|h| !is_internal_url(&h.url))
        .map(|h| SuggestionItem {
            title: h.title,
            url: h.url,
        })
        .collect();
    let payload = serde_json::json!({
        "blocked_total": state.pipeline.adblock.blocked_total(),
        "search_base": search_base_url(&state.search_engine, state.safe_search),
        "tiles": tiles,
    });
    let js = format!(
        "setTimeout(() => window.__feriSetNewTabData && window.__feriSetNewTabData({payload}), 60);"
    );
    let _ = wv.evaluate_script(&js);
}

fn push_ui_state(chrome: &WebView, state: &mut AppState) {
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

fn spawn_tab_webview(
    window: &Window,
    tab_id: u64,
    initial_url: &str,
    state: &Rc<RefCell<AppState>>,
    proxy: &EventLoopProxy<UserEvent>,
    web_context: &mut WebContext,
    rect: Rect,
) -> Option<WebView> {
    let nav_state = Rc::clone(state);
    let nav_proxy = proxy.clone();
    let popup_state = Rc::clone(state);
    let popup_proxy = proxy.clone();
    let title_proxy = proxy.clone();

    let builder = WebViewBuilder::new_with_web_context(web_context)
        .with_bounds(rect)
        .with_background_color((10, 14, 24, 255))
        .with_initialization_script(SHIELD_BRIDGE_JS)
        .with_document_title_changed_handler(move |title| {
            let _ = title_proxy.send_event(UserEvent::ContentTitleChanged { tab_id, title });
        })
        .with_navigation_handler(move |url| {
            let lower = url.to_ascii_lowercase();
            if lower.starts_with("javascript:")
                || lower.starts_with("vbscript:")
                || lower.starts_with("file:")
            {
                let _ = nav_proxy.send_event(UserEvent::NavigationBlocked(
                    "Zablokowano niebezpieczny schemat URL".to_string(),
                ));
                return false;
            }
            if url.starts_with("data:") {
                if let Some(tab) = nav_state.borrow_mut().tab_mut(tab_id) {
                    tab.url = HOME_URL.to_string();
                }
                return true;
            }
            if url.starts_with("chrome-extension:") {
                return true;
            }
            let mut app = nav_state.borrow_mut();
            if let Err(err) = app.pipeline.prepare_navigation(&url) {
                let _ = nav_proxy.send_event(UserEvent::NavigationBlocked(err.to_string()));
                return false;
            }
            let dom = domain_of(&url);
            if app.active_tab_id == tab_id {
                app.sync_shields_for_domain(&dom);
            }
            if let Some(tab) = app.tab_mut(tab_id) {
                tab.url = url.clone();
            }
            let _ = app.storage.record_visit(&url, "", unix_now());
            true
        })
        .with_new_window_req_handler(move |target_url, features| {
            let app = popup_state.borrow();
            let source = app.active_url();
            let user_initiated = features.size.is_some() || features.position.is_some();
            match app
                .pipeline
                .on_new_window_request(&source, &target_url, user_initiated)
            {
                PopupDecision::Allow | PopupDecision::AllowAuthPopup => {
                    let _ = popup_proxy.send_event(UserEvent::OpenPopupTab { url: target_url });
                    wry::NewWindowResponse::Deny
                }
                PopupDecision::BlockThirdParty => {
                    let _ = popup_proxy.send_event(UserEvent::PopupBlocked(format!(
                        "Popup zablokowany: {target_url}"
                    )));
                    wry::NewWindowResponse::Deny
                }
            }
        });

    #[cfg(windows)]
    let builder = builder
        .with_browser_extensions_enabled(true)
        .with_additional_browser_args("--enable-smooth-scrolling");

    let builder = if is_internal_url(initial_url) {
        builder.with_html(NEWTAB_HTML)
    } else {
        builder.with_url(initial_url)
    };

    let wv = match builder.build_as_child(window) {
        Ok(wv) => wv,
        Err(err) => {
            warn!("failed to create tab webview {tab_id}: {err}");
            return None;
        }
    };

    #[cfg(windows)]
    {
        let ext_dir = updater::extensions_dir();
        webview2_hooks::attach_webview2_extensions(
            &wv,
            tab_id,
            proxy.clone(),
            &ext_dir,
            tab_id == 1,
        );
    }

    if is_internal_url(initial_url) {
        push_newtab_data(&wv, &state.borrow());
    }
    Some(wv)
}

fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();

    let is_incognito = std::env::args().any(|a| a == "--incognito");
    let webview_cfg = WebView2Config::default();
    let storage = if is_incognito {
        Storage::in_memory().unwrap_or_else(|_| open_persistent_storage())
    } else {
        open_persistent_storage()
    };
    // Skip loading a ~29 MB `adblock-rust` snapshot when AdGuard MV3 runs natively.
    let adblock = AdblockEngine::from_filter_lists(&[]);
    let phishing =
        updater::load_cached_phishing().unwrap_or_else(|| PhishingBlocklist::from_domain_lines(""));
    let initial_threat_count = phishing.len();
    let initial_https_only = storage
        .get_setting("https_only")
        .ok()
        .flatten()
        .map(|v| v != "false")
        .unwrap_or(true);
    let initial_safe_search = storage
        .get_setting("safe_search")
        .ok()
        .flatten()
        .map(|v| v != "false")
        .unwrap_or(true);
    let initial_restore_session = storage
        .get_setting("restore_session")
        .ok()
        .flatten()
        .map(|v| v != "false")
        .unwrap_or(true);
    let initial_search_engine = storage
        .get_setting("search_engine")
        .ok()
        .flatten()
        .unwrap_or_else(|| "duckduckgo".to_string());
    let pipeline = RequestPipeline::new(adblock, phishing, initial_https_only);

    let ext_dir = updater::extensions_dir();
    let _ = std::fs::create_dir_all(&ext_dir);
    #[cfg(windows)]
    let extensions_count = webview2_hooks::discover_extension_dirs(&ext_dir).len();
    #[cfg(not(windows))]
    let extensions_count = 0;

    info!(
        ephemeral = storage.is_ephemeral(),
        extensions_count,
        all_source_kinds = webview_cfg.intercept_all_source_kinds,
        "Feri Browser starting (version {})",
        env!("CARGO_PKG_VERSION")
    );

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let window_title = if is_incognito {
        "Feri Browser — Incognito"
    } else {
        "Feri Browser"
    };
    let window = match WindowBuilder::new()
        .with_title(window_title)
        .with_decorations(false)
        .with_background_color((10, 14, 24, 255))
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

    let chrome_proxy = proxy.clone();
    let chrome_webview = match WebViewBuilder::new()
        .with_bounds(chrome_rect)
        .with_background_color((10, 14, 24, 255))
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

    let restored_tabs = if is_incognito {
        Vec::new()
    } else {
        load_session_tabs(&storage, initial_restore_session)
    };
    let initial_tabs = if restored_tabs.is_empty() {
        vec![TabState {
            id: 1,
            title: "Feri Start".to_string(),
            url: HOME_URL.to_string(),
            favicon: String::new(),
        }]
    } else {
        restored_tabs
            .into_iter()
            .enumerate()
            .map(|(i, mut t)| {
                t.id = (i as u64) + 1;
                t
            })
            .collect()
    };
    let next_tab_id = (initial_tabs.len() as u64) + 1;
    let initial_tabs_to_spawn: Vec<(u64, String)> =
        initial_tabs.iter().map(|t| (t.id, t.url.clone())).collect();

    let state = Rc::new(RefCell::new(AppState {
        tabs: initial_tabs,
        closed_tabs: ClosedTabsStack::default(),
        downloads: Vec::new(),
        active_tab_id: 1,
        next_tab_id,
        pipeline,
        storage,
        incognito: is_incognito,
        aggressive_mode: false,
        shield_updating: true,
        shield_error: false,
        loaded_lists: usize::from(initial_threat_count > 0),
        extensions_count,
        adguard_ext_id: None,
        safe_search: initial_safe_search,
        restore_session: initial_restore_session,
        zoom_level: 1.0,
        is_fullscreen: false,
        search_engine: initial_search_engine,
        suggestion_seq: 0,
        last_suggestion_query: String::new(),
        suggestion_items: Vec::new(),
        suggestion_selected: None,
        overlay_open: false,
        overlay_height: 0.0,
        show_bookmarks: false,
        last_notice: None,
    }));

    let incognito_profile_dir = is_incognito.then(|| {
        std::env::temp_dir().join(format!("FeriBrowser_incognito_{}", std::process::id()))
    });
    let profile_dir = incognito_profile_dir
        .clone()
        .unwrap_or_else(|| updater::data_dir().join("webview_profile"));
    let _ = std::fs::create_dir_all(&profile_dir);
    let mut web_context = WebContext::new(Some(profile_dir));

    let mut tab_views: HashMap<u64, WebView> = HashMap::new();
    let mut adguard_popup: Option<FloatingPopup> = None;
    let mut suggestions_popup: Option<(Window, WebView, isize)> = None;
    {
        let html = r#"<!doctype html><html lang="pl"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline';"><style>
*{box-sizing:border-box;margin:0;padding:0;font-family:-apple-system,"Segoe UI",sans-serif}
html,body{background:#0b1020;color:#f8fafc;overflow:hidden;border:1px solid rgba(0,242,254,.32);border-radius:12px;height:100%;padding:6px}
.item{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:8px 12px;border-radius:8px;cursor:pointer;min-width:0}
.item:hover,.item.active{background:rgba(0,242,254,.20)}
.t{font-size:13px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1;min-width:0}
.u{font-size:11.5px;color:#94a3b8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:42%;flex-shrink:0}
</style></head><body><div id="list"></div><script>
let currentItems = [];
window.__setItems = function(items){
  currentItems = items || [];
  const list = document.getElementById("list"); list.innerHTML = "";
  currentItems.forEach((it, idx) => {
    const d = document.createElement("div"); d.className = "item"; d.dataset.idx = String(idx);
    const t = document.createElement("div"); t.className = "t"; t.textContent = it.title || it.url;
    const u = document.createElement("div"); u.className = "u"; u.textContent = it.url;
    d.appendChild(t); d.appendChild(u);
    d.onmousedown = (e) => {
      e.preventDefault();
      window.ipc.postMessage(JSON.stringify({ type: "navigate", input: it.url }));
    };
    list.appendChild(d);
  });
};
window.__setSelected = function(idx){
  document.querySelectorAll(".item").forEach((el, i) => {
    el.classList.toggle("active", i === idx);
  });
};
</script></body></html>"#;
        if let Ok(pop_win) = WindowBuilder::new()
            .with_title("Feri Suggestions")
            .with_decorations(false)
            .with_always_on_top(true)
            .with_resizable(false)
            .with_visible(false)
            .with_focused(false)
            .with_background_color((10, 14, 24, 255))
            .with_inner_size(LogicalSize::new(680.0, 120.0))
            .build(&event_loop)
        {
            #[cfg(windows)]
            let raw_hwnd = pop_win.hwnd();
            #[cfg(not(windows))]
            let raw_hwnd = 0isize;
            #[cfg(windows)]
            webview2_hooks::make_window_no_activate(raw_hwnd);

            let ipc_proxy = proxy.clone();
            if let Ok(pop_wv) = WebViewBuilder::new()
                .with_background_color((10, 14, 24, 255))
                .with_html(html)
                .with_ipc_handler(move |msg| {
                    if let Ok(cmd) = serde_json::from_str::<ChromeCommand>(msg.body()) {
                        let _ = ipc_proxy.send_event(UserEvent::Chrome(cmd));
                    }
                })
                .build(&pop_win)
            {
                suggestions_popup = Some((pop_win, pop_wv, raw_hwnd));
            }
        }
    }
    let init_rect = content_rect_for(&window, CHROME_BAR_COMPACT);
    for (tab_id, tab_url) in initial_tabs_to_spawn {
        if let Some(wv) = spawn_tab_webview(
            &window,
            tab_id,
            &tab_url,
            &state,
            &proxy,
            &mut web_context,
            init_rect,
        ) {
            if tab_id != 1 {
                let _ = wv.set_visible(false);
            }
            tab_views.insert(tab_id, wv);
        }
    }

    let bg_proxy = proxy.clone();
    std::thread::spawn(move || {
        match updater::refresh_phishing_only() {
            Some(phishing) => {
                let _ = bg_proxy.send_event(UserEvent::PhishingUpdated(phishing));
            }
            None => {
                let _ = bg_proxy.send_event(UserEvent::FiltersFailed);
            }
        }
        if let Some(notice) = updater::check_app_update(env!("CARGO_PKG_VERSION")) {
            let _ = bg_proxy.send_event(UserEvent::UpdateAvailable(notice));
        }
    });

    let loop_proxy = proxy;
    event_loop.run(move |event, window_target, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if adguard_popup.as_ref().is_some_and(|p| p.matches(window_id)) {
                    adguard_popup = None;
                } else {
                    let app = state.borrow();
                    save_session_tabs(&app.storage, &app.tabs, app.restore_session, app.incognito);
                    drop(app);
                    if let Some(ref temp_dir) = incognito_profile_dir {
                        let _ = std::fs::remove_dir_all(temp_dir);
                    }
                    *control_flow = ControlFlow::Exit;
                }
            }

            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(true),
                ..
            } if window_id == window.id() => {
                if adguard_popup
                    .as_ref()
                    .is_some_and(FloatingPopup::should_dismiss_on_blur)
                {
                    adguard_popup = None;
                }
            }

            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(false),
                ..
            } => {
                if adguard_popup
                    .as_ref()
                    .is_some_and(|p| p.matches(window_id) && p.should_dismiss_on_blur())
                {
                    adguard_popup = None;
                }
            }

            Event::WindowEvent {
                window_id,
                event: WindowEvent::Moved(_),
                ..
            } if window_id == window.id() => {
                #[cfg(windows)]
                if let Some((_, _, raw_hwnd)) = suggestions_popup {
                    webview2_hooks::hide_window_no_activate(raw_hwnd);
                }
            }

            Event::WindowEvent {
                window_id,
                event: WindowEvent::Resized(_),
                ..
            } if window_id == window.id() => {
                #[cfg(windows)]
                if let Some((_, _, raw_hwnd)) = suggestions_popup {
                    webview2_hooks::hide_window_no_activate(raw_hwnd);
                }
                let (active_id, overlay_open, overlay_height, show_bookmarks) = {
                    let app = state.borrow();
                    (
                        app.active_tab_id,
                        app.overlay_open,
                        app.overlay_height,
                        app.show_bookmarks,
                    )
                };
                apply_layout(
                    &window,
                    &chrome_webview,
                    &tab_views,
                    active_id,
                    overlay_open,
                    overlay_height,
                    show_bookmarks,
                );
            }

            Event::UserEvent(user_event) => {
                let mut layout_needed = false;
                let mut new_tab_to_spawn: Option<(u64, String)> = None;

                {
                    let mut app = state.borrow_mut();
                    match user_event {
                        UserEvent::ContentTitleChanged { tab_id, title } => {
                            let url = app
                                .tabs
                                .iter()
                                .find(|t| t.id == tab_id)
                                .map(|t| t.url.clone())
                                .unwrap_or_default();
                            if let Some(tab) = app.tab_mut(tab_id) {
                                tab.title = title.clone();
                            }
                            if !url.is_empty() && !is_internal_url(&url) {
                                let _ = app.storage.record_visit(&url, &title, unix_now());
                                if app.pipeline.shields_enabled {
                                    let css = app.pipeline.adblock.cosmetic_css_for_url(&url);
                                    if !css.is_empty() {
                                        if let (Ok(json), Some(wv)) =
                                            (serde_json::to_string(&css), tab_views.get(&tab_id))
                                        {
                                            let js = format!(
                                                "window.__feriApplyCosmeticCss && window.__feriApplyCosmeticCss({json});"
                                            );
                                            let _ = wv.evaluate_script(&js);
                                        }
                                    }
                                }
                            }
                        }
                        UserEvent::SetFullscreen(fs) => {
                            app.is_fullscreen = fs;
                            window.set_fullscreen(fs.then_some(Fullscreen::Borderless(None)));
                            let _ = chrome_webview.set_visible(!fs);
                            if fs {
                                let size =
                                    window.inner_size().to_logical::<f64>(window.scale_factor());
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    let _ = wv.set_bounds(Rect {
                                        position: LogicalPosition::new(0.0, 0.0).into(),
                                        size: LogicalSize::new(size.width, size.height).into(),
                                    });
                                }
                                return;
                            }
                            layout_needed = true;
                        }
                        UserEvent::ContentFaviconChanged { tab_id, favicon } => {
                            let safe = favicon.starts_with("https://")
                                || favicon.starts_with("http://")
                                || favicon.starts_with("data:image/");
                            if let Some(tab) = app.tab_mut(tab_id) {
                                tab.favicon = if safe { favicon } else { String::new() };
                            }
                        }
                        UserEvent::DownloadStarted {
                            filename,
                            path,
                            uri,
                        } => {
                            app.downloads.insert(
                                0,
                                DownloadItemView {
                                    filename: filename.clone(),
                                    path,
                                    uri,
                                    status: "downloading".to_string(),
                                },
                            );
                            if app.downloads.len() > 40 {
                                app.downloads.truncate(40);
                            }
                            app.last_notice = Some(format!("Pobieranie: {filename}"));
                        }
                        UserEvent::DownloadFinished { path, completed } => {
                            if let Some(item) = app.downloads.iter_mut().find(|d| d.path == path) {
                                item.status = if completed { "done" } else { "error" }.to_string();
                            }
                        }
                        UserEvent::ProcessCrashed { tab_id } => {
                            if let Some(wv) = tab_views.get(&tab_id) {
                                let _ = wv.load_html(SECURITY_WARNING_HTML);
                                let js = "setTimeout(()=>window.__feriSetWarning&&window.__feriSetWarning('Karta przestała odpowiadać','Proces strony został zatrzymany. Kliknij Odśwież, aby spróbować ponownie.'),50);";
                                let _ = wv.evaluate_script(js);
                            }
                        }
                        UserEvent::OpenPopupTab { url } => {
                            if app.pipeline.prepare_navigation(&url).is_ok() {
                                let id = app.next_tab_id;
                                app.next_tab_id += 1;
                                let title = domain_of(&url);
                                app.tabs.push(TabState {
                                    id,
                                    title: if title.is_empty() {
                                        "Nowa karta".to_string()
                                    } else {
                                        title
                                    },
                                    url: url.clone(),
                                    favicon: String::new(),
                                });
                                app.active_tab_id = id;
                                new_tab_to_spawn = Some((id, url));
                                layout_needed = true;
                            }
                        }
                        UserEvent::NavigationBlocked(msg) => {
                            let active_id = app.active_tab_id;
                            if let Some(wv) = tab_views.get(&active_id) {
                                let _ = wv.load_html(SECURITY_WARNING_HTML);
                                if let Ok(json) = serde_json::to_string(&msg) {
                                    let js = format!(
                                        "setTimeout(()=>window.__feriSetWarning&&window.__feriSetWarning('Połączenie zablokowane',{json}),50);"
                                    );
                                    let _ = wv.evaluate_script(&js);
                                }
                            }
                            app.last_notice = Some(msg);
                        }
                        UserEvent::PopupBlocked(msg) | UserEvent::UpdateAvailable(msg) => {
                            app.last_notice = Some(msg);
                        }
                        UserEvent::PhishingUpdated(phishing) => {
                            app.shield_updating = false;
                            app.shield_error = false;
                            app.loaded_lists = 1;
                            app.pipeline.phishing = phishing;
                        }
                        UserEvent::FiltersFailed => {
                            app.shield_updating = false;
                            app.shield_error = true;
                        }
                        UserEvent::AdguardReady { id } => {
                            app.adguard_ext_id = Some(id);
                        }
                        UserEvent::WebSuggestionsReady {
                            seq,
                            suggestions,
                        } => {
                            if seq != app.suggestion_seq {
                                return;
                            }
                            if suggestions.is_empty() {
                                app.suggestion_items.clear();
                                app.suggestion_selected = None;
                                #[cfg(windows)]
                                if let Some((_, _, raw_hwnd)) = suggestions_popup {
                                    webview2_hooks::hide_window_no_activate(raw_hwnd);
                                }
                                return;
                            }
                            // Search-engine suggestions only (no recently visited history).
                            let items: Vec<SuggestionItem> = suggestions
                                .into_iter()
                                .map(|s| {
                                    let target = normalize_omnibox_input(
                                        &s,
                                        &app.search_engine,
                                        app.safe_search,
                                    );
                                    SuggestionItem {
                                        title: s,
                                        url: target,
                                    }
                                })
                                .collect();
                            app.suggestion_items = items.clone();
                            app.suggestion_selected = None;
                            let scale = window.scale_factor();
                            let main_pos = window
                                .outer_position()
                                .unwrap_or(PhysicalPosition::new(80, 80));
                            let main_size = window.inner_size().to_logical::<f64>(scale);
                            let pop_w = (main_size.width - 280.0).clamp(480.0, 960.0);
                            let pop_h = (items.len() as f64 * 36.0 + 16.0).min(240.0);
                            let pop_x = (main_pos.x as f64 / scale) + 18.0;
                            let pop_y = (main_pos.y as f64 / scale) + CHROME_BAR_COMPACT + 2.0;
                            let json =
                                serde_json::to_string(&items).unwrap_or_else(|_| "[]".into());
                            if let Some((ref pop_win, ref pop_wv, raw_hwnd)) = suggestions_popup {
                                pop_win.set_inner_size(LogicalSize::new(pop_w, pop_h));
                                pop_win.set_outer_position(LogicalPosition::new(pop_x, pop_y));
                                let js = format!("window.__setItems && window.__setItems({json});");
                                let _ = pop_wv.evaluate_script(&js);
                                #[cfg(windows)]
                                webview2_hooks::show_window_no_activate(raw_hwnd);
                                #[cfg(not(windows))]
                                let _ = raw_hwnd;
                            }
                            return;
                        }
                        UserEvent::Chrome(cmd) => match cmd {
                            ChromeCommand::UiReady => {
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    push_newtab_data(wv, &app);
                                }
                            }
                            ChromeCommand::GoHome => {
                                let id = app.active_tab_id;
                                if let Some(tab) = app.tab_mut(id) {
                                    tab.title = "Feri Start".to_string();
                                    tab.url = HOME_URL.to_string();
                                }
                                if let Some(wv) = tab_views.get(&id) {
                                    let _ = wv.load_html(NEWTAB_HTML);
                                    push_newtab_data(wv, &app);
                                }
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
                                save_session_tabs(
                                    &app.storage,
                                    &app.tabs,
                                    app.restore_session,
                                    app.incognito,
                                );
                                *control_flow = ControlFlow::Exit;
                                return;
                            }
                            ChromeCommand::SetChromeMode {
                                overlay_open,
                                show_bookmarks,
                                overlay_height,
                            } => {
                                app.overlay_open = overlay_open;
                                app.overlay_height = overlay_height;
                                app.show_bookmarks = show_bookmarks;
                                let active_id = app.active_tab_id;
                                drop(app);
                                apply_layout(
                                    &window,
                                    &chrome_webview,
                                    &tab_views,
                                    active_id,
                                    overlay_open,
                                    overlay_height,
                                    show_bookmarks,
                                );
                                return;
                            }
                            ChromeCommand::SearchSuggestions { query } => {
                                if query == "__clear__" {
                                    app.suggestion_seq += 1;
                                    app.last_suggestion_query.clear();
                                    app.suggestion_items.clear();
                                    app.suggestion_selected = None;
                                    #[cfg(windows)]
                                    if let Some((_, _, raw_hwnd)) = suggestions_popup {
                                        webview2_hooks::hide_window_no_activate(raw_hwnd);
                                    }
                                    return;
                                }
                                app.suggestion_seq += 1;
                                let seq = app.suggestion_seq;
                                app.last_suggestion_query = query.clone();
                                let engine_for_bg = app.search_engine.clone();
                                let bg_proxy = loop_proxy.clone();
                                std::thread::spawn(move || {
                                    let suggestions =
                                        updater::fetch_search_suggestions(&engine_for_bg, &query);
                                    let _ = bg_proxy.send_event(UserEvent::WebSuggestionsReady {
                                        seq,
                                        suggestions,
                                    });
                                });
                                return;
                            }
                            ChromeCommand::SuggestionMove { delta } => {
                                let len = app.suggestion_items.len();
                                if len == 0 {
                                    return;
                                }
                                let next = match app.suggestion_selected {
                                    None if delta > 0 => 0,
                                    None => len - 1,
                                    Some(cur) => {
                                        ((cur as isize + delta as isize).rem_euclid(len as isize))
                                            as usize
                                    }
                                };
                                app.suggestion_selected = Some(next);
                                let chosen = app.suggestion_items[next].title.clone();
                                if let Some((_, ref pop_wv, _)) = suggestions_popup {
                                    let _ = pop_wv.evaluate_script(&format!(
                                        "window.__setSelected && window.__setSelected({next});"
                                    ));
                                }
                                if let Ok(json) = serde_json::to_string(&chosen) {
                                    let _ = chrome_webview.evaluate_script(&format!(
                                        "window.__feriSetInput && window.__feriSetInput({json});"
                                    ));
                                }
                                return;
                            }
                            ChromeCommand::Navigate { input } => {
                                adguard_popup = None;
                                #[cfg(windows)]
                                if let Some((_, _, raw_hwnd)) = suggestions_popup {
                                    webview2_hooks::hide_window_no_activate(raw_hwnd);
                                }
                                let target = normalize_omnibox_input(
                                    &input,
                                    &app.search_engine,
                                    app.safe_search,
                                );
                                match app.pipeline.prepare_navigation(&target) {
                                    Ok(cleaned) => {
                                        let dom = domain_of(&cleaned);
                                        app.sync_shields_for_domain(&dom);
                                        let id = app.active_tab_id;
                                        if let Some(tab) = app.tab_mut(id) {
                                            tab.url = cleaned.clone();
                                        }
                                        if let Some(wv) = tab_views.get(&id) {
                                            let _ = wv.load_url(&cleaned);
                                        }
                                    }
                                    Err(err) => {
                                        app.last_notice = Some(err.to_string());
                                    }
                                }
                            }
                            ChromeCommand::Back => {
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    let _ = wv.evaluate_script("history.back()");
                                }
                            }
                            ChromeCommand::Forward => {
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    let _ = wv.evaluate_script("history.forward()");
                                }
                            }
                            ChromeCommand::Reload => {
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    let _ = wv.reload();
                                }
                            }
                            ChromeCommand::NewTab => {
                                adguard_popup = None;
                                let id = app.next_tab_id;
                                app.next_tab_id += 1;
                                app.tabs.push(TabState {
                                    id,
                                    title: "Feri Start".to_string(),
                                    url: HOME_URL.to_string(),
                                    favicon: String::new(),
                                });
                                app.active_tab_id = id;
                                new_tab_to_spawn = Some((id, HOME_URL.to_string()));
                                layout_needed = true;
                            }
                            ChromeCommand::ReopenClosedTab => {
                                if let Some(closed) = app.closed_tabs.pop() {
                                    let id = app.next_tab_id;
                                    app.next_tab_id += 1;
                                    app.tabs.push(TabState {
                                        id,
                                        title: closed.title,
                                        url: closed.url.clone(),
                                        favicon: String::new(),
                                    });
                                    app.active_tab_id = id;
                                    new_tab_to_spawn = Some((id, closed.url));
                                    layout_needed = true;
                                }
                            }
                            ChromeCommand::CycleTab { delta } => {
                                if app.tabs.len() > 1 {
                                    let cur = app
                                        .tabs
                                        .iter()
                                        .position(|t| t.id == app.active_tab_id)
                                        .unwrap_or(0);
                                    let next_idx = cycle_index(cur, app.tabs.len(), delta);
                                    let next_id = app.tabs[next_idx].id;
                                    let next_url = app.tabs[next_idx].url.clone();
                                    app.active_tab_id = next_id;
                                    let dom = domain_of(&next_url);
                                    app.sync_shields_for_domain(&dom);
                                    layout_needed = true;
                                }
                            }
                            ChromeCommand::SwitchTab { id } => {
                                adguard_popup = None;
                                let prev_id = app.active_tab_id;
                                if let Some(tab) = app.tabs.iter().find(|t| t.id == id) {
                                    let url = tab.url.clone();
                                    app.active_tab_id = id;
                                    let dom = domain_of(&url);
                                    app.sync_shields_for_domain(&dom);
                                    #[cfg(windows)]
                                    {
                                        if tab_views.len() > 6 && prev_id != id {
                                            if let Some(prev_wv) = tab_views.get(&prev_id) {
                                                webview2_hooks::suspend_webview(prev_wv);
                                            }
                                        }
                                        if let Some(wv) = tab_views.get(&id) {
                                            webview2_hooks::resume_webview(wv);
                                        }
                                    }
                                    layout_needed = true;
                                }
                            }
                            ChromeCommand::ReorderTab {
                                from_index,
                                to_index,
                            } => {
                                let len = app.tabs.len();
                                if from_index < len && to_index < len && from_index != to_index {
                                    let tab = app.tabs.remove(from_index);
                                    app.tabs.insert(to_index, tab);
                                }
                            }
                            ChromeCommand::CloseTab { id } => {
                                if app.tabs.len() > 1 {
                                    if let Some(pos) = app.tabs.iter().position(|t| t.id == id) {
                                        let removed = app.tabs.remove(pos);
                                        app.closed_tabs.push(removed.title, removed.url);
                                        tab_views.remove(&id);
                                        if app.active_tab_id == id {
                                            let next_idx =
                                                pick_next_active_index(pos, app.tabs.len());
                                            let next_id = app.tabs[next_idx].id;
                                            let next_url = app.tabs[next_idx].url.clone();
                                            app.active_tab_id = next_id;
                                            let dom = domain_of(&next_url);
                                            app.sync_shields_for_domain(&dom);
                                        }
                                        layout_needed = true;
                                    }
                                }
                            }
                            ChromeCommand::ToggleBookmark => {
                                let url = app.active_url();
                                if !is_internal_url(&url) {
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
                                    } else {
                                        let _ = app
                                            .storage
                                            .upsert_bookmark(&url, &title, "default", unix_now());
                                    }
                                }
                            }
                            ChromeCommand::ToggleIncognito => {
                                if let Ok(exe) = std::env::current_exe() {
                                    let _ = std::process::Command::new(exe)
                                        .arg("--incognito")
                                        .spawn();
                                }
                            }
                            ChromeCommand::FindInPage { query, backward } => {
                                if !query.is_empty() {
                                    if let (Ok(q_json), Some(wv)) = (
                                        serde_json::to_string(&query),
                                        tab_views.get(&app.active_tab_id),
                                    ) {
                                        let dir = if backward { "true" } else { "false" };
                                        let js = format!(
                                            "window.find({q_json}, false, {dir}, true, false, true, false);"
                                        );
                                        let _ = wv.evaluate_script(&js);
                                    }
                                }
                                return;
                            }
                            ChromeCommand::FindClear => {
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    let _ = wv.evaluate_script(
                                        "window.getSelection && window.getSelection().removeAllRanges();",
                                    );
                                }
                                return;
                            }
                            ChromeCommand::OpenDownloadsFolder => {
                                #[cfg(windows)]
                                {
                                    let dir = webview2_hooks::default_downloads_dir();
                                    let _ = std::fs::create_dir_all(&dir);
                                    let _ = std::process::Command::new("explorer.exe")
                                        .arg(dir)
                                        .spawn();
                                }
                                return;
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
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    let _ = wv.reload();
                                }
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
                            }
                            ChromeCommand::ToggleHttpsOnly => {
                                app.pipeline.https_only = !app.pipeline.https_only;
                                let val = if app.pipeline.https_only {
                                    "true"
                                } else {
                                    "false"
                                };
                                let _ = app.storage.set_setting("https_only", val);
                            }
                            ChromeCommand::ToggleSafeSearch => {
                                app.safe_search = !app.safe_search;
                                let val = if app.safe_search { "true" } else { "false" };
                                let _ = app.storage.set_setting("safe_search", val);
                            }
                            ChromeCommand::ToggleRestoreSession => {
                                app.restore_session = !app.restore_session;
                                let val = if app.restore_session {
                                    "true"
                                } else {
                                    "false"
                                };
                                let _ = app.storage.set_setting("restore_session", val);
                            }
                            ChromeCommand::ToggleFullscreen => {
                                let next_fs = !app.is_fullscreen;
                                app.is_fullscreen = next_fs;
                                window.set_fullscreen(
                                    next_fs.then_some(Fullscreen::Borderless(None)),
                                );
                                let _ = chrome_webview.set_visible(!next_fs);
                                layout_needed = true;
                            }
                            ChromeCommand::Zoom { delta } => {
                                app.zoom_level = (app.zoom_level + delta).clamp(0.5, 2.5);
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    let _ = wv.zoom(app.zoom_level);
                                }
                            }
                            ChromeCommand::ZoomReset => {
                                app.zoom_level = 1.0;
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    let _ = wv.zoom(1.0);
                                }
                            }
                            ChromeCommand::SetSearchEngine { engine } => {
                                let _ = app.storage.set_setting("search_engine", &engine);
                                app.search_engine = engine;
                            }
                            ChromeCommand::RefreshFilters => {
                                app.shield_updating = true;
                                app.shield_error = false;
                                let bg = loop_proxy.clone();
                                std::thread::spawn(move || match updater::refresh_phishing_only() {
                                    Some(phishing) => {
                                        let _ = bg.send_event(UserEvent::PhishingUpdated(phishing));
                                    }
                                    None => {
                                        let _ = bg.send_event(UserEvent::FiltersFailed);
                                    }
                                });
                            }
                            ChromeCommand::CheckUpdate => {
                                let bg = loop_proxy.clone();
                                std::thread::spawn(move || {
                                    if let Some(msg) =
                                        updater::check_app_update(env!("CARGO_PKG_VERSION"))
                                    {
                                        let _ = bg.send_event(UserEvent::UpdateAvailable(msg));
                                    }
                                });
                            }
                            ChromeCommand::ClearHistory => {
                                let _ = app.storage.clear_history();
                                let _ = app.storage.set_setting("session_tabs", "[]");
                                #[cfg(windows)]
                                if let Some(wv) = tab_views.get(&app.active_tab_id) {
                                    webview2_hooks::clear_webview_browsing_data(wv);
                                }
                            }
                            ChromeCommand::OpenExtensionsFolder => {
                                let dir = updater::extensions_dir();
                                let _ = std::fs::create_dir_all(&dir);
                                #[cfg(windows)]
                                {
                                    let _ = std::process::Command::new("explorer.exe")
                                        .arg(dir)
                                        .spawn();
                                }
                            }
                            ChromeCommand::OpenAdguardPopup => {
                                if adguard_popup.is_some() {
                                    adguard_popup = None;
                                } else if let Some(ext_id) = app.adguard_ext_id.clone() {
                                    let popup_url =
                                        format!("chrome-extension://{ext_id}/pages/popup.html");
                                    let popup_w = 340.0;
                                    let popup_h = 510.0;
                                    let scale = window.scale_factor();
                                    let main_pos = window
                                        .outer_position()
                                        .unwrap_or(PhysicalPosition::new(80, 80));
                                    let main_size = window.inner_size().to_logical::<f64>(scale);
                                    let logical_x =
                                        (main_pos.x as f64 / scale) + main_size.width - popup_w - 20.0;
                                    let logical_y =
                                        (main_pos.y as f64 / scale) + CHROME_BAR_COMPACT + 6.0;

                                    if let Ok(pop_win) = WindowBuilder::new()
                                        .with_title("AdGuard")
                                        .with_decorations(false)
                                        .with_always_on_top(true)
                                        .with_resizable(false)
                                        .with_background_color((10, 14, 24, 255))
                                        .with_inner_size(LogicalSize::new(popup_w, popup_h))
                                        .with_position(LogicalPosition::new(logical_x, logical_y))
                                        .build(window_target)
                                    {
                                        let builder =
                                            WebViewBuilder::new_with_web_context(&mut web_context)
                                                .with_background_color((10, 14, 24, 255))
                                                .with_url(&popup_url);
                                        #[cfg(windows)]
                                        let builder = builder.with_browser_extensions_enabled(true);
                                        if let Ok(pop_wv) = builder.build(&pop_win) {
                                            pop_win.set_focus();
                                            adguard_popup = Some(FloatingPopup::new(pop_win, pop_wv));
                                        }
                                    }
                                }
                            }
                        },
                    }
                }

                if let Some((id, url)) = new_tab_to_spawn {
                    let base_h = base_chrome_height(state.borrow().show_bookmarks);
                    let rect = content_rect_for(&window, base_h);
                    if let Some(wv) = spawn_tab_webview(
                        &window,
                        id,
                        &url,
                        &state,
                        &loop_proxy,
                        &mut web_context,
                        rect,
                    ) {
                        tab_views.insert(id, wv);
                    }
                }

                if layout_needed {
                    let (active_id, overlay_open, overlay_height, show_bookmarks) = {
                        let app = state.borrow();
                        (
                            app.active_tab_id,
                            app.overlay_open,
                            app.overlay_height,
                            app.show_bookmarks,
                        )
                    };
                    apply_layout(
                        &window,
                        &chrome_webview,
                        &tab_views,
                        active_id,
                        overlay_open,
                        overlay_height,
                        show_bookmarks,
                    );
                }

                let mut app = state.borrow_mut();
                push_ui_state(&chrome_webview, &mut app);
            }
            _ => {}
        }
    });
}
