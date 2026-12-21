//! Adblocking and tracker-filtering engine backed by `brave/adblock-rust`.
#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};

use adblock::engine::Engine;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_LOG_ENTRIES: usize = 200;

#[derive(Debug, Error)]
pub enum AdblockError {
    #[error("failed to deserialize adblock snapshot")]
    SnapshotDeserialize,
}

pub type Result<T> = std::result::Result<T, AdblockError>;

/// Normalized resource type mapped from WebView2 / CEF into `adblock-rust`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResourceKind {
    MainFrame,
    SubFrame,
    Script,
    Stylesheet,
    Image,
    Font,
    Media,
    XmlHttpRequest,
    WebSocket,
    Other,
}

impl ResourceKind {
    pub fn as_adblock_str(self) -> &'static str {
        match self {
            Self::MainFrame => "main_frame",
            Self::SubFrame => "sub_frame",
            Self::Script => "script",
            Self::Stylesheet => "stylesheet",
            Self::Image => "image",
            Self::Font => "font",
            Self::Media => "media",
            Self::XmlHttpRequest => "xmlhttprequest",
            Self::WebSocket => "websocket",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterDecision {
    Allow,
    Block {
        rule: Option<String>,
        redirect: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldLogEntry {
    pub url: String,
    pub source_url: String,
    pub resource_kind: ResourceKind,
    pub blocked: bool,
    pub matched_rule: Option<String>,
}

/// Tracks frame IDs -> document URLs so requests from cross-origin `<iframe>`s
/// are evaluated against the real frame origin instead of the top-level page.
#[derive(Debug, Default)]
pub struct FrameTracker {
    frames: HashMap<u64, String>,
}

impl FrameTracker {
    pub fn set_frame_url(&mut self, frame_id: u64, url: impl Into<String>) {
        self.frames.insert(frame_id, url.into());
    }

    pub fn remove_frame(&mut self, frame_id: u64) {
        self.frames.remove(&frame_id);
    }

    pub fn resolve_source_url<'a>(&'a self, frame_id: u64, fallback_url: &'a str) -> &'a str {
        self.frames
            .get(&frame_id)
            .map(String::as_str)
            .unwrap_or(fallback_url)
    }
}

/// Wraps `adblock::Engine` with snapshot serialization and a bounded Shields debug log.
pub struct AdblockEngine {
    engine: Engine,
    blocked_total: u64,
    recent_log: VecDeque<ShieldLogEntry>,
}

impl std::fmt::Debug for AdblockEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdblockEngine")
            .field("blocked_total", &self.blocked_total)
            .field("log_len", &self.recent_log.len())
            .finish()
    }
}

impl AdblockEngine {
    /// Builds an engine from one or more ABP / uBlock / AdGuard filter lists.
    pub fn from_filter_lists(lists: &[&str]) -> Self {
        let mut filter_set = FilterSet::new(true);
        let opts = ParseOptions::default();
        for list in lists {
            filter_set.add_filter_list((*list).to_string(), opts);
        }
        Self {
            engine: Engine::new_with_filter_set(filter_set),
            blocked_total: 0,
            recent_log: VecDeque::with_capacity(MAX_LOG_ENTRIES),
        }
    }

    /// Serializes the compiled engine into a fast FlatBuffers snapshot for instant startup.
    pub fn to_snapshot(&self) -> Vec<u8> {
        self.engine.serialize()
    }

    /// Restores a compiled engine from a binary snapshot produced by [`Self::to_snapshot`].
    pub fn from_snapshot(bytes: &[u8]) -> Result<Self> {
        let mut engine = Engine::default();
        engine
            .deserialize(bytes)
            .map_err(|_| AdblockError::SnapshotDeserialize)?;
        Ok(Self {
            engine,
            blocked_total: 0,
            recent_log: VecDeque::with_capacity(MAX_LOG_ENTRIES),
        })
    }

    pub fn blocked_total(&self) -> u64 {
        self.blocked_total
    }

    pub fn recent_log(&self) -> &VecDeque<ShieldLogEntry> {
        &self.recent_log
    }

    /// Evaluates a single network request using the accurate `source_url` (frame origin).
    pub fn check_request(
        &mut self,
        url: &str,
        source_url: &str,
        resource_kind: ResourceKind,
    ) -> FilterDecision {
        let Ok(request) = Request::new(url, source_url, resource_kind.as_adblock_str(), "GET")
        else {
            return FilterDecision::Allow;
        };

        let result = self.engine.check_network_request(&request);
        let matched = result.should_block();
        let decision = if matched {
            self.blocked_total += 1;
            FilterDecision::Block {
                rule: result.filter.map(|info| format!("{info:?}")),
                redirect: result.redirect,
            }
        } else {
            FilterDecision::Allow
        };

        let matched_rule = match &decision {
            FilterDecision::Block { rule, .. } => rule.clone(),
            FilterDecision::Allow => None,
        };
        if self.recent_log.len() >= MAX_LOG_ENTRIES {
            self.recent_log.pop_front();
        }
        self.recent_log.push_back(ShieldLogEntry {
            url: url.to_string(),
            source_url: source_url.to_string(),
            resource_kind,
            blocked: matched_rule.is_some() || matches!(decision, FilterDecision::Block { .. }),
            matched_rule,
        });

        decision
    }

    /// Returns cosmetic CSS hiding selectors for the given document URL.
    pub fn cosmetic_css_for_url(&self, url: &str) -> String {
        let resources = self.engine.url_cosmetic_resources(url);
        if resources.hide_selectors.is_empty() {
            return String::new();
        }
        let mut selectors: Vec<&str> = resources
            .hide_selectors
            .iter()
            .map(String::as_str)
            .collect();
        selectors.sort_unstable();
        format!("{} {{ display: none !important; }}", selectors.join(", "))
    }

    /// Returns injected scriptlets (`##+js(...)`) for the given document URL.
    pub fn injected_script_for_url(&self, url: &str) -> String {
        self.engine.url_cosmetic_resources(url).injected_script
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ad_network_and_third_party_iframe_rules() {
        let rules = r#"
            ||ads.example.net^$third-party
            ||tracker.example.org/pixel.js$script
            example.com##.ad-banner
        "#;
        let mut engine = AdblockEngine::from_filter_lists(&[rules]);

        let blocked_iframe = engine.check_request(
            "https://ads.example.net/player/preroll.js",
            "https://embed.video-site.com/player/1",
            ResourceKind::Script,
        );
        assert!(matches!(blocked_iframe, FilterDecision::Block { .. }));

        let allowed_same_party = engine.check_request(
            "https://ads.example.net/self.js",
            "https://ads.example.net/index.html",
            ResourceKind::Script,
        );
        assert_eq!(allowed_same_party, FilterDecision::Allow);

        assert_eq!(engine.blocked_total(), 1);
        assert_eq!(engine.recent_log().len(), 2);

        let css = engine.cosmetic_css_for_url("https://example.com/news");
        assert!(css.contains(".ad-banner"));
        assert!(css.contains("display: none !important"));
    }

    #[test]
    fn snapshot_roundtrip_preserves_blocking_rules() {
        let rules = "||bad-tracker.test^";
        let engine = AdblockEngine::from_filter_lists(&[rules]);
        let snapshot = engine.to_snapshot();

        let mut restored = AdblockEngine::from_snapshot(&snapshot).expect("restore snapshot");
        let decision = restored.check_request(
            "https://bad-tracker.test/collect",
            "https://example.com/",
            ResourceKind::XmlHttpRequest,
        );
        assert!(matches!(decision, FilterDecision::Block { .. }));
    }

    #[test]
    fn frame_tracker_resolves_nested_frame_origin() {
        let mut tracker = FrameTracker::default();
        tracker.set_frame_url(42, "https://player.iframe-host.example/embed");
        assert_eq!(
            tracker.resolve_source_url(42, "https://top.example/"),
            "https://player.iframe-host.example/embed"
        );
        tracker.remove_frame(42);
        assert_eq!(
            tracker.resolve_source_url(42, "https://top.example/"),
            "https://top.example/"
        );
    }
}
