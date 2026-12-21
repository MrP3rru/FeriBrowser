//! Engine abstraction (`BrowserEngine`) allowing Feri Browser to run on
//! Edge WebView2 (`wry` / `webview2-com`) today and optionally swap to CEF later.
#![forbid(unsafe_code)]

use std::path::PathBuf;

use feri_adblock::{AdblockEngine, FilterDecision, FrameTracker, ResourceKind};
use feri_security::{
    check_https_only, evaluate_popup, strip_tracking_params, NavigationSecurityDecision,
    PhishingBlocklist, PopupDecision,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("engine navigation error: {0}")]
    Navigation(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;

/// WebView2 configuration capturing the hybrid hardening settings from our architecture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebView2Config {
    /// Use the 3-argument `AddWebResourceRequestedFilter("*", ALL, SOURCE_KINDS_ALL)`
    /// overload so cross-origin `<iframe>` and worker requests are intercepted.
    pub intercept_all_source_kinds: bool,
    /// Enables Edge WebView2's built-in tracking prevention inside Chromium.
    pub tracking_prevention_enabled: bool,
    /// Optional unpacked MV3 extension directory (e.g. uBlock Origin Lite / AdGuard)
    /// loaded via `CoreWebView2.Profile.AddBrowserExtensionAsync`.
    pub mv3_extension_dir: Option<PathBuf>,
    /// When true, uses an ephemeral profile directory deleted on exit.
    pub incognito: bool,
}

impl Default for WebView2Config {
    fn default() -> Self {
        Self {
            intercept_all_source_kinds: true,
            tracking_prevention_enabled: true,
            mv3_extension_dir: None,
            incognito: false,
        }
    }
}

/// Core request interception outcome returned to the native WebView2 / CEF hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterceptOutcome {
    Allow,
    Redirect(String),
    Block {
        status_code: u16,
        reason: &'static str,
        cors_allow_origin: bool,
    },
}

/// Host-agnostic trait implemented by the active browser engine backend.
pub trait BrowserEngine {
    fn navigate(&mut self, url: &str) -> Result<()>;
    fn current_url(&self) -> &str;
    fn go_back(&mut self) -> Result<()>;
    fn go_forward(&mut self) -> Result<()>;
    fn reload(&mut self) -> Result<()>;
}

/// Pure-Rust decision pipeline executed before every navigation, request, or popup.
/// Keeping this separate from COM/`wry` makes the entire privacy stack 100% unit-testable.
#[derive(Debug)]
pub struct RequestPipeline {
    pub adblock: AdblockEngine,
    pub phishing: PhishingBlocklist,
    pub frames: FrameTracker,
    pub https_only: bool,
    pub shields_enabled: bool,
}

impl RequestPipeline {
    pub fn new(adblock: AdblockEngine, phishing: PhishingBlocklist, https_only: bool) -> Self {
        Self {
            adblock,
            phishing,
            frames: FrameTracker::default(),
            https_only,
            shields_enabled: true,
        }
    }

    pub fn prepare_navigation(&self, raw_url: &str) -> Result<String> {
        if self.phishing.is_phishing_url(raw_url) {
            return Err(EngineError::Navigation(
                "Blocked by local CERT Polska phishing list".to_string(),
            ));
        }
        if check_https_only(raw_url, self.https_only)
            == NavigationSecurityDecision::WarnInsecureHttp
        {
            return Err(EngineError::Navigation(
                "Insecure HTTP blocked by HTTPS-Only mode".to_string(),
            ));
        }
        Ok(strip_tracking_params(raw_url))
    }

    pub fn on_resource_request(
        &mut self,
        url: &str,
        frame_id: u64,
        fallback_source_url: &str,
        kind: ResourceKind,
    ) -> InterceptOutcome {
        if self.phishing.is_phishing_url(url) {
            return InterceptOutcome::Block {
                status_code: 403,
                reason: "Blocked Phishing Domain",
                cors_allow_origin: true,
            };
        }
        if !self.shields_enabled {
            return InterceptOutcome::Allow;
        }

        let source_url = self
            .frames
            .resolve_source_url(frame_id, fallback_source_url)
            .to_string();
        match self.adblock.check_request(url, &source_url, kind) {
            FilterDecision::Allow => InterceptOutcome::Allow,
            FilterDecision::Block {
                redirect: Some(target),
                ..
            } => InterceptOutcome::Redirect(target),
            FilterDecision::Block { redirect: None, .. } => InterceptOutcome::Block {
                status_code: 200,
                reason: "Blocked by Feri Shields",
                cors_allow_origin: true,
            },
        }
    }

    pub fn on_new_window_request(
        &self,
        source_url: &str,
        target_url: &str,
        user_initiated: bool,
    ) -> PopupDecision {
        if !self.shields_enabled {
            return PopupDecision::Allow;
        }
        evaluate_popup(source_url, target_url, user_initiated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_blocks_phishing_http_and_iframe_ads() {
        let adblock = AdblockEngine::from_filter_lists(&["||ads.test^$third-party"]);
        let phishing = PhishingBlocklist::from_domain_lines("evil-bank.pl\n");
        let mut pipeline = RequestPipeline::new(adblock, phishing, true);

        assert!(pipeline
            .prepare_navigation("https://evil-bank.pl/login")
            .is_err());
        assert!(pipeline
            .prepare_navigation("http://insecure.example/")
            .is_err());
        assert_eq!(
            pipeline
                .prepare_navigation("https://example.com/?a=1&utm_source=test&fbclid=xyz")
                .expect("clean url"),
            "https://example.com/?a=1"
        );

        pipeline
            .frames
            .set_frame_url(7, "https://video.example/embed");
        let outcome = pipeline.on_resource_request(
            "https://ads.test/preroll.js",
            7,
            "https://top.example/",
            ResourceKind::Script,
        );
        assert!(matches!(
            outcome,
            InterceptOutcome::Block {
                cors_allow_origin: true,
                ..
            }
        ));
    }
}
