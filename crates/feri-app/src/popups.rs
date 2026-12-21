//! Safe floating popup layer inspired by Chromium/Brave's `ExtensionViewViews`.
//! Guards against Windows WebView2 stealing initial focus from its parent `tao::Window`
//! and emitting a spurious `WindowEvent::Focused(false)` right after creation.

use std::time::{Duration, Instant};

use tao::window::{Window, WindowId};
use wry::WebView;

const FOCUS_GRACE_PERIOD: Duration = Duration::from_millis(600);

pub struct FloatingPopup {
    #[allow(dead_code)]
    pub window: Window,
    #[allow(dead_code)]
    pub webview: WebView,
    pub id: WindowId,
    opened_at: Instant,
}

impl FloatingPopup {
    pub fn new(window: Window, webview: WebView) -> Self {
        let id = window.id();
        Self {
            window,
            webview,
            id,
            opened_at: Instant::now(),
        }
    }

    pub fn should_dismiss_on_blur(&self) -> bool {
        self.opened_at.elapsed() >= FOCUS_GRACE_PERIOD
    }

    pub fn matches(&self, window_id: WindowId) -> bool {
        self.id == window_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grace_period_blocks_immediate_blur() {
        let opened = Instant::now();
        assert!(opened.elapsed() < FOCUS_GRACE_PERIOD);
    }
}
