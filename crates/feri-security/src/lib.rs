//! Security primitives for Feri Browser:
//! - Local CERT Polska phishing domain blocklist
//! - Tracking query parameter stripping
//! - HTTPS-Only navigation check
//! - Third-party popup / popunder guard
#![forbid(unsafe_code)]

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use url::Url;

const TRACKING_PARAMS: &[&str] = &[
    "fbclid", "gclid", "dclid", "msclkid", "yclid", "twclid", "mc_eid", "mc_cid", "ref_src",
    "igshid",
];

/// Strips well-known tracking query parameters while keeping functional parameters intact.
pub fn strip_tracking_params(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    if parsed.query().is_none() {
        return raw_url.to_string();
    }

    let kept: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(key, _)| {
            let lower = key.to_ascii_lowercase();
            !lower.starts_with("utm_") && !TRACKING_PARAMS.contains(&lower.as_str())
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let original_count = parsed.query_pairs().count();
    if kept.len() == original_count {
        return raw_url.to_string();
    }

    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut serializer = parsed.query_pairs_mut();
        serializer.clear();
        for (k, v) in kept {
            serializer.append_pair(&k, &v);
        }
        drop(serializer);
    }

    parsed.into()
}

/// Result of checking a navigation against HTTPS-Only policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NavigationSecurityDecision {
    Allow,
    WarnInsecureHttp,
}

/// Evaluates whether a top-level navigation complies with HTTPS-Only mode.
pub fn check_https_only(raw_url: &str, https_only_enabled: bool) -> NavigationSecurityDecision {
    if !https_only_enabled {
        return NavigationSecurityDecision::Allow;
    }
    let Ok(parsed) = Url::parse(raw_url) else {
        return NavigationSecurityDecision::Allow;
    };
    if parsed.scheme() == "http" {
        let is_localhost = matches!(
            parsed.host_str(),
            Some("localhost") | Some("127.0.0.1") | Some("::1")
        );
        if !is_localhost {
            return NavigationSecurityDecision::WarnInsecureHttp;
        }
    }
    NavigationSecurityDecision::Allow
}

/// Decision for `NewWindowRequested` (popup / OAuth / mail / popunder guard).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PopupDecision {
    /// Open in a normal Feri Browser tab (same-site or explicit user link).
    Allow,
    /// Open in a dedicated `AuthPopup` window with an unforgeable read-only origin bar.
    AllowAuthPopup,
    /// Block unsolicited third-party popunders commonly used for click-jacking around video players.
    BlockThirdParty,
}

const TRUSTED_AUTH_DOMAINS: &[&str] = &[
    "wp.pl",
    "o2.pl",
    "onet.pl",
    "interia.pl",
    "accounts.google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "appleid.apple.com",
    "github.com",
    "paypal.com",
];

fn is_trusted_auth_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    TRUSTED_AUTH_DOMAINS
        .iter()
        .any(|d| lower == *d || lower.ends_with(&format!(".{d}")))
}

/// Evaluates popups so mail/OAuth/bank logins open safely while unsolicited popunders stay blocked.
pub fn evaluate_popup(source_url: &str, target_url: &str, user_initiated: bool) -> PopupDecision {
    let (Ok(src), Ok(dst)) = (Url::parse(source_url), Url::parse(target_url)) else {
        return PopupDecision::BlockThirdParty;
    };
    if !matches!(dst.scheme(), "https" | "http") {
        return PopupDecision::BlockThirdParty;
    }
    let (Some(src_host), Some(dst_host)) = (src.host_str(), dst.host_str()) else {
        return PopupDecision::BlockThirdParty;
    };
    if is_trusted_auth_host(dst_host) && user_initiated {
        return PopupDecision::AllowAuthPopup;
    }
    if same_site_suffix(src_host, dst_host) {
        return PopupDecision::Allow;
    }
    if user_initiated {
        PopupDecision::AllowAuthPopup
    } else {
        PopupDecision::BlockThirdParty
    }
}

fn same_site_suffix(a: &str, b: &str) -> bool {
    let a = a.to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

/// Local domain blocklist for phishing protection (e.g. CERT Polska `domains.txt`).
#[derive(Debug, Default, Clone)]
pub struct PhishingBlocklist {
    domains: HashSet<String>,
}

impl PhishingBlocklist {
    pub fn from_domain_lines(contents: &str) -> Self {
        let mut domains = HashSet::new();
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            domains.insert(trimmed.to_ascii_lowercase());
        }
        Self { domains }
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Checks whether a URL's host (or any parent domain) is present in the blocklist.
    pub fn is_phishing_url(&self, raw_url: &str) -> bool {
        let Ok(parsed) = Url::parse(raw_url) else {
            return false;
        };
        let Some(host) = parsed.host_str() else {
            return false;
        };
        self.is_phishing_domain(host)
    }

    pub fn is_phishing_domain(&self, host: &str) -> bool {
        let mut current = host.to_ascii_lowercase();
        loop {
            if self.domains.contains(&current) {
                return true;
            }
            let Some((_, rest)) = current.split_once('.') else {
                return false;
            };
            current = rest.to_string();
        }
    }
}

/// Sanitizes a download filename against path traversal, reserved Windows device names,
/// control characters, and illegal path characters.
pub fn sanitize_download_filename(raw_path: &str) -> String {
    let base = raw_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("download")
        .trim();

    let mut cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();

    cleaned = cleaned
        .trim_matches(|c: char| c == ' ' || c == '.')
        .to_string();

    if cleaned.is_empty() {
        return "download".to_string();
    }

    let stem_upper = cleaned.split('.').next().unwrap_or("").to_ascii_uppercase();
    let is_reserved = matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        cleaned.insert(0, '_');
    }

    if cleaned.chars().count() > 140 {
        cleaned = cleaned.chars().take(140).collect();
    }
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_tracking_params_and_preserves_functional_ones() {
        let cleaned =
            strip_tracking_params("https://example.com/watch?v=123&utm_source=x&fbclid=abc&t=45s");
        assert_eq!(cleaned, "https://example.com/watch?v=123&t=45s");

        let all_removed = strip_tracking_params("https://example.com/?utm_medium=email&gclid=9");
        assert_eq!(all_removed, "https://example.com/");
    }

    #[test]
    fn https_only_allows_https_and_localhost() {
        assert_eq!(
            check_https_only("https://example.com", true),
            NavigationSecurityDecision::Allow
        );
        assert_eq!(
            check_https_only("http://127.0.0.1:8080/test", true),
            NavigationSecurityDecision::Allow
        );
        assert_eq!(
            check_https_only("http://example.com", true),
            NavigationSecurityDecision::WarnInsecureHttp
        );
    }

    #[test]
    fn cert_polska_phishing_list_matches_subdomains() {
        let list = PhishingBlocklist::from_domain_lines("# comment\nscam-bank.pl\nfake.example\n");
        assert_eq!(list.len(), 2);
        assert!(list.is_phishing_url("https://login.scam-bank.pl/auth"));
        assert!(!list.is_phishing_url("https://bank.pl"));
    }

    #[test]
    fn popup_guard_blocks_unsolicited_and_allows_auth_mail() {
        assert_eq!(
            evaluate_popup(
                "https://video.example.com/watch",
                "https://example.com/info",
                false
            ),
            PopupDecision::Allow
        );
        assert_eq!(
            evaluate_popup(
                "https://video.example.com/watch",
                "https://ads.evil.test/pop",
                false
            ),
            PopupDecision::BlockThirdParty
        );
        assert_eq!(
            evaluate_popup("https://wp.pl/", "https://poczta.wp.pl/", true),
            PopupDecision::AllowAuthPopup
        );
        assert_eq!(
            evaluate_popup("https://o2.pl/", "https://poczta.o2.pl/", true),
            PopupDecision::AllowAuthPopup
        );
        assert_eq!(
            evaluate_popup(
                "https://example.com/",
                "https://accounts.google.com/o/oauth2/auth",
                true
            ),
            PopupDecision::AllowAuthPopup
        );
    }

    #[test]
    fn sanitizes_download_filenames_against_traversal_and_reserved_names() {
        assert_eq!(
            sanitize_download_filename(r"..\..\evil\report:2026*.pdf"),
            "report_2026_.pdf"
        );
        assert_eq!(sanitize_download_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_download_filename("   ...  "), "download");
        assert_eq!(
            sanitize_download_filename("safe_file-1.zip"),
            "safe_file-1.zip"
        );
    }
}
