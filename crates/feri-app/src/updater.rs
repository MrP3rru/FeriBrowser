//! Lightweight background updater for the local threat domain database,
//! live search autocomplete, and GitHub Releases manifest checking.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use feri_security::PhishingBlocklist;
use feri_updater::ReleaseManifest;
use serde::Deserialize;
use tracing::{info, warn};

const SOURCES_JSON: &str = include_str!("../../../assets/filters/sources.json");
const MAX_LIST_BYTES: u64 = 15 * 1024 * 1024;
const DEFAULT_UPDATE_MANIFEST_URL: &str =
    "https://github.com/MrP3rru/FeriBrowser/releases/latest/download/latest.json";

#[derive(Debug, Deserialize)]
struct SourcesConfig {
    lists: Vec<FilterSource>,
}

#[derive(Debug, Deserialize)]
struct FilterSource {
    id: String,
    kind: String,
    url: String,
    enabled: bool,
}

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("FeriBrowser")
}

pub fn profile_db_path() -> PathBuf {
    data_dir().join("profile.sqlite")
}

pub fn extensions_dir() -> PathBuf {
    data_dir().join("extensions")
}

fn cache_dir() -> PathBuf {
    data_dir().join("filters")
}

/// Loads cached phishing domains for instant startup protection.
pub fn load_cached_phishing() -> Option<PhishingBlocklist> {
    let text = fs::read_to_string(cache_dir().join("cert-polska-phishing.txt")).ok()?;
    Some(PhishingBlocklist::from_domain_lines(&text))
}

fn write_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, contents)?;
    fs::rename(&tmp, path)
}

fn fetch_text(url: &str) -> Option<String> {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .new_agent();
    let mut response = agent.get(url).call().ok()?;
    response
        .body_mut()
        .with_config()
        .limit(MAX_LIST_BYTES)
        .read_to_string()
        .ok()
}

/// Updates only the lightweight local threat domain list (~40 ms parse, zero 29 MB snapshot).
pub fn refresh_phishing_only() -> Option<PhishingBlocklist> {
    let cfg: SourcesConfig = serde_json::from_str(SOURCES_JSON).ok()?;
    let dir = cache_dir();
    let _ = fs::create_dir_all(&dir);

    let mut texts = Vec::new();
    for src in cfg
        .lists
        .into_iter()
        .filter(|s| s.enabled && s.kind == "hosts_domains")
    {
        let cached_path = dir.join(format!("{}.txt", src.id));
        let text = match fetch_text(&src.url) {
            Some(fresh) => {
                if let Err(err) = write_atomic(&cached_path, &fresh) {
                    warn!(list = %src.id, "failed to cache threat list: {err}");
                }
                fresh
            }
            None => match fs::read_to_string(&cached_path) {
                Ok(cached) => cached,
                Err(_) => continue,
            },
        };
        texts.push(text);
    }

    if texts.is_empty() {
        return None;
    }
    let combined = texts.join("\n");
    let phishing = PhishingBlocklist::from_domain_lines(&combined);
    info!(
        phishing_count = phishing.len(),
        "Lightweight threat database updated"
    );
    Some(phishing)
}

/// Fetches live search autocomplete suggestions for the selected engine.
pub fn fetch_search_suggestions(engine: &str, query: &str) -> Vec<String> {
    let encoded: String = query
        .bytes()
        .flat_map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                vec![b as char]
            }
            b' ' => vec!['+'],
            _ => format!("%{b:02X}").chars().collect(),
        })
        .collect();

    let url = match engine {
        "google" => {
            format!("https://suggestqueries.google.com/complete/search?client=firefox&q={encoded}")
        }
        _ => format!("https://duckduckgo.com/ac/?q={encoded}&type=list"),
    };

    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(3)))
        .build()
        .new_agent();
    let Ok(mut resp) = agent.get(&url).call() else {
        return Vec::new();
    };
    let Ok(body) = resp
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_string()
    else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&body) else {
        return Vec::new();
    };
    value
        .get(1)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .take(5)
                .collect()
        })
        .unwrap_or_default()
}

/// Checks GitHub Releases `latest.json` (uses `FERI_UPDATE_URL` override when set).
pub fn check_app_update(current_version: &str) -> Option<String> {
    let manifest_url = std::env::var("FERI_UPDATE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_UPDATE_MANIFEST_URL.to_string());
    let json = fetch_text(manifest_url.trim())?;
    let manifest = ReleaseManifest::from_json(&json).ok()?;
    let current = feri_updater::parse_version(current_version).ok()?;
    if manifest.is_newer_than(&current) {
        return Some(format!("Dostępna aktualizacja: v{}", manifest.version));
    }
    None
}
