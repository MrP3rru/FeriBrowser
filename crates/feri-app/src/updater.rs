//! Background auto-updater for filter lists (EasyList, EasyPrivacy, AdGuard, Polish Filters,
//! CERT Polska phishing list) and optional GitHub Releases version check.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use feri_adblock::AdblockEngine;
use feri_security::PhishingBlocklist;
use feri_updater::ReleaseManifest;
use serde::Deserialize;
use tracing::{info, warn};

const SOURCES_JSON: &str = include_str!("../../../assets/filters/sources.json");
const MAX_LIST_BYTES: u64 = 15 * 1024 * 1024; // 15 MB safety cap per list

#[derive(Debug, Deserialize)]
struct SourcesConfig {
    lists: Vec<FilterSource>,
}

#[derive(Debug, Deserialize)]
struct FilterSource {
    id: String,
    name: String,
    kind: String,
    url: String,
    enabled: bool,
}

#[derive(Debug)]
pub struct UpdatedFilters {
    /// Serialized FlatBuffers snapshot (`Send + Sync + 'static`).
    pub adblock_snapshot: Vec<u8>,
    pub phishing: PhishingBlocklist,
    pub loaded_count: usize,
    pub phishing_count: usize,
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

fn cache_dir() -> PathBuf {
    data_dir().join("filters")
}

fn snapshot_path() -> PathBuf {
    cache_dir().join("engine.snapshot")
}

/// Loads the previously compiled FlatBuffers snapshot for instant startup, if present.
pub fn load_cached_snapshot() -> Option<Vec<u8>> {
    fs::read(snapshot_path()).ok()
}

/// Loads cached CERT Polska phishing domains for instant startup protection.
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
        .timeout_global(Some(Duration::from_secs(12)))
        .build()
        .new_agent();
    let mut response = agent.get(url).call().ok()?;
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_LIST_BYTES)
        .read_to_string()
        .ok()?;
    Some(body)
}

/// Downloads enabled filter lists in the background, updates the local cache atomically,
/// and compiles a fresh `AdblockEngine` + `PhishingBlocklist` off the UI thread.
pub fn refresh_filters() -> Option<UpdatedFilters> {
    let cfg: SourcesConfig = serde_json::from_str(SOURCES_JSON).ok()?;
    let dir = cache_dir();
    let _ = fs::create_dir_all(&dir);

    let mut adblock_texts = Vec::new();
    let mut phishing_texts = Vec::new();
    let mut loaded_count = 0usize;

    for src in cfg.lists.into_iter().filter(|s| s.enabled) {
        let cached_path = dir.join(format!("{}.txt", src.id));
        let text = match fetch_text(&src.url) {
            Some(fresh) => {
                if let Err(err) = write_atomic(&cached_path, &fresh) {
                    warn!(list = %src.id, "failed to cache filter list: {err}");
                }
                fresh
            }
            None => match fs::read_to_string(&cached_path) {
                Ok(cached) => cached,
                Err(_) => {
                    warn!(list = %src.id, name = %src.name, "skipped unavailable filter list");
                    continue;
                }
            },
        };

        loaded_count += 1;
        match src.kind.as_str() {
            "adblock" => adblock_texts.push(text),
            "hosts_domains" => phishing_texts.push(text),
            _ => {}
        }
    }

    if loaded_count == 0 {
        return None;
    }

    let adblock_refs: Vec<&str> = adblock_texts.iter().map(String::as_str).collect();
    let adblock = AdblockEngine::from_filter_lists(&adblock_refs);
    let adblock_snapshot = adblock.to_snapshot();
    let snap_tmp = snapshot_path().with_extension("tmp");
    if fs::write(&snap_tmp, &adblock_snapshot).is_ok() {
        let _ = fs::rename(&snap_tmp, snapshot_path());
    }
    let combined_phishing = phishing_texts.join("\n");
    let phishing = PhishingBlocklist::from_domain_lines(&combined_phishing);
    let phishing_count = phishing.len();

    info!(
        loaded_count,
        phishing_count,
        snapshot_bytes = adblock_snapshot.len(),
        "Background filter lists updated"
    );

    Some(UpdatedFilters {
        adblock_snapshot,
        phishing,
        loaded_count,
        phishing_count,
    })
}

const DEFAULT_UPDATE_MANIFEST_URL: &str =
    "https://github.com/MrP3rru/FeriBrowser/releases/latest/download/latest.json";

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
