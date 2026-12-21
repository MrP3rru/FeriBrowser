# Feri Browser

Lekka, bezpieczna przeglądarka budowana w **Rust** w architekturze hybrydowej (**Edge WebView2 + `brave/adblock-rust` + CERT Polska + Git/GitHub Releases updater**).

## Struktura workspace

- `crates/feri-storage` — `SQLite` (`WAL`) dla historii, zakładek, reguł Shields i uprawnień + tryb Incognito (`:memory:`).
- `crates/feri-security` — lokalny antyphishing **CERT Polska**, HTTPS-Only, usuwanie parametrów śledzących (`utm_*`, `fbclid`, `gclid`), blokada popunderów `third-party`.
- `crates/feri-updater` — weryfikacja manifestu aktualizacji `latest.json` z **GitHub Releases** (SHA-256 + podpis **Ed25519**).
- `crates/feri-adblock` — integracja `brave/adblock-rust` (`css-validation`, `resource-assembler`), śledzenie `source_url` dla ramek `<iframe>`, serializacja snapshotów, log Shields.
- `crates/feri-engine` — trait `BrowserEngine`, konfiguracja `WebView2Config` (3-arg `WebResourceRequested`, `IsTrackingPreventionEnabled`, opcjonalne rozszerzenie MV3) i `RequestPipeline`.
- `crates/feri-app` — punkt wejścia aplikacji.
- `assets/filters/sources.json` — źródła list filtrów (EasyList, EasyPrivacy, AdGuard, Polskie Filtry, CERT Polska).
- `assets/shield_bridge.js` — lekki skrypt `document_start` do obsługi SPA i wstrzykiwania CSS kosmetycznego.

## Wymagania i uruchomienie

Zainstaluj Rust (`rustup`: https://rustup.rs), a następnie:

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p feri-app
```

## Aktualizacje przez Git

1. Wypchnij tag (np. `git tag v0.1.0; git push origin v0.1.0`).
2. Workflow `.github/workflows/release.yml` automatycznie zbuduje `feri-app.exe`, wygeneruje `latest.json` z sumą SHA-256 i opublikuje GitHub Release.
3. W docelowym buildzie produkcyjnym podpisuj `sha256` kluczem prywatnym Ed25519 w CI (wstrzykniętym jako GitHub Secret) i weryfikuj go kluczem publicznym w `feri-updater`.
