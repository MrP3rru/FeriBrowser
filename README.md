<div align="center">
  <img src="assets/icons/feri.png" width="128" alt="Feri Browser Logo" />
  <h1>Feri Browser</h1>
  <p><strong>Lekka, bezpieczna przeglądarka napisana w Rust z interfejsem Liquid Glass i wbudowanym silnikiem blokowania reklam <code>adblock-rust</code></strong></p>
  <p>by <em>MrPerru</em></p>
  <p>
    <a href="https://github.com/MrP3rru/FeriBrowser/actions"><img src="https://github.com/MrP3rru/FeriBrowser/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/MrP3rru/FeriBrowser/releases"><img src="https://img.shields.io/github/v/release/MrP3rru/FeriBrowser?color=00f2fe&label=Release" alt="Release" /></a>
    <img src="https://img.shields.io/badge/Rust-1.80%2B-orange?logo=rust" alt="Rust" />
    <img src="https://img.shields.io/badge/Platform-Windows-0078d6?logo=windows" alt="Windows" />
  </p>
</div>

---

## Dlaczego Feri Browser?

- **Lekki rdzeń w Rust** — bez ciężkiego bundlowania Chromium/Electron. Aplikacja korzysta z systemowego **Edge WebView2** (automatyczne łaty bezpieczeństwa 0-day przez Windows Update).
- **Okno bez paska systemowego (*Liquid Glass*)** — własny pasek kart z przeciąganiem okna, podwójnym klikiem do maksymalizacji oraz kolorowymi, zaokrąglonymi kwadratowymi przyciskami okna (`−` / `□` / `×`).
- **Prawdziwy Adblock (`brave/adblock-rust` 0.13 FlatBuffers)** — 3-parametrowy hook `AddWebResourceRequestedFilterWithRequestSourceKinds` przechwytujący **wszystkie** konteksty zasobów, w tym cross-origin **`<iframe>`** i workery, plus natywne **Tracking Prevention (`BALANCED`)** i opcjonalne ładowanie rozszerzeń MV3 (`FERI_EXTENSION_DIR`).
- **Bezpieczeństwo na pierwszym miejscu**:
  - lokalna lista antyphishingowa **CERT Polska** (bez wysyłania historii na zewnętrzne serwery),
  - **HTTPS-Only** (blokowanie nieszyfrowanych nawigacji HTTP),
  - automatyczne wycinanie parametrów śledzących (`utm_*`, `fbclid`, `gclid`, `msclkid`, `yclid`),
  - blokada okien wyskakujących `third-party` (popundery / click-jacking przy wideo),
  - `#![forbid(unsafe_code)]` wymuszone na wszystkich 5 modułach logiki (jedyny izolowany `unsafe` dla COM WebView2 znajduje się w `crates/feri-app/src/webview2_hooks.rs`).
- **Funkcje codzienne (zero placeholderów)**:
  - trwały profil **SQLite (`WAL`)** w `%LOCALAPPDATA%\FeriBrowser\profile.sqlite`,
  - **Tryb Incognito** (przełącznik bazy w pamięci `:memory:` z motywem fioletowym),
  - **Zakładki (`★`)** i pasek zakładek,
  - **Podpowiedzi w pasku adresu** z historii SQLite,
  - **Panel Shields** z przełącznikiem **per domena** i listą ostatnich zablokowanych URL-i.
- **Automatyczne aktualizacje przez Git / GitHub**:
  - w tle pobiera i cache'uje listy filtrów (**EasyList, EasyPrivacy, AdGuard, Polskie Filtry, CERT Polska**) oraz snapshot FlatBuffers do `%LOCALAPPDATA%\FeriBrowser\filters\`,
  - sprawdza nowe wersje **`FeriBrowser.exe`** z **GitHub Releases** (`latest.json`) z obsługą weryfikacji **SHA-256 + Ed25519**.

---

## Architektura

```mermaid
flowchart LR
    UI["Feri UI (Liquid Glass, frameless)"] <--> Core["feri-app (Rust)"]
    Core --> Adblock["feri-adblock (adblock-rust 0.13)"]
    Core --> Sec["feri-security (CERT PL, HTTPS-Only, Popup Guard)"]
    Core --> Store["feri-storage (SQLite WAL / :memory:)"]
    Core --> Upd["feri-updater (GitHub Releases, SHA-256, Ed25519)"]
    Core <--> Engine["feri-engine + WebView2 3-arg COM Hook"]
```

| Moduł | Rola |
| :--- | :--- |
| `crates/feri-adblock` | `brave/adblock-rust` (FlatBuffers), `FrameTracker` dla `iframe`, snapshoty binarne, log Shields |
| `crates/feri-security` | CERT Polska phishing, HTTPS-Only, usuwanie `utm_*`/`fbclid`, blokada popupów |
| `crates/feri-storage` | Historia, zakładki, wyjątki Shields per domena, uprawnienia (`SQLite WAL` / `:memory:`) |
| `crates/feri-updater` | Manifest `latest.json`, `semver`, weryfikacja **SHA-256** i podpisu **Ed25519** |
| `crates/feri-engine` | Abstrakcja `BrowserEngine`, `WebView2Config` i `RequestPipeline` |
| `crates/feri-app` | Okno `tao` + `wry`, interfejs Liquid Glass, hooki COM WebView2, updater w tle |

---

## Skróty klawiaturowe

| Skrót | Akcja |
| :--- | :--- |
| `Ctrl+T` | Nowa karta |
| `Ctrl+W` | Zamknij aktywną kartę |
| `Ctrl+L` | Zaznacz pasek adresu |
| `Ctrl+R` / `F5` | Odśwież stronę |
| `Alt+←` / `Alt+→` | Wstecz / Dalej |
| `Esc` | Zamknij panel Shields / podpowiedzi |

---

## Uruchomienie i rozwój

### Wymagania
- Windows 10/11 (Edge WebView2 Runtime — zwykle już zainstalowany)
- [Rust](https://rustup.rs) (`1.80+`) + Visual Studio 2022 C++ Build Tools

### Komendy
```powershell
git clone https://github.com/MrP3rru/FeriBrowser.git
cd FeriBrowser

cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p feri-app
```

### Opcjonalne zmienne środowiskowe
- `FERI_EXTENSION_DIR` — ścieżka do rozpakowanego rozszerzenia MV3 (np. *uBlock Origin Lite* / *AdGuard*) ładowanego natywnie do profilu WebView2.
- `FERI_UPDATE_URL` — własny adres manifestu `latest.json` (domyślnie: `https://github.com/MrP3rru/FeriBrowser/releases/latest/download/latest.json`).

---

## Wydawanie nowych wersji (GitHub Releases)

```powershell
git tag v0.2.0
git push origin v0.2.0
```

Workflow `.github/workflows/release.yml` automatycznie uruchomi testy, zbuduje **`FeriBrowser.exe`** (`--release`), wygeneruje `latest.json` z sumą **SHA-256** i opublikuje nowy Release.

---

## Licencja

Dual-licensed: **MIT OR Apache-2.0**.
Projekt rozwijany przez **MrPerru**.
