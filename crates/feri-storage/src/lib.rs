//! Persistent and ephemeral (Incognito) SQLite storage for Feri Browser.
#![forbid(unsafe_code)]

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub visited_at: i64,
    pub visit_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub folder: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldRule {
    pub domain: String,
    pub shields_enabled: bool,
    pub block_scripts: bool,
    pub aggressive_mode: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecision {
    Allow,
    Deny,
    Ask,
}

impl PermissionDecision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ask => "ask",
        }
    }

    fn from_db(value: &str) -> Self {
        match value {
            "allow" => Self::Allow,
            "deny" => Self::Deny,
            _ => Self::Ask,
        }
    }
}

/// SQLite-backed profile store. Use [`Storage::in_memory`] for Incognito mode.
#[derive(Debug)]
pub struct Storage {
    conn: Connection,
    is_ephemeral: bool,
}

impl Storage {
    /// Opens or creates a persistent SQLite database using WAL mode.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let store = Self {
            conn,
            is_ephemeral: false,
        };
        store.migrate()?;
        Ok(store)
    }

    /// Creates an in-memory database that leaves zero trace on disk (Incognito).
    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn,
            is_ephemeral: true,
        };
        store.migrate()?;
        Ok(store)
    }

    pub fn is_ephemeral(&self) -> bool {
        self.is_ephemeral
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                url         TEXT NOT NULL UNIQUE,
                title       TEXT NOT NULL DEFAULT '',
                visited_at  INTEGER NOT NULL,
                visit_count INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS bookmarks (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                url         TEXT NOT NULL UNIQUE,
                title       TEXT NOT NULL,
                folder      TEXT NOT NULL DEFAULT 'default',
                created_at  INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS shield_rules (
                domain            TEXT PRIMARY KEY,
                shields_enabled   INTEGER NOT NULL DEFAULT 1,
                block_scripts     INTEGER NOT NULL DEFAULT 0,
                aggressive_mode   INTEGER NOT NULL DEFAULT 0,
                updated_at        INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS site_permissions (
                origin      TEXT NOT NULL,
                permission  TEXT NOT NULL,
                decision    TEXT NOT NULL,
                PRIMARY KEY (origin, permission)
            );

            CREATE TABLE IF NOT EXISTS settings (
                key         TEXT PRIMARY KEY,
                value       TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_history_visited_at
                ON history (visited_at DESC);
            "#,
        )?;
        Ok(())
    }

    pub fn record_visit(&self, url: &str, title: &str, visited_at: i64) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO history (url, title, visited_at, visit_count)
            VALUES (?1, ?2, ?3, 1)
            ON CONFLICT(url) DO UPDATE SET
                title = CASE WHEN excluded.title = '' THEN history.title ELSE excluded.title END,
                visited_at = excluded.visited_at,
                visit_count = history.visit_count + 1
            "#,
            params![url, title, visited_at],
        )?;
        Ok(())
    }

    pub fn clear_history(&self) -> Result<()> {
        self.conn.execute("DELETE FROM history", [])?;
        Ok(())
    }

    pub fn search_history(&self, query: &str, limit: usize) -> Result<Vec<HistoryEntry>> {
        let pattern = format!("%{query}%");
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, url, title, visited_at, visit_count
            FROM history
            WHERE url LIKE ?1 OR title LIKE ?1
            ORDER BY visited_at DESC
            LIMIT ?2
            "#,
        )?;
        let rows = stmt.query_map(params![pattern, limit as i64], |row| {
            Ok(HistoryEntry {
                id: row.get(0)?,
                url: row.get(1)?,
                title: row.get(2)?,
                visited_at: row.get(3)?,
                visit_count: row.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StorageError::from)
    }

    pub fn upsert_bookmark(
        &self,
        url: &str,
        title: &str,
        folder: &str,
        created_at: i64,
    ) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO bookmarks (url, title, folder, created_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(url) DO UPDATE SET
                title = excluded.title,
                folder = excluded.folder
            "#,
            params![url, title, folder, created_at],
        )?;
        Ok(())
    }

    pub fn delete_bookmark(&self, url: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM bookmarks WHERE url = ?1", params![url])?;
        Ok(())
    }

    pub fn list_bookmarks(&self) -> Result<Vec<Bookmark>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, url, title, folder, created_at FROM bookmarks ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Bookmark {
                id: row.get(0)?,
                url: row.get(1)?,
                title: row.get(2)?,
                folder: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StorageError::from)
    }

    pub fn set_shield_rule(&self, rule: &ShieldRule) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO shield_rules (domain, shields_enabled, block_scripts, aggressive_mode, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(domain) DO UPDATE SET
                shields_enabled = excluded.shields_enabled,
                block_scripts = excluded.block_scripts,
                aggressive_mode = excluded.aggressive_mode,
                updated_at = excluded.updated_at
            "#,
            params![
                rule.domain.to_ascii_lowercase(),
                i64::from(rule.shields_enabled),
                i64::from(rule.block_scripts),
                i64::from(rule.aggressive_mode),
                rule.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn get_shield_rule(&self, domain: &str) -> Result<Option<ShieldRule>> {
        self.conn
            .query_row(
                r#"
                SELECT domain, shields_enabled, block_scripts, aggressive_mode, updated_at
                FROM shield_rules
                WHERE domain = ?1
                "#,
                params![domain.to_ascii_lowercase()],
                |row| {
                    Ok(ShieldRule {
                        domain: row.get(0)?,
                        shields_enabled: row.get::<_, i64>(1)? != 0,
                        block_scripts: row.get::<_, i64>(2)? != 0,
                        aggressive_mode: row.get::<_, i64>(3)? != 0,
                        updated_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn set_permission(
        &self,
        origin: &str,
        permission: &str,
        decision: PermissionDecision,
    ) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO site_permissions (origin, permission, decision)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(origin, permission) DO UPDATE SET
                decision = excluded.decision
            "#,
            params![origin, permission, decision.as_str()],
        )?;
        Ok(())
    }

    pub fn get_permission(&self, origin: &str, permission: &str) -> Result<PermissionDecision> {
        let value = self
            .conn
            .query_row(
                "SELECT decision FROM site_permissions WHERE origin = ?1 AND permission = ?2",
                params![origin, permission],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(value
            .as_deref()
            .map(PermissionDecision::from_db)
            .unwrap_or(PermissionDecision::Ask))
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO settings (key, value)
            VALUES (?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            "#,
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(StorageError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incognito_storage_tracks_and_searches_history() {
        let store = Storage::in_memory().expect("in-memory db");
        assert!(store.is_ephemeral());

        store
            .record_visit("https://example.com", "Example", 100)
            .expect("visit 1");
        store
            .record_visit("https://example.com", "Example Updated", 200)
            .expect("visit 2");

        let hits = store.search_history("example", 10).expect("search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].visit_count, 2);
        assert_eq!(hits[0].title, "Example Updated");
        assert_eq!(hits[0].visited_at, 200);
    }

    #[test]
    fn shield_rules_and_permissions_roundtrip() {
        let store = Storage::in_memory().expect("in-memory db");
        let rule = ShieldRule {
            domain: "Example.COM".to_string(),
            shields_enabled: true,
            block_scripts: true,
            aggressive_mode: false,
            updated_at: 42,
        };
        store.set_shield_rule(&rule).expect("set shield");
        let loaded = store
            .get_shield_rule("example.com")
            .expect("get shield")
            .expect("exists");
        assert_eq!(loaded.domain, "example.com");
        assert!(loaded.block_scripts);

        assert_eq!(
            store
                .get_permission("https://example.com", "camera")
                .expect("default permission"),
            PermissionDecision::Ask
        );
        store
            .set_permission("https://example.com", "camera", PermissionDecision::Deny)
            .expect("set permission");
        assert_eq!(
            store
                .get_permission("https://example.com", "camera")
                .expect("updated permission"),
            PermissionDecision::Deny
        );
    }
}
