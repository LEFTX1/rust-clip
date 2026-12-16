use crate::MediaTag;
use crate::auth_preview;
use crate::cas::{COMPRESS_THRESHOLD, CasStore};
use crate::crypto::{MasterKeyProtector, VaultCrypto};
use crate::error::{Result, StoreError};
use crate::index::{HotSearchIndex, build_entry, entry_matches_query, explain_item_match};
use crate::models::{
    ClipFormatRef, ClipItem, DetectedMetadata, FileSnapshotEntry, IngestItemRequest, ItemKind,
    MatchReason, RetentionPolicy, SearchQuickChip, SnippetRecord, StoreStats, entity_bits,
};
use crate::pinyin;
use crate::query::{ParsedQuery, default_search_chips};
use crate::snapshot::resolve_or_materialize_files;
use crate::transforms::detect_smart_metadata;
use chrono::Utc;
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OptionalExtension, params, types::Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const VAULT_MASK_TEXT: &str = "[已加密保险箱条目]";
const MAX_PREVIEW_CHARS: usize = 2000;

pub struct ClipStore {
    conn: Mutex<Connection>,
    object_writers: RwLock<()>,
    cas: CasStore,
    data_dir: PathBuf,
    restore_dir: PathBuf,
    vault: RwLock<Option<VaultCrypto>>,
    protector: Option<Arc<dyn MasterKeyProtector>>,
    /// Lock-free-read in-memory columnar + bigram inverted index (present in resident mode).
    hot_index: Option<RwLock<HotSearchIndex>>,
    snippet_count: AtomicU64,
}

impl ClipStore {
    /// Open (or create) the hybrid SQLite + CAS store under `data_dir` with live `HotSearchIndex`.
    pub fn open(
        data_dir: impl AsRef<Path>,
        protector: Option<Arc<dyn MasterKeyProtector>>,
    ) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        fs::create_dir_all(&data_dir)?;
        let restore_dir = data_dir.join("restored");
        fs::create_dir_all(&restore_dir)?;

        let cas = CasStore::open(&data_dir)?;
        let db_path = data_dir.join("rust_clip.db");
        let conn = Connection::open(&db_path)?;

        configure_sqlite(&conn)?;
        init_schema(&conn)?;

        let vault = init_dpapi_vault(&conn, protector.as_ref())?;
        let all_items = load_all_items(&conn, &cas)?;
        let snip_cnt =
            conn.query_row("SELECT COUNT(*) FROM snippets", [], |r| r.get::<_, i64>(0))? as u64;
        let hot_index = HotSearchIndex::build_from_items(all_items);

        Ok(Self {
            conn: Mutex::new(conn),
            object_writers: RwLock::new(()),
            cas,
            data_dir,
            restore_dir,
            vault: RwLock::new(vault),
            protector,
            hot_index: Some(RwLock::new(hot_index)),
            snippet_count: AtomicU64::new(snip_cnt),
        })
    }

    /// Open a lightweight read-only SQLite + CAS handle (ideal for on-demand `rust-clip mcp`).
    pub fn open_readonly(data_dir: impl AsRef<Path>) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let restore_dir = data_dir.join("restored");
        let cas = CasStore::open(&data_dir)?;
        let db_path = data_dir.join("rust_clip.db");
        let conn = Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let _ = conn.busy_timeout(std::time::Duration::from_millis(2000));
        let snip_cnt = conn
            .query_row("SELECT COUNT(*) FROM snippets", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0) as u64;
        Ok(Self {
            conn: Mutex::new(conn),
            object_writers: RwLock::new(()),
            cas,
            data_dir,
            restore_dir,
            vault: RwLock::new(None),
            protector: None,
            hot_index: None,
            snippet_count: AtomicU64::new(snip_cnt),
        })
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn restore_dir(&self) -> &Path {
        &self.restore_dir
    }

    /// Persist only ordered references. History cleanup also removes dangling selections.
    pub fn save_selection(&self, ids: &[i64]) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM selection_draft", [])?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT OR IGNORE INTO selection_draft(item_id, position)
                 SELECT id, ?2 FROM items WHERE id = ?1",
            )?;
            for (pos, id) in ids.iter().enumerate() {
                insert.execute(params![id, pos as i64])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_selection(&self) -> Result<Vec<i64>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT d.item_id FROM selection_draft d JOIN items i ON i.id = d.item_id
             ORDER BY d.position",
        )?;
        let ids = stmt.query_map([], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    pub fn is_vault_unlocked(&self) -> bool {
        self.vault.read().is_some()
    }

    pub fn lock_vault(&self) {
        *self.vault.write() = None;
    }

    pub fn unlock_vault_dpapi(&self) -> Result<()> {
        let conn = self.conn.lock();
        let v = init_dpapi_vault(&conn, self.protector.as_ref())?;
        if v.is_none() {
            return Err(StoreError::VaultLocked);
        }
        *self.vault.write() = v;
        Ok(())
    }

    pub fn unlock_vault_passphrase(&self, passphrase: &str) -> Result<()> {
        let Some(prot) = self.protector.as_ref() else {
            return Err(StoreError::Crypto(
                "no MasterKeyProtector configured".into(),
            ));
        };
        let conn = self.conn.lock();
        let salt: Vec<u8> = conn
            .query_row(
                "SELECT val FROM kv_meta WHERE key = 'vault_pass_salt'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| {
                let mut s = vec![0u8; 16];
                let _ = prot.fill_random(&mut s);
                let _ = conn.execute(
                    "INSERT OR REPLACE INTO kv_meta(key, val) VALUES ('vault_pass_salt', ?1)",
                    params![s],
                );
                s
            });
        let mut salt_arr = [0u8; 16];
        salt_arr.copy_from_slice(&salt[..16]);
        let vc = VaultCrypto::from_passphrase(prot.clone(), passphrase, &salt_arr)?;
        *self.vault.write() = Some(vc);
        Ok(())
    }

    /// Ingest a clipboard item into hybrid storage (small blobs inlined by BLAKE3 in SQLite,
    /// large >= 4KB blobs Zstd-compressed in sharded CAS) + FTS5 + `HotSearchIndex`.
    /// Returns `(ClipItem, was_deduplicated)`.
    pub fn ingest(&self, req: IngestItemRequest) -> Result<(ClipItem, bool)> {
        let now = Utc::now().timestamp_millis();

        let mut hasher = blake3::Hasher::new();
        hasher.update(req.kind.as_str().as_bytes());
        hasher.update(if req.encrypt_in_vault { b":v1" } else { b":p0" });
        for p in &req.payloads {
            hasher.update(p.format_kind.as_bytes());
            hasher.update(&p.bytes);
        }
        for f in &req.file_entries {
            hasher.update(f.original_path.as_bytes());
        }
        let content_hash = hasher.finalize().to_hex().to_string();

        // Fast deduplication check via prepared statement cache
        {
            let conn = self.conn.lock();
            let mut stmt = conn.prepare_cached("SELECT id FROM items WHERE content_hash = ?1")?;
            if let Some(existing_id) = stmt
                .query_row(params![&content_hash], |r| r.get::<_, i64>(0))
                .optional()?
            {
                let mut upd = conn.prepare_cached(
                    "UPDATE items SET last_used_at = ?1, use_count = use_count + 1 WHERE id = ?2",
                )?;
                upd.execute(params![now, existing_id])?;
                let item = fetch_item_by_id(&conn, existing_id)?;
                drop(upd);
                drop(stmt);
                drop(conn);
                if let Some(ref idx) = self.hot_index {
                    idx.write().upsert(item.clone());
                }
                return Ok((item, true));
            }
        }

        let _writing = self.object_writers.read();
        let mut meta = if matches!(
            req.kind,
            ItemKind::Text | ItemKind::RichText | ItemKind::Snippet
        ) {
            detect_smart_metadata(&req.preview_text)
        } else {
            DetectedMetadata::default()
        };
        if req.kind == ItemKind::Files && !req.encrypt_in_vault && req.file_entries.len() == 3 {
            if let Some(paths) = req
                .payloads
                .iter()
                .find(|p| p.format_kind == "file")
                .and_then(|p| std::str::from_utf8(&p.bytes).ok())
            {
                index_tail(paths, &mut meta);
            }
        }
        let is_sensitive = meta.is_sensitive_secret;

        // Route payloads: >= 4KB -> CAS on disk (Zstd), < 4KB -> inline BLAKE3 table in SQLite!
        let mut format_refs = Vec::with_capacity(req.payloads.len());
        let mut inline_blobs_to_write: Vec<(String, Vec<u8>)> = Vec::new();

        let (stored_preview, encrypted_preview) = if req.encrypt_in_vault {
            let vault_guard = self.vault.read();
            let vault = vault_guard.as_ref().ok_or(StoreError::VaultLocked)?;
            let aad = content_hash.as_bytes();
            for p in &req.payloads {
                let cipher = vault.encrypt(&p.bytes, aad)?;
                if cipher.len() < COMPRESS_THRESHOLD {
                    let h = blake3::hash(&cipher).to_hex().to_string();
                    let sz = cipher.len() as u64;
                    inline_blobs_to_write.push((h.clone(), cipher));
                    format_refs.push(ClipFormatRef {
                        format_kind: p.format_kind.clone(),
                        blake3: h,
                        raw_size: p.bytes.len() as u64,
                        stored_size: sz,
                        compressed: false,
                        width: p.width,
                        height: p.height,
                    });
                } else {
                    let cas_meta = self.cas.put(&cipher)?;
                    format_refs.push(ClipFormatRef {
                        format_kind: p.format_kind.clone(),
                        blake3: cas_meta.blake3,
                        raw_size: p.bytes.len() as u64,
                        stored_size: cas_meta.stored_size,
                        compressed: cas_meta.compressed,
                        width: p.width,
                        height: p.height,
                    });
                }
            }
            let enc_prev = vault.encrypt(
                truncate_chars(&req.preview_text, MAX_PREVIEW_CHARS).as_bytes(),
                aad,
            )?;
            (VAULT_MASK_TEXT.to_string(), Some(enc_prev))
        } else {
            for p in &req.payloads {
                if p.bytes.len() < COMPRESS_THRESHOLD {
                    let h = blake3::hash(&p.bytes).to_hex().to_string();
                    let sz = p.bytes.len() as u64;
                    inline_blobs_to_write.push((h.clone(), p.bytes.clone()));
                    format_refs.push(ClipFormatRef {
                        format_kind: p.format_kind.clone(),
                        blake3: h,
                        raw_size: sz,
                        stored_size: sz,
                        compressed: false,
                        width: p.width,
                        height: p.height,
                    });
                } else {
                    let cas_meta = self.cas.put(&p.bytes)?;
                    format_refs.push(ClipFormatRef {
                        format_kind: p.format_kind.clone(),
                        blake3: cas_meta.blake3,
                        raw_size: cas_meta.raw_size,
                        stored_size: cas_meta.stored_size,
                        compressed: cas_meta.compressed,
                        width: p.width,
                        height: p.height,
                    });
                }
            }
            (truncate_chars(&req.preview_text, MAX_PREVIEW_CHARS), None)
        };

        let formats_json = serde_json::to_string(&format_refs)?;
        let files_json = serde_json::to_string(&req.file_entries)?;
        let tags_json = serde_json::to_string(&req.tags)?;
        let tags_text = req.tags.join(" ");
        let meta_json = serde_json::to_string(&meta)?;

        let id = {
            let conn = self.conn.lock();
            if !inline_blobs_to_write.is_empty() {
                let mut blob_stmt = conn.prepare_cached(
                    "INSERT OR IGNORE INTO small_blobs(blake3, data) VALUES (?1, ?2)",
                )?;
                for (h, b) in &inline_blobs_to_write {
                    blob_stmt.execute(params![h, b])?;
                }
            }

            let mut ins = conn.prepare_cached(
                "INSERT INTO items (
                    content_hash, kind, preview_text, encrypted_preview, ocr_text,
                    source_app, source_path, window_title,
                    formats_json, files_json, pinned, group_name, tags_json, tags_text,
                    hotkey_slot, is_encrypted, is_sensitive, use_count, created_at, last_used_at,
                    expires_at, meta_json
                 ) VALUES (
                    ?1, ?2, ?3, ?4, NULL,
                    ?5, ?6, ?7,
                    ?8, ?9, ?10, ?11, ?12, ?13,
                    ?14, ?15, ?16, 1, ?17, ?17,
                    ?18, ?19
                 )",
            )?;
            ins.execute(params![
                &content_hash,
                req.kind.as_str(),
                &stored_preview,
                encrypted_preview.as_deref(),
                req.source_app.as_deref(),
                req.source_path.as_deref(),
                req.window_title.as_deref(),
                &formats_json,
                &files_json,
                req.pinned as i64,
                req.group_name.as_deref(),
                &tags_json,
                &tags_text,
                req.hotkey_slot.map(|s| s as i64),
                req.encrypt_in_vault as i64,
                is_sensitive as i64,
                now,
                req.expires_at,
                &meta_json,
            ])?;
            let id = conn.last_insert_rowid();

            // Index in FTS5 ONLY if NOT encrypted; redact sensitive/2FA secrets (strict zero-leakage invariant!)
            if !req.encrypt_in_vault {
                let fts_preview = if is_sensitive || auth_preview::is_auth_link(&stored_preview) {
                    auth_preview::describe(&stored_preview)
                        .map(|d| format!("{} 2fa", d.title))
                        .unwrap_or_default()
                } else {
                    stored_preview.clone()
                };
                let mut fts = conn.prepare_cached(
                    "INSERT INTO items_fts(rowid, preview_text, ocr_text, source_app, window_title, tags_text)
                     VALUES (?1, ?2, '', ?3, ?4, ?5)",
                )?;
                fts.execute(params![
                    id,
                    &fts_preview,
                    req.source_app.as_deref().unwrap_or(""),
                    req.window_title.as_deref().unwrap_or(""),
                    &tags_text,
                ])?;
            }
            id
        };

        let item = ClipItem {
            id,
            content_hash,
            kind: req.kind,
            preview_text: stored_preview,
            source_app: req.source_app,
            source_path: req.source_path,
            window_title: req.window_title,
            formats: format_refs,
            file_entries: req.file_entries,
            pinned: req.pinned,
            group_name: req.group_name,
            tags: req.tags,
            hotkey_slot: req.hotkey_slot,
            is_encrypted: req.encrypt_in_vault,
            is_sensitive,
            use_count: 1,
            created_at: now,
            last_used_at: now,
            expires_at: req.expires_at,
            meta,
        };

        if let Some(ref idx) = self.hot_index {
            // Filename tokenization and bigram collection must not lock out popup searches.
            let entry = crate::index::build_entry(item.clone());
            idx.write().insert_prepared(entry);
        }

        Ok((item, false))
    }

    pub fn snapshot_files(
        &self,
        id: i64,
        paths: &[String],
        cfg: crate::FileSnapshotConfig,
        active: impl Fn() -> bool,
    ) -> Result<()> {
        // GC cannot sweep an object between its creation and the metadata commit.
        let _writing = self.object_writers.read();
        let entries = crate::snapshot::inspect_cancellable(paths, &self.cas, cfg, || {
            active()
                && self
                    .hot_index
                    .as_ref()
                    .is_some_and(|idx| idx.read().get_arc(id).is_some())
        });
        if entries
            .iter()
            .all(|f| !f.snapshotted && !f.is_dir && f.size_bytes == 0 && f.modified_at_ms.is_none())
        {
            return Ok(());
        }
        self.update_file_entries(id, &entries)
    }

    /// Update snapshotted file metadata after background file snapshotting completes.
    pub fn update_file_entries(&self, item_id: i64, entries: &[FileSnapshotEntry]) -> Result<()> {
        let files_json = serde_json::to_string(entries)?;
        let updated_item = {
            let conn = self.conn.lock();
            conn.prepare_cached("UPDATE items SET files_json = ?1 WHERE id = ?2")?
                .execute(params![&files_json, item_id])?;
            fetch_item_by_id(&conn, item_id)?
        };
        if let Some(ref idx) = self.hot_index {
            idx.write().upsert(updated_item);
        }
        Ok(())
    }

    /// Zero-copy `Arc<ClipItem>` search served directly from `HotSearchIndex` (< 10µs on 10K items!).
    pub fn search_arc(
        &self,
        raw_query: &str,
        limit: usize,
        include_vault: bool,
        include_sensitive: bool,
    ) -> Result<Vec<Arc<ClipItem>>> {
        self.search_page(raw_query, 0, limit, include_vault, include_sensitive)
    }

    pub fn search_page(
        &self,
        raw_query: &str,
        offset: usize,
        limit: usize,
        include_vault: bool,
        include_sensitive: bool,
    ) -> Result<Vec<Arc<ClipItem>>> {
        let mut parsed = ParsedQuery::parse(raw_query, limit)?;
        parsed.offset = offset;
        self.page_for_query(parsed, include_vault, include_sensitive)
    }

    pub fn filtered_feed(
        &self,
        raw: &str,
        hidden: crate::FeedFilter,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Arc<ClipItem>>> {
        let mut query = ParsedQuery::parse(raw, limit)?.with_hidden(hidden);
        query.offset = offset;
        self.page_for_query(query, false, true)
    }

    /// Scope before pagination, so mixed results cannot skip or duplicate entries.
    pub fn media_page(
        &self,
        raw: &str,
        kind: Option<ItemKind>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Arc<ClipItem>>> {
        let mut q = ParsedQuery::parse(raw, limit)?;
        if kind.is_some() && q.kind.is_some() && kind != q.kind {
            return Ok(Vec::new());
        }
        q.kind = kind.or(q.kind);
        q.media_only = true;
        q.offset = offset;
        self.page_for_query(q, false, true)
    }

    /// Popup-only facets. Readonly tools do not maintain a resident filename index.
    pub fn category_page(
        &self,
        raw: &str,
        category: MediaTag,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Arc<ClipItem>>> {
        let mut q = ParsedQuery::parse(raw, limit)?.with_media_tag(category);
        q.offset = offset;
        let index = self
            .hot_index
            .as_ref()
            .ok_or_else(|| StoreError::InvalidQuery("分类需要常驻索引".into()))?;
        index.read().search_arc(&q, false, true)
    }

    fn page_for_query(
        &self,
        parsed: ParsedQuery,
        include_vault: bool,
        include_sensitive: bool,
    ) -> Result<Vec<Arc<ClipItem>>> {
        if let Some(ref idx) = self.hot_index {
            return idx
                .read()
                .search_arc(&parsed, include_vault, include_sensitive);
        }
        Ok(self
            .search_sqlite(&parsed, include_vault, include_sensitive)?
            .into_iter()
            .map(Arc::new)
            .collect())
    }

    /// Search clipboard history and attach concise human-readable `MatchReason` badges for each result.
    ///
    /// Vault & sensitive/2FA items never leak secrets into match reasons.
    pub fn search_with_reasons(
        &self,
        raw_query: &str,
        limit: usize,
        include_vault: bool,
        include_sensitive: bool,
    ) -> Result<Vec<(Arc<ClipItem>, Vec<MatchReason>)>> {
        let parsed = ParsedQuery::parse(raw_query, limit)?;
        let items = self.page_for_query(parsed.clone(), include_vault, include_sensitive)?;
        Ok(items
            .into_iter()
            .map(|item| {
                let reasons = if parsed.is_empty_filter() {
                    Vec::new()
                } else {
                    explain_item_match(&item, &parsed)
                };
                (item, reasons)
            })
            .collect())
    }

    /// Explain why an item matched `raw_query` (returns up to 2 concise badges; zero secret leakage).
    pub fn explain_match(&self, item: &ClipItem, raw_query: &str) -> Vec<MatchReason> {
        let Ok(parsed) = ParsedQuery::parse(raw_query, 1) else {
            return Vec::new();
        };
        if parsed.is_empty_filter() {
            return Vec::new();
        }
        explain_item_match(item, &parsed)
    }

    /// Return quick-filter chips tailored to the resident store (O(1) via entity counters).
    pub fn suggest_search_chips(&self) -> Vec<SearchQuickChip> {
        let defaults = default_search_chips();
        let Some(ref idx) = self.hot_index else {
            return defaults.to_vec();
        };
        let guard = idx.read();
        let mut active = Vec::with_capacity(defaults.len());
        let mut rest = Vec::new();
        for &chip in defaults {
            let populated = match chip.query {
                "链接" => guard.entity_count(entity_bits::URL) > 0,
                "代码" => guard.entity_count(entity_bits::CODE) > 0,
                "色号" => guard.entity_count(entity_bits::COLOR) > 0,
                "金额" => guard.entity_count(entity_bits::AMOUNT) > 0,
                "手机" => guard.entity_count(entity_bits::PHONE) > 0,
                "横图" => guard.entity_count(entity_bits::IMG_LANDSCAPE) > 0,
                _ => true,
            };
            if populated {
                active.push(chip);
            } else {
                rest.push(chip);
            }
        }
        active.extend(rest);
        active
    }

    /// Search clipboard history using structured filters + `HotSearchIndex` (or SQLite FTS5 fallback).
    pub fn search(
        &self,
        raw_query: &str,
        limit: usize,
        include_vault: bool,
        include_sensitive: bool,
    ) -> Result<Vec<ClipItem>> {
        let parsed = ParsedQuery::parse(raw_query, limit)?;
        self.search_parsed(&parsed, include_vault, include_sensitive)
    }

    pub fn search_parsed(
        &self,
        q: &ParsedQuery,
        include_vault: bool,
        include_sensitive: bool,
    ) -> Result<Vec<ClipItem>> {
        if let Some(ref idx) = self.hot_index {
            let arcs = idx.read().search_arc(q, include_vault, include_sensitive)?;
            return Ok(arcs.into_iter().map(|a| (*a).clone()).collect());
        }
        self.search_sqlite(q, include_vault, include_sensitive)
    }

    fn search_sqlite(
        &self,
        q: &ParsedQuery,
        include_vault: bool,
        include_sensitive: bool,
    ) -> Result<Vec<ClipItem>> {
        if q.media_tag.is_some() {
            return Err(StoreError::InvalidQuery("分类需要常驻索引".into()));
        }

        let regex = q.compiled_regex()?;
        let mut where_clauses: Vec<String> = Vec::new();
        let mut bind_values: Vec<Value> = Vec::new();

        if let Some(vault_flag) = q.vault {
            if vault_flag && !include_vault {
                return Ok(Vec::new());
            }
            where_clauses.push("i.is_encrypted = ?".into());
            bind_values.push(Value::Integer(vault_flag as i64));
        } else if !include_vault {
            where_clauses.push("i.is_encrypted = 0".into());
        }

        if !include_sensitive {
            where_clauses.push("i.is_sensitive = 0".into());
        }

        if q.hidden.files {
            where_clauses.push("i.kind != 'files'".into());
        }
        if q.hidden.images {
            where_clauses.push("i.kind != 'image'".into());
        }
        if q.hidden.text {
            where_clauses.push("i.kind NOT IN ('text','rich_text','snippet')".into());
        }
        if let Some(t) = q.since_ms {
            where_clauses.push("i.last_used_at >= ?".into());
            bind_values.push(Value::Integer(t));
        }
        if let Some(t) = q.before_ms {
            where_clauses.push("i.last_used_at < ?".into());
            bind_values.push(Value::Integer(t));
        }
        if let Some(app) = &q.app {
            if q.app_strict {
                if app == "wechat" {
                    where_clauses.push(
                        "(LOWER(i.source_app) LIKE ? OR LOWER(i.source_app) LIKE '%weixin%')".into(),
                    );
                } else {
                    where_clauses.push("LOWER(COALESCE(i.source_app, '')) LIKE ?".into());
                }
                bind_values.push(Value::Text(format!("%{app}%")));
            }
        }
        if q.media_only {
            where_clauses.push("i.kind IN ('image','files')".into());
        }
        if let Some(kind) = q.kind {
            where_clauses.push("i.kind = ?".into());
            bind_values.push(Value::Text(kind.as_str().to_string()));
        }
        if let Some(pinned) = q.pinned {
            where_clauses.push("i.pinned = ?".into());
            bind_values.push(Value::Integer(pinned as i64));
        }
        if let Some(group) = &q.group {
            where_clauses.push("LOWER(COALESCE(i.group_name, '')) = LOWER(?)".into());
            bind_values.push(Value::Text(group.clone()));
        }
        if let Some(tag) = &q.tag {
            where_clauses.push("LOWER(i.tags_text) LIKE ?".into());
            bind_values.push(Value::Text(format!("%{tag}%")));
        }

        // Semantic/Pinyin/numeric/app-group queries evaluate rows with the exact same engine as HotSearchIndex.
        let needs_semantic_eval = q.required_entities != 0
            || !q.app_groups.is_empty()
            || (q.app.is_some() && !q.app_strict)
            || q.color_filter.is_some()
            || q.numeric_range.is_some()
            || regex.is_some()
            || q.terms.iter().any(|t| {
                let tl = t.to_lowercase();
                pinyin::is_pinyin_query(&tl)
                    || tl.bytes().all(|b| b.is_ascii_digit())
                    || tl.contains(['-', '_', ','])
            })
            || (include_sensitive && !q.terms.is_empty());

        let mut fts_terms: Vec<String> = Vec::new();
        let mut short_terms: Vec<String> = Vec::new();
        if !needs_semantic_eval {
            for term in &q.terms {
                if term.chars().count() >= 3 {
                    fts_terms.push(format!(
                        "{{preview_text source_app window_title tags_text}} : {}",
                        escape_fts_phrase(term)
                    ));
                } else if !term.is_empty() {
                    short_terms.push(term.to_lowercase());
                }
            }
        }

        let use_fts = !fts_terms.is_empty();
        if use_fts {
            where_clauses.push("items_fts MATCH ?".into());
            bind_values.push(Value::Text(fts_terms.join(" AND ")));
        }

        for st in &short_terms {
            // Never LIKE-match raw `preview_text` of sensitive items!
            where_clauses.push(
                "((i.is_sensitive = 0 AND LOWER(i.preview_text) LIKE ?) OR LOWER(COALESCE(i.window_title, '')) LIKE ? OR LOWER(COALESCE(i.source_app, '')) LIKE ? OR LOWER(i.tags_text) LIKE ?)".into(),
            );
            let pat = format!("%{st}%");
            for _ in 0..4 {
                bind_values.push(Value::Text(pat.clone()));
            }
        }

        let from_sql = if use_fts {
            "FROM items i INNER JOIN items_fts ON items_fts.rowid = i.id"
        } else {
            "FROM items i"
        };

        let where_sql = if where_clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_clauses.join(" AND "))
        };

        let order_sql = if q.is_empty_filter() {
            "ORDER BY i.pinned DESC, i.last_used_at DESC, i.id DESC"
        } else {
            "ORDER BY i.last_used_at DESC, i.id DESC"
        };

        let (sql_limit, sql_offset) = if needs_semantic_eval {
            (100_000i64, 0i64)
        } else {
            (q.limit as i64, q.offset as i64)
        };
        bind_values.push(Value::Integer(sql_limit));
        bind_values.push(Value::Integer(sql_offset));

        let sql = format!(
            "SELECT
                i.id, i.content_hash, i.kind, i.preview_text, NULL,
                i.source_app, i.source_path, i.window_title,
                i.formats_json, i.files_json, i.pinned, i.group_name,
                i.tags_json, i.hotkey_slot, i.is_encrypted, i.is_sensitive,
                i.use_count, i.created_at, i.last_used_at, i.expires_at, i.meta_json
             {from_sql}
             {where_sql}
             {order_sql}
             LIMIT ? OFFSET ?"
        );

        let conn = self.conn.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bind_values.iter()), row_to_item)?;

        let mut results = Vec::new();
        let mut skipped = 0usize;
        for row in rows {
            let item = row?;
            if needs_semantic_eval {
                let entry = build_entry(item.clone());
                if !entry_matches_query(&entry, q, include_vault, include_sensitive, regex.as_ref())
                {
                    continue;
                }
                if skipped < q.offset {
                    skipped += 1;
                    continue;
                }
            }
            results.push(item);
            if results.len() >= q.limit {
                break;
            }
        }

        Ok(results)
    }

    pub fn get_item(&self, item_id: i64) -> Result<ClipItem> {
        if let Some(ref idx) = self.hot_index {
            if let Some(arc) = idx.read().get_arc(item_id) {
                return Ok((*arc).clone());
            }
        }
        let conn = self.conn.lock();
        fetch_item_by_id(&conn, item_id)
    }

    /// Share indexed rows with the virtual list, including off-screen selections.
    pub fn get_item_arc(&self, item_id: i64) -> Result<Arc<ClipItem>> {
        if let Some(index) = &self.hot_index {
            if let Some(item) = index.read().get_arc(item_id) {
                return Ok(item);
            }
        }
        fetch_item_by_id(&self.conn.lock(), item_id).map(Arc::new)
    }

    /// Read payload bytes (checking SQLite `small_blobs` first for `< 4KB` blobs, then disk CAS)
    /// and decrypt transparently if the item belongs to the Vault.
    pub fn load_payload_bytes(&self, item: &ClipItem, fmt: &ClipFormatRef) -> Result<Vec<u8>> {
        let stored = if !fmt.compressed && fmt.stored_size < COMPRESS_THRESHOLD as u64 {
            let inline_hit: Option<Vec<u8>> = {
                let conn = self.conn.lock();
                conn.prepare_cached("SELECT data FROM small_blobs WHERE blake3 = ?1")?
                    .query_row(params![&fmt.blake3], |r| r.get(0))
                    .optional()?
            };
            match inline_hit {
                Some(data) => data,
                None => self.cas.get(&fmt.blake3)?,
            }
        } else {
            self.cas.get(&fmt.blake3)?
        };

        if item.is_encrypted {
            let vault_guard = self.vault.read();
            let vault = vault_guard.as_ref().ok_or(StoreError::VaultLocked)?;
            vault.decrypt(&stored, item.content_hash.as_bytes())
        } else {
            Ok(stored)
        }
    }

    pub fn reveal_vault_preview(&self, item_id: i64) -> Result<String> {
        let (content_hash, enc_blob): (String, Option<Vec<u8>>) = {
            let conn = self.conn.lock();
            conn.prepare_cached("SELECT content_hash, encrypted_preview FROM items WHERE id = ?1")?
                .query_row(params![item_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?
                .ok_or(StoreError::NotFound(item_id))?
        };
        let Some(blob) = enc_blob else {
            return Ok(self.get_item(item_id)?.preview_text);
        };
        let vault_guard = self.vault.read();
        let vault = vault_guard.as_ref().ok_or(StoreError::VaultLocked)?;
        let pt = vault.decrypt(&blob, content_hash.as_bytes())?;
        Ok(String::from_utf8_lossy(&pt).into_owned())
    }

    pub fn resolve_item_files(&self, item: &ClipItem) -> Result<Vec<PathBuf>> {
        if item.meta.bulk_count > 0 {
            return Ok(self
                .original_paths(item)?
                .into_iter()
                .map(PathBuf::from)
                .collect());
        }
        resolve_or_materialize_files(&item.file_entries, &self.cas, &self.restore_dir)
    }

    pub fn original_paths(&self, item: &ClipItem) -> Result<Vec<String>> {
        if item.meta.bulk_count > 0 {
            let fmt = item
                .formats
                .iter()
                .find(|f| f.format_kind == "file")
                .ok_or(StoreError::NotFound(item.id))?;
            let data = self.load_payload_bytes(item, fmt)?;
            let paths: Vec<_> = String::from_utf8_lossy(&data)
                .lines()
                .map(str::to_owned)
                .collect();
            if paths.len() != item.meta.bulk_count {
                return Err(StoreError::Transform("文件路径清单不完整".into()));
            }
            return Ok(paths);
        }
        Ok(item
            .file_entries
            .iter()
            .map(|f| f.original_path.clone())
            .collect())
    }

    pub fn touch_used(&self, item_id: i64) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        let updated = {
            let conn = self.conn.lock();
            conn.prepare_cached(
                "UPDATE items SET use_count = use_count + 1, last_used_at = ?1 WHERE id = ?2",
            )?
            .execute(params![now, item_id])?;
            fetch_item_by_id(&conn, item_id)?
        };
        if let Some(ref idx) = self.hot_index {
            idx.write().upsert(updated);
        }
        Ok(())
    }

    /// Increment usage count on paste/copy-from-history WITHOUT changing `last_used_at`,
    /// so replaying an older item keeps its position & original timestamp instead of
    /// teleporting to the top of the clipboard feed as if newly copied.
    pub fn bump_use_count(&self, item_id: i64) -> Result<()> {
        let updated = {
            let conn = self.conn.lock();
            conn.prepare_cached("UPDATE items SET use_count = use_count + 1 WHERE id = ?1")?
                .execute(params![item_id])?;
            fetch_item_by_id(&conn, item_id)?
        };
        if let Some(ref idx) = self.hot_index {
            idx.write().upsert(updated);
        }
        Ok(())
    }

    pub fn set_pinned(&self, item_id: i64, pinned: bool) -> Result<()> {
        let updated = {
            let conn = self.conn.lock();
            conn.prepare_cached("UPDATE items SET pinned = ?1 WHERE id = ?2")?
                .execute(params![pinned as i64, item_id])?;
            fetch_item_by_id(&conn, item_id)?
        };
        if let Some(ref idx) = self.hot_index {
            idx.write().upsert(updated);
        }
        Ok(())
    }

    pub fn set_group(&self, item_id: i64, group: Option<&str>) -> Result<()> {
        let updated = {
            let conn = self.conn.lock();
            conn.prepare_cached("UPDATE items SET group_name = ?1 WHERE id = ?2")?
                .execute(params![group, item_id])?;
            fetch_item_by_id(&conn, item_id)?
        };
        if let Some(ref idx) = self.hot_index {
            idx.write().upsert(updated);
        }
        Ok(())
    }

    pub fn set_tags(&self, item_id: i64, tags: &[String]) -> Result<()> {
        let tags_json = serde_json::to_string(tags)?;
        let tags_text = tags.join(" ");
        let updated = {
            let conn = self.conn.lock();
            conn.prepare_cached("UPDATE items SET tags_json = ?1, tags_text = ?2 WHERE id = ?3")?
                .execute(params![&tags_json, &tags_text, item_id])?;
            conn.prepare_cached("UPDATE items_fts SET tags_text = ?1 WHERE rowid = ?2")?
                .execute(params![&tags_text, item_id])?;
            fetch_item_by_id(&conn, item_id)?
        };
        if let Some(ref idx) = self.hot_index {
            idx.write().upsert(updated);
        }
        Ok(())
    }

    pub fn set_hotkey_slot(&self, item_id: i64, slot: Option<u8>) -> Result<()> {
        let (cleared_id, updated) = {
            let conn = self.conn.lock();
            let prev = if let Some(s) = slot {
                let p = conn
                    .query_row(
                        "SELECT id FROM items WHERE hotkey_slot = ?1 LIMIT 1",
                        params![s as i64],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?;
                conn.execute(
                    "UPDATE items SET hotkey_slot = NULL WHERE hotkey_slot = ?1",
                    params![s as i64],
                )?;
                p
            } else {
                None
            };
            conn.execute(
                "UPDATE items SET hotkey_slot = ?1 WHERE id = ?2",
                params![slot.map(|s| s as i64), item_id],
            )?;
            let prev_item = match prev {
                Some(pid) if pid != item_id => Some(fetch_item_by_id(&conn, pid)?),
                _ => None,
            };
            (prev_item, fetch_item_by_id(&conn, item_id)?)
        };
        if let Some(ref idx) = self.hot_index {
            let mut w = idx.write();
            if let Some(p) = cleared_id {
                w.upsert(p);
            }
            w.upsert(updated);
        }
        Ok(())
    }

    pub fn find_by_hotkey_slot(&self, slot: u8) -> Result<Option<ClipItem>> {
        let conn = self.conn.lock();
        let id = conn
            .prepare_cached("SELECT id FROM items WHERE hotkey_slot = ?1 LIMIT 1")?
            .query_row(params![slot as i64], |r| r.get::<_, i64>(0))
            .optional()?;
        match id {
            Some(i) => Ok(Some(fetch_item_by_id(&conn, i)?)),
            None => Ok(None),
        }
    }

    pub fn delete_item(&self, item_id: i64) -> Result<()> {
        {
            let conn = self.conn.lock();
            conn.prepare_cached("DELETE FROM items_fts WHERE rowid = ?1")?
                .execute(params![item_id])?;
            conn.prepare_cached("DELETE FROM items WHERE id = ?1")?
                .execute(params![item_id])?;
        }
        if let Some(ref idx) = self.hot_index {
            idx.write().remove(item_id);
        }
        Ok(())
    }

    pub fn clear_hot_history(&self) -> Result<u64> {
        let (deleted, remaining) = {
            let conn = self.conn.lock();
            conn.execute(
                "DELETE FROM items_fts WHERE rowid IN (SELECT id FROM items WHERE pinned = 0 AND is_encrypted = 0)",
                [],
            )?;
            let deleted = conn.execute(
                "DELETE FROM items WHERE pinned = 0 AND is_encrypted = 0",
                [],
            )?;
            let rem = if self.hot_index.is_some() {
                Some(load_all_items(&conn, &self.cas)?)
            } else {
                None
            };
            (deleted as u64, rem)
        };
        if let (Some(idx), Some(items)) = (&self.hot_index, remaining) {
            *idx.write() = HotSearchIndex::build_from_items(items);
        }
        Ok(deleted)
    }

    pub fn enforce_retention(&self, policy: RetentionPolicy) -> Result<u64> {
        let now = Utc::now().timestamp_millis();
        let cutoff_ms = now.saturating_sub((policy.max_age_days as i64) * 86_400_000);
        let (removed, rebuilt) = {
            let conn = self.conn.lock();
            conn.execute(
                "DELETE FROM items_fts WHERE rowid IN (
                    SELECT id FROM items WHERE pinned = 0 AND is_encrypted = 0
                    AND ((expires_at IS NOT NULL AND expires_at <= ?1) OR last_used_at < ?2)
                 )",
                params![now, cutoff_ms],
            )?;
            let mut removed = conn.execute(
                "DELETE FROM items WHERE pinned = 0 AND is_encrypted = 0
                 AND ((expires_at IS NOT NULL AND expires_at <= ?1) OR last_used_at < ?2)",
                params![now, cutoff_ms],
            )? as u64;

            let hot_count = conn.query_row(
                "SELECT COUNT(*) FROM items WHERE pinned = 0 AND is_encrypted = 0",
                [],
                |r| r.get::<_, i64>(0),
            )? as u64;
            if hot_count > policy.max_hot_items {
                let excess = (hot_count - policy.max_hot_items) as i64;
                conn.execute(
                    "DELETE FROM items_fts WHERE rowid IN (
                        SELECT id FROM items WHERE pinned = 0 AND is_encrypted = 0
                        ORDER BY last_used_at ASC LIMIT ?1
                     )",
                    params![excess],
                )?;
                removed += conn.execute(
                    "DELETE FROM items WHERE id IN (
                        SELECT id FROM items WHERE pinned = 0 AND is_encrypted = 0
                        ORDER BY last_used_at ASC LIMIT ?1
                     )",
                    params![excess],
                )? as u64;
            }
            let items = if removed > 0 && self.hot_index.is_some() {
                Some(load_all_items(&conn, &self.cas)?)
            } else {
                None
            };
            (removed, items)
        };
        if let (Some(idx), Some(items)) = (&self.hot_index, rebuilt) {
            *idx.write() = HotSearchIndex::build_from_items(items);
        }
        Ok(removed)
    }

    pub fn gc_cas(&self) -> Result<(u64, u64)> {
        let _exclusive = self.object_writers.write();
        let mut live = HashSet::new();
        {
            let conn = self.conn.lock();
            let mut stmt = conn.prepare("SELECT formats_json, files_json FROM items")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (fj, flj) = row?;
                if let Ok(fmts) = serde_json::from_str::<Vec<ClipFormatRef>>(&fj) {
                    for f in fmts {
                        live.insert(f.blake3);
                    }
                }
                if let Ok(files) = serde_json::from_str::<Vec<FileSnapshotEntry>>(&flj) {
                    for f in files {
                        if let Some(h) = f.blake3_snapshot {
                            live.insert(h);
                        }
                    }
                }
            }
            // Also prune orphan inline blobs
            let mut all_small = Vec::new();
            {
                let mut s2 = conn.prepare("SELECT blake3 FROM small_blobs")?;
                let r2 = s2.query_map([], |r| r.get::<_, String>(0))?;
                for h in r2 {
                    let h = h?;
                    if !live.contains(&h) {
                        all_small.push(h);
                    }
                }
            }
            if !all_small.is_empty() {
                let mut del = conn.prepare_cached("DELETE FROM small_blobs WHERE blake3 = ?1")?;
                for h in all_small {
                    let _ = del.execute(params![h]);
                }
            }
        }
        self.cas.gc_unreferenced(&live)
    }

    // ---- Snippets / Templates CRUD ----

    pub fn upsert_snippet(
        &self,
        id: Option<i64>,
        title: &str,
        group_name: &str,
        template: &str,
        hotkey_slot: Option<u8>,
        tags: &[String],
    ) -> Result<SnippetRecord> {
        let now = Utc::now().timestamp_millis();
        let tags_json = serde_json::to_string(tags)?;
        let conn = self.conn.lock();
        if let Some(slot) = hotkey_slot {
            conn.execute(
                "UPDATE snippets SET hotkey_slot = NULL WHERE hotkey_slot = ?1",
                params![slot as i64],
            )?;
        }
        let rec_id = if let Some(existing_id) = id {
            conn.execute(
                "UPDATE snippets SET title = ?1, group_name = ?2, template = ?3, hotkey_slot = ?4, tags_json = ?5, updated_at = ?6 WHERE id = ?7",
                params![title, group_name, template, hotkey_slot.map(|s| s as i64), &tags_json, now, existing_id],
            )?;
            existing_id
        } else {
            conn.execute(
                "INSERT INTO snippets (title, group_name, template, hotkey_slot, tags_json, use_count, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                params![title, group_name, template, hotkey_slot.map(|s| s as i64), &tags_json, now],
            )?;
            self.snippet_count.fetch_add(1, Ordering::Relaxed);
            conn.last_insert_rowid()
        };

        conn.query_row(
            "SELECT id, title, group_name, template, hotkey_slot, tags_json, use_count, updated_at FROM snippets WHERE id = ?1",
            params![rec_id],
            row_to_snippet,
        )
        .map_err(Into::into)
    }

    pub fn list_snippets(&self) -> Result<Vec<SnippetRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id, title, group_name, template, hotkey_slot, tags_json, use_count, updated_at
             FROM snippets ORDER BY group_name ASC, use_count DESC, updated_at DESC",
        )?;
        let rows = stmt.query_map([], row_to_snippet)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_snippet(&self, id: i64) -> Result<()> {
        let conn = self.conn.lock();
        let n = conn.execute("DELETE FROM snippets WHERE id = ?1", params![id])?;
        if n > 0 {
            let prev = self.snippet_count.load(Ordering::Relaxed);
            self.snippet_count
                .store(prev.saturating_sub(n as u64), Ordering::Relaxed);
        }
        Ok(())
    }

    /// O(1) instant store telemetry backed by `HotSearchIndex` counters + `CasStore` atomics!
    pub fn stats(&self) -> Result<StoreStats> {
        let (cas_objects, cas_disk_bytes) = self.cas.disk_usage().unwrap_or((0, 0));
        let db_size_bytes = fs::metadata(self.data_dir.join("rust_clip.db"))
            .map(|m| m.len())
            .unwrap_or(0);

        if let Some(ref idx) = self.hot_index {
            let c = idx.read().counters();
            return Ok(StoreStats {
                total_items: c.total_items,
                pinned_items: c.pinned_items,
                vault_items: c.vault_items,
                image_items: c.image_items,
                file_items: c.file_items,
                snippet_count: self.snippet_count.load(Ordering::Relaxed),
                cas_objects,
                cas_disk_bytes,
                cas_raw_bytes: c.cas_raw_bytes,
                db_size_bytes,
            });
        }

        // Read-only fallback (no HotSearchIndex loaded)
        let conn = self.conn.lock();
        let total_items =
            conn.query_row("SELECT COUNT(*) FROM items", [], |r| r.get::<_, i64>(0))? as u64;
        let pinned_items =
            conn.query_row("SELECT COUNT(*) FROM items WHERE pinned = 1", [], |r| {
                r.get::<_, i64>(0)
            })? as u64;
        let vault_items = conn.query_row(
            "SELECT COUNT(*) FROM items WHERE is_encrypted = 1",
            [],
            |r| r.get::<_, i64>(0),
        )? as u64;
        let image_items =
            conn.query_row("SELECT COUNT(*) FROM items WHERE kind = 'image'", [], |r| {
                r.get::<_, i64>(0)
            })? as u64;
        let file_items =
            conn.query_row("SELECT COUNT(*) FROM items WHERE kind = 'files'", [], |r| {
                r.get::<_, i64>(0)
            })? as u64;
        let snippet_count =
            conn.query_row("SELECT COUNT(*) FROM snippets", [], |r| r.get::<_, i64>(0))? as u64;

        Ok(StoreStats {
            total_items,
            pinned_items,
            vault_items,
            image_items,
            file_items,
            snippet_count,
            cas_objects,
            cas_disk_bytes,
            cas_raw_bytes: cas_disk_bytes,
            db_size_bytes,
        })
    }
}

fn configure_sqlite(conn: &Connection) -> Result<()> {
    conn.busy_timeout(std::time::Duration::from_millis(2000))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -32000;
         PRAGMA mmap_size = 67108864;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(())
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS items (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            content_hash      TEXT NOT NULL UNIQUE,
            kind              TEXT NOT NULL,
            preview_text      TEXT NOT NULL,
            encrypted_preview BLOB,
            ocr_text          TEXT,
            source_app        TEXT,
            source_path       TEXT,
            window_title      TEXT,
            formats_json      TEXT NOT NULL,
            files_json        TEXT NOT NULL,
            pinned            INTEGER NOT NULL DEFAULT 0,
            group_name        TEXT,
            tags_json         TEXT NOT NULL DEFAULT '[]',
            tags_text         TEXT NOT NULL DEFAULT '',
            hotkey_slot       INTEGER,
            is_encrypted      INTEGER NOT NULL DEFAULT 0,
            is_sensitive      INTEGER NOT NULL DEFAULT 0,
            use_count         INTEGER NOT NULL DEFAULT 1,
            created_at        INTEGER NOT NULL,
            last_used_at      INTEGER NOT NULL,
            expires_at        INTEGER,
            meta_json         TEXT NOT NULL DEFAULT '{}'
        );

        CREATE INDEX IF NOT EXISTS idx_items_feed ON items(pinned DESC, last_used_at DESC);
        CREATE INDEX IF NOT EXISTS idx_items_last_used ON items(last_used_at DESC);
        CREATE INDEX IF NOT EXISTS idx_items_kind ON items(kind);
        CREATE INDEX IF NOT EXISTS idx_items_app ON items(source_app);
        CREATE INDEX IF NOT EXISTS idx_items_hotkey ON items(hotkey_slot);

        CREATE TABLE IF NOT EXISTS selection_draft (
            item_id INTEGER PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
            position INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS small_blobs (
            blake3 TEXT PRIMARY KEY,
            data   BLOB NOT NULL
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
            preview_text,
            ocr_text,
            source_app,
            window_title,
            tags_text,
            tokenize='trigram'
        );

        CREATE TABLE IF NOT EXISTS snippets (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            title       TEXT NOT NULL,
            group_name  TEXT NOT NULL DEFAULT '默认分组',
            template    TEXT NOT NULL,
            hotkey_slot INTEGER,
            tags_json   TEXT NOT NULL DEFAULT '[]',
            use_count   INTEGER NOT NULL DEFAULT 0,
            updated_at  INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS kv_meta (
            key TEXT PRIMARY KEY,
            val BLOB NOT NULL
        );",
    )?;
    Ok(())
}

fn index_tail(paths: &str, meta: &mut DetectedMetadata) {
    let mut names = String::with_capacity(paths.len() / 2);
    let mut last = None;
    let mut tags = 0;
    let mut count = 3;
    for p in paths.split_terminator('\n').skip(3) {
        count += 1;
        let name = memchr::memrchr2(b'\\', b'/', p.as_bytes()).map_or(p, |i| &p[i + 1..]);
        names.push_str(name);
        names.push('\0');
        let ext = MediaTag::ext(name);
        if last != Some(ext) {
            tags |= MediaTag::from_ext(ext).bit();
            last = Some(ext);
        }
    }
    if count == 3 {
        return;
    }
    meta.bulk_count = count;
    if names.is_ascii() {
        names.make_ascii_lowercase()
    } else {
        names = names.to_lowercase();
    }
    meta.bulk_names = Some(Arc::from(names));
    meta.bulk_tags = tags;
}

fn load_all_items(conn: &Connection, cas: &CasStore) -> Result<Vec<ClipItem>> {
    let mut stmt = conn.prepare(
        "SELECT
            id, content_hash, kind, preview_text, NULL,
            source_app, source_path, window_title,
            formats_json, files_json, pinned, group_name,
            tags_json, hotkey_slot, is_encrypted, is_sensitive,
            use_count, created_at, last_used_at, expires_at, meta_json
         FROM items",
    )?;
    let rows = stmt.query_map([], row_to_item)?;
    let mut items = Vec::new();
    for r in rows {
        let mut item = r?;
        if item.meta.bulk_count > 0 && !item.is_encrypted {
            if let Some(fmt) = item.formats.iter().find(|f| f.format_kind == "file") {
                let data = if fmt.raw_size < COMPRESS_THRESHOLD as u64 {
                    conn.query_row(
                        "SELECT data FROM small_blobs WHERE blake3=?1",
                        [&fmt.blake3],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .ok()
                } else {
                    cas.get(&fmt.blake3).ok()
                };
                if let Some(data) = data {
                    index_tail(&String::from_utf8_lossy(&data), &mut item.meta);
                }
            }
        }
        items.push(item);
    }
    Ok(items)
}

fn init_dpapi_vault(
    conn: &Connection,
    protector: Option<&Arc<dyn MasterKeyProtector>>,
) -> Result<Option<VaultCrypto>> {
    let Some(prot) = protector else {
        return Ok(None);
    };
    let existing: Option<Vec<u8>> = conn
        .query_row(
            "SELECT val FROM kv_meta WHERE key = 'vault_wrapped_dek'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    match existing {
        Some(wrapped) => Ok(Some(VaultCrypto::open_dpapi(prot.clone(), &wrapped)?)),
        None => {
            let (vault, wrapped) = VaultCrypto::create_dpapi(prot.clone())?;
            conn.execute(
                "INSERT OR REPLACE INTO kv_meta(key, val) VALUES ('vault_wrapped_dek', ?1)",
                params![wrapped],
            )?;
            Ok(Some(vault))
        }
    }
}

fn fetch_item_by_id(conn: &Connection, id: i64) -> Result<ClipItem> {
    conn.prepare_cached(
        "SELECT
            id, content_hash, kind, preview_text, NULL,
            source_app, source_path, window_title,
            formats_json, files_json, pinned, group_name,
            tags_json, hotkey_slot, is_encrypted, is_sensitive,
            use_count, created_at, last_used_at, expires_at, meta_json
         FROM items WHERE id = ?1",
    )?
    .query_row(params![id], row_to_item)
    .optional()?
    .ok_or(StoreError::NotFound(id))
}

fn row_to_item(r: &rusqlite::Row<'_>) -> rusqlite::Result<ClipItem> {
    let kind_str: String = r.get(2)?;
    let formats_json: String = r.get(8)?;
    let files_json: String = r.get(9)?;
    let tags_json: String = r.get(12)?;
    let slot: Option<i64> = r.get(13)?;
    let meta_json: String = r.get(20)?;

    Ok(ClipItem {
        id: r.get(0)?,
        content_hash: r.get(1)?,
        kind: ItemKind::from_db(&kind_str),
        preview_text: r.get(3)?,
        source_app: r.get(5)?,
        source_path: r.get(6)?,
        window_title: r.get(7)?,
        formats: serde_json::from_str(&formats_json).unwrap_or_default(),
        file_entries: serde_json::from_str(&files_json).unwrap_or_default(),
        pinned: r.get::<_, i64>(10)? != 0,
        group_name: r.get(11)?,
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        hotkey_slot: slot.map(|s| s as u8),
        is_encrypted: r.get::<_, i64>(14)? != 0,
        is_sensitive: r.get::<_, i64>(15)? != 0,
        use_count: r.get::<_, i64>(16)? as u64,
        created_at: r.get(17)?,
        last_used_at: r.get(18)?,
        expires_at: r.get(19)?,
        meta: serde_json::from_str(&meta_json).unwrap_or_default(),
    })
}

fn row_to_snippet(r: &rusqlite::Row<'_>) -> rusqlite::Result<SnippetRecord> {
    let slot: Option<i64> = r.get(4)?;
    let tags_json: String = r.get(5)?;
    Ok(SnippetRecord {
        id: r.get(0)?,
        title: r.get(1)?,
        group_name: r.get(2)?,
        template: r.get(3)?,
        hotkey_slot: slot.map(|s| s as u8),
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        use_count: r.get::<_, i64>(6)? as u64,
        updated_at: r.get(7)?,
    })
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars {
        return s.to_string();
    }
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn escape_fts_phrase(term: &str) -> String {
    let escaped = term.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::test_support::MockProtector;
    use crate::models::NewPayloadInput;
    use std::time::Instant;
    use tempfile::tempdir;

    #[test]
    fn selection_survives_restart_and_follows_deletion_without_stale_rows() {
        let dir = tempdir().unwrap();
        let store = ClipStore::open(dir.path(), None).unwrap();
        let add = |text| store.ingest(make_text_req(text, "test", false)).unwrap().0.id;
        let (a, b, c) = (add("first"), add("second"), add("third"));
        store.save_selection(&[c, a, b, c, -1]).unwrap();
        drop(store);
        let store = ClipStore::open(dir.path(), None).unwrap();
        assert_eq!(store.load_selection().unwrap(), [c, a, b]);
        store.delete_item(a).unwrap();
        assert_eq!(store.load_selection().unwrap(), [c, b]);
        store.save_selection(&[b, c]).unwrap();
        store.set_pinned(c, true).unwrap();
        store.clear_hot_history().unwrap();
        assert_eq!(store.load_selection().unwrap(), [c]);
        store.save_selection(&[]).unwrap();
        drop(store);
        assert!(ClipStore::open(dir.path(), None).unwrap().load_selection().unwrap().is_empty());
    }

    #[test]
    fn temporary_exclusions_precede_paging_search_and_never_change_other_tabs() {
        use crate::FeedFilter;
        let dir = tempdir().unwrap();
        let store = ClipStore::open(dir.path(), None).unwrap();
        let mut file = 0;
        let mut note = 0;
        for i in 0..755 {
            let mut req = make_text_req(&format!("筛选测试 {i}"), "Weixin.exe", false);
            req.kind = [
                ItemKind::Files,
                ItemKind::Text,
                ItemKind::Image,
                ItemKind::RichText,
                ItemKind::Files,
            ][i % 5];
            let (entry, _) = store.ingest(req).unwrap();
            if i == 0 {
                file = entry.id
            }
            if i == 1 {
                note = entry.id
            }
        }
        store.set_pinned(file, true).unwrap();
        store.set_pinned(note, true).unwrap();
        let hidden = FeedFilter::default().toggled(ItemKind::Files);
        let check = |s: &ClipStore| {
            let feed = |h, offset| s.filtered_feed("", h, offset, 256).unwrap();
            let normal = s.search_arc("", 1000, false, true).unwrap();
            for h in [
                hidden,
                hidden.toggled(ItemKind::Image),
                FeedFilter::default().toggled(ItemKind::Text),
                hidden.toggled(ItemKind::Text),
                FeedFilter::default(),
                hidden,
            ] {
                let expected: Vec<_> = normal
                    .iter()
                    .filter(|e| !h.excludes(e.kind))
                    .map(|e| e.id)
                    .collect();
                let actual: Vec<_> = (0..1000)
                    .step_by(256)
                    .flat_map(|off| feed(h, off))
                    .map(|e| e.id)
                    .collect();
                assert_eq!(expected, actual);
            }
            assert_eq!(feed(hidden, 0)[0].id, note);
            assert!(s.filtered_feed("文件", hidden, 0, 10).unwrap().is_empty());
            assert_eq!(s.filtered_feed("置顶", hidden, 0, 10).unwrap().len(), 1);
            assert_eq!(
                s.media_page("", Some(ItemKind::Files), 0, 500)
                    .unwrap()
                    .len(),
                302
            );
        };
        check(&store);
        check(&ClipStore::open_readonly(dir.path()).unwrap());
        for query in ["筛选测试", "微信", "/筛选/", "筛选测试 75"] {
            let matches = store.filtered_feed(query, hidden, 0, 500).unwrap();
            assert!(!matches.is_empty());
            assert!(matches.iter().all(|e| e.kind != ItemKind::Files));
        }
        let new = store
            .ingest(make_text_req("刚复制", "Code.exe", false))
            .unwrap()
            .0;
        assert_eq!(store.filtered_feed("", hidden, 0, 3).unwrap()[1].id, new.id);
        store.set_pinned(note, false).unwrap();
        assert_eq!(store.filtered_feed("", hidden, 0, 1).unwrap()[0].id, new.id);
        store.delete_item(new.id).unwrap();
        assert_ne!(store.filtered_feed("", hidden, 0, 1).unwrap()[0].id, new.id);
        assert_eq!(store.search_arc("", 1, false, true).unwrap()[0].id, file);
    }

    #[test]
    fn categories_cover_batches_search_reopen_and_removal() {
        let dir = tempdir().unwrap();
        let store = ClipStore::open(dir.path(), None).unwrap();
        let mut req = make_text_req("多文件", "Weixin.exe", false);
        req.kind = ItemKind::Files;
        let names = [
            "a.PNG", "b.jPg", "c.mp4", "d.DocX", "e.PDF", "f.XLSX", "g.pptx", "h.wav", "i.7z",
            "j.rs", "k", "l.pdf",
        ];
        req.payloads[0].format_kind = "file".into();
        req.payloads[0].bytes = names.join("\n").into_bytes();
        req.file_entries = names[..3]
            .iter()
            .map(|p| crate::snapshot::path_entry(p))
            .collect();
        let (files, _) = store.ingest(req).unwrap();
        let mut img = make_text_req("截图", "Photos.exe", false);
        img.kind = ItemKind::Image;
        let (shot, _) = store.ingest(img).unwrap();
        store
            .ingest(make_text_req("not-an-image.png", "Code.exe", false))
            .unwrap();
        let check = |db: &ClipStore| {
            for key in MediaTag::ALL {
                let all = db.category_page("", key, 0, 10).unwrap();
                assert_eq!(all.len(), if key == MediaTag::Picture { 2 } else { 1 });
                let hits = db.category_page("微信 e.PDF", key, 0, 10).unwrap();
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].id, files.id);
                assert!(db.category_page("type:text", key, 0, 5).unwrap().is_empty());
            }
            assert_eq!(
                db.category_page("", MediaTag::Picture, 1, 1).unwrap().len(),
                1
            );
        };
        check(&store);
        store.set_pinned(files.id, true).unwrap();
        store.set_tags(files.id, &["媒体".into()]).unwrap();
        store.touch_used(files.id).unwrap();
        check(&store);
        drop(store);
        let store = ClipStore::open(dir.path(), None).unwrap();
        check(&store);
        store.delete_item(files.id).unwrap();
        assert!(
            store
                .category_page("", MediaTag::Pdf, 0, 5)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.category_page("", MediaTag::Picture, 0, 5).unwrap()[0].id,
            shot.id
        );
    }

    #[test]
    fn mixed_media_filters_and_pagination() {
        let dir = tempdir().unwrap();
        let store = ClipStore::open(dir.path(), None).unwrap();
        let mut expected = Vec::new();
        for i in 0..405 {
            let mut req = make_text_req(&format!("评审记录{i}"), "Weixin.exe", false);
            req.kind = [ItemKind::Files, ItemKind::Text, ItemKind::Image][i % 3];
            let (item, _) = store.ingest(req).unwrap();
            if item.kind != ItemKind::Text {
                expected.push(item.id)
            }
        }
        expected.reverse();
        store.set_pinned(*expected.last().unwrap(), true).unwrap();
        let check = |db: &ClipStore| {
            let mut both = db.media_page("", None, 0, 256).unwrap();
            both.extend(db.media_page("", None, 256, 256).unwrap());
            assert_eq!(
                both.iter().map(|item| item.id).collect::<Vec<_>>(),
                expected
            );
            for kind in [ItemKind::Files, ItemKind::Image] {
                let single = db.media_page("微信", Some(kind), 0, 260).unwrap();
                assert_eq!(single.len(), 135);
                assert!(single.iter().all(|i| i.kind == kind));
            }
            assert!(
                db.media_page("文件", Some(ItemKind::Image), 0, 100)
                    .unwrap()
                    .is_empty()
            );
            assert!(db.media_page("type:text", None, 0, 100).unwrap().is_empty());
            assert_eq!(db.media_page("置顶", None, 0, 100).unwrap().len(), 1);
        };
        check(&store);
        check(&ClipStore::open_readonly(dir.path()).unwrap());
        drop(store);
        let store = ClipStore::open(dir.path(), None).unwrap();
        check(&store);
        store.delete_item(expected[0]).unwrap();
        assert_eq!(store.media_page("", None, 0, 1).unwrap()[0].id, expected[1]);
    }

    #[test]
    fn sorted_tabs_and_multifile_survive_edits() {
        let dir = tempdir().unwrap();
        let store = ClipStore::open(dir.path(), None).unwrap();
        let mut req = make_text_req("两个文件", "Weixin.exe", false);
        req.kind = ItemKind::Files;
        req.file_entries = ["周报.docx", "设计评审.pdf"]
            .iter()
            .map(|name| FileSnapshotEntry {
                original_path: name.to_string(),
                file_name: name.to_string(),
                size_bytes: 0,
                is_dir: false,
                blake3_snapshot: None,
                snapshotted: false,
                modified_at_ms: None,
            })
            .collect();
        let (file, _) = store.ingest(req).unwrap();
        let (note, _) = store
            .ingest(make_text_req("项目笔记", "Code.exe", false))
            .unwrap();
        assert_eq!(
            store
                .search_arc("今天 微信 文件 评审", 10, false, true)
                .unwrap()[0]
                .id,
            file.id
        );
        store.set_pinned(file.id, true).unwrap();
        store.touch_used(note.id).unwrap();
        store.touch_used(note.id).unwrap();
        assert_eq!(
            store.search_arc("", 10, false, true).unwrap()[0].id,
            file.id
        );
        store.delete_item(file.id).unwrap();
        for q in ["置顶", "文件", "评审"] {
            assert!(store.search_arc(q, 10, false, true).unwrap().is_empty());
        }
        let ro = ClipStore::open_readonly(dir.path()).unwrap();
        assert_eq!(
            ro.search("今天 项目笔记", 10, false, true).unwrap().len(),
            1
        );
    }

    #[test]
    fn retention_reopen_and_pages() {
        let dir = tempdir().unwrap();
        let day = 86_400_000;
        let now = Utc::now().timestamp_millis();
        {
            let store = ClipStore::open(dir.path(), None).unwrap();
            for i in 0..530 {
                let mut req = make_text_req(&format!("费用记录 {i}"), "WeChat.exe", false);
                req.pinned = i == 0;
                let (item, _) = store.ingest(req).unwrap();
                let age = if i < 2 { 500 } else { 300 };
                store
                    .conn
                    .lock()
                    .execute(
                        "UPDATE items SET created_at=?1,last_used_at=?1 WHERE id=?2",
                        params![now - age * day + i, item.id],
                    )
                    .unwrap();
            }
        }
        let store = ClipStore::open(dir.path(), None).unwrap();
        assert_eq!(
            store
                .enforce_retention(RetentionPolicy {
                    max_age_days: 365,
                    max_hot_items: 50_000
                })
                .unwrap(),
            1
        );
        drop(store);
        let store = ClipStore::open(dir.path(), None).unwrap();
        let full = store.search_arc("", 999, false, true).unwrap();
        assert_eq!(full.len(), 529);
        let pages: Vec<_> = (0..529)
            .step_by(256)
            .flat_map(|offset| store.search_page("", offset, 256, false, true).unwrap())
            .map(|i| i.id)
            .collect();
        assert_eq!(pages, full.iter().map(|i| i.id).collect::<Vec<_>>());
        assert_eq!(full.last().unwrap().preview_text, "费用记录 2");
        assert!(full[0].pinned);
        assert!(
            store
                .search_arc("今天", 10, false, true)
                .unwrap()
                .is_empty()
        );
        store.touch_used(full.last().unwrap().id).unwrap();
        assert_eq!(
            store
                .search_arc("微信 今天 费用", 10, false, true)
                .unwrap()
                .len(),
            1
        );
        store.set_pinned(full[0].id, false).unwrap();
        assert!(
            store
                .search_arc("置顶", 10, false, true)
                .unwrap()
                .is_empty()
        );
    }

    fn make_text_req(text: &str, app: &str, vault: bool) -> IngestItemRequest {
        IngestItemRequest {
            kind: ItemKind::Text,
            preview_text: text.to_string(),
            source_app: Some(app.to_string()),
            source_path: None,
            window_title: Some("Test Window".to_string()),
            payloads: vec![NewPayloadInput {
                format_kind: "text".into(),
                bytes: text.as_bytes().to_vec(),
                width: None,
                height: None,
            }],
            file_entries: Vec::new(),
            pinned: false,
            group_name: None,
            tags: Vec::new(),
            hotkey_slot: None,
            encrypt_in_vault: vault,
            expires_at: None,
        }
    }

    #[test]
    fn dedup_fts5_chinese_images_and_vault_isolation() {
        let dir = tempdir().unwrap();
        let store = ClipStore::open(dir.path(), Some(Arc::new(MockProtector))).unwrap();

        let (item1, dup1) = store
            .ingest(make_text_req(
                "明天下午三点讨论高性能剪贴板架构设计",
                "Code.exe",
                false,
            ))
            .unwrap();
        assert!(!dup1);
        let (item1_again, dup2) = store
            .ingest(make_text_req(
                "明天下午三点讨论高性能剪贴板架构设计",
                "Code.exe",
                false,
            ))
            .unwrap();
        assert!(dup2);
        assert_eq!(item1.id, item1_again.id);
        assert_eq!(item1_again.use_count, 2);

        let hit2 = store.search("架构", 20, false, true).unwrap();
        assert_eq!(hit2.len(), 1);
        let hit3 = store.search("剪贴板 app:code", 20, false, true).unwrap();
        assert_eq!(hit3.len(), 1);

        let mut img_req = make_text_req("[图片 800x600]", "SnippingTool.exe", false);
        img_req.kind = ItemKind::Image;
        let (img_item, _) = store.ingest(img_req).unwrap();
        let hit = store.search("截图", 20, false, true).unwrap();
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].id, img_item.id);

        let (vault_item, _) = store
            .ingest(make_text_req(
                "vault-secret-token-998877",
                "KeePass.exe",
                true,
            ))
            .unwrap();
        assert!(vault_item.is_encrypted);
        assert_eq!(vault_item.preview_text, VAULT_MASK_TEXT);

        let leaked = store.search("vault-secret-token", 20, true, true).unwrap();
        assert!(leaked.is_empty());

        let plain = store.reveal_vault_preview(vault_item.id).unwrap();
        assert_eq!(plain, "vault-secret-token-998877");
        let loaded = store
            .load_payload_bytes(&vault_item, &vault_item.formats[0])
            .unwrap();
        assert_eq!(loaded, b"vault-secret-token-998877");
    }

    #[test]
    fn benchmark_10k_items_search_latency() {
        let dir = tempdir().unwrap();
        let store = ClipStore::open(dir.path(), Some(Arc::new(MockProtector))).unwrap();

        let apps = [
            "Code.exe",
            "chrome.exe",
            "WeChat.exe",
            "WindowsTerminal.exe",
            "Obsidian.exe",
        ];
        let t_seed = Instant::now();
        {
            let conn = store.conn.lock();
            conn.execute_batch("BEGIN TRANSACTION;").unwrap();
            let mut ins_item = conn
                .prepare(
                    "INSERT INTO items (
                        content_hash, kind, preview_text, source_app, window_title,
                        formats_json, files_json, pinned, tags_json, tags_text,
                        is_encrypted, is_sensitive, use_count, created_at, last_used_at, meta_json
                     ) VALUES (?1, 'text', ?2, ?3, 'Work', '[]', '[]', 0, '[]', '', 0, 0, 1, ?4, ?4, '{}')",
                )
                .unwrap();
            let mut ins_fts = conn
                .prepare(
                    "INSERT INTO items_fts(rowid, preview_text, ocr_text, source_app, window_title, tags_text)
                     VALUES (?1, ?2, '', ?3, 'Work', '')",
                )
                .unwrap();
            for i in 0..10_000i64 {
                let app = apps[(i as usize) % apps.len()];
                let text = if i == 4242 {
                    "RustClip 黄金针测试条目 Win+V 极速剪贴板架构 benchmark_needle_4242".to_string()
                } else {
                    format!(
                        "第 {i} 条历史记录：在 {app} 中复制了一段关于系统开发与数据库优化的片段 payload_{i}"
                    )
                };
                let hash = format!("h{i:016x}");
                ins_item
                    .execute(params![hash, &text, app, 1_700_000_000_000i64 + i])
                    .unwrap();
                let id = conn.last_insert_rowid();
                ins_fts.execute(params![id, &text, app]).unwrap();
            }
            conn.execute_batch("COMMIT;").unwrap();
        }
        drop(store);

        let store = ClipStore::open(dir.path(), Some(Arc::new(MockProtector))).unwrap();
        let seed_ms = t_seed.elapsed().as_millis();

        let t1 = Instant::now();
        let hits = store
            .search("黄金针测试 app:WeChat", 50, false, true)
            .unwrap();
        let d1 = t1.elapsed();
        assert_eq!(hits.len(), 1);

        let t2 = Instant::now();
        let hits2 = store.search("针测", 50, false, true).unwrap();
        let d2 = t2.elapsed();
        assert_eq!(hits2.len(), 1);

        let t3 = Instant::now();
        let feed = store.search("", 50, false, true).unwrap();
        let d3 = t3.elapsed();
        assert_eq!(feed.len(), 50);

        println!(
            "[10K OPTIMIZED] seed={seed_ms}ms | fts5_3char={:.3}ms | short_2char={:.3}ms | default_feed={:.3}ms",
            d1.as_secs_f64() * 1000.0,
            d2.as_secs_f64() * 1000.0,
            d3.as_secs_f64() * 1000.0,
        );
    }

    #[test]
    fn persona_recall_dev_designer_finance_forgetful_and_security() {
        let dir = tempdir().unwrap();
        let store = ClipStore::open(dir.path(), Some(Arc::new(MockProtector))).unwrap();

        // --- A. Developers / DevOps / Data Engineers (100% synthetic RFC 5737 / RFC 2606) ---
        let (ip_err, _) = store
            .ingest(make_text_req(
                "Error: ECONNREFUSED 192.0.2.10:5432 PostgreSQL connection pool timeout",
                "WindowsTerminal.exe",
                false,
            ))
            .unwrap();
        let (sql_item, _) = store
            .ingest(make_text_req(
                "SELECT id, amount FROM invoices WHERE status = 'paid' LIMIT 20;",
                "Code.exe",
                false,
            ))
            .unwrap();
        let (shell_item, _) = store
            .ingest(make_text_req(
                "docker compose up -d --build",
                "msedge.exe",
                false,
            ))
            .unwrap();
        let (json_item, _) = store
            .ingest(make_text_req(
                r#"{"service":"billing","retries":3,"region":"ap-east"}"#,
                "Cursor.exe",
                false,
            ))
            .unwrap();
        let (ident_item, _) = store
            .ingest(make_text_req(
                "fn createOrderInvoiceDTO(user_auth_token: &str) -> Result<()> {}",
                "Antigravity.exe",
                false,
            ))
            .unwrap();
        let (uuid_item, _) = store
            .ingest(make_text_req(
                "request_id=550e8400-e29b-41d4-a716-446655440000",
                "Code.exe",
                false,
            ))
            .unwrap();
        let (env_item, _) = store
            .ingest(make_text_req(
                "DATABASE_URL=postgres://demo@198.51.100.42:5432/app",
                "Code.exe",
                false,
            ))
            .unwrap();

        // --- B. Designers / Creators ---
        let (orange_hex, _) = store
            .ingest(make_text_req("#D97757", "Figma.exe", false))
            .unwrap();
        let (blue_hsl, _) = store
            .ingest(make_text_req("hsl(217, 91%, 60%)", "Photoshop.exe", false))
            .unwrap();
        let (bili_url, _) = store
            .ingest(make_text_req(
                "https://www.bilibili.com/video/BV1xx411c7mD",
                "chrome.exe",
                false,
            ))
            .unwrap();
        let (xhs_url, _) = store
            .ingest(make_text_req(
                "https://www.xiaohongshu.com/explore/000000000000000000000001",
                "msedge.exe",
                false,
            ))
            .unwrap();

        let mut img_4k_land = make_text_req("[图片 3840x2160]", "SnippingTool.exe", false);
        img_4k_land.kind = ItemKind::Image;
        img_4k_land.payloads = vec![NewPayloadInput {
            format_kind: "image".into(),
            bytes: vec![0x89, b'P', b'N', b'G'],
            width: Some(3840),
            height: Some(2160),
        }];
        let (land_img, _) = store.ingest(img_4k_land).unwrap();

        let mut img_long_port = make_text_req("[图片 800x3200]", "WeChat.exe", false);
        img_long_port.kind = ItemKind::Image;
        img_long_port.payloads = vec![NewPayloadInput {
            format_kind: "image".into(),
            bytes: vec![0x89, b'P', b'N', b'G', 1],
            width: Some(800),
            height: Some(3200),
        }];
        let (long_img, _) = store.ingest(img_long_port).unwrap();

        // --- C. Finance / Ops / Sales / E-Commerce / HR (100% synthetic dummy numbers) ---
        let (amount_item, _) = store
            .ingest(make_text_req(
                "2026年Q3季度汇总：差旅报销总金额 ¥12,800.50（含税，占比 18.5%）",
                "EXCEL.EXE",
                false,
            ))
            .unwrap();
        let (small_amount, _) = store
            .ingest(make_text_req("办公用品采购 ¥350.00", "Feishu.exe", false))
            .unwrap();
        let (phone_item, _) = store
            .ingest(make_text_req(
                "测试联系人 138-0100-5678 邮箱 ops@example.test",
                "WeChat.exe",
                false,
            ))
            .unwrap();
        let (order_item, _) = store
            .ingest(make_text_req(
                "快递单号 SF 1029 8844 7766 已发出",
                "DingTalk.exe",
                false,
            ))
            .unwrap();
        let (otp_sms, _) = store
            .ingest(make_text_req(
                "【测试平台】您的登录验证码 492817，5分钟内有效",
                "WeChat.exe",
                false,
            ))
            .unwrap();

        // --- D. Forgetful / Pinyin / Long text ---
        let (meeting_item, _) = store
            .ingest(make_text_req(
                "周一产品评审会议纪要：确定架构升级排期与数据迁移清单，需要同步给前端后端与测试团队，并在周五前完成灰度验收与回滚预案演练，确保零故障上线。",
                "Obsidian.exe",
                false,
            ))
            .unwrap();

        // --- E. Security: Vault + 2FA otpauth + API Secret (100% synthetic) ---
        let (vault_item, _) = store
            .ingest(make_text_req(
                "vault-only-secret-alpha-776655",
                "KeePass.exe",
                true,
            ))
            .unwrap();
        let (totp_item, _) = store
            .ingest(make_text_req(
                "otpauth://totp/alice@example.test?secret=JBSWY3DPEHPK3PXP&issuer=DemoOffice&period=30",
                "chrome.exe",
                false,
            ))
            .unwrap();
        let (api_key_item, _) = store
            .ingest(make_text_req(
                "sk-proj-syntheticTESTtoken0000000000000000",
                "Code.exe",
                false,
            ))
            .unwrap();

        let ids = |q: &str| -> Vec<i64> {
            store
                .search(q, 50, false, true)
                .unwrap()
                .into_iter()
                .map(|i| i.id)
                .collect()
        };

        // 1. Dev / DevOps recall
        assert!(ids("ip").contains(&ip_err.id));
        assert!(ids("ip").contains(&env_item.id));
        assert!(ids("报错").contains(&ip_err.id));
        assert!(ids("sql").contains(&sql_item.id));
        assert!(ids("json").contains(&json_item.id));
        assert!(ids("命令").contains(&shell_item.id));
        // `终端` matches BOTH terminal apps (`WindowsTerminal.exe`) AND shell commands copied from Edge!
        assert!(ids("终端").contains(&ip_err.id));
        assert!(ids("终端").contains(&shell_item.id));
        assert!(ids("uuid").contains(&uuid_item.id));
        assert!(ids("550e8400e29b").contains(&uuid_item.id));
        assert!(ids("env").contains(&env_item.id));
        // CamelCase / snake_case normalized recall
        assert!(ids("userauthtoken").contains(&ident_item.id));
        assert!(ids("coid").contains(&ident_item.id));
        // IDE app group alias
        let ide_hits = ids("编辑器");
        assert!(ide_hits.contains(&sql_item.id));
        assert!(ide_hits.contains(&json_item.id));
        assert!(ide_hits.contains(&ident_item.id));

        // 2. Designer / Creator recall
        assert_eq!(ids("橙色 色号"), vec![orange_hex.id]);
        assert_eq!(ids("蓝色 色号"), vec![blue_hsl.id]);
        assert!(ids("d97757").contains(&orange_hex.id));
        assert!(ids("b站").contains(&bili_url.id));
        assert!(ids("小红书").contains(&xhs_url.id));
        assert!(ids("浏览器").contains(&bili_url.id));
        assert!(ids("浏览器").contains(&xhs_url.id));
        assert!(ids("设计").contains(&orange_hex.id));
        assert!(ids("设计").contains(&blue_hsl.id));
        assert_eq!(ids("横图"), vec![land_img.id]);
        assert_eq!(ids("4k"), vec![land_img.id]);
        assert_eq!(ids("竖图"), vec![long_img.id]);
        assert_eq!(ids("长图"), vec![long_img.id]);

        // 3. Finance / Ops / Sales / HR recall
        assert!(ids("12800").contains(&amount_item.id));
        assert!(ids("金额").contains(&amount_item.id));
        assert!(ids("金额").contains(&small_amount.id));
        assert!(ids("金额 >1000").contains(&amount_item.id));
        assert!(!ids("金额 >1000").contains(&small_amount.id));
        assert!(ids("100..500").contains(&small_amount.id));
        assert!(!ids("100..500").contains(&amount_item.id));
        assert!(ids("百分比").contains(&amount_item.id));
        assert!(ids("5678").contains(&phone_item.id));
        assert!(ids("13801005678").contains(&phone_item.id));
        assert!(ids("手机").contains(&phone_item.id));
        assert!(ids("邮箱").contains(&phone_item.id));
        assert!(ids("单号").contains(&order_item.id));
        assert!(ids("102988447766").contains(&order_item.id));
        assert!(ids("表格").contains(&amount_item.id));
        assert!(ids("飞书").contains(&small_amount.id));
        assert!(ids("钉钉").contains(&order_item.id));
        assert!(ids("文档").contains(&meeting_item.id));
        assert!(ids("验证码").contains(&otp_sms.id));
        assert!(ids("长文本").contains(&meeting_item.id));
        assert!(ids("短文本").contains(&orange_hex.id));

        // 4. Forgetful / Pinyin & Initials & Typo-tolerant fallback
        assert!(ids("hyjy").contains(&meeting_item.id));
        assert!(ids("huiyi").contains(&meeting_item.id));
        assert!(ids("baoxiao").contains(&amount_item.id));
        assert!(ids("jt").contains(&land_img.id));
        assert!(ids("wx").contains(&phone_item.id));
        // Typo fallback (strict 0 hits -> rescued!)
        assert!(ids("postgrsql").contains(&ip_err.id));
        assert!(ids("baoxaio").contains(&amount_item.id));
        assert!(ids("2026Q3汇总").contains(&amount_item.id));

        // 5. Match Reason & Quick Chips verification
        let with_reasons = store
            .search_with_reasons("橙色 色号", 10, false, true)
            .unwrap();
        assert_eq!(with_reasons.len(), 1);
        assert!(with_reasons[0].1.iter().any(|r| r.kind == "色号" && r.detail.contains("橙色")));

        let py_reasons = store.explain_match(&meeting_item, "hyjy");
        assert!(py_reasons.iter().any(|r| r.kind == "拼音" && r.detail == "会议纪要"));

        let num_reasons = store.explain_match(&amount_item, "12800");
        assert!(num_reasons.iter().any(|r| r.kind == "数字归一"));

        let tail_reasons = store.explain_match(&phone_item, "5678");
        assert!(tail_reasons.iter().any(|r| r.kind == "尾号" && r.detail == "5678"));

        let chips = store.suggest_search_chips();
        assert!(!chips.is_empty());

        // 6. STRICT SECURITY INVARIANTS (Vault + 2FA + API Secrets MUST NEVER leak!)
        assert!(store.search("vault-only-secret", 20, true, true).unwrap().is_empty());
        assert!(store.search("776655", 20, true, true).unwrap().is_empty());
        assert!(store.search("JBSWY3DPEHPK3PXP", 20, true, true).unwrap().is_empty());
        assert!(store.search("alice@example.test", 20, true, true).unwrap().is_empty());
        assert!(store.search("/JBSWY/", 20, true, true).unwrap().is_empty());
        assert!(store.search("syntheticTESTtoken", 20, true, true).unwrap().is_empty());
        assert!(store.search("/sk-proj/", 20, true, true).unwrap().is_empty());
        // Safe issuer search on 2FA works when include_sensitive=true, blocked when include_sensitive=false!
        assert!(ids("DemoOffice").contains(&totp_item.id));
        assert!(store.search("DemoOffice", 20, false, false).unwrap().is_empty());
        assert!(!ids("sk-proj-syntheticTESTtoken").contains(&api_key_item.id));

        // Match reasons NEVER leak Vault or 2FA secrets!
        let totp_reasons = store.explain_match(&totp_item, "DemoOffice");
        let totp_debug = format!("{totp_reasons:?}");
        assert!(!totp_debug.contains("JBSWY"));
        assert!(!totp_debug.contains("alice@example.test"));
        let vault_reasons = store.explain_match(&vault_item, "vault:true");
        assert!(!format!("{vault_reasons:?}").contains("776655"));
        let api_reasons = store.explain_match(&api_key_item, "app:code");
        assert!(!format!("{api_reasons:?}").contains("syntheticTESTtoken"));

        // 7. Readonly SQLite fallback parity & security
        let ro = ClipStore::open_readonly(dir.path()).unwrap();
        assert!(ro.search("hyjy", 20, false, true).unwrap().iter().any(|i| i.id == meeting_item.id));
        assert!(ro.search("12800", 20, false, true).unwrap().iter().any(|i| i.id == amount_item.id));
        assert!(ro.search("橙色 色号", 20, false, true).unwrap().iter().any(|i| i.id == orange_hex.id));
        assert!(ro.search("金额 >1000", 20, false, true).unwrap().iter().any(|i| i.id == amount_item.id));
        assert!(ro.search("JBSWY3DPEHPK3PXP", 20, true, true).unwrap().is_empty());
        assert!(ro.search("alice@example.test", 20, true, true).unwrap().is_empty());
        assert!(ro.search("syntheticTESTtoken", 20, true, true).unwrap().is_empty());

        // 8. Bare app-alias text fallback vs strict `app:` filter (live seed_demo regression guard!)
        let (design_review, _) = store
            .ingest(make_text_req(
                "周五 14:30 设计评审，请带上最新的交互原型和测试报告。",
                "WeChat.exe",
                false,
            ))
            .unwrap();
        let (api_doc_note, _) = store
            .ingest(make_text_req(
                "更新后的支付接口文档与报价表格说明（发我微信确认）",
                "chrome.exe",
                false,
            ))
            .unwrap();

        // Bare "设计" / "设计 评审" / "微信 设计 评审" match BOTH Figma items AND WeChat text mentioning "设计"!
        assert!(ids("设计").contains(&design_review.id));
        assert!(ids("设计").contains(&orange_hex.id));
        assert_eq!(ids("设计 评审"), vec![design_review.id]);
        assert_eq!(ids("微信 设计 评审"), vec![design_review.id]);
        // Bare "接口 文档" / "报价 表格" / "浏览器 接口 文档" / bare "微信" match text mentioning them too!
        assert_eq!(ids("接口 文档"), vec![api_doc_note.id]);
        assert_eq!(ids("报价 表格"), vec![api_doc_note.id]);
        assert_eq!(ids("浏览器 接口 文档"), vec![api_doc_note.id]);
        assert!(ids("微信").contains(&api_doc_note.id));
        // Explicit `app:设计` and `来源:微信` remain STRICT app-only filters!
        assert!(!ids("app:设计").contains(&design_review.id));
        assert!(ids("app:设计").contains(&orange_hex.id));
        assert!(!ids("来源:微信").contains(&api_doc_note.id));
        assert!(ids("来源:微信").contains(&design_review.id));

        // Accurate MatchReason: text fallback reports "文本 · 设计" (NOT false "应用 · WeChat.exe"!), while Figma reports "应用 · 设计 · Figma.exe"!
        let review_reasons = store.explain_match(&design_review, "设计");
        assert!(review_reasons.iter().any(|r| r.kind == "文本" && r.detail == "设计"));
        assert!(!review_reasons.iter().any(|r| r.kind == "应用"));
        let figma_reasons = store.explain_match(&orange_hex, "设计");
        assert!(figma_reasons.iter().any(|r| r.kind == "应用" && r.detail.contains("Figma.exe")));

        // Readonly SQLite parity for bare app-alias text fallback & strict app filter
        let ro2 = ClipStore::open_readonly(dir.path()).unwrap();
        assert!(ro2.search("设计 评审", 20, false, true).unwrap().iter().any(|i| i.id == design_review.id));
        assert!(ro2.search("接口 文档", 20, false, true).unwrap().iter().any(|i| i.id == api_doc_note.id));
        assert!(!ro2.search("app:设计", 20, false, true).unwrap().iter().any(|i| i.id == design_review.id));
    }
}
