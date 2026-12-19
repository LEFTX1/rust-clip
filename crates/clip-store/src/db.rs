use crate::{MediaTag, auth_preview, cas::{COMPRESS_THRESHOLD, CasStore}, crypto::{MasterKeyProtector, VaultCrypto}};
use crate::error::{Result, StoreError};
use crate::index::{HotSearchIndex, build_entry, entry_matches_query, explain_item_match};
use crate::models::{
    ClipFormatRef, ClipItem, DetectedMetadata, FileSnapshotEntry, IngestItemRequest, ItemKind,
    MatchReason, NewPayloadInput, RetentionPolicy, SearchQuickChip, SnippetRecord, StoreStats, entity_bits,
};
use crate::pinyin;
use crate::query::{ParsedQuery, default_search_chips};
use crate::snapshot::resolve_or_materialize_files;
use crate::transforms::detect_smart_metadata;
use chrono::Utc;
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OptionalExtension, params, types::Value};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};

const VAULT_MASK_TEXT: &str = "[已加密保险箱条目]";
const MAX_PREVIEW_CHARS: usize = 2000;
const ITEM_COLS: &str = "id, content_hash, kind, preview_text, NULL, source_app, source_path, window_title, \
    formats_json, files_json, pinned, group_name, tags_json, hotkey_slot, is_encrypted, is_sensitive, \
    use_count, created_at, last_used_at, expires_at, meta_json";
const ITEM_COLS_I: &str = "i.id, i.content_hash, i.kind, i.preview_text, NULL, i.source_app, i.source_path, i.window_title, \
    i.formats_json, i.files_json, i.pinned, i.group_name, i.tags_json, i.hotkey_slot, i.is_encrypted, i.is_sensitive, \
    i.use_count, i.created_at, i.last_used_at, i.expires_at, i.meta_json";
const SNIPPET_COLS: &str = "id, title, group_name, template, hotkey_slot, tags_json, use_count, updated_at";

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
    pub fn open(data_dir: impl AsRef<Path>, protector: Option<Arc<dyn MasterKeyProtector>>) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let restore_dir = data_dir.join("restored");
        fs::create_dir_all(&restore_dir)?;
        let cas = CasStore::open(&data_dir)?;
        let conn = Connection::open(data_dir.join("rust_clip.db"))?;
        configure_sqlite(&conn)?;
        init_schema(&conn)?;
        let vault = init_dpapi_vault(&conn, protector.as_ref())?;
        let hot_index = HotSearchIndex::build_from_items(load_all_items(&conn, &cas)?);
        let snip_cnt = count_where(&conn, "snippets", None)?;
        Ok(Self {
            conn: Mutex::new(conn), object_writers: RwLock::new(()), cas, data_dir, restore_dir,
            vault: RwLock::new(vault), protector, hot_index: Some(RwLock::new(hot_index)),
            snippet_count: AtomicU64::new(snip_cnt),
        })
    }

    /// Open a lightweight read-only SQLite + CAS handle (ideal for on-demand `rust-clip mcp`).
    pub fn open_readonly(data_dir: impl AsRef<Path>) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let restore_dir = data_dir.join("restored");
        let cas = CasStore::open(&data_dir)?;
        let conn = Connection::open_with_flags(
            data_dir.join("rust_clip.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let _ = conn.busy_timeout(std::time::Duration::from_millis(2000));
        let snip_cnt = count_where(&conn, "snippets", None).unwrap_or(0);
        Ok(Self {
            conn: Mutex::new(conn), object_writers: RwLock::new(()), cas, data_dir, restore_dir,
            vault: RwLock::new(None), protector: None, hot_index: None,
            snippet_count: AtomicU64::new(snip_cnt),
        })
    }

    pub fn cas(&self) -> &CasStore { &self.cas }
    pub fn data_dir(&self) -> &Path { &self.data_dir }
    pub fn restore_dir(&self) -> &Path { &self.restore_dir }
    pub fn is_vault_unlocked(&self) -> bool { self.vault.read().is_some() }
    pub fn lock_vault(&self) { *self.vault.write() = None; }

    /// Persist only ordered references. History cleanup also removes dangling selections.
    pub fn save_selection(&self, ids: &[i64]) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM selection_draft", [])?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT OR IGNORE INTO selection_draft(item_id, position) SELECT id, ?2 FROM items WHERE id = ?1",
            )?;
            for (pos, id) in ids.iter().enumerate() { ins.execute(params![id, pos as i64])?; }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_selection(&self) -> Result<Vec<i64>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT d.item_id FROM selection_draft d JOIN items i ON i.id = d.item_id ORDER BY d.position",
        )?;
        Ok(stmt.query_map([], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn unlock_vault_dpapi(&self) -> Result<()> {
        let conn = self.conn.lock();
        let v = init_dpapi_vault(&conn, self.protector.as_ref())?.ok_or(StoreError::VaultLocked)?;
        *self.vault.write() = Some(v);
        Ok(())
    }

    pub fn unlock_vault_passphrase(&self, passphrase: &str) -> Result<()> {
        let prot = self.protector.as_ref().ok_or_else(|| StoreError::Crypto("no MasterKeyProtector configured".into()))?;
        let conn = self.conn.lock();
        let salt: Vec<u8> = conn
            .query_row("SELECT val FROM kv_meta WHERE key = 'vault_pass_salt'", [], |r| r.get(0))
            .optional()?
            .unwrap_or_else(|| {
                let mut s = vec![0u8; 16];
                let _ = prot.fill_random(&mut s);
                let _ = conn.execute("INSERT OR REPLACE INTO kv_meta(key, val) VALUES ('vault_pass_salt', ?1)", params![s]);
                s
            });
        let salt_arr: [u8; 16] = salt[..16].try_into().unwrap();
        *self.vault.write() = Some(VaultCrypto::from_passphrase(prot.clone(), passphrase, &salt_arr)?);
        Ok(())
    }

    fn store_payload(
        &self, p: &NewPayloadInput, vault_aad: Option<(&VaultCrypto, &[u8])>, inline: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<ClipFormatRef> {
        let data: Cow<'_, [u8]> = match vault_aad {
            Some((v, aad)) => Cow::Owned(v.encrypt(&p.bytes, aad)?),
            None => Cow::Borrowed(&p.bytes),
        };
        let raw_size = p.bytes.len() as u64;
        let (blake3, stored_size, compressed) = if data.len() < COMPRESS_THRESHOLD {
            let h = blake3::hash(&data).to_hex().to_string();
            let sz = data.len() as u64;
            inline.push((h.clone(), data.into_owned()));
            (h, sz, false)
        } else {
            let m = self.cas.put(&data)?;
            (m.blake3, m.stored_size, m.compressed)
        };
        Ok(ClipFormatRef { format_kind: p.format_kind.clone(), blake3, raw_size, stored_size, compressed, width: p.width, height: p.height })
    }

    /// Ingest a clipboard item into hybrid storage + FTS5 + `HotSearchIndex`.
    /// Returns `(ClipItem, was_deduplicated)`.
    pub fn ingest(&self, req: IngestItemRequest) -> Result<(ClipItem, bool)> {
        let now = Utc::now().timestamp_millis();
        let mut hasher = blake3::Hasher::new();
        hasher.update(req.kind.as_str().as_bytes());
        hasher.update(if req.encrypt_in_vault { b":v1" } else { b":p0" });
        for p in &req.payloads { hasher.update(p.format_kind.as_bytes()); hasher.update(&p.bytes); }
        for f in &req.file_entries { hasher.update(f.original_path.as_bytes()); }
        let content_hash = hasher.finalize().to_hex().to_string();

        if let Some(item) = {
            let conn = self.conn.lock();
            let existing = conn.prepare_cached("SELECT id FROM items WHERE content_hash = ?1")?
                .query_row(params![&content_hash], |r| r.get::<_, i64>(0)).optional()?;
            if let Some(id) = existing {
                conn.prepare_cached("UPDATE items SET last_used_at = ?1, use_count = use_count + 1 WHERE id = ?2")?
                    .execute(params![now, id])?;
                Some(fetch_item_by_id(&conn, id)?)
            } else { None }
        } {
            if let Some(ref idx) = self.hot_index { idx.write().upsert(item.clone()); }
            return Ok((item, true));
        }

        let _writing = self.object_writers.read();
        let mut meta = if matches!(req.kind, ItemKind::Text | ItemKind::RichText | ItemKind::Snippet) {
            detect_smart_metadata(&req.preview_text)
        } else { DetectedMetadata::default() };
        if req.kind == ItemKind::Files && !req.encrypt_in_vault && req.file_entries.len() == 3 {
            if let Some(paths) = req.payloads.iter().find(|p| p.format_kind == "file").and_then(|p| std::str::from_utf8(&p.bytes).ok()) {
                index_tail(paths, &mut meta);
            }
        }
        let is_sensitive = meta.is_sensitive_secret;
        let truncated = truncate_chars(&req.preview_text, MAX_PREVIEW_CHARS);
        let (mut format_refs, mut inline_blobs) = (Vec::with_capacity(req.payloads.len()), Vec::new());

        let (stored_preview, encrypted_preview) = if req.encrypt_in_vault {
            let guard = self.vault.read();
            let vault = guard.as_ref().ok_or(StoreError::VaultLocked)?;
            let aad = content_hash.as_bytes();
            for p in &req.payloads { format_refs.push(self.store_payload(p, Some((vault, aad)), &mut inline_blobs)?); }
            (VAULT_MASK_TEXT.to_string(), Some(vault.encrypt(truncated.as_bytes(), aad)?))
        } else {
            for p in &req.payloads { format_refs.push(self.store_payload(p, None, &mut inline_blobs)?); }
            (truncated, None)
        };

        let (formats_json, files_json, tags_json, meta_json) = (
            serde_json::to_string(&format_refs)?, serde_json::to_string(&req.file_entries)?,
            serde_json::to_string(&req.tags)?, serde_json::to_string(&meta)?,
        );
        let tags_text = req.tags.join(" ");

        let id = {
            let conn = self.conn.lock();
            if !inline_blobs.is_empty() {
                let mut bs = conn.prepare_cached("INSERT OR IGNORE INTO small_blobs(blake3, data) VALUES (?1, ?2)")?;
                for (h, b) in &inline_blobs { bs.execute(params![h, b])?; }
            }
            conn.prepare_cached(
                "INSERT INTO items (content_hash, kind, preview_text, encrypted_preview, ocr_text, source_app, source_path, \
                 window_title, formats_json, files_json, pinned, group_name, tags_json, tags_text, hotkey_slot, \
                 is_encrypted, is_sensitive, use_count, created_at, last_used_at, expires_at, meta_json) \
                 VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 1, ?17, ?17, ?18, ?19)",
            )?.execute(params![
                &content_hash, req.kind.as_str(), &stored_preview, encrypted_preview.as_deref(),
                req.source_app.as_deref(), req.source_path.as_deref(), req.window_title.as_deref(),
                &formats_json, &files_json, req.pinned as i64, req.group_name.as_deref(), &tags_json,
                &tags_text, req.hotkey_slot.map(|s| s as i64), req.encrypt_in_vault as i64,
                is_sensitive as i64, now, req.expires_at, &meta_json,
            ])?;
            let id = conn.last_insert_rowid();
            // Index in FTS5 only if not encrypted; redact sensitive/2FA secrets.
            if !req.encrypt_in_vault {
                let fts_preview = if is_sensitive || auth_preview::is_auth_link(&stored_preview) {
                    auth_preview::describe(&stored_preview).map(|d| format!("{} 2fa", d.title)).unwrap_or_default()
                } else { stored_preview.clone() };
                conn.prepare_cached(
                    "INSERT INTO items_fts(rowid, preview_text, ocr_text, source_app, window_title, tags_text) VALUES (?1, ?2, '', ?3, ?4, ?5)",
                )?.execute(params![id, &fts_preview, req.source_app.as_deref().unwrap_or(""), req.window_title.as_deref().unwrap_or(""), &tags_text])?;
            }
            id
        };

        let item = ClipItem {
            id, content_hash, kind: req.kind, preview_text: stored_preview,
            source_app: req.source_app, source_path: req.source_path, window_title: req.window_title,
            formats: format_refs, file_entries: req.file_entries, pinned: req.pinned,
            group_name: req.group_name, tags: req.tags, hotkey_slot: req.hotkey_slot,
            is_encrypted: req.encrypt_in_vault, is_sensitive, use_count: 1,
            created_at: now, last_used_at: now, expires_at: req.expires_at, meta,
        };
        if let Some(ref idx) = self.hot_index {
            let entry = build_entry(item.clone());
            idx.write().insert_prepared(entry);
        }
        Ok((item, false))
    }

    fn update_item(&self, item_id: i64, f: impl FnOnce(&Connection) -> Result<()>) -> Result<()> {
        let updated = {
            let conn = self.conn.lock();
            f(&conn)?;
            fetch_item_by_id(&conn, item_id)?
        };
        if let Some(ref idx) = self.hot_index { idx.write().upsert(updated); }
        Ok(())
    }

    pub fn snapshot_files(&self, id: i64, paths: &[String], cfg: crate::FileSnapshotConfig, active: impl Fn() -> bool) -> Result<()> {
        let _writing = self.object_writers.read();
        let entries = crate::snapshot::inspect_cancellable(paths, &self.cas, cfg, || {
            active() && self.hot_index.as_ref().is_some_and(|idx| idx.read().get_arc(id).is_some())
        });
        if entries.iter().all(|f| !f.snapshotted && !f.is_dir && f.size_bytes == 0 && f.modified_at_ms.is_none()) {
            return Ok(());
        }
        self.update_file_entries(id, &entries)
    }

    pub fn update_file_entries(&self, item_id: i64, entries: &[FileSnapshotEntry]) -> Result<()> {
        let files_json = serde_json::to_string(entries)?;
        self.update_item(item_id, |c| {
            c.prepare_cached("UPDATE items SET files_json = ?1 WHERE id = ?2")?.execute(params![&files_json, item_id])?;
            Ok(())
        })
    }

    /// Zero-copy `Arc<ClipItem>` search served directly from `HotSearchIndex`.
    pub fn search_arc(&self, raw_query: &str, limit: usize, include_vault: bool, include_sensitive: bool) -> Result<Vec<Arc<ClipItem>>> {
        self.search_page(raw_query, 0, limit, include_vault, include_sensitive)
    }

    pub fn search_page(&self, raw_query: &str, offset: usize, limit: usize, include_vault: bool, include_sensitive: bool) -> Result<Vec<Arc<ClipItem>>> {
        let mut parsed = ParsedQuery::parse(raw_query, limit)?;
        parsed.offset = offset;
        self.page_for_query(parsed, include_vault, include_sensitive)
    }

    pub fn filtered_feed(&self, raw: &str, hidden: crate::FeedFilter, offset: usize, limit: usize) -> Result<Vec<Arc<ClipItem>>> {
        let mut q = ParsedQuery::parse(raw, limit)?.with_hidden(hidden);
        q.offset = offset;
        self.page_for_query(q, false, true)
    }

    /// Scope before pagination, so mixed results cannot skip or duplicate entries.
    pub fn media_page(&self, raw: &str, kind: Option<ItemKind>, offset: usize, limit: usize) -> Result<Vec<Arc<ClipItem>>> {
        let mut q = ParsedQuery::parse(raw, limit)?;
        if kind.is_some() && q.kind.is_some() && kind != q.kind { return Ok(Vec::new()); }
        q.kind = kind.or(q.kind);
        q.media_only = true;
        q.offset = offset;
        self.page_for_query(q, false, true)
    }

    /// Popup-only facets. Readonly tools do not maintain a resident filename index.
    pub fn category_page(&self, raw: &str, category: MediaTag, offset: usize, limit: usize) -> Result<Vec<Arc<ClipItem>>> {
        let mut q = ParsedQuery::parse(raw, limit)?.with_media_tag(category);
        q.offset = offset;
        self.hot_index.as_ref().ok_or_else(|| StoreError::InvalidQuery("分类需要常驻索引".into()))?.read().search_arc(&q, false, true)
    }

    fn page_for_query(&self, parsed: ParsedQuery, include_vault: bool, include_sensitive: bool) -> Result<Vec<Arc<ClipItem>>> {
        if let Some(ref idx) = self.hot_index { return idx.read().search_arc(&parsed, include_vault, include_sensitive); }
        Ok(self.search_sqlite(&parsed, include_vault, include_sensitive)?.into_iter().map(Arc::new).collect())
    }

    /// Search clipboard history and attach concise `MatchReason` badges (zero secret leakage).
    pub fn search_with_reasons(&self, raw_query: &str, limit: usize, include_vault: bool, include_sensitive: bool) -> Result<Vec<(Arc<ClipItem>, Vec<MatchReason>)>> {
        let parsed = ParsedQuery::parse(raw_query, limit)?;
        let items = self.page_for_query(parsed.clone(), include_vault, include_sensitive)?;
        Ok(items.into_iter().map(|item| {
            let reasons = if parsed.is_empty_filter() { Vec::new() } else { explain_item_match(&item, &parsed) };
            (item, reasons)
        }).collect())
    }

    /// Explain why an item matched `raw_query` (max 2 badges; zero secret leakage).
    pub fn explain_match(&self, item: &ClipItem, raw_query: &str) -> Vec<MatchReason> {
        ParsedQuery::parse(raw_query, 1).ok().filter(|p| !p.is_empty_filter()).map(|p| explain_item_match(item, &p)).unwrap_or_default()
    }

    /// Return quick-filter chips tailored to the resident store (O(1) via entity counters).
    pub fn suggest_search_chips(&self) -> Vec<SearchQuickChip> {
        let defaults = default_search_chips();
        let Some(ref idx) = self.hot_index else { return defaults.to_vec(); };
        let g = idx.read();
        const CHIP_BITS: &[(&str, u32)] = &[
            ("链接", entity_bits::URL), ("代码", entity_bits::CODE), ("色号", entity_bits::COLOR),
            ("金额", entity_bits::AMOUNT), ("手机", entity_bits::PHONE), ("横图", entity_bits::IMG_LANDSCAPE),
        ];
        let (mut active, mut rest) = (Vec::with_capacity(defaults.len()), Vec::new());
        for &chip in defaults {
            let ok = CHIP_BITS.iter().find(|&&(q, _)| q == chip.query).is_none_or(|&(_, b)| g.entity_count(b) > 0);
            if ok { active.push(chip); } else { rest.push(chip); }
        }
        active.extend(rest);
        active
    }

    pub fn search(&self, raw_query: &str, limit: usize, include_vault: bool, include_sensitive: bool) -> Result<Vec<ClipItem>> {
        self.search_parsed(&ParsedQuery::parse(raw_query, limit)?, include_vault, include_sensitive)
    }

    pub fn search_parsed(&self, q: &ParsedQuery, include_vault: bool, include_sensitive: bool) -> Result<Vec<ClipItem>> {
        if let Some(ref idx) = self.hot_index {
            return Ok(idx.read().search_arc(q, include_vault, include_sensitive)?.into_iter().map(|a| (*a).clone()).collect());
        }
        self.search_sqlite(q, include_vault, include_sensitive)
    }

    fn search_sqlite(&self, q: &ParsedQuery, include_vault: bool, include_sensitive: bool) -> Result<Vec<ClipItem>> {
        if q.media_tag.is_some() { return Err(StoreError::InvalidQuery("分类需要常驻索引".into())); }
        let regex = q.compiled_regex()?;
        let (mut clauses, mut binds): (Vec<String>, Vec<Value>) = (Vec::new(), Vec::new());

        if let Some(vf) = q.vault {
            if vf && !include_vault { return Ok(Vec::new()); }
            clauses.push("i.is_encrypted = ?".into());
            binds.push(Value::Integer(vf as i64));
        } else if !include_vault { clauses.push("i.is_encrypted = 0".into()); }
        if !include_sensitive { clauses.push("i.is_sensitive = 0".into()); }
        if q.hidden.files { clauses.push("i.kind != 'files'".into()); }
        if q.hidden.images { clauses.push("i.kind != 'image'".into()); }
        if q.hidden.text { clauses.push("i.kind NOT IN ('text','rich_text','snippet')".into()); }
        if let Some(t) = q.since_ms { clauses.push("i.last_used_at >= ?".into()); binds.push(Value::Integer(t)); }
        if let Some(t) = q.before_ms { clauses.push("i.last_used_at < ?".into()); binds.push(Value::Integer(t)); }
        if let Some(app) = q.app.as_ref().filter(|_| q.app_strict) {
            let cond = if app == "wechat" { "(LOWER(i.source_app) LIKE ? OR LOWER(i.source_app) LIKE '%weixin%')" }
                else { "LOWER(COALESCE(i.source_app, '')) LIKE ?" };
            clauses.push(cond.into());
            binds.push(Value::Text(format!("%{app}%")));
        }
        if q.media_only { clauses.push("i.kind IN ('image','files')".into()); }
        if let Some(k) = q.kind { clauses.push("i.kind = ?".into()); binds.push(Value::Text(k.as_str().into())); }
        if let Some(p) = q.pinned { clauses.push("i.pinned = ?".into()); binds.push(Value::Integer(p as i64)); }
        if let Some(g) = &q.group { clauses.push("LOWER(COALESCE(i.group_name, '')) = LOWER(?)".into()); binds.push(Value::Text(g.clone())); }
        if let Some(t) = &q.tag { clauses.push("LOWER(i.tags_text) LIKE ?".into()); binds.push(Value::Text(format!("%{t}%"))); }

        let needs_semantic_eval = q.required_entities != 0 || !q.app_groups.is_empty()
            || (q.app.is_some() && !q.app_strict) || q.color_filter.is_some() || q.numeric_range.is_some()
            || regex.is_some() || (include_sensitive && !q.terms.is_empty())
            || q.terms.iter().any(|t| {
                let tl = t.to_lowercase();
                pinyin::is_pinyin_query(&tl) || tl.bytes().all(|b| b.is_ascii_digit()) || tl.contains(['-', '_', ','])
            });

        let (mut fts_terms, mut short_terms) = (Vec::new(), Vec::new());
        if !needs_semantic_eval {
            for term in &q.terms {
                if term.chars().count() >= 3 {
                    fts_terms.push(format!("{{preview_text source_app window_title tags_text}} : {}", escape_fts_phrase(term)));
                } else if !term.is_empty() { short_terms.push(term.to_lowercase()); }
            }
        }
        let use_fts = !fts_terms.is_empty();
        if use_fts { clauses.push("items_fts MATCH ?".into()); binds.push(Value::Text(fts_terms.join(" AND "))); }
        for st in &short_terms {
            // Never LIKE-match raw `preview_text` of sensitive items!
            clauses.push("((i.is_sensitive = 0 AND LOWER(i.preview_text) LIKE ?) OR LOWER(COALESCE(i.window_title, '')) LIKE ? OR LOWER(COALESCE(i.source_app, '')) LIKE ? OR LOWER(i.tags_text) LIKE ?)".into());
            let pat = format!("%{st}%");
            for _ in 0..4 { binds.push(Value::Text(pat.clone())); }
        }

        let from_sql = if use_fts { "FROM items i INNER JOIN items_fts ON items_fts.rowid = i.id" } else { "FROM items i" };
        let where_sql = if clauses.is_empty() { String::new() } else { format!("WHERE {}", clauses.join(" AND ")) };
        let order_sql = if q.is_empty_filter() { "ORDER BY i.pinned DESC, i.last_used_at DESC, i.id DESC" } else { "ORDER BY i.last_used_at DESC, i.id DESC" };
        let (sql_limit, sql_offset) = if needs_semantic_eval { (100_000i64, 0i64) } else { (q.limit as i64, q.offset as i64) };
        binds.push(Value::Integer(sql_limit));
        binds.push(Value::Integer(sql_offset));

        let sql = format!("SELECT {ITEM_COLS_I} {from_sql} {where_sql} {order_sql} LIMIT ? OFFSET ?");
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(binds.iter()), row_to_item)?;
        let (mut results, mut skipped) = (Vec::new(), 0usize);
        for row in rows {
            let item = row?;
            if needs_semantic_eval {
                let entry = build_entry(item.clone());
                if !entry_matches_query(&entry, q, include_vault, include_sensitive, regex.as_ref()) { continue; }
                if skipped < q.offset { skipped += 1; continue; }
            }
            results.push(item);
            if results.len() >= q.limit { break; }
        }
        Ok(results)
    }

    pub fn get_item(&self, item_id: i64) -> Result<ClipItem> { self.get_item_arc(item_id).map(|a| (*a).clone()) }

    /// Share indexed rows with the virtual list, including off-screen selections.
    pub fn get_item_arc(&self, item_id: i64) -> Result<Arc<ClipItem>> {
        if let Some(arc) = self.hot_index.as_ref().and_then(|idx| idx.read().get_arc(item_id)) { return Ok(arc); }
        fetch_item_by_id(&self.conn.lock(), item_id).map(Arc::new)
    }

    /// Read payload bytes (`small_blobs` first for `< 4KB`, then disk CAS) and decrypt if Vault.
    pub fn load_payload_bytes(&self, item: &ClipItem, fmt: &ClipFormatRef) -> Result<Vec<u8>> {
        let stored = if !fmt.compressed && fmt.stored_size < COMPRESS_THRESHOLD as u64 {
            let hit = self.conn.lock().prepare_cached("SELECT data FROM small_blobs WHERE blake3 = ?1")?
                .query_row(params![&fmt.blake3], |r| r.get(0)).optional()?;
            match hit { Some(d) => d, None => self.cas.get(&fmt.blake3)? }
        } else { self.cas.get(&fmt.blake3)? };
        if item.is_encrypted {
            self.vault.read().as_ref().ok_or(StoreError::VaultLocked)?.decrypt(&stored, item.content_hash.as_bytes())
        } else { Ok(stored) }
    }

    pub fn reveal_vault_preview(&self, item_id: i64) -> Result<String> {
        let (content_hash, enc_blob): (String, Option<Vec<u8>>) = self.conn.lock()
            .prepare_cached("SELECT content_hash, encrypted_preview FROM items WHERE id = ?1")?
            .query_row(params![item_id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?.ok_or(StoreError::NotFound(item_id))?;
        let Some(blob) = enc_blob else { return Ok(self.get_item(item_id)?.preview_text); };
        let pt = self.vault.read().as_ref().ok_or(StoreError::VaultLocked)?.decrypt(&blob, content_hash.as_bytes())?;
        Ok(String::from_utf8_lossy(&pt).into_owned())
    }

    pub fn resolve_item_files(&self, item: &ClipItem) -> Result<Vec<PathBuf>> {
        if item.meta.bulk_count > 0 { return Ok(self.original_paths(item)?.into_iter().map(PathBuf::from).collect()); }
        resolve_or_materialize_files(&item.file_entries, &self.cas, &self.restore_dir)
    }

    pub fn original_paths(&self, item: &ClipItem) -> Result<Vec<String>> {
        if item.meta.bulk_count > 0 {
            let fmt = item.formats.iter().find(|f| f.format_kind == "file").ok_or(StoreError::NotFound(item.id))?;
            let paths: Vec<_> = String::from_utf8_lossy(&self.load_payload_bytes(item, fmt)?).lines().map(str::to_owned).collect();
            if paths.len() != item.meta.bulk_count { return Err(StoreError::Transform("文件路径清单不完整".into())); }
            return Ok(paths);
        }
        Ok(item.file_entries.iter().map(|f| f.original_path.clone()).collect())
    }

    fn exec_item_sql(&self, item_id: i64, sql: &str, p: impl rusqlite::Params) -> Result<()> {
        self.update_item(item_id, |c| { c.prepare_cached(sql)?.execute(p)?; Ok(()) })
    }

    pub fn touch_used(&self, item_id: i64) -> Result<()> {
        self.exec_item_sql(item_id, "UPDATE items SET use_count = use_count + 1, last_used_at = ?1 WHERE id = ?2", params![Utc::now().timestamp_millis(), item_id])
    }

    /// Increment `use_count` without changing `last_used_at`, preserving feed position on replay.
    pub fn bump_use_count(&self, item_id: i64) -> Result<()> {
        self.exec_item_sql(item_id, "UPDATE items SET use_count = use_count + 1 WHERE id = ?1", params![item_id])
    }

    pub fn set_pinned(&self, item_id: i64, pinned: bool) -> Result<()> {
        self.exec_item_sql(item_id, "UPDATE items SET pinned = ?1 WHERE id = ?2", params![pinned as i64, item_id])
    }

    pub fn set_group(&self, item_id: i64, group: Option<&str>) -> Result<()> {
        self.exec_item_sql(item_id, "UPDATE items SET group_name = ?1 WHERE id = ?2", params![group, item_id])
    }

    pub fn set_tags(&self, item_id: i64, tags: &[String]) -> Result<()> {
        let (tags_json, tags_text) = (serde_json::to_string(tags)?, tags.join(" "));
        self.update_item(item_id, |c| {
            c.prepare_cached("UPDATE items SET tags_json = ?1, tags_text = ?2 WHERE id = ?3")?.execute(params![&tags_json, &tags_text, item_id])?;
            c.prepare_cached("UPDATE items_fts SET tags_text = ?1 WHERE rowid = ?2")?.execute(params![&tags_text, item_id])?;
            Ok(())
        })
    }

    pub fn set_hotkey_slot(&self, item_id: i64, slot: Option<u8>) -> Result<()> {
        let (cleared, updated) = {
            let conn = self.conn.lock();
            let prev = if let Some(s) = slot {
                let p = conn.query_row("SELECT id FROM items WHERE hotkey_slot = ?1 LIMIT 1", params![s as i64], |r| r.get::<_, i64>(0)).optional()?;
                conn.execute("UPDATE items SET hotkey_slot = NULL WHERE hotkey_slot = ?1", params![s as i64])?;
                p
            } else { None };
            conn.execute("UPDATE items SET hotkey_slot = ?1 WHERE id = ?2", params![slot.map(|s| s as i64), item_id])?;
            let prev_item = prev.filter(|&pid| pid != item_id).map(|pid| fetch_item_by_id(&conn, pid)).transpose()?;
            (prev_item, fetch_item_by_id(&conn, item_id)?)
        };
        if let Some(ref idx) = self.hot_index {
            let mut w = idx.write();
            if let Some(p) = cleared { w.upsert(p); }
            w.upsert(updated);
        }
        Ok(())
    }

    pub fn find_by_hotkey_slot(&self, slot: u8) -> Result<Option<ClipItem>> {
        let conn = self.conn.lock();
        conn.prepare_cached("SELECT id FROM items WHERE hotkey_slot = ?1 LIMIT 1")?
            .query_row(params![slot as i64], |r| r.get::<_, i64>(0)).optional()?
            .map(|id| fetch_item_by_id(&conn, id)).transpose()
    }

    pub fn delete_item(&self, item_id: i64) -> Result<()> {
        {
            let conn = self.conn.lock();
            conn.prepare_cached("DELETE FROM items_fts WHERE rowid = ?1")?.execute(params![item_id])?;
            conn.prepare_cached("DELETE FROM items WHERE id = ?1")?.execute(params![item_id])?;
        }
        if let Some(ref idx) = self.hot_index { idx.write().remove(item_id); }
        Ok(())
    }

    pub fn clear_hot_history(&self) -> Result<u64> {
        let (deleted, remaining) = {
            let conn = self.conn.lock();
            conn.execute("DELETE FROM items_fts WHERE rowid IN (SELECT id FROM items WHERE pinned = 0 AND is_encrypted = 0)", [])?;
            let deleted = conn.execute("DELETE FROM items WHERE pinned = 0 AND is_encrypted = 0", [])? as u64;
            let rem = self.hot_index.is_some().then(|| load_all_items(&conn, &self.cas)).transpose()?;
            (deleted, rem)
        };
        if let (Some(idx), Some(items)) = (&self.hot_index, remaining) { *idx.write() = HotSearchIndex::build_from_items(items); }
        Ok(deleted)
    }

    pub fn enforce_retention(&self, policy: RetentionPolicy) -> Result<u64> {
        let now = Utc::now().timestamp_millis();
        let cutoff_ms = now.saturating_sub((policy.max_age_days as i64) * 86_400_000);
        let (removed, rebuilt) = {
            let conn = self.conn.lock();
            let cond = "pinned = 0 AND is_encrypted = 0 AND ((expires_at IS NOT NULL AND expires_at <= ?1) OR last_used_at < ?2)";
            conn.execute(&format!("DELETE FROM items_fts WHERE rowid IN (SELECT id FROM items WHERE {cond})"), params![now, cutoff_ms])?;
            let mut removed = conn.execute(&format!("DELETE FROM items WHERE {cond}"), params![now, cutoff_ms])? as u64;
            let hot_count = count_where(&conn, "items", Some("pinned = 0 AND is_encrypted = 0"))?;
            if hot_count > policy.max_hot_items {
                let excess = (hot_count - policy.max_hot_items) as i64;
                let sub = "SELECT id FROM items WHERE pinned = 0 AND is_encrypted = 0 ORDER BY last_used_at ASC LIMIT ?1";
                conn.execute(&format!("DELETE FROM items_fts WHERE rowid IN ({sub})"), params![excess])?;
                removed += conn.execute(&format!("DELETE FROM items WHERE id IN ({sub})"), params![excess])? as u64;
            }
            let items = (removed > 0 && self.hot_index.is_some()).then(|| load_all_items(&conn, &self.cas)).transpose()?;
            (removed, items)
        };
        if let (Some(idx), Some(items)) = (&self.hot_index, rebuilt) { *idx.write() = HotSearchIndex::build_from_items(items); }
        Ok(removed)
    }

    pub fn gc_cas(&self) -> Result<(u64, u64)> {
        let _exclusive = self.object_writers.write();
        let mut live = HashSet::new();
        {
            let conn = self.conn.lock();
            let mut stmt = conn.prepare("SELECT formats_json, files_json FROM items")?;
            for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (fj, flj) = row?;
                if let Ok(fmts) = serde_json::from_str::<Vec<ClipFormatRef>>(&fj) {
                    live.extend(fmts.into_iter().map(|f| f.blake3));
                }
                if let Ok(files) = serde_json::from_str::<Vec<FileSnapshotEntry>>(&flj) {
                    live.extend(files.into_iter().filter_map(|f| f.blake3_snapshot));
                }
            }
            let mut s2 = conn.prepare("SELECT blake3 FROM small_blobs")?;
            let orphans: Vec<String> = s2.query_map([], |r| r.get::<_, String>(0))?
                .filter_map(|r| r.ok()).filter(|h| !live.contains(h)).collect();
            if !orphans.is_empty() {
                let mut del = conn.prepare_cached("DELETE FROM small_blobs WHERE blake3 = ?1")?;
                for h in orphans { let _ = del.execute(params![h]); }
            }
        }
        self.cas.gc_unreferenced(&live)
    }

    // ---- Snippets / Templates CRUD ----

    pub fn upsert_snippet(&self, id: Option<i64>, title: &str, group_name: &str, template: &str, hotkey_slot: Option<u8>, tags: &[String]) -> Result<SnippetRecord> {
        let (now, tags_json) = (Utc::now().timestamp_millis(), serde_json::to_string(tags)?);
        let conn = self.conn.lock();
        if let Some(slot) = hotkey_slot {
            conn.execute("UPDATE snippets SET hotkey_slot = NULL WHERE hotkey_slot = ?1", params![slot as i64])?;
        }
        let rec_id = if let Some(existing_id) = id {
            conn.execute(
                "UPDATE snippets SET title = ?1, group_name = ?2, template = ?3, hotkey_slot = ?4, tags_json = ?5, updated_at = ?6 WHERE id = ?7",
                params![title, group_name, template, hotkey_slot.map(|s| s as i64), &tags_json, now, existing_id],
            )?;
            existing_id
        } else {
            conn.execute(
                "INSERT INTO snippets (title, group_name, template, hotkey_slot, tags_json, use_count, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                params![title, group_name, template, hotkey_slot.map(|s| s as i64), &tags_json, now],
            )?;
            self.snippet_count.fetch_add(1, Ordering::Relaxed);
            conn.last_insert_rowid()
        };
        Ok(conn.query_row(&format!("SELECT {SNIPPET_COLS} FROM snippets WHERE id = ?1"), params![rec_id], row_to_snippet)?)
    }

    pub fn list_snippets(&self) -> Result<Vec<SnippetRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(&format!("SELECT {SNIPPET_COLS} FROM snippets ORDER BY group_name ASC, use_count DESC, updated_at DESC"))?;
        Ok(stmt.query_map([], row_to_snippet)?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn delete_snippet(&self, id: i64) -> Result<()> {
        let n = self.conn.lock().execute("DELETE FROM snippets WHERE id = ?1", params![id])?;
        if n > 0 {
            let prev = self.snippet_count.load(Ordering::Relaxed);
            self.snippet_count.store(prev.saturating_sub(n as u64), Ordering::Relaxed);
        }
        Ok(())
    }

    /// O(1) instant store telemetry backed by `HotSearchIndex` counters + `CasStore` atomics.
    pub fn stats(&self) -> Result<StoreStats> {
        let (cas_objects, cas_disk_bytes) = self.cas.disk_usage().unwrap_or((0, 0));
        let db_size_bytes = fs::metadata(self.data_dir.join("rust_clip.db")).map(|m| m.len()).unwrap_or(0);
        if let Some(ref idx) = self.hot_index {
            let c = idx.read().counters();
            return Ok(StoreStats {
                total_items: c.total_items, pinned_items: c.pinned_items, vault_items: c.vault_items,
                image_items: c.image_items, file_items: c.file_items,
                snippet_count: self.snippet_count.load(Ordering::Relaxed),
                cas_objects, cas_disk_bytes, cas_raw_bytes: c.cas_raw_bytes, db_size_bytes,
            });
        }
        let conn = self.conn.lock();
        Ok(StoreStats {
            total_items: count_where(&conn, "items", None)?,
            pinned_items: count_where(&conn, "items", Some("pinned = 1"))?,
            vault_items: count_where(&conn, "items", Some("is_encrypted = 1"))?,
            image_items: count_where(&conn, "items", Some("kind = 'image'"))?,
            file_items: count_where(&conn, "items", Some("kind = 'files'"))?,
            snippet_count: count_where(&conn, "snippets", None)?,
            cas_objects, cas_disk_bytes, cas_raw_bytes: cas_disk_bytes, db_size_bytes,
        })
    }
}

fn count_where(conn: &Connection, table: &str, cond: Option<&str>) -> Result<u64> {
    let sql = match cond { Some(c) => format!("SELECT COUNT(*) FROM {table} WHERE {c}"), None => format!("SELECT COUNT(*) FROM {table}") };
    Ok(conn.query_row(&sql, [], |r| r.get::<_, i64>(0))? as u64)
}

fn configure_sqlite(conn: &Connection) -> Result<()> {
    conn.busy_timeout(std::time::Duration::from_millis(2000))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA temp_store = MEMORY; \
         PRAGMA cache_size = -32000; PRAGMA mmap_size = 67108864; PRAGMA foreign_keys = ON;",
    )?;
    Ok(())
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, content_hash TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, \
         preview_text TEXT NOT NULL, encrypted_preview BLOB, ocr_text TEXT, source_app TEXT, source_path TEXT, window_title TEXT, \
         formats_json TEXT NOT NULL, files_json TEXT NOT NULL, pinned INTEGER NOT NULL DEFAULT 0, group_name TEXT, \
         tags_json TEXT NOT NULL DEFAULT '[]', tags_text TEXT NOT NULL DEFAULT '', hotkey_slot INTEGER, \
         is_encrypted INTEGER NOT NULL DEFAULT 0, is_sensitive INTEGER NOT NULL DEFAULT 0, use_count INTEGER NOT NULL DEFAULT 1, \
         created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL, expires_at INTEGER, meta_json TEXT NOT NULL DEFAULT '{}'); \
         CREATE INDEX IF NOT EXISTS idx_items_feed ON items(pinned DESC, last_used_at DESC); \
         CREATE INDEX IF NOT EXISTS idx_items_last_used ON items(last_used_at DESC); \
         CREATE INDEX IF NOT EXISTS idx_items_kind ON items(kind); \
         CREATE INDEX IF NOT EXISTS idx_items_app ON items(source_app); \
         CREATE INDEX IF NOT EXISTS idx_items_hotkey ON items(hotkey_slot); \
         CREATE TABLE IF NOT EXISTS selection_draft (item_id INTEGER PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE, position INTEGER NOT NULL); \
         CREATE TABLE IF NOT EXISTS small_blobs (blake3 TEXT PRIMARY KEY, data BLOB NOT NULL); \
         CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(preview_text, ocr_text, source_app, window_title, tags_text, tokenize='trigram'); \
         CREATE TABLE IF NOT EXISTS snippets (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, group_name TEXT NOT NULL DEFAULT '默认分组', \
         template TEXT NOT NULL, hotkey_slot INTEGER, tags_json TEXT NOT NULL DEFAULT '[]', use_count INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL); \
         CREATE TABLE IF NOT EXISTS kv_meta (key TEXT PRIMARY KEY, val BLOB NOT NULL);",
    )?;
    Ok(())
}

fn index_tail(paths: &str, meta: &mut DetectedMetadata) {
    let (mut names, mut last, mut tags, mut count) = (String::with_capacity(paths.len() / 2), None, 0, 3);
    for p in paths.split_terminator('\n').skip(3) {
        count += 1;
        let name = memchr::memrchr2(b'\\', b'/', p.as_bytes()).map_or(p, |i| &p[i + 1..]);
        names.push_str(name);
        names.push('\0');
        let ext = MediaTag::ext(name);
        if last != Some(ext) { tags |= MediaTag::from_ext(ext).bit(); last = Some(ext); }
    }
    if count == 3 { return; }
    meta.bulk_count = count;
    if names.is_ascii() { names.make_ascii_lowercase(); } else { names = names.to_lowercase(); }
    meta.bulk_names = Some(Arc::from(names));
    meta.bulk_tags = tags;
}

fn load_all_items(conn: &Connection, cas: &CasStore) -> Result<Vec<ClipItem>> {
    let mut stmt = conn.prepare(&format!("SELECT {ITEM_COLS} FROM items"))?;
    let mut items = Vec::new();
    for r in stmt.query_map([], row_to_item)? {
        let mut item = r?;
        if item.meta.bulk_count > 0 && !item.is_encrypted {
            if let Some(fmt) = item.formats.iter().find(|f| f.format_kind == "file") {
                let data = if fmt.raw_size < COMPRESS_THRESHOLD as u64 {
                    conn.query_row("SELECT data FROM small_blobs WHERE blake3=?1", [&fmt.blake3], |r| r.get::<_, Vec<u8>>(0)).ok()
                } else { cas.get(&fmt.blake3).ok() };
                if let Some(data) = data { index_tail(&String::from_utf8_lossy(&data), &mut item.meta); }
            }
        }
        items.push(item);
    }
    Ok(items)
}

fn init_dpapi_vault(conn: &Connection, protector: Option<&Arc<dyn MasterKeyProtector>>) -> Result<Option<VaultCrypto>> {
    let Some(prot) = protector else { return Ok(None); };
    let existing: Option<Vec<u8>> = conn.query_row("SELECT val FROM kv_meta WHERE key = 'vault_wrapped_dek'", [], |r| r.get(0)).optional()?;
    match existing {
        Some(wrapped) => Ok(Some(VaultCrypto::open_dpapi(prot.clone(), &wrapped)?)),
        None => {
            let (vault, wrapped) = VaultCrypto::create_dpapi(prot.clone())?;
            conn.execute("INSERT OR REPLACE INTO kv_meta(key, val) VALUES ('vault_wrapped_dek', ?1)", params![wrapped])?;
            Ok(Some(vault))
        }
    }
}

fn fetch_item_by_id(conn: &Connection, id: i64) -> Result<ClipItem> {
    conn.prepare_cached(&format!("SELECT {ITEM_COLS} FROM items WHERE id = ?1"))?
        .query_row(params![id], row_to_item).optional()?.ok_or(StoreError::NotFound(id))
}

fn row_to_item(r: &rusqlite::Row<'_>) -> rusqlite::Result<ClipItem> {
    let (kind_s, fmts_j, files_j, tags_j, meta_j): (String, String, String, String, String) =
        (r.get(2)?, r.get(8)?, r.get(9)?, r.get(12)?, r.get(20)?);
    Ok(ClipItem {
        id: r.get(0)?, content_hash: r.get(1)?, kind: ItemKind::from_db(&kind_s), preview_text: r.get(3)?,
        source_app: r.get(5)?, source_path: r.get(6)?, window_title: r.get(7)?,
        formats: serde_json::from_str(&fmts_j).unwrap_or_default(),
        file_entries: serde_json::from_str(&files_j).unwrap_or_default(),
        pinned: r.get::<_, i64>(10)? != 0, group_name: r.get(11)?,
        tags: serde_json::from_str(&tags_j).unwrap_or_default(),
        hotkey_slot: r.get::<_, Option<i64>>(13)?.map(|s| s as u8),
        is_encrypted: r.get::<_, i64>(14)? != 0, is_sensitive: r.get::<_, i64>(15)? != 0,
        use_count: r.get::<_, i64>(16)? as u64, created_at: r.get(17)?, last_used_at: r.get(18)?,
        expires_at: r.get(19)?, meta: serde_json::from_str(&meta_j).unwrap_or_default(),
    })
}

fn row_to_snippet(r: &rusqlite::Row<'_>) -> rusqlite::Result<SnippetRecord> {
    let tags_json: String = r.get(5)?;
    Ok(SnippetRecord {
        id: r.get(0)?, title: r.get(1)?, group_name: r.get(2)?, template: r.get(3)?,
        hotkey_slot: r.get::<_, Option<i64>>(4)?.map(|s| s as u8),
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        use_count: r.get::<_, i64>(6)? as u64, updated_at: r.get(7)?,
    })
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars || s.chars().count() <= max_chars { s.to_string() } else { s.chars().take(max_chars).collect() }
}

fn escape_fts_phrase(term: &str) -> String { format!("\"{}\"", term.replace('"', "\"\"")) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::test_support::MockProtector;
    use std::time::Instant;
    use tempfile::{TempDir, tempdir};

    fn open_store(vault: bool) -> (TempDir, ClipStore) {
        let dir = tempdir().unwrap();
        let prot = vault.then(|| Arc::new(MockProtector) as Arc<dyn MasterKeyProtector>);
        let store = ClipStore::open(dir.path(), prot).unwrap();
        (dir, store)
    }

    fn make_text_req(text: &str, app: &str, vault: bool) -> IngestItemRequest {
        IngestItemRequest {
            kind: ItemKind::Text, preview_text: text.to_string(),
            source_app: Some(app.to_string()), source_path: None, window_title: Some("Test Window".to_string()),
            payloads: vec![NewPayloadInput { format_kind: "text".into(), bytes: text.as_bytes().to_vec(), width: None, height: None }],
            file_entries: Vec::new(), pinned: false, group_name: None, tags: Vec::new(),
            hotkey_slot: None, encrypt_in_vault: vault, expires_at: None,
        }
    }

    fn add_text(store: &ClipStore, text: &str, app: &str, vault: bool) -> ClipItem {
        store.ingest(make_text_req(text, app, vault)).unwrap().0
    }

    fn add_img(store: &ClipStore, text: &str, app: &str, payload: Vec<u8>, w: u32, h: u32) -> ClipItem {
        let mut req = make_text_req(text, app, false);
        req.kind = ItemKind::Image;
        req.payloads = vec![NewPayloadInput { format_kind: "image".into(), bytes: payload, width: Some(w), height: Some(h) }];
        store.ingest(req).unwrap().0
    }

    #[test]
    fn selection_survives_restart_and_follows_deletion_without_stale_rows() {
        let (dir, store) = open_store(false);
        let (a, b, c) = (add_text(&store, "first", "test", false).id, add_text(&store, "second", "test", false).id, add_text(&store, "third", "test", false).id);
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
        let (dir, store) = open_store(false);
        let (mut file, mut note) = (0, 0);
        let kinds = [ItemKind::Files, ItemKind::Text, ItemKind::Image, ItemKind::RichText, ItemKind::Files];
        for i in 0..755 {
            let mut req = make_text_req(&format!("筛选测试 {i}"), "Weixin.exe", false);
            req.kind = kinds[i % 5];
            let (entry, _) = store.ingest(req).unwrap();
            if i == 0 { file = entry.id; }
            if i == 1 { note = entry.id; }
        }
        store.set_pinned(file, true).unwrap();
        store.set_pinned(note, true).unwrap();
        let hidden = FeedFilter::default().toggled(ItemKind::Files);
        let check = |s: &ClipStore| {
            let feed = |h, off| s.filtered_feed("", h, off, 256).unwrap();
            let normal = s.search_arc("", 1000, false, true).unwrap();
            for h in [hidden, hidden.toggled(ItemKind::Image), FeedFilter::default().toggled(ItemKind::Text), hidden.toggled(ItemKind::Text), FeedFilter::default(), hidden] {
                let expected: Vec<_> = normal.iter().filter(|e| !h.excludes(e.kind)).map(|e| e.id).collect();
                let actual: Vec<_> = (0..1000).step_by(256).flat_map(|off| feed(h, off)).map(|e| e.id).collect();
                assert_eq!(expected, actual);
            }
            assert_eq!(feed(hidden, 0)[0].id, note);
            assert!(s.filtered_feed("文件", hidden, 0, 10).unwrap().is_empty());
            assert_eq!(s.filtered_feed("置顶", hidden, 0, 10).unwrap().len(), 1);
            assert_eq!(s.media_page("", Some(ItemKind::Files), 0, 500).unwrap().len(), 302);
        };
        check(&store);
        check(&ClipStore::open_readonly(dir.path()).unwrap());
        for query in ["筛选测试", "微信", "/筛选/", "筛选测试 75"] {
            let matches = store.filtered_feed(query, hidden, 0, 500).unwrap();
            assert!(!matches.is_empty() && matches.iter().all(|e| e.kind != ItemKind::Files));
        }
        let new = add_text(&store, "刚复制", "Code.exe", false);
        assert_eq!(store.filtered_feed("", hidden, 0, 3).unwrap()[1].id, new.id);
        store.set_pinned(note, false).unwrap();
        assert_eq!(store.filtered_feed("", hidden, 0, 1).unwrap()[0].id, new.id);
        store.delete_item(new.id).unwrap();
        assert_ne!(store.filtered_feed("", hidden, 0, 1).unwrap()[0].id, new.id);
        assert_eq!(store.search_arc("", 1, false, true).unwrap()[0].id, file);
    }

    #[test]
    fn categories_cover_batches_search_reopen_and_removal() {
        let (dir, store) = open_store(false);
        let names = ["a.PNG", "b.jPg", "c.mp4", "d.DocX", "e.PDF", "f.XLSX", "g.pptx", "h.wav", "i.7z", "j.rs", "k", "l.pdf"];
        let mut req = make_text_req("多文件", "Weixin.exe", false);
        req.kind = ItemKind::Files;
        req.payloads[0].format_kind = "file".into();
        req.payloads[0].bytes = names.join("\n").into_bytes();
        req.file_entries = names[..3].iter().map(|p| crate::snapshot::path_entry(p)).collect();
        let (files, _) = store.ingest(req).unwrap();
        let mut img = make_text_req("截图", "Photos.exe", false);
        img.kind = ItemKind::Image;
        let (shot, _) = store.ingest(img).unwrap();
        add_text(&store, "not-an-image.png", "Code.exe", false);
        let check = |db: &ClipStore| {
            for key in MediaTag::ALL {
                assert_eq!(db.category_page("", key, 0, 10).unwrap().len(), if key == MediaTag::Picture { 2 } else { 1 });
                let hits = db.category_page("微信 e.PDF", key, 0, 10).unwrap();
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].id, files.id);
                assert!(db.category_page("type:text", key, 0, 5).unwrap().is_empty());
            }
            assert_eq!(db.category_page("", MediaTag::Picture, 1, 1).unwrap().len(), 1);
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
        assert!(store.category_page("", MediaTag::Pdf, 0, 5).unwrap().is_empty());
        assert_eq!(store.category_page("", MediaTag::Picture, 0, 5).unwrap()[0].id, shot.id);
    }

    #[test]
    fn mixed_media_filters_and_pagination() {
        let (dir, store) = open_store(false);
        let mut expected = Vec::new();
        for i in 0..405 {
            let mut req = make_text_req(&format!("评审记录{i}"), "Weixin.exe", false);
            req.kind = [ItemKind::Files, ItemKind::Text, ItemKind::Image][i % 3];
            let (item, _) = store.ingest(req).unwrap();
            if item.kind != ItemKind::Text { expected.push(item.id); }
        }
        expected.reverse();
        store.set_pinned(*expected.last().unwrap(), true).unwrap();
        let check = |db: &ClipStore| {
            let mut both = db.media_page("", None, 0, 256).unwrap();
            both.extend(db.media_page("", None, 256, 256).unwrap());
            assert_eq!(both.iter().map(|item| item.id).collect::<Vec<_>>(), expected);
            for kind in [ItemKind::Files, ItemKind::Image] {
                let single = db.media_page("微信", Some(kind), 0, 260).unwrap();
                assert_eq!(single.len(), 135);
                assert!(single.iter().all(|i| i.kind == kind));
            }
            assert!(db.media_page("文件", Some(ItemKind::Image), 0, 100).unwrap().is_empty());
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
        let (dir, store) = open_store(false);
        let mut req = make_text_req("两个文件", "Weixin.exe", false);
        req.kind = ItemKind::Files;
        req.file_entries = ["周报.docx", "设计评审.pdf"].iter().map(|n| crate::snapshot::path_entry(n)).collect();
        let (file, _) = store.ingest(req).unwrap();
        let note = add_text(&store, "项目笔记", "Code.exe", false);
        assert_eq!(store.search_arc("今天 微信 文件 评审", 10, false, true).unwrap()[0].id, file.id);
        store.set_pinned(file.id, true).unwrap();
        store.touch_used(note.id).unwrap();
        store.touch_used(note.id).unwrap();
        assert_eq!(store.search_arc("", 10, false, true).unwrap()[0].id, file.id);
        store.delete_item(file.id).unwrap();
        for q in ["置顶", "文件", "评审"] { assert!(store.search_arc(q, 10, false, true).unwrap().is_empty()); }
        assert_eq!(ClipStore::open_readonly(dir.path()).unwrap().search("今天 项目笔记", 10, false, true).unwrap().len(), 1);
    }

    #[test]
    fn retention_reopen_and_pages() {
        let (dir, store) = open_store(false);
        let (day, now) = (86_400_000, Utc::now().timestamp_millis());
        for i in 0..530 {
            let mut req = make_text_req(&format!("费用记录 {i}"), "WeChat.exe", false);
            req.pinned = i == 0;
            let (item, _) = store.ingest(req).unwrap();
            let age = if i < 2 { 500 } else { 300 };
            store.conn.lock().execute("UPDATE items SET created_at=?1,last_used_at=?1 WHERE id=?2", params![now - age * day + i, item.id]).unwrap();
        }
        drop(store);
        let store = ClipStore::open(dir.path(), None).unwrap();
        assert_eq!(store.enforce_retention(RetentionPolicy { max_age_days: 365, max_hot_items: 50_000 }).unwrap(), 1);
        drop(store);
        let store = ClipStore::open(dir.path(), None).unwrap();
        let full = store.search_arc("", 999, false, true).unwrap();
        assert_eq!(full.len(), 529);
        let pages: Vec<_> = (0..529).step_by(256).flat_map(|off| store.search_page("", off, 256, false, true).unwrap()).map(|i| i.id).collect();
        assert_eq!(pages, full.iter().map(|i| i.id).collect::<Vec<_>>());
        assert_eq!(full.last().unwrap().preview_text, "费用记录 2");
        assert!(full[0].pinned && store.search_arc("今天", 10, false, true).unwrap().is_empty());
        store.touch_used(full.last().unwrap().id).unwrap();
        assert_eq!(store.search_arc("微信 今天 费用", 10, false, true).unwrap().len(), 1);
        store.set_pinned(full[0].id, false).unwrap();
        assert!(store.search_arc("置顶", 10, false, true).unwrap().is_empty());
    }

    #[test]
    fn dedup_fts5_chinese_images_and_vault_isolation() {
        let (_dir, store) = open_store(true);
        let (item1, dup1) = store.ingest(make_text_req("明天下午三点讨论高性能剪贴板架构设计", "Code.exe", false)).unwrap();
        let (item1_again, dup2) = store.ingest(make_text_req("明天下午三点讨论高性能剪贴板架构设计", "Code.exe", false)).unwrap();
        assert!(!dup1 && dup2 && item1.id == item1_again.id && item1_again.use_count == 2);
        assert_eq!(store.search("架构", 20, false, true).unwrap().len(), 1);
        assert_eq!(store.search("剪贴板 app:code", 20, false, true).unwrap().len(), 1);
        let mut img_req = make_text_req("[图片 800x600]", "SnippingTool.exe", false);
        img_req.kind = ItemKind::Image;
        let (img_item, _) = store.ingest(img_req).unwrap();
        let hit = store.search("截图", 20, false, true).unwrap();
        assert_eq!((hit.len(), hit[0].id), (1, img_item.id));
        let vault_item = add_text(&store, "vault-secret-token-998877", "KeePass.exe", true);
        assert!(vault_item.is_encrypted && vault_item.preview_text == VAULT_MASK_TEXT);
        assert!(store.search("vault-secret-token", 20, true, true).unwrap().is_empty());
        assert_eq!(store.reveal_vault_preview(vault_item.id).unwrap(), "vault-secret-token-998877");
        assert_eq!(store.load_payload_bytes(&vault_item, &vault_item.formats[0]).unwrap(), b"vault-secret-token-998877");
    }

    #[test]
    fn benchmark_10k_items_search_latency() {
        let (dir, store) = open_store(true);
        let apps = ["Code.exe", "chrome.exe", "WeChat.exe", "WindowsTerminal.exe", "Obsidian.exe"];
        let t_seed = Instant::now();
        {
            let conn = store.conn.lock();
            conn.execute_batch("BEGIN TRANSACTION;").unwrap();
            let mut ins_item = conn.prepare(
                "INSERT INTO items (content_hash, kind, preview_text, source_app, window_title, formats_json, files_json, \
                 pinned, tags_json, tags_text, is_encrypted, is_sensitive, use_count, created_at, last_used_at, meta_json) \
                 VALUES (?1, 'text', ?2, ?3, 'Work', '[]', '[]', 0, '[]', '', 0, 0, 1, ?4, ?4, '{}')",
            ).unwrap();
            let mut ins_fts = conn.prepare(
                "INSERT INTO items_fts(rowid, preview_text, ocr_text, source_app, window_title, tags_text) VALUES (?1, ?2, '', ?3, 'Work', '')",
            ).unwrap();
            for i in 0..10_000i64 {
                let app = apps[(i as usize) % apps.len()];
                let text = if i == 4242 { "RustClip 黄金针测试条目 Win+V 极速剪贴板架构 benchmark_needle_4242".to_string() }
                    else { format!("第 {i} 条历史记录：在 {app} 中复制了一段关于系统开发与数据库优化的片段 payload_{i}") };
                ins_item.execute(params![format!("h{i:016x}"), &text, app, 1_700_000_000_000i64 + i]).unwrap();
                ins_fts.execute(params![conn.last_insert_rowid(), &text, app]).unwrap();
            }
            conn.execute_batch("COMMIT;").unwrap();
        }
        drop(store);
        let store = ClipStore::open(dir.path(), Some(Arc::new(MockProtector))).unwrap();
        let seed_ms = t_seed.elapsed().as_millis();
        let run = |q, n| { let t = Instant::now(); let r = store.search(q, n, false, true).unwrap(); (r.len(), t.elapsed().as_secs_f64() * 1000.0) };
        let (c1, d1) = run("黄金针测试 app:WeChat", 50);
        let (c2, d2) = run("针测", 50);
        let (c3, d3) = run("", 50);
        assert_eq!((c1, c2, c3), (1, 1, 50));
        println!("[10K OPTIMIZED] seed={seed_ms}ms | fts5_3char={d1:.3}ms | short_2char={d2:.3}ms | default_feed={d3:.3}ms");
    }

    #[test]
    fn persona_recall_dev_designer_finance_forgetful_and_security() {
        let (dir, store) = open_store(true);
        let t = |text, app, vault| add_text(&store, text, app, vault).id;
        // A. Developers / DevOps (synthetic RFC 5737 / RFC 2606)
        let ip_err = t("Error: ECONNREFUSED 192.0.2.10:5432 PostgreSQL connection pool timeout", "WindowsTerminal.exe", false);
        let sql_id = t("SELECT id, amount FROM invoices WHERE status = 'paid' LIMIT 20;", "Code.exe", false);
        let shell_id = t("docker compose up -d --build", "msedge.exe", false);
        let json_id = t(r#"{"service":"billing","retries":3,"region":"ap-east"}"#, "Cursor.exe", false);
        let ident_id = t("fn createOrderInvoiceDTO(user_auth_token: &str) -> Result<()> {}", "Antigravity.exe", false);
        let uuid_id = t("request_id=550e8400-e29b-41d4-a716-446655440000", "Code.exe", false);
        let env_id = t("DATABASE_URL=postgres://demo@198.51.100.42:5432/app", "Code.exe", false);
        // B. Designers / Creators
        let orange_hex = add_text(&store, "#D97757", "Figma.exe", false);
        let blue_hsl = t("hsl(217, 91%, 60%)", "Photoshop.exe", false);
        let bili_id = t("https://www.bilibili.com/video/BV1xx411c7mD", "chrome.exe", false);
        let xhs_id = t("https://www.xiaohongshu.com/explore/000000000000000000000001", "msedge.exe", false);
        let land_id = add_img(&store, "[图片 3840x2160]", "SnippingTool.exe", vec![0x89, b'P', b'N', b'G'], 3840, 2160).id;
        let long_id = add_img(&store, "[图片 800x3200]", "WeChat.exe", vec![0x89, b'P', b'N', b'G', 1], 800, 3200).id;
        // C. Finance / Ops / Sales / HR
        let amount_item = add_text(&store, "2026年Q3季度汇总：差旅报销总金额 ¥12,800.50（含税，占比 18.5%）", "EXCEL.EXE", false);
        let small_id = t("办公用品采购 ¥350.00", "Feishu.exe", false);
        let phone_item = add_text(&store, "测试联系人 138-0100-5678 邮箱 ops@example.test", "WeChat.exe", false);
        let order_id = t("快递单号 SF 1029 8844 7766 已发出", "DingTalk.exe", false);
        let otp_id = t("【测试平台】您的登录验证码 492817，5分钟内有效", "WeChat.exe", false);
        // D. Forgetful / Pinyin / Long text
        let meeting_item = add_text(&store, "周一产品评审会议纪要：确定架构升级排期与数据迁移清单，需要同步给前端后端与测试团队，并在周五前完成灰度验收与回滚预案演练，确保零故障上线。", "Obsidian.exe", false);
        // E. Security: Vault + 2FA otpauth + API Secret
        let vault_item = add_text(&store, "vault-only-secret-alpha-776655", "KeePass.exe", true);
        let totp_item = add_text(&store, "otpauth://totp/alice@example.test?secret=JBSWY3DPEHPK3PXP&issuer=DemoOffice&period=30", "chrome.exe", false);
        let api_item = add_text(&store, "sk-proj-syntheticTESTtoken0000000000000000", "Code.exe", false);

        let ids = |q: &str| -> Vec<i64> { store.search(q, 50, false, true).unwrap().into_iter().map(|i| i.id).collect() };
        for (q, id) in [
            ("ip", ip_err), ("ip", env_id), ("报错", ip_err), ("sql", sql_id), ("json", json_id),
            ("命令", shell_id), ("终端", ip_err), ("终端", shell_id), ("uuid", uuid_id), ("550e8400e29b", uuid_id),
            ("env", env_id), ("userauthtoken", ident_id), ("coid", ident_id),
            ("编辑器", sql_id), ("编辑器", json_id), ("编辑器", ident_id),
            ("d97757", orange_hex.id), ("b站", bili_id), ("小红书", xhs_id), ("浏览器", bili_id), ("浏览器", xhs_id),
            ("设计", orange_hex.id), ("设计", blue_hsl),
            ("12800", amount_item.id), ("金额", amount_item.id), ("金额", small_id), ("金额 >1000", amount_item.id),
            ("100..500", small_id), ("百分比", amount_item.id), ("5678", phone_item.id), ("13801005678", phone_item.id),
            ("手机", phone_item.id), ("邮箱", phone_item.id), ("单号", order_id), ("102988447766", order_id),
            ("表格", amount_item.id), ("飞书", small_id), ("钉钉", order_id), ("文档", meeting_item.id),
            ("验证码", otp_id), ("长文本", meeting_item.id), ("短文本", orange_hex.id),
            ("hyjy", meeting_item.id), ("huiyi", meeting_item.id), ("baoxiao", amount_item.id),
            ("jt", land_id), ("wx", phone_item.id), ("postgrsql", ip_err), ("baoxaio", amount_item.id),
            ("2026Q3汇总", amount_item.id), ("DemoOffice", totp_item.id),
        ] { assert!(ids(q).contains(&id), "query={q}"); }
        for (q, expected) in [
            ("橙色 色号", vec![orange_hex.id]), ("蓝色 色号", vec![blue_hsl]),
            ("横图", vec![land_id]), ("4k", vec![land_id]), ("竖图", vec![long_id]), ("长图", vec![long_id]),
        ] { assert_eq!(ids(q), expected, "query={q}"); }
        assert!(!ids("金额 >1000").contains(&small_id) && !ids("100..500").contains(&amount_item.id));
        assert!(!ids("sk-proj-syntheticTESTtoken").contains(&api_item.id));

        let with_reasons = store.search_with_reasons("橙色 色号", 10, false, true).unwrap();
        assert!(with_reasons.len() == 1 && with_reasons[0].1.iter().any(|r| r.kind == "色号" && r.detail.contains("橙色")));
        assert!(store.explain_match(&meeting_item, "hyjy").iter().any(|r| r.kind == "拼音" && r.detail == "会议纪要"));
        assert!(store.explain_match(&amount_item, "12800").iter().any(|r| r.kind == "数字归一"));
        assert!(store.explain_match(&phone_item, "5678").iter().any(|r| r.kind == "尾号" && r.detail == "5678"));
        assert!(!store.suggest_search_chips().is_empty());

        for secret_q in ["vault-only-secret", "776655", "JBSWY3DPEHPK3PXP", "alice@example.test", "/JBSWY/", "syntheticTESTtoken", "/sk-proj/"] {
            assert!(store.search(secret_q, 20, true, true).unwrap().is_empty(), "leaked={secret_q}");
        }
        assert!(store.search("DemoOffice", 20, false, false).unwrap().is_empty());
        let totp_dbg = format!("{:?}", store.explain_match(&totp_item, "DemoOffice"));
        assert!(!totp_dbg.contains("JBSWY") && !totp_dbg.contains("alice@example.test"));
        assert!(!format!("{:?}", store.explain_match(&vault_item, "vault:true")).contains("776655"));
        assert!(!format!("{:?}", store.explain_match(&api_item, "app:code")).contains("syntheticTESTtoken"));

        let ro = ClipStore::open_readonly(dir.path()).unwrap();
        for (q, id) in [("hyjy", meeting_item.id), ("12800", amount_item.id), ("橙色 色号", orange_hex.id), ("金额 >1000", amount_item.id)] {
            assert!(ro.search(q, 20, false, true).unwrap().iter().any(|i| i.id == id), "ro={q}");
        }
        for secret_q in ["JBSWY3DPEHPK3PXP", "alice@example.test", "syntheticTESTtoken"] {
            assert!(ro.search(secret_q, 20, true, true).unwrap().is_empty(), "ro_leak={secret_q}");
        }

        // Bare app-alias text fallback vs strict `app:` filter
        let design_review = add_text(&store, "周五 14:30 设计评审，请带上最新的交互原型和测试报告。", "WeChat.exe", false);
        let api_doc_note = add_text(&store, "更新后的支付接口文档与报价表格说明（发我微信确认）", "chrome.exe", false);
        assert!(ids("设计").contains(&design_review.id) && ids("设计").contains(&orange_hex.id));
        assert_eq!(ids("设计 评审"), vec![design_review.id]);
        assert_eq!(ids("微信 设计 评审"), vec![design_review.id]);
        assert_eq!(ids("接口 文档"), vec![api_doc_note.id]);
        assert_eq!(ids("报价 表格"), vec![api_doc_note.id]);
        assert_eq!(ids("浏览器 接口 文档"), vec![api_doc_note.id]);
        assert!(ids("微信").contains(&api_doc_note.id));
        assert!(!ids("app:设计").contains(&design_review.id) && ids("app:设计").contains(&orange_hex.id));
        assert!(!ids("来源:微信").contains(&api_doc_note.id) && ids("来源:微信").contains(&design_review.id));
        let rev_r = store.explain_match(&design_review, "设计");
        assert!(rev_r.iter().any(|r| r.kind == "文本" && r.detail == "设计") && !rev_r.iter().any(|r| r.kind == "应用"));
        assert!(store.explain_match(&orange_hex, "设计").iter().any(|r| r.kind == "应用" && r.detail.contains("Figma.exe")));
        let ro2 = ClipStore::open_readonly(dir.path()).unwrap();
        assert!(ro2.search("设计 评审", 20, false, true).unwrap().iter().any(|i| i.id == design_review.id));
        assert!(ro2.search("接口 文档", 20, false, true).unwrap().iter().any(|i| i.id == api_doc_note.id));
        assert!(!ro2.search("app:设计", 20, false, true).unwrap().iter().any(|i| i.id == design_review.id));
    }
}
