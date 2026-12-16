use crate::MediaTag;
use crate::auth_preview;
use crate::error::Result;
use crate::models::{
    ClipItem, ColorFamily, ItemKind, MatchReason, app_group_bits, entity_bits,
};
use crate::pinyin;
use crate::query::{AppGroupFilter, FeedFilter, ParsedQuery, classify_app_groups};
use crate::transforms::{classify_color_family, find_embedded_color};
use memchr::memmem;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(crate) struct IndexedEntry {
    item: Arc<ClipItem>,
    categories: u16,
    entities: u32,
    color_family: u8,
    app_groups: u16,
    app_lower: String,
    group_lower: String,
    tags_lower: String,
    /// Lowercased searchable text (`preview \0 app \0 title \0 tags \0 filenames \0 aliases`),
    /// empty for Vault items and strictly redacted for sensitive/2FA items.
    haystack_lower: String,
    /// Punctuation/separator-stripped normalized tokens (formatted numbers, phone digits,
    /// tracking codes, CamelCase/snake_case/kebab-case flattened & initials, hex colors).
    norm_compact: String,
    /// Compact Pinyin syllable encoding & initials for CJK text + semantic app/kind hints.
    pinyin_syllables: String,
    pinyin_initials: String,
    /// Extracted numeric values (for `>1000`, `100..500`, `>1.5万`).
    numbers: Vec<f64>,
    /// Unique character bigrams stored so delete/update cleans posting lists cleanly.
    bigrams: Vec<u64>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct IndexCounters {
    pub total_items: u64,
    pub pinned_items: u64,
    pub vault_items: u64,
    pub image_items: u64,
    pub file_items: u64,
    pub cas_raw_bytes: u64,
}

/// Only remember the prefix actually requested, for one active combination.
/// Reuse the allocation across updates and discard positions when ordering changes.
#[derive(Debug, Default)]
struct FilteredFeed {
    filter: FeedFilter,
    scanned: usize,
    slots: Vec<u32>,
}
impl FilteredFeed {
    fn invalidate(&mut self) {
        self.scanned = 0;
        self.slots.clear();
    }
}

/// High-speed in-memory columnar + Unicode bigram + Pinyin + semantic entity inverted index
/// synchronized with SQLite.
///
/// Eliminates SQLite lock contention, full-table `LIKE` scans, and per-row JSON deserialization
/// on interactive search & popup wakeup.
#[derive(Debug)]
pub struct HotSearchIndex {
    /// Dense slot table (tombstoned as `None` on delete to keep u32 slot IDs stable).
    slots: Vec<Option<IndexedEntry>>,
    id_to_slot: FxHashMap<i64, u32>,
    /// Pre-sorted slot IDs for default popup feed: `(pinned DESC, last_used_at DESC)`.
    feed_order: Vec<u32>,
    /// Pre-sorted slot IDs for active search: `(last_used_at DESC)`.
    recency_order: Vec<u32>,
    /// Unicode 2-char bigram -> slot IDs (only non-vault items; sensitive items hold redacted metadata only).
    bigrams: FxHashMap<u64, Vec<u32>>,
    /// Direct-indexed 676-bucket (`26 * 26`) ASCII Pinyin/initials bigram inverted index.
    pinyin_bigrams: Box<[Vec<u32>; 676]>,
    /// Semantic entity posting lists for sub-5µs entity-type queries (`色号`, `sql`, `ip`, `手机`, `横图`, ...).
    entity_slots: [Vec<u32>; entity_bits::COUNT],
    /// Exact O(1) incremental counters for instant `StoreStats`.
    counters: IndexCounters,
    // Ordered subsets for popup tabs. Ordinary tabs never contain a vault ID.
    tabs: [Vec<u32>; 6 + MediaTag::ALL.len()],
    filtered: parking_lot::Mutex<FilteredFeed>,
}

impl Default for HotSearchIndex {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            id_to_slot: FxHashMap::default(),
            feed_order: Vec::new(),
            recency_order: Vec::new(),
            bigrams: FxHashMap::default(),
            pinyin_bigrams: empty_pinyin_buckets(),
            entity_slots: std::array::from_fn(|_| Vec::new()),
            counters: IndexCounters::default(),
            tabs: Default::default(),
            filtered: Default::default(),
        }
    }
}

fn empty_pinyin_buckets() -> Box<[Vec<u32>; 676]> {
    vec![Vec::new(); 676]
        .into_boxed_slice()
        .try_into()
        .expect("676 pinyin bigram buckets")
}

const ORDINARY: usize = 0;
const PINNED: usize = 1;
const IMAGES: usize = 2;
const FILES: usize = 3;
const VAULT: usize = 4;
const MEDIA: usize = 5;

fn category_bits(item: &ClipItem) -> u16 {
    if item.is_encrypted {
        return 0;
    }
    match item.kind {
        ItemKind::Image => MediaTag::Picture.bit(),
        ItemKind::Files => {
            let mut tags = item.meta.bulk_tags;
            for f in &item.file_entries {
                tags |= if f.is_dir {
                    MediaTag::Other
                } else {
                    MediaTag::from_ext(MediaTag::ext(&f.file_name))
                }
                .bit();
            }
            if tags == 0 {
                MediaTag::Other.bit()
            } else {
                tags
            }
        }
        _ => 0,
    }
}

fn memberships(entry: &IndexedEntry) -> impl Iterator<Item = usize> {
    let item = &entry.item;
    let mut bits = if item.is_encrypted {
        1u32 << VAULT
    } else {
        let mut v = (1u32 << ORDINARY) | ((item.pinned as u32) << PINNED);
        v |= match item.kind {
            ItemKind::Image => (1 << IMAGES) | (1 << MEDIA),
            ItemKind::Files => (1 << FILES) | (1 << MEDIA),
            _ => 0,
        };
        v | ((entry.categories as u32) << 6)
    };
    std::iter::from_fn(move || {
        if bits == 0 {
            return None;
        }
        let id = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        Some(id)
    })
}

impl HotSearchIndex {
    pub fn build_from_items(items: Vec<ClipItem>) -> Self {
        let mut idx = Self {
            slots: Vec::with_capacity(items.len()),
            id_to_slot: FxHashMap::with_capacity_and_hasher(items.len(), Default::default()),
            feed_order: Vec::with_capacity(items.len()),
            recency_order: Vec::with_capacity(items.len()),
            bigrams: FxHashMap::with_capacity_and_hasher(items.len() * 4, Default::default()),
            pinyin_bigrams: empty_pinyin_buckets(),
            entity_slots: std::array::from_fn(|_| Vec::new()),
            counters: IndexCounters::default(),
            tabs: Default::default(),
            filtered: Default::default(),
        };

        for item in items {
            let slot = idx.slots.len() as u32;
            let entry = build_entry(item);
            idx.add_counters(&entry.item);
            idx.index_entry_postings(slot, &entry);
            idx.id_to_slot.insert(entry.item.id, slot);
            idx.feed_order.push(slot);
            idx.recency_order.push(slot);
            idx.slots.push(Some(entry));
        }

        idx.resort_orders();
        for &slot in &idx.feed_order {
            if !idx.slots[slot as usize].as_ref().unwrap().item.is_encrypted {
                idx.tabs[ORDINARY].push(slot);
            }
        }
        for &slot in &idx.recency_order {
            for tab in memberships(idx.slots[slot as usize].as_ref().unwrap()) {
                if tab != ORDINARY {
                    idx.tabs[tab].push(slot);
                }
            }
        }
        idx
    }

    pub fn counters(&self) -> IndexCounters {
        self.counters
    }

    /// O(1) count of indexed items possessing a specific `entity_bits` bit (for context-aware UI chips).
    pub fn entity_count(&self, bit: u32) -> usize {
        if bit == 0 {
            return 0;
        }
        let idx = bit.trailing_zeros() as usize;
        self.entity_slots.get(idx).map_or(0, Vec::len)
    }

    /// Insert a new item or update an existing item in place, maintaining sorted order & indices.
    pub fn upsert(&mut self, mut item: ClipItem) {
        if let Some(&slot) = self.id_to_slot.get(&item.id) {
            // A paste or duplicate copy changes counters and recency, not indexed text.
            // Keep the posting lists in place, including across pin/unpin.
            let prev = &self.slots[slot as usize].as_ref().unwrap().item;
            if item.meta.bulk_count > 0
                && item.meta.bulk_names.is_none()
                && item.content_hash == prev.content_hash
            {
                item.meta.bulk_names = prev.meta.bulk_names.clone();
                item.meta.bulk_tags = prev.meta.bulk_tags;
            }
            if prev.preview_text == item.preview_text
                && prev.source_app == item.source_app
                && prev.window_title == item.window_title
                && prev.is_encrypted == item.is_encrypted
                && prev.is_sensitive == item.is_sensitive
                && prev.file_entries == item.file_entries
                && prev.tags == item.tags
                && prev.group_name == item.group_name
                && prev.kind == item.kind
                && prev.formats == item.formats
            {
                // Reusing the current most-recent item leaves it first in
                // its pin group as well as in every filtered tab.
                let still_first = self.recency_order.first() == Some(&slot)
                    && item.last_used_at >= prev.last_used_at;
                let reorder = prev.pinned != item.pinned
                    || (item.last_used_at != prev.last_used_at && !still_first);
                if reorder {
                    self.remove_from_orders(slot);
                }
                let entry = self.slots[slot as usize].as_mut().unwrap();
                self.counters.pinned_items =
                    self.counters.pinned_items - entry.item.pinned as u64 + item.pinned as u64;
                entry.item = Arc::new(item);
                if reorder {
                    self.insert_into_orders(slot);
                }
                return;
            }
            self.remove_slot_internal(slot);
            let entry = build_entry(item);
            self.add_counters(&entry.item);
            self.index_entry_postings(slot, &entry);
            self.slots[slot as usize] = Some(entry);
            self.insert_into_orders(slot);
        } else {
            self.insert_prepared(build_entry(item));
        }
    }

    pub(crate) fn insert_prepared(&mut self, entry: IndexedEntry) {
        if self.id_to_slot.contains_key(&entry.item.id) {
            self.upsert((*entry.item).clone());
            return;
        }
        let slot = self.slots.len() as u32;
        self.add_counters(&entry.item);
        self.index_entry_postings(slot, &entry);
        self.id_to_slot.insert(entry.item.id, slot);
        self.slots.push(Some(entry));
        self.insert_into_orders(slot);
    }

    fn index_entry_postings(&mut self, slot: u32, entry: &IndexedEntry) {
        if entry.item.is_encrypted {
            return;
        }
        for &bg in &entry.bigrams {
            self.bigrams.entry(bg).or_default().push(slot);
        }
        if !entry.pinyin_syllables.is_empty() || !entry.pinyin_initials.is_empty() {
            let mut bits = [0u64; 11];
            pinyin::collect_pinyin_bigrams(
                &entry.pinyin_syllables,
                &entry.pinyin_initials,
                &mut bits,
            );
            for (word_idx, mut word) in bits.into_iter().enumerate() {
                while word != 0 {
                    let b = word.trailing_zeros() as usize;
                    word &= word - 1;
                    let idx = (word_idx << 6) | b;
                    if idx < 676 {
                        self.pinyin_bigrams[idx].push(slot);
                    }
                }
            }
        }
        let mut eb = entry.entities;
        while eb != 0 {
            let b = eb.trailing_zeros() as usize;
            eb &= eb - 1;
            if b < entity_bits::COUNT {
                self.entity_slots[b].push(slot);
            }
        }
    }

    /// Remove an item by ID cleanly.
    pub fn remove(&mut self, item_id: i64) {
        if let Some(slot) = self.id_to_slot.remove(&item_id) {
            self.remove_slot_internal(slot);
        }
    }

    /// Fast O(1) lookup by ID without touching SQLite.
    pub fn get_arc(&self, item_id: i64) -> Option<Arc<ClipItem>> {
        let &slot = self.id_to_slot.get(&item_id)?;
        self.slots
            .get(slot as usize)?
            .as_ref()
            .map(|e| Arc::clone(&e.item))
    }

    fn filtered_page(&self, q: &ParsedQuery) -> Vec<Arc<ClipItem>> {
        let mut cache = self.filtered.lock();
        if cache.filter != q.hidden {
            cache.invalidate();
            cache.filter = q.hidden;
        }
        let target = q.offset.saturating_add(q.limit);
        for &slot in &self.tabs[ORDINARY][cache.scanned..] {
            if cache.slots.len() >= target {
                break;
            }
            cache.scanned += 1;
            let item = &self.slots[slot as usize].as_ref().unwrap().item;
            if !q.hidden.excludes(item.kind) {
                cache.slots.push(slot)
            }
        }
        cache
            .slots
            .get(q.offset..)
            .unwrap_or_default()
            .iter()
            .take(q.limit)
            .map(|&slot| self.slots[slot as usize].as_ref().unwrap().item.clone())
            .collect()
    }

    /// Ultra-fast search returning `Arc<ClipItem>` directly from L2/L3 cache.
    pub fn search_arc(
        &self,
        q: &ParsedQuery,
        include_vault: bool,
        include_sensitive: bool,
    ) -> Result<Vec<Arc<ClipItem>>> {
        let regex = q.compiled_regex()?;

        // Vault strict guard
        if q.vault == Some(true) && !include_vault {
            return Ok(Vec::new());
        }

        if q.hidden.active() && !include_vault && include_sensitive && q.is_empty_filter() {
            return Ok(self.filtered_page(q));
        }

        // Fast path 0: Contiguous pre-sorted tab slice (0.5–2µs on 50K items!)
        if include_sensitive
            && !q.hidden.active()
            && q.app.is_none()
            && q.app_groups.is_empty()
            && q.group.is_none()
            && q.tag.is_none()
            && q.terms.is_empty()
            && regex.is_none()
            && q.since_ms.is_none()
            && q.before_ms.is_none()
            && q.required_entities == 0
            && q.color_filter.is_none()
            && q.numeric_range.is_none()
        {
            let tab = if let Some(tag) = q.media_tag {
                (q.kind.is_none() && q.vault.is_none() && q.pinned.is_none())
                    .then_some(6 + tag as usize)
            } else {
                match (include_vault, q.vault, q.kind, q.pinned) {
                    (false, None, None, None) if q.media_only => Some(MEDIA),
                    (false, None, None, None) => Some(ORDINARY),
                    (false, None, None, Some(true)) if !q.media_only => Some(PINNED),
                    (false, None, Some(ItemKind::Image), None) => Some(IMAGES),
                    (false, None, Some(ItemKind::Files), None) => Some(FILES),
                    (true, Some(true), None, None) if !q.media_only => Some(VAULT),
                    _ => None,
                }
            };
            if let Some(tab) = tab {
                let entries = self.tabs[tab].get(q.offset..).unwrap_or_default();
                return Ok(entries
                    .iter()
                    .take(q.limit)
                    .map(|&slot| Arc::clone(&self.slots[slot as usize].as_ref().unwrap().item))
                    .collect());
            }
        }

        // Fast path 1: Default empty feed (Win+V wakeup path!) -> direct O(limit) slice scan
        if q.is_empty_filter() {
            let mut out = Vec::with_capacity(q.limit);
            let mut skipped = 0usize;
            for &slot in &self.feed_order {
                let Some(entry) = self.slots[slot as usize].as_ref() else {
                    continue;
                };
                if !include_vault && entry.item.is_encrypted {
                    continue;
                }
                if !include_sensitive && entry.item.is_sensitive {
                    continue;
                }
                if q.hidden.excludes(entry.item.kind) {
                    continue;
                }
                if skipped < q.offset {
                    skipped += 1;
                    continue;
                }
                out.push(Arc::clone(&entry.item));
                if out.len() >= q.limit {
                    break;
                }
            }
            return Ok(out);
        }

        // Fast path 1.5: Pure entity / semantic filter query with selective entity posting list (<5µs!)
        if q.terms.is_empty() && regex.is_none() && q.vault != Some(true) {
            if let Some(driver) = self.rarest_entity_list(q) {
                let threshold = (self.recency_order.len() / 5).max(q.limit.saturating_add(q.offset).saturating_mul(4));
                if driver.len() < threshold {
                    let mut matched = Vec::with_capacity(driver.len().min(q.limit));
                    for &slot in driver {
                        let Some(entry) = self.slots[slot as usize].as_ref() else {
                            continue;
                        };
                        if matches_predicates(entry, q, include_vault, include_sensitive) {
                            matched.push(&entry.item);
                        }
                    }
                    matched.sort_unstable_by(|a, b| (b.last_used_at, b.id).cmp(&(a.last_used_at, a.id)));
                    return Ok(matched
                        .into_iter()
                        .skip(q.offset)
                        .take(q.limit)
                        .cloned()
                        .collect());
                }
            }
            return self.scan_recent(q, include_vault, include_sensitive, &[], None);
        }

        // Build per-term matchers (strict + separator-normalized + Pinyin flag, zero extra heap alloc for Finder!)
        let term_specs: Vec<TermSpec> = q.terms.iter().map(|t| TermSpec::new(t)).collect();
        let matchers: Vec<TermMatcher<'_>> = term_specs.iter().map(TermMatcher::from_spec).collect();
        let regex_literal = q
            .regex_pattern
            .as_deref()
            .and_then(extract_required_literal_from_regex);

        // Fast path 2: Inverted Bigram + Pinyin Bigram + Entity Posting List lookup with multi-bigram intersection!
        if q.vault != Some(true) && (!matchers.is_empty() || regex_literal.is_some()) {
            let mut best_driver: Option<DriverPlan<'_>> = None;
            let mut text_intersect_lists: Vec<&[u32]> = Vec::new();
            let mut impossible = false;

            if let Some(elist) = self.rarest_entity_list(q) {
                best_driver = Some(DriverPlan::Single(elist));
            }

            if let Some(ref lit) = regex_literal {
                let lit_lower = lit.to_lowercase();
                let mut lit_lists = Vec::new();
                if self.collect_text_postings(&lit_lower, &mut lit_lists) {
                    lit_lists.sort_unstable_by_key(|l| l.len());
                    consider_driver(&mut best_driver, DriverPlan::Single(lit_lists[0]));
                    text_intersect_lists.extend(lit_lists.into_iter().take(4));
                } else {
                    impossible = true;
                }
            }

            if !impossible {
                for m in &matchers {
                    if m.spec.raw_lower.chars().count() < 2 {
                        continue;
                    }
                    let mut raw_lists: Vec<&[u32]> = Vec::new();
                    let raw_ok = self.collect_text_postings(&m.spec.raw_lower, &mut raw_lists);
                    if raw_ok {
                        raw_lists.sort_unstable_by_key(|l| l.len());
                    }
                    let text_list = raw_ok.then(|| raw_lists[0]);

                    let norm_list = m
                        .spec
                        .norm_lower
                        .as_deref()
                        .filter(|n| n.chars().count() >= 2)
                        .and_then(|n| self.shortest_text_posting(n));
                    let py_list = if m.spec.is_pinyin {
                        self.shortest_pinyin_posting(&m.spec.raw_lower)
                    } else {
                        None
                    };

                    // If this term can ONLY match via raw text (no norm/pinyin alternatives),
                    // every bigram of this term is a mandatory intersection filter (Lucene rare-term intersection!).
                    if raw_ok && norm_list.is_none() && py_list.is_none() {
                        text_intersect_lists.extend(raw_lists.iter().copied().take(4));
                    }

                    let plan = match (text_list, norm_list, py_list) {
                        (None, None, None) => {
                            impossible = true;
                            break;
                        }
                        (Some(a), None, None) | (None, Some(a), None) | (None, None, Some(a)) => {
                            DriverPlan::Single(a)
                        }
                        (Some(a), Some(b), None)
                        | (Some(a), None, Some(b))
                        | (None, Some(a), Some(b)) => DriverPlan::Union2(a, b),
                        (Some(a), Some(b), Some(c)) => DriverPlan::Union3(a, b, c),
                    };
                    consider_driver(&mut best_driver, plan);
                }
            }

            if impossible {
                if q.offset == 0 && regex.is_none() && can_try_fuzzy(&term_specs) {
                    return Ok(self.fuzzy_fallback(
                        q,
                        include_vault,
                        include_sensitive,
                        &matchers,
                    ));
                }
                return Ok(Vec::new());
            }

            if let Some(driver) = best_driver {
                let est_len = driver.len();
                if est_len > q.limit.saturating_add(q.offset).saturating_mul(4)
                    && est_len >= self.recency_order.len() / 5
                {
                    let res = self.scan_recent(
                        q,
                        include_vault,
                        include_sensitive,
                        &matchers,
                        regex.as_ref(),
                    )?;
                    if res.is_empty() && q.offset == 0 && regex.is_none() && can_try_fuzzy(&term_specs)
                    {
                        return Ok(self.fuzzy_fallback(
                            q,
                            include_vault,
                            include_sensitive,
                            &matchers,
                        ));
                    }
                    return Ok(res);
                }

                let mut candidates: Vec<u32> = Vec::with_capacity(est_len);
                driver.collect_into(&mut candidates);

                // Multi-bigram intersection (Lucene rare-term pruning: shrinks e.g. "report/49152" from ~1500 to ~1 slot!)
                if candidates.len() > 64 && !text_intersect_lists.is_empty() {
                    text_intersect_lists.sort_unstable_by_key(|l| l.len());
                    let driver_ptr = match driver {
                        DriverPlan::Single(a) => Some(a.as_ptr()),
                        _ => None,
                    };
                    let mut intersected = 0usize;
                    for other in text_intersect_lists {
                        if driver_ptr == Some(other.as_ptr()) {
                            continue;
                        }
                        if other.len() <= 4096 {
                            let set: FxHashSet<u32> = other.iter().copied().collect();
                            candidates.retain(|s| set.contains(s));
                            intersected += 1;
                        }
                        if candidates.len() <= 32 || intersected >= 3 {
                            break;
                        }
                    }
                }

                let mut matched = Vec::with_capacity(candidates.len().min(q.limit));
                for slot in candidates {
                    let Some(entry) = self.slots[slot as usize].as_ref() else {
                        continue;
                    };
                    if entry.item.is_encrypted {
                        continue;
                    }
                    if !matches_predicates(entry, q, include_vault, include_sensitive) {
                        continue;
                    }
                    if !matchers.iter().all(|m| m.matches_entry(entry)) {
                        continue;
                    }
                    if let Some(ref re) = regex {
                        if !regex_matches_entry(entry, re) {
                            continue;
                        }
                    }
                    matched.push(&entry.item);
                }

                if matched.is_empty()
                    && q.offset == 0
                    && regex.is_none()
                    && can_try_fuzzy(&term_specs)
                {
                    return Ok(self.fuzzy_fallback(
                        q,
                        include_vault,
                        include_sensitive,
                        &matchers,
                    ));
                }

                matched.sort_unstable_by(|a, b| (b.last_used_at, b.id).cmp(&(a.last_used_at, a.id)));
                return Ok(matched
                    .into_iter()
                    .skip(q.offset)
                    .take(q.limit)
                    .cloned()
                    .collect());
            }
        }

        let res = self.scan_recent(
            q,
            include_vault,
            include_sensitive,
            &matchers,
            regex.as_ref(),
        )?;
        if res.is_empty()
            && q.offset == 0
            && regex.is_none()
            && q.vault != Some(true)
            && can_try_fuzzy(&term_specs)
        {
            return Ok(self.fuzzy_fallback(q, include_vault, include_sensitive, &matchers));
        }
        Ok(res)
    }

    fn rarest_entity_list(&self, q: &ParsedQuery) -> Option<&[u32]> {
        let mut mask = q.required_entities;
        if q.color_filter.is_some() && q.color_strict {
            mask |= entity_bits::COLOR;
        }
        if mask == 0 {
            return None;
        }
        let mut best: Option<&[u32]> = None;
        while mask != 0 {
            let b = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if b < entity_bits::COUNT {
                let slice = self.entity_slots[b].as_slice();
                if best.is_none_or(|cur| slice.len() < cur.len()) {
                    best = Some(slice);
                }
            }
        }
        best
    }

    fn collect_text_postings<'a>(&'a self, lower: &str, out: &mut Vec<&'a [u32]>) -> bool {
        let mut prev: Option<char> = None;
        let mut seen_any = false;
        for ch in lower.chars() {
            if let Some(p) = prev {
                seen_any = true;
                let bg = pack_bigram(p, ch);
                match self.bigrams.get(&bg) {
                    Some(list) if !list.is_empty() => out.push(list.as_slice()),
                    _ => return false,
                }
            }
            prev = Some(ch);
        }
        seen_any
    }

    fn shortest_text_posting(&self, lower: &str) -> Option<&[u32]> {
        let mut prev: Option<char> = None;
        let mut best: Option<&[u32]> = None;
        let mut seen_any = false;
        for ch in lower.chars() {
            if let Some(p) = prev {
                seen_any = true;
                let bg = pack_bigram(p, ch);
                match self.bigrams.get(&bg) {
                    Some(list) if !list.is_empty() => {
                        if best.is_none_or(|cur| list.len() < cur.len()) {
                            best = Some(list.as_slice());
                        }
                    }
                    _ => return None,
                }
            }
            prev = Some(ch);
        }
        if seen_any { best } else { None }
    }

    fn shortest_pinyin_posting(&self, lower: &str) -> Option<&[u32]> {
        let bytes = lower.as_bytes();
        if bytes.len() < 2 {
            return None;
        }
        let mut best: Option<&[u32]> = None;
        for w in bytes.windows(2) {
            let idx = pinyin::ascii_bigram_index(w[0], w[1])?;
            let list = &self.pinyin_bigrams[idx];
            if list.is_empty() {
                return None;
            }
            if best.is_none_or(|cur| list.len() < cur.len()) {
                best = Some(list.as_slice());
            }
        }
        best
    }

    fn scan_recent(
        &self,
        q: &ParsedQuery,
        include_vault: bool,
        include_sensitive: bool,
        matchers: &[TermMatcher<'_>],
        regex: Option<&regex::Regex>,
    ) -> Result<Vec<Arc<ClipItem>>> {
        let mut out = Vec::with_capacity(q.limit);
        let mut skipped = 0usize;
        for &slot in &self.recency_order {
            let Some(entry) = self.slots[slot as usize].as_ref() else {
                continue;
            };
            if !matches_predicates(entry, q, include_vault, include_sensitive) {
                continue;
            }
            if !matchers.is_empty() {
                if entry.item.is_encrypted {
                    continue;
                }
                if !matchers.iter().all(|m| m.matches_entry(entry)) {
                    continue;
                }
            }
            if let Some(ref re) = regex {
                if entry.item.is_encrypted || !regex_matches_entry(entry, re) {
                    continue;
                }
            }
            if skipped < q.offset {
                skipped += 1;
                continue;
            }
            out.push(Arc::clone(&entry.item));
            if out.len() >= q.limit {
                break;
            }
        }
        Ok(out)
    }

    /// Bounded typo-tolerant & subsequence fallback (runs ONLY when strict/norm/pinyin returns 0 hits).
    fn fuzzy_fallback(
        &self,
        q: &ParsedQuery,
        include_vault: bool,
        include_sensitive: bool,
        matchers: &[TermMatcher<'_>],
    ) -> Vec<Arc<ClipItem>> {
        const MAX_FUZZY_SCAN: usize = 2_000;
        let max_hits = q.limit.min(16);
        let mut out = Vec::with_capacity(max_hits);
        for &slot in self.recency_order.iter().take(MAX_FUZZY_SCAN) {
            let Some(entry) = self.slots[slot as usize].as_ref() else {
                continue;
            };
            if entry.item.is_encrypted || entry.item.is_sensitive {
                continue;
            }
            if !matches_predicates(entry, q, include_vault, include_sensitive) {
                continue;
            }
            if matchers
                .iter()
                .all(|m| m.matches_entry(entry) || fuzzy_matches_term(entry, m))
            {
                out.push(Arc::clone(&entry.item));
                if out.len() >= max_hits {
                    break;
                }
            }
        }
        out
    }

    fn remove_slot_internal(&mut self, slot: u32) {
        self.remove_from_orders(slot);
        if let Some(old) = self.slots[slot as usize].take() {
            self.sub_counters(&old.item);
            if !old.item.is_encrypted {
                for &bg in &old.bigrams {
                    if let Some(list) = self.bigrams.get_mut(&bg) {
                        if let Some(pos) = list.iter().position(|&s| s == slot) {
                            list.swap_remove(pos);
                        }
                    }
                }
                if !old.pinyin_syllables.is_empty() || !old.pinyin_initials.is_empty() {
                    let mut bits = [0u64; 11];
                    pinyin::collect_pinyin_bigrams(
                        &old.pinyin_syllables,
                        &old.pinyin_initials,
                        &mut bits,
                    );
                    for (word_idx, mut word) in bits.into_iter().enumerate() {
                        while word != 0 {
                            let b = word.trailing_zeros() as usize;
                            word &= word - 1;
                            let idx = (word_idx << 6) | b;
                            if idx < 676 {
                                let list = &mut self.pinyin_bigrams[idx];
                                if let Some(pos) = list.iter().position(|&s| s == slot) {
                                    list.swap_remove(pos);
                                }
                            }
                        }
                    }
                }
                let mut eb = old.entities;
                while eb != 0 {
                    let b = eb.trailing_zeros() as usize;
                    eb &= eb - 1;
                    if b < entity_bits::COUNT {
                        let list = &mut self.entity_slots[b];
                        if let Some(pos) = list.iter().position(|&s| s == slot) {
                            list.swap_remove(pos);
                        }
                    }
                }
            }
        }
    }

    fn remove_from_orders(&mut self, slot: u32) {
        self.filtered.get_mut().invalidate();
        let slots = &self.slots;
        let item = &slots[slot as usize].as_ref().unwrap().item;
        let remove = |v: &mut Vec<u32>, pin_first: bool| {
            let key = (pin_first && item.pinned, item.last_used_at, item.id);
            let pos = v.partition_point(|&s| {
                let other = &slots[s as usize].as_ref().unwrap().item;
                (pin_first && other.pinned, other.last_used_at, other.id) > key
            });
            debug_assert_eq!(v.get(pos), Some(&slot));
            v.remove(pos);
        };
        remove(&mut self.feed_order, true);
        remove(&mut self.recency_order, false);
        for tab in memberships(slots[slot as usize].as_ref().unwrap()) {
            remove(&mut self.tabs[tab], tab == ORDINARY);
        }
    }

    fn insert_into_orders(&mut self, slot: u32) {
        self.filtered.get_mut().invalidate();
        let Some(entry) = self.slots[slot as usize].as_ref() else {
            return;
        };
        let key_feed = (entry.item.pinned, entry.item.last_used_at, entry.item.id);
        let key_rec = (entry.item.last_used_at, entry.item.id);

        let pos_rec = self.recency_order.partition_point(|&s| {
            self.slots[s as usize]
                .as_ref()
                .map(|e| (e.item.last_used_at, e.item.id) > key_rec)
                .unwrap_or(false)
        });
        self.recency_order.insert(pos_rec, slot);

        let pos_feed = self.feed_order.partition_point(|&s| {
            self.slots[s as usize]
                .as_ref()
                .map(|e| (e.item.pinned, e.item.last_used_at, e.item.id) > key_feed)
                .unwrap_or(false)
        });
        self.feed_order.insert(pos_feed, slot);
        for tab in memberships(entry) {
            let pin_first = tab == ORDINARY;
            let key = (
                pin_first && entry.item.pinned,
                entry.item.last_used_at,
                entry.item.id,
            );
            let pos = self.tabs[tab].partition_point(|&s| {
                let other = &self.slots[s as usize].as_ref().unwrap().item;
                (pin_first && other.pinned, other.last_used_at, other.id) > key
            });
            self.tabs[tab].insert(pos, slot);
        }
    }

    fn resort_orders(&mut self) {
        let slots = &self.slots;
        self.feed_order.sort_unstable_by(|&a, &b| {
            let ea = slots[a as usize].as_ref().unwrap();
            let eb = slots[b as usize].as_ref().unwrap();
            (eb.item.pinned, eb.item.last_used_at, eb.item.id).cmp(&(
                ea.item.pinned,
                ea.item.last_used_at,
                ea.item.id,
            ))
        });
        self.recency_order.sort_unstable_by(|&a, &b| {
            let ea = slots[a as usize].as_ref().unwrap();
            let eb = slots[b as usize].as_ref().unwrap();
            (eb.item.last_used_at, eb.item.id).cmp(&(ea.item.last_used_at, ea.item.id))
        });
    }

    fn add_counters(&mut self, item: &ClipItem) {
        self.counters.total_items += 1;
        if item.pinned {
            self.counters.pinned_items += 1;
        }
        if item.is_encrypted {
            self.counters.vault_items += 1;
        }
        match item.kind {
            ItemKind::Image => self.counters.image_items += 1,
            ItemKind::Files => self.counters.file_items += 1,
            _ => {}
        }
        for f in &item.formats {
            self.counters.cas_raw_bytes = self.counters.cas_raw_bytes.saturating_add(f.raw_size);
        }
    }

    fn sub_counters(&mut self, item: &ClipItem) {
        self.counters.total_items = self.counters.total_items.saturating_sub(1);
        if item.pinned {
            self.counters.pinned_items = self.counters.pinned_items.saturating_sub(1);
        }
        if item.is_encrypted {
            self.counters.vault_items = self.counters.vault_items.saturating_sub(1);
        }
        match item.kind {
            ItemKind::Image => {
                self.counters.image_items = self.counters.image_items.saturating_sub(1)
            }
            ItemKind::Files => {
                self.counters.file_items = self.counters.file_items.saturating_sub(1)
            }
            _ => {}
        }
        for f in &item.formats {
            self.counters.cas_raw_bytes = self.counters.cas_raw_bytes.saturating_sub(f.raw_size);
        }
    }
}

#[derive(Clone, Copy)]
enum DriverPlan<'a> {
    Single(&'a [u32]),
    Union2(&'a [u32], &'a [u32]),
    Union3(&'a [u32], &'a [u32], &'a [u32]),
}

impl<'a> DriverPlan<'a> {
    fn len(self) -> usize {
        match self {
            Self::Single(a) => a.len(),
            Self::Union2(a, b) => a.len() + b.len(),
            Self::Union3(a, b, c) => a.len() + b.len() + c.len(),
        }
    }

    fn collect_into(self, out: &mut Vec<u32>) {
        match self {
            Self::Single(a) => out.extend_from_slice(a),
            Self::Union2(a, b) => {
                out.extend_from_slice(a);
                out.extend_from_slice(b);
                out.sort_unstable();
                out.dedup();
            }
            Self::Union3(a, b, c) => {
                out.extend_from_slice(a);
                out.extend_from_slice(b);
                out.extend_from_slice(c);
                out.sort_unstable();
                out.dedup();
            }
        }
    }
}

fn consider_driver<'a>(best: &mut Option<DriverPlan<'a>>, cand: DriverPlan<'a>) {
    if best.is_none_or(|cur| cand.len() < cur.len()) {
        *best = Some(cand);
    }
}

struct TermSpec {
    raw_lower: String,
    norm_lower: Option<String>,
    is_pinyin: bool,
}

impl TermSpec {
    fn new(term: &str) -> Self {
        let raw_lower = term.to_lowercase();
        let stripped = normalize_query_token(&raw_lower);
        let norm_lower = (stripped != raw_lower && !stripped.is_empty()).then_some(stripped);
        let is_pinyin = pinyin::is_pinyin_query(&raw_lower);
        Self {
            raw_lower,
            norm_lower,
            is_pinyin,
        }
    }
}

struct TermMatcher<'a> {
    spec: &'a TermSpec,
    finder_raw: memmem::Finder<'a>,
    finder_norm: Option<memmem::Finder<'a>>,
}

impl<'a> TermMatcher<'a> {
    fn from_spec(spec: &'a TermSpec) -> Self {
        let finder_raw = memmem::Finder::new(spec.raw_lower.as_bytes());
        let finder_norm = spec
            .norm_lower
            .as_deref()
            .map(|n| memmem::Finder::new(n.as_bytes()));
        Self {
            spec,
            finder_raw,
            finder_norm,
        }
    }

    #[inline]
    fn matches_entry(&self, entry: &IndexedEntry) -> bool {
        let hay = entry.haystack_lower.as_bytes();
        if self.finder_raw.find(hay).is_some() {
            return true;
        }
        if !entry.norm_compact.is_empty() {
            let norm_hay = entry.norm_compact.as_bytes();
            if self.finder_raw.find(norm_hay).is_some() {
                return true;
            }
            if let Some(ref fnm) = self.finder_norm {
                if fnm.find(norm_hay).is_some() {
                    return true;
                }
            }
        }
        if let Some(ref fnm) = self.finder_norm {
            if fnm.find(hay).is_some() {
                return true;
            }
        }
        if self.spec.is_pinyin
            && pinyin::matches_pinyin(
                &entry.pinyin_syllables,
                &entry.pinyin_initials,
                &self.spec.raw_lower,
            )
        {
            return true;
        }
        false
    }
}

fn regex_matches_entry(entry: &IndexedEntry, re: &regex::Regex) -> bool {
    // SECURITY INVARIANT: Never run regex against raw Vault or sensitive/2FA secret text!
    if entry.item.is_encrypted {
        return false;
    }
    if entry.item.is_sensitive || auth_preview::is_auth_link(&entry.item.preview_text) {
        return re.is_match(&entry.haystack_lower);
    }
    re.is_match(&entry.item.preview_text)
}

fn normalize_query_token(lower: &str) -> String {
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        if matches!(ch, ',' | '_' | '-' | '#' | ' ' | '¥' | '￥' | '$') {
            continue;
        }
        out.push(ch);
    }
    out
}

fn can_try_fuzzy(specs: &[TermSpec]) -> bool {
    !specs.is_empty()
        && specs.iter().any(|m| m.raw_lower.chars().count() >= 3)
        && specs.iter().all(|m| m.raw_lower.chars().count() >= 2)
}

fn fuzzy_matches_term(entry: &IndexedEntry, m: &TermMatcher<'_>) -> bool {
    let q = m.spec.norm_lower.as_deref().unwrap_or(&m.spec.raw_lower);
    let q_chars: Vec<char> = q.chars().collect();
    if q_chars.len() < 3 {
        return false;
    }

    // 1. ASCII alphabetic typo match (Damerau-Levenshtein edit distance 1 for len 4..=7, <=2 for len >= 8)
    // Skip pure-numeric or mostly-numeric IDs so "report/49152" never matches "report/49151".
    let alpha_count = q.bytes().filter(|b| b.is_ascii_alphabetic()).count();
    if q.is_ascii() && q.len() >= 4 && alpha_count * 2 >= q.len() {
        let max_dist = if q.len() >= 8 { 2 } else { 1 };
        let qb = q.as_bytes();
        // Check words in haystack_lower and norm_compact (pure-byte ASCII scan skips UTF-8 CJK bytes in 1 cycle!)
        for src in [entry.haystack_lower.as_str(), entry.norm_compact.as_str()] {
            let sb = src.as_bytes();
            let mut p = 0;
            while p < sb.len() {
                while p < sb.len() && !sb[p].is_ascii_alphanumeric() {
                    p += 1;
                }
                let start = p;
                while p < sb.len() && sb[p].is_ascii_alphanumeric() {
                    p += 1;
                }
                let wlen = p - start;
                if wlen < 4 || wlen > 48 || wlen.abs_diff(qb.len()) > max_dist {
                    continue;
                }
                let wb = &sb[start..p];
                if wb[0] != qb[0] && wb.get(1) != Some(&qb[0]) && qb.get(1) != Some(&wb[0]) {
                    continue;
                }
                if damerau_levenshtein_bounded(qb, wb, max_dist) <= max_dist
                    && !differs_only_in_digits(qb, wb)
                {
                    return true;
                }
            }
        }
        // Check Pinyin typo rescue (zero heap alloc; e.g. "baoxaio" -> "baoxiao" for "报销")
        if !entry.pinyin_syllables.is_empty()
            && qb.len() <= 24
            && qb.iter().all(|b| b.is_ascii_lowercase())
            && !has_non_pinyin_cluster(qb)
        {
            let mut buf = [0u8; 40];
            for seg in entry.pinyin_syllables.split('|') {
                let mut starts = [0usize; 32];
                let mut ends = [0usize; 32];
                let mut ntok = 0usize;
                let sb = seg.as_bytes();
                let mut p = 0;
                while p < sb.len() && ntok < 32 {
                    while p < sb.len() && sb[p] == b' ' {
                        p += 1;
                    }
                    if p >= sb.len() {
                        break;
                    }
                    let s = p;
                    let mut e = p;
                    while e < sb.len() && sb[e] != b' ' && sb[e] != b'/' {
                        e += 1;
                    }
                    while p < sb.len() && sb[p] != b' ' {
                        p += 1;
                    }
                    if e > s {
                        starts[ntok] = s;
                        ends[ntok] = e;
                        ntok += 1;
                    }
                }
                for i in 0..ntok {
                    // Quick first-byte filter: first or second byte of query must match start of syllable i
                    let s0 = sb[starts[i]];
                    if s0 != qb[0] && qb.get(1) != Some(&s0) && sb.get(starts[i] + 1) != Some(&qb[0])
                    {
                        continue;
                    }
                    let mut len = 0usize;
                    for j in i..ntok.min(i + 6) {
                        let slice = &sb[starts[j]..ends[j]];
                        if len + slice.len() > buf.len() {
                            break;
                        }
                        buf[len..len + slice.len()].copy_from_slice(slice);
                        len += slice.len();
                        if len >= 4 && len.abs_diff(qb.len()) <= max_dist {
                            if damerau_levenshtein_bounded(qb, &buf[..len], max_dist) <= max_dist {
                                return true;
                            }
                        }
                        if len > qb.len() + max_dist {
                            break;
                        }
                    }
                }
            }
        }
    }

    // 2. Tight ordered-subsequence match for CJK / mixed terms (e.g. "2026Q3汇总" -> "2026年Q3季度汇总")
    if !q.is_ascii() && q_chars.len() >= 3 {
        let hay_chars: Vec<char> = entry
            .haystack_lower
            .chars()
            .take(512)
            .collect();
        if tight_subsequence_match(&hay_chars, &q_chars, 4) {
            return true;
        }
    }

    false
}

fn has_non_pinyin_cluster(qb: &[u8]) -> bool {
    // Must contain at least one vowel/y/v and avoid English consonant clusters impossible in Mandarin Pinyin (even with 1 typo).
    let vowels = qb
        .iter()
        .filter(|&&b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'v' | b'y'))
        .count();
    if vowels == 0 {
        return true;
    }
    // Check 3+ consecutive non-nasal consonants (e.g. "str", "sql", "tgr", "scr")
    let mut run = 0usize;
    for &b in qb {
        if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'v' | b'y' | b'n' | b'g' | b'h') {
            run = 0;
        } else {
            run += 1;
            if run >= 3 {
                return true;
            }
        }
    }
    false
}

fn differs_only_in_digits(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut saw_diff = false;
    for (&x, &y) in a.iter().zip(b.iter()) {
        if x != y {
            saw_diff = true;
            if !(x.is_ascii_digit() && y.is_ascii_digit()) {
                return false;
            }
        }
    }
    saw_diff
}

fn damerau_levenshtein_bounded(a: &[u8], b: &[u8], max_dist: usize) -> usize {
    let m = a.len();
    let n = b.len();
    if m.abs_diff(n) > max_dist {
        return max_dist + 1;
    }
    let mut prev2 = [0usize; 64];
    let mut prev1 = [0usize; 64];
    let mut cur = [0usize; 64];
    if m >= 64 || n >= 64 {
        return max_dist + 1;
    }
    for j in 0..=n {
        prev1[j] = j;
    }
    for i in 1..=m {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut val = (prev1[j] + 1)
                .min(cur[j - 1] + 1)
                .min(prev1[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                val = val.min(prev2[j - 2] + 1);
            }
            cur[j] = val;
            if val < row_min {
                row_min = val;
            }
        }
        if row_min > max_dist {
            return max_dist + 1;
        }
        prev2[..=n].copy_from_slice(&prev1[..=n]);
        prev1[..=n].copy_from_slice(&cur[..=n]);
    }
    prev1[n]
}

fn tight_subsequence_match(hay: &[char], needle: &[char], max_slack: usize) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let max_span = needle.len() + max_slack;
    for start in 0..hay.len() {
        if hay[start] != needle[0] {
            continue;
        }
        let end_bound = (start + max_span).min(hay.len());
        let mut ni = 1;
        for &ch in &hay[start + 1..end_bound] {
            if ch == '\0' {
                break;
            }
            if ch == needle[ni] {
                ni += 1;
                if ni == needle.len() {
                    return true;
                }
            }
        }
    }
    false
}

/// Public helper used by `ClipStore::search_sqlite` and `explain_item_match` so hot index & readonly SQLite share identical semantics!
pub(crate) fn entry_matches_query(
    entry: &IndexedEntry,
    q: &ParsedQuery,
    include_vault: bool,
    include_sensitive: bool,
    regex: Option<&regex::Regex>,
) -> bool {
    if !matches_predicates(entry, q, include_vault, include_sensitive) {
        return false;
    }
    if !q.terms.is_empty() {
        if entry.item.is_encrypted {
            return false;
        }
        let specs: Vec<TermSpec> = q.terms.iter().map(|t| TermSpec::new(t)).collect();
        let matchers: Vec<TermMatcher<'_>> = specs.iter().map(TermMatcher::from_spec).collect();
        if !matchers.iter().all(|m| m.matches_entry(entry)) {
            return false;
        }
    }
    if let Some(re) = regex {
        if !regex_matches_entry(entry, re) {
            return false;
        }
    }
    true
}

pub(crate) fn build_entry(item: ClipItem) -> IndexedEntry {
    let app_lower = item
        .source_app
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let app_groups = classify_app_groups(&app_lower);
    let group_lower = item.group_name.as_deref().unwrap_or("").to_lowercase();
    let tags_lower = item.tags.join(" ").to_lowercase();
    let categories = category_bits(&item);

    // 1. Strict Vault isolation: never populate plaintext haystack, entities, numbers, pinyin, or bigrams!
    if item.is_encrypted {
        return IndexedEntry {
            categories: 0,
            entities: 0,
            color_family: 0,
            app_groups,
            item: Arc::new(item),
            app_lower,
            group_lower,
            tags_lower,
            haystack_lower: String::new(),
            norm_compact: String::new(),
            pinyin_syllables: String::new(),
            pinyin_initials: String::new(),
            numbers: Vec::new(),
            bigrams: Vec::new(),
        };
    }

    // 2. Strict Sensitive / 2FA secret isolation: NEVER index raw secret bytes or otpauth account/secret!
    let is_auth = auth_preview::is_auth_link(&item.preview_text);
    if item.is_sensitive || is_auth {
        let mut hay = String::with_capacity(app_lower.len() + tags_lower.len() + 32);
        let mut entities = 0u32;
        if is_auth {
            entities |= entity_bits::OTP;
            if let Some(desc) = auth_preview::describe(&item.preview_text) {
                hay.push_str(&desc.title.to_lowercase());
                hay.push('\0');
            }
            hay.push_str("2fa\0otp");
        } else if item.meta.is_jwt {
            hay.push_str("jwt");
        }
        if !app_lower.is_empty() {
            if !hay.is_empty() {
                hay.push('\0');
            }
            hay.push_str(&app_lower);
        }
        if !tags_lower.is_empty() {
            if !hay.is_empty() {
                hay.push('\0');
            }
            hay.push_str(&tags_lower);
        }
        if !group_lower.is_empty() {
            if !hay.is_empty() {
                hay.push('\0');
            }
            hay.push_str(&group_lower);
        }
        let mut bgs = Vec::new();
        collect_unique_bigrams(&hay, &mut bgs);
        let (py_syl, py_init) = encode_entry_pinyin(&hay, item.kind, app_groups);
        return IndexedEntry {
            categories,
            entities,
            color_family: 0,
            app_groups,
            item: Arc::new(item),
            app_lower,
            group_lower,
            tags_lower,
            haystack_lower: hay,
            norm_compact: String::new(),
            pinyin_syllables: py_syl,
            pinyin_initials: py_init,
            numbers: Vec::new(),
            bigrams: bgs,
        };
    }

    // 3. Ordinary item: fast single-pass semantic extraction + normalized tokens + Pinyin!
    let preview_lower = item.preview_text.to_lowercase();
    let sem = analyze_semantics(&item, &preview_lower, categories);

    let mut hay = String::with_capacity(
        preview_lower.len() + app_lower.len() + tags_lower.len() + sem.platform_aliases.len() * 8 + 16,
    );
    hay.push_str(&preview_lower);
    if !app_lower.is_empty() {
        hay.push('\0');
        hay.push_str(&app_lower);
    }
    if let Some(ref title) = item.window_title {
        if !title.is_empty() {
            hay.push('\0');
            hay.push_str(&title.to_lowercase());
        }
    }
    if !tags_lower.is_empty() {
        hay.push('\0');
        hay.push_str(&tags_lower);
    }
    // Multi-file previews display only the first file. Index every filename.
    for file in &item.file_entries {
        hay.push('\0');
        hay.push_str(&file.file_name.to_lowercase());
    }
    if let Some(names) = &item.meta.bulk_names {
        hay.push('\0');
        hay.push_str(names);
    }
    for alias in &sem.platform_aliases {
        hay.push('\0');
        hay.push_str(alias);
    }

    let mut bgs = Vec::new();
    collect_unique_bigrams(&hay, &mut bgs);
    if !sem.norm_compact.is_empty() {
        collect_unique_bigrams(&sem.norm_compact, &mut bgs);
        bgs.sort_unstable();
        bgs.dedup();
    }

    // Bound Pinyin encoding to first 4 KiB so giant 10,000-file bulk drops remain sub-millisecond.
    let py_slice = slice_char_boundary(&hay, 4096);
    let (py_syl, py_init) = encode_entry_pinyin(py_slice, item.kind, app_groups);

    IndexedEntry {
        categories,
        entities: sem.entities,
        color_family: sem.color_family,
        app_groups,
        item: Arc::new(item),
        app_lower,
        group_lower,
        tags_lower,
        haystack_lower: hay,
        norm_compact: sem.norm_compact,
        pinyin_syllables: py_syl,
        pinyin_initials: py_init,
        numbers: sem.numbers,
        bigrams: bgs,
    }
}

fn slice_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn encode_entry_pinyin(hay: &str, kind: ItemKind, app_groups: u16) -> (String, String) {
    let (mut syl, mut init) = pinyin::encode_text(hay);

    // Append semantic CJK recall hints (so typing `jt` matches screenshots, `wx` matches WeChat, `fs` matches Feishu, etc.)
    let mut append_hint = |cjk_syl: &str, cjk_init: &str| {
        if !syl.is_empty() {
            syl.push('|');
        }
        syl.push_str(cjk_syl);
        if !init.is_empty() {
            init.push('|');
        }
        init.push_str(cjk_init);
    };

    if kind == ItemKind::Image {
        append_hint("jie tu", "jt");
    }
    if (app_groups & app_group_bits::WECHAT) != 0 {
        append_hint("wei xin", "wx");
    }
    if (app_groups & app_group_bits::FEISHU) != 0 {
        append_hint("fei shu", "fs");
    }
    if (app_groups & app_group_bits::DINGTALK) != 0 {
        append_hint("ding ding", "dd");
    }
    if (app_groups & app_group_bits::BROWSER) != 0 {
        append_hint("liu lan qi", "llq");
    }
    if (app_groups & app_group_bits::IDE) != 0 {
        append_hint("bian ji qi", "bjq");
    }
    if (app_groups & app_group_bits::TERMINAL) != 0 {
        append_hint("zhong duan", "zd");
    }
    if (app_groups & app_group_bits::DESIGN) != 0 {
        append_hint("she ji", "sj");
    }
    if (app_groups & app_group_bits::SHEET) != 0 {
        append_hint("biao ge", "bg");
    }

    (syl, init)
}

struct SemanticScan {
    entities: u32,
    color_family: u8,
    norm_compact: String,
    numbers: Vec<f64>,
    platform_aliases: Vec<&'static str>,
}

fn push_norm(norm: &mut String, tok: &str) {
    if tok.len() < 2 {
        return;
    }
    if !norm.is_empty() {
        norm.push('\0');
    }
    norm.push_str(tok);
}

fn analyze_semantics(item: &ClipItem, preview_lower: &str, categories: u16) -> SemanticScan {
    let mut entities = 0u32;
    let mut color_family = 0u8;
    let mut norm_compact = String::new();
    let mut numbers: Vec<f64> = Vec::new();
    let mut platform_aliases: Vec<&'static str> = Vec::new();

    let raw = item.preview_text.as_str();
    let raw_scan = slice_char_boundary(raw, 4096);
    let low_scan = slice_char_boundary(preview_lower, 4096);

    // 1. Text length buckets & precomputed metadata
    if matches!(
        item.kind,
        ItemKind::Text | ItemKind::RichText | ItemKind::Snippet
    ) {
        let char_count = if item.meta.char_count > 0 {
            item.meta.char_count as usize
        } else {
            raw.chars().count()
        };
        let line_count = if item.meta.line_count > 0 {
            item.meta.line_count as usize
        } else if raw.is_empty() {
            0
        } else {
            memchr::memchr_iter(b'\n', raw.as_bytes()).count() + 1
        };
        if char_count >= 120 || raw.len() >= 180 || line_count >= 4 {
            entities |= entity_bits::LONG_TEXT;
        } else if char_count > 0 && char_count <= 40 && line_count <= 1 {
            entities |= entity_bits::SHORT_TEXT;
        }
    }

    if item.meta.unix_timestamp_ms.is_some() {
        entities |= entity_bits::TIMESTAMP;
    }

    // 2. Image geometry (横图 / 竖图 / 长图 / 方图 / 4K / 大图)
    if item.kind == ItemKind::Image {
        let (dims, raw_size) = extract_image_dims(item);
        if let Some((w, h)) = dims {
            if w > 0 && h > 0 {
                if w > h && (w as u64) * 10 >= (h as u64) * 11 {
                    entities |= entity_bits::IMG_LANDSCAPE;
                }
                if h > w && (h as u64) * 10 >= (w as u64) * 11 {
                    entities |= entity_bits::IMG_PORTRAIT;
                }
                if (h >= w.saturating_mul(2) && h >= 1000)
                    || (w >= h.saturating_mul(3) && w >= 1200)
                    || (h as u64) * 10 >= (w as u64) * 22
                {
                    entities |= entity_bits::IMG_LONG;
                }
                if (w as u64) * 11 >= (h as u64) * 10 && (h as u64) * 11 >= (w as u64) * 10 {
                    entities |= entity_bits::IMG_SQUARE;
                }
                let pixels = (w as u64) * (h as u64);
                if w.max(h) >= 3840 || pixels >= 8_000_000 {
                    entities |= entity_bits::IMG_4K | entity_bits::IMG_LARGE;
                } else if w.max(h) >= 1920 || pixels >= 2_000_000 || raw_size >= 1_000_000 {
                    entities |= entity_bits::IMG_LARGE;
                }
            }
        } else if raw_size >= 1_000_000 {
            entities |= entity_bits::IMG_LARGE;
        }
    }

    if item.kind == ItemKind::Files {
        entities |= entity_bits::PATH;
        if (categories & MediaTag::Code.bit()) != 0 {
            entities |= entity_bits::CODE;
        }
    }

    // 3. Color & HSL family (standalone or embedded CSS color)
    let color_info = if let Some(rgba) = item.meta.color_rgba {
        Some((
            rgba,
            item.meta
                .color_hex
                .clone()
                .unwrap_or_else(|| format!("#{:02X}{:02X}{:02X}", rgba[0], rgba[1], rgba[2])),
        ))
    } else if matches!(
        item.kind,
        ItemKind::Text | ItemKind::RichText | ItemKind::Snippet
    ) && raw_scan.len() <= 200
        && memchr::memchr2(b'#', b'(', raw_scan.as_bytes()).is_some()
    {
        find_embedded_color(raw_scan)
    } else {
        None
    };

    if let Some((rgba, hex)) = color_info {
        entities |= entity_bits::COLOR;
        color_family = classify_color_family(rgba) as u8;
        let hex_low = hex.to_ascii_lowercase();
        if let Some(bare) = hex_low.strip_prefix('#') {
            push_norm(&mut norm_compact, bare);
            push_norm(&mut norm_compact, &hex_low);
        }
    }

    // 4. URLs & Platform Aliases
    if item.meta.is_url
        || low_scan.contains("http://")
        || low_scan.contains("https://")
        || low_scan.contains("www.")
    {
        entities |= entity_bits::URL;
        extract_platform_aliases(low_scan, &mut platform_aliases);
    }

    // 5. Email
    if memchr::memchr(b'@', low_scan.as_bytes()).is_some() && contains_email(low_scan) {
        entities |= entity_bits::EMAIL;
    }

    // 6. File path in text
    if item.meta.is_file_path || contains_file_path(raw_scan) {
        entities |= entity_bits::PATH;
    }

    // 7. JSON
    let trimmed = raw_scan.trim();
    if item.meta.is_json
        || (trimmed.len() >= 2
            && trimmed.len() <= 65_536
            && ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']')))
            && serde_json::from_str::<serde_json::Value>(trimmed).is_ok())
    {
        entities |= entity_bits::JSON | entity_bits::CODE;
    }

    // 8. SQL, Shell commands, Code, Errors, Env keys
    if looks_like_sql(low_scan) {
        entities |= entity_bits::SQL | entity_bits::CODE;
    }
    if looks_like_shell_cmd(low_scan) {
        entities |= entity_bits::SHELL | entity_bits::CODE;
    }
    if looks_like_env_key(raw_scan) {
        entities |= entity_bits::ENV_KEY | entity_bits::CODE;
    }
    if looks_like_error_or_stack(low_scan) {
        entities |= entity_bits::ERROR;
    }
    if (entities & entity_bits::CODE) == 0 && looks_like_code(raw_scan) {
        entities |= entity_bits::CODE;
    }

    // 9. Single-pass scan for IP/CIDR, UUID, Git hash, Phone, Order/Tracking, Amounts/Percentages/Numbers, OTP, Identifiers
    scan_tokens_and_numbers(
        raw_scan,
        low_scan,
        &mut entities,
        &mut norm_compact,
        &mut numbers,
    );

    SemanticScan {
        entities,
        color_family,
        norm_compact,
        numbers,
        platform_aliases,
    }
}

fn extract_image_dims(item: &ClipItem) -> (Option<(u32, u32)>, u64) {
    if let Some(fmt) = item.formats.iter().find(|f| f.format_kind == "image") {
        let dims = fmt.width.zip(fmt.height);
        if dims.is_some() {
            return (dims, fmt.raw_size);
        }
        return (parse_dims_from_preview(&item.preview_text), fmt.raw_size);
    }
    (parse_dims_from_preview(&item.preview_text), 0)
}

fn parse_dims_from_preview(s: &str) -> Option<(u32, u32)> {
    // Parse patterns like "[图片 1920x1080]" or "3840×2160"
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let w_str = &s[start..i];
            let sep_len = if s[i..].starts_with('x') || s[i..].starts_with('X') {
                1
            } else if s[i..].starts_with('×') {
                '×'.len_utf8()
            } else {
                0
            };
            if sep_len > 0 {
                let h_start = i + sep_len;
                let mut h_end = h_start;
                while h_end < bytes.len() && bytes[h_end].is_ascii_digit() {
                    h_end += 1;
                }
                if h_end > h_start {
                    if let (Ok(w), Ok(h)) = (w_str.parse::<u32>(), s[h_start..h_end].parse::<u32>())
                    {
                        if (16..=32768).contains(&w) && (16..=32768).contains(&h) {
                            return Some((w, h));
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn extract_platform_aliases(low: &str, out: &mut Vec<&'static str>) {
    let mut push_unique = |alias: &'static str| {
        if !out.contains(&alias) {
            out.push(alias);
        }
    };
    const HOST_MAP: &[(&str, &[&str])] = &[
        ("bilibili.com", &["b站", "bilibili"]),
        ("b23.tv", &["b站", "bilibili"]),
        ("youtube.com", &["youtube", "油管"]),
        ("youtu.be", &["youtube", "油管"]),
        ("figma.com", &["figma", "设计"]),
        ("xiaohongshu.com", &["小红书", "xhs"]),
        ("xhslink.com", &["小红书", "xhs"]),
        ("douyin.com", &["抖音", "douyin"]),
        ("iesdouyin.com", &["抖音", "douyin"]),
        ("github.com", &["github"]),
        ("githubusercontent.com", &["github"]),
        ("gitlab.com", &["gitlab"]),
        ("zhihu.com", &["知乎"]),
        ("weibo.com", &["微博"]),
        ("weibo.cn", &["微博"]),
        ("weixin.qq.com", &["微信", "公众号"]),
        ("feishu.cn", &["飞书", "lark"]),
        ("larksuite.com", &["飞书", "lark"]),
        ("larkoffice.com", &["飞书", "lark"]),
        ("dingtalk.com", &["钉钉"]),
        ("notion.so", &["notion"]),
        ("notion.site", &["notion"]),
        ("taobao.com", &["淘宝"]),
        ("tmall.com", &["天猫", "淘宝"]),
        ("jd.com", &["京东"]),
        ("pinduoduo.com", &["拼多多"]),
        ("yangkeduo.com", &["拼多多"]),
        ("docs.rs", &["rust"]),
        ("crates.io", &["rust"]),
        ("stackoverflow.com", &["stackoverflow"]),
    ];

    for &(domain, aliases) in HOST_MAP {
        if low.contains(domain) {
            for &a in aliases {
                push_unique(a);
            }
        }
    }
}

fn contains_email(low: &str) -> bool {
    let bytes = low.as_bytes();
    for pos in memchr::memchr_iter(b'@', bytes) {
        if pos == 0 || pos + 4 >= bytes.len() {
            continue;
        }
        // Scan local part backwards
        let mut l = pos;
        while l > 0
            && (bytes[l - 1].is_ascii_alphanumeric()
                || matches!(bytes[l - 1], b'.' | b'_' | b'%' | b'+' | b'-'))
        {
            l -= 1;
        }
        if l == pos {
            continue;
        }
        // Avoid matching URL userinfo like `https://user@host`
        if l >= 3 && &bytes[l - 3..l] == b"://" {
            continue;
        }
        // Scan domain forwards
        let mut r = pos + 1;
        let mut dots = 0usize;
        let mut last_dot = 0usize;
        while r < bytes.len()
            && (bytes[r].is_ascii_alphanumeric() || matches!(bytes[r], b'.' | b'-'))
        {
            if bytes[r] == b'.' {
                dots += 1;
                last_dot = r;
            }
            r += 1;
        }
        if dots >= 1 && last_dot > pos + 1 {
            let tld = &bytes[last_dot + 1..r];
            if tld.len() >= 2 && tld.len() <= 16 && tld.iter().all(|b| b.is_ascii_alphabetic()) {
                return true;
            }
        }
    }
    false
}

fn contains_file_path(raw: &str) -> bool {
    let b = raw.as_bytes();
    if raw.starts_with("\\\\") && b.len() >= 5 {
        return true;
    }
    // Windows drive `C:\...` or `C:/...`
    for pos in memchr::memchr_iter(b':', b) {
        if pos >= 1
            && b[pos - 1].is_ascii_alphabetic()
            && (pos == 1 || !b[pos - 2].is_ascii_alphanumeric())
            && b.get(pos + 1).is_some_and(|&c| c == b'\\' || c == b'/')
        {
            return true;
        }
    }
    // Common Unix / WSL paths
    for prefix in ["/mnt/", "/users/", "/Users/", "/home/", "/var/", "/etc/", "/usr/", "/opt/"] {
        if raw.contains(prefix) {
            return true;
        }
    }
    false
}

fn looks_like_sql(low: &str) -> bool {
    let head = slice_char_boundary(low, 512);
    let mut has_select = false;
    let mut has_from = false;
    let mut has_insert = false;
    let mut has_into = false;
    let mut has_update = false;
    let mut has_set = false;
    let mut has_delete = false;
    let mut has_create = false;
    let mut has_alter = false;
    let mut has_drop = false;
    let mut has_table_obj = false;

    for tok in head.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        match tok {
            "select" => has_select = true,
            "from" => has_from = true,
            "insert" => has_insert = true,
            "into" => has_into = true,
            "update" => has_update = true,
            "set" => has_set = true,
            "delete" => has_delete = true,
            "create" => has_create = true,
            "alter" => has_alter = true,
            "drop" => has_drop = true,
            "table" | "index" | "view" | "database" => has_table_obj = true,
            _ => {}
        }
    }
    (has_select && has_from)
        || (has_insert && has_into)
        || (has_update && has_set)
        || (has_delete && has_from)
        || ((has_create || has_alter || has_drop) && has_table_obj)
}

fn looks_like_shell_cmd(low: &str) -> bool {
    let first_line = low.lines().next().unwrap_or("").trim();
    if first_line.is_empty() || first_line.len() > 512 {
        return false;
    }
    let mut line = first_line;
    for prompt in ["$ ", "> ", "ps> ", "# ", "sudo "] {
        if let Some(rest) = line.strip_prefix(prompt) {
            line = rest.trim_start();
        }
    }
    let Some((cmd, rest)) = line.split_once(char::is_whitespace) else {
        return false;
    };
    if rest.trim().is_empty() {
        return false;
    }
    matches!(
        cmd,
        "git"
            | "docker"
            | "docker-compose"
            | "kubectl"
            | "cargo"
            | "rustc"
            | "rustup"
            | "npm"
            | "npx"
            | "pnpm"
            | "yarn"
            | "bun"
            | "pip"
            | "pip3"
            | "uv"
            | "python"
            | "python3"
            | "node"
            | "go"
            | "curl"
            | "wget"
            | "ssh"
            | "scp"
            | "rsync"
            | "chmod"
            | "chown"
            | "systemctl"
            | "journalctl"
            | "grep"
            | "rg"
            | "awk"
            | "sed"
            | "find"
            | "tar"
            | "unzip"
            | "ffmpeg"
            | "ffprobe"
            | "adb"
            | "winget"
            | "choco"
            | "scoop"
            | "brew"
            | "apt"
            | "apt-get"
            | "yum"
            | "pacman"
            | "netstat"
            | "ping"
            | "nslookup"
            | "dig"
            | "tracert"
            | "ipconfig"
            | "ifconfig"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "wsl"
            | "ls"
            | "cd"
            | "mkdir"
            | "rm"
            | "cp"
            | "mv"
            | "cat"
            | "tail"
            | "head"
            | "ps"
            | "kill"
            | "taskkill"
            | "make"
            | "cmake"
            | "mvn"
            | "gradle"
            | "dotnet"
            | "az"
            | "aws"
            | "gcloud"
            | "terraform"
            | "helm"
            | "redis-cli"
            | "psql"
            | "mysql"
            | "sqlite3"
            | "nginx"
    )
}

fn looks_like_env_key(raw: &str) -> bool {
    for line in raw.lines().take(8) {
        let t = line.trim();
        let t = t.strip_prefix("export ").unwrap_or(t).trim_start();
        if let Some((k, v)) = t.split_once('=') {
            if !v.is_empty()
                && k.len() >= 4
                && k.len() <= 64
                && k.contains('_')
                && k.as_bytes()[0].is_ascii_uppercase()
                && k.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return true;
            }
        }
    }
    false
}

fn looks_like_error_or_stack(low: &str) -> bool {
    const SIGNALS: &[&str] = &[
        "traceback",
        "exception",
        "panicked at",
        "panic:",
        "stack trace",
        "stacktrace",
        "econnrefused",
        "econnreset",
        "etimedout",
        "enotfound",
        "enoent",
        "eacces",
        "err_",
        "syntaxerror",
        "typeerror",
        "referenceerror",
        "keyerror",
        "valueerror",
        "nullpointer",
        "segfault",
        "502 bad gateway",
        "504 gateway",
        "500 internal",
        "403 forbidden",
        "error[e",
        "fatal:",
        "errno",
    ];
    SIGNALS.iter().any(|s| low.contains(s))
}

fn looks_like_code(raw: &str) -> bool {
    const SIGNALS: &[&str] = &[
        "pub fn ",
        "async fn ",
        "fn ",
        "impl ",
        "struct ",
        "enum ",
        "def ",
        "class ",
        "function ",
        "const ",
        "let ",
        "import ",
        "export ",
        "interface ",
        "package ",
        "#include",
        " => ",
        "::",
        " -> ",
        "try {",
        "catch (",
        "<?php",
        "#!/",
    ];
    let mut hits = 0usize;
    for s in SIGNALS {
        if raw.contains(s) {
            hits += 1;
            if hits >= 1 && (s.len() >= 4 || raw.contains('\n') || raw.contains(';')) {
                return true;
            }
        }
    }
    false
}

fn scan_tokens_and_numbers(
    raw: &str,
    low: &str,
    entities: &mut u32,
    norm_compact: &mut String,
    numbers: &mut Vec<f64>,
) {
    // A. Check OTP context
    let has_otp_kw = low.contains("验证码")
        || low.contains("动态码")
        || low.contains("校验码")
        || low.contains("verification code")
        || low.contains("passcode")
        || low.contains("otp");
    let has_order_kw = low.contains("订单号")
        || low.contains("运单号")
        || low.contains("快递单号")
        || low.contains("物流单号")
        || low.contains("单号")
        || low.contains("发票号");

    // B. Scan phone-like, spaced/hyphenated tracking numbers, and embedded IPv4 addresses (including in URLs/DSNs!)
    scan_phones_and_orders(raw, low, has_order_kw, entities, norm_compact);
    if contains_embedded_ip(raw) {
        *entities |= entity_bits::IP;
    }

    // C. Scan whitespace/delimiter tokens for IP, UUID, Git hash, CamelCase/snake_case/kebab-case
    let mut seen_code_otp_digits = false;
    for tok in raw.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '"' | '\'' | '<' | '>' | '=' | '@' | '，' | '。' | '；' | '（' | '）' | '【' | '】')
    }) {
        let tok = tok.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
        if tok.is_empty() {
            continue;
        }
        // Check IPv4 / CIDR / IP:port / localhost:port
        if looks_like_ip_token(tok) {
            *entities |= entity_bits::IP;
        }
        // Check UUID (8-4-4-4-12)
        if tok.len() == 36 && is_uuid(tok.as_bytes()) {
            *entities |= entity_bits::UUID;
            push_norm(norm_compact, &tok.replace('-', "").to_ascii_lowercase());
        }
        // Check Git hash (7..=40 hex containing both digit and a..f, not color `#`)
        if (7..=40).contains(&tok.len()) && !tok.starts_with('#') && is_git_hash(tok.as_bytes()) {
            *entities |= entity_bits::GIT_HASH;
        }
        // Check 4..=8 digit OTP code when OTP context keyword is present
        if has_otp_kw
            && (4..=8).contains(&tok.len())
            && tok.bytes().all(|b| b.is_ascii_digit())
        {
            seen_code_otp_digits = true;
        }
        // Check CamelCase / snake_case / kebab-case identifiers
        if tok.len() >= 3 && tok.len() <= 80 && tok.is_ascii() {
            extract_identifier_norms(tok, norm_compact);
        }
    }
    if seen_code_otp_digits {
        *entities |= entity_bits::OTP;
    }

    // D. Scan formatted numbers, currency amounts, percentages & numeric values (skipping dates/IPs/phones/UUIDs)
    scan_amounts_and_numbers(raw, low, entities, norm_compact, numbers);
}

fn scan_phones_and_orders(
    raw: &str,
    low: &str,
    has_order_kw: bool,
    entities: &mut u32,
    norm_compact: &mut String,
) {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // 1. Check carrier/order prefix like `SF 1029 8844 7766`, `ORD-2026-0891`, `YT1234567890123`
        if bytes[i].is_ascii_alphabetic()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let p_start = i;
            let mut p_end = i;
            while p_end < bytes.len() && bytes[p_end].is_ascii_alphabetic() && p_end - p_start <= 4 {
                p_end += 1;
            }
            let prefix = &low[p_start..p_end];
            if matches!(
                prefix,
                "sf" | "yt" | "zt" | "zto" | "yd" | "sto" | "jd" | "ems" | "jt" | "dbl" | "ord"
                    | "inv" | "po" | "so" | "tk" | "no"
            ) {
                let mut j = p_end;
                let mut digits = 0usize;
                let mut compact = String::from(prefix);
                let mut had_sep = false;
                while j < bytes.len() && compact.len() < 32 {
                    let b = bytes[j];
                    if b.is_ascii_digit() {
                        digits += 1;
                        compact.push(b as char);
                        j += 1;
                    } else if matches!(b, b'-' | b'_' | b' ')
                        && bytes.get(j + 1).is_some_and(|n| n.is_ascii_digit())
                    {
                        had_sep = true;
                        j += 1;
                    } else {
                        break;
                    }
                }
                let boundary_ok = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
                if boundary_ok && digits >= 6 {
                    *entities |= entity_bits::ORDER;
                    if had_sep {
                        push_norm(norm_compact, &compact);
                        push_norm(norm_compact, &compact[prefix.len()..]);
                    }
                    i = j;
                    continue;
                }
            }
        }

        // 2. Check phone number patterns (CN mobile `138-0100-5678`, `+86 138 0100 5678`, landline `010-5555-0199`, `400-800-1234`)
        if bytes[i].is_ascii_digit() || (bytes[i] == b'+' && bytes.get(i + 1) == Some(&b'8')) {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if prev_ok {
                let start = i;
                let mut j = if bytes[i] == b'+' { i + 1 } else { i };
                let mut digits = String::with_capacity(16);
                let mut had_sep = false;
                while j < bytes.len() && digits.len() <= 16 {
                    let b = bytes[j];
                    if b.is_ascii_digit() {
                        digits.push(b as char);
                        j += 1;
                    } else if matches!(b, b'-' | b' ')
                        && bytes.get(j + 1).is_some_and(|n| n.is_ascii_digit())
                    {
                        had_sep = true;
                        j += 1;
                    } else {
                        break;
                    }
                }
                let next_ok = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
                if next_ok {
                    let db = digits.as_bytes();
                    // Chinese 11-digit mobile (optionally prefixed with 86)
                    let cn_mobile = if db.len() == 11 && db[0] == b'1' && (b'3'..=b'9').contains(&db[1]) {
                        Some(digits.as_str())
                    } else if db.len() == 13
                        && db.starts_with(b"861")
                        && (b'3'..=b'9').contains(&db[3])
                    {
                        Some(&digits[2..])
                    } else {
                        None
                    };
                    let cn_landline = had_sep
                        && ((db.len() == 10 || db.len() == 11)
                            && (db[0] == b'0' || db.starts_with(b"400") || db.starts_with(b"800")));
                    if let Some(mob) = cn_mobile {
                        *entities |= entity_bits::PHONE;
                        if had_sep || db.len() == 13 {
                            push_norm(norm_compact, mob);
                            if db.len() == 13 {
                                push_norm(norm_compact, &digits);
                            }
                        }
                        i = j;
                        continue;
                    } else if cn_landline {
                        *entities |= entity_bits::PHONE;
                        push_norm(norm_compact, &digits);
                        i = j;
                        continue;
                    } else if has_order_kw && digits.len() >= 8 {
                        *entities |= entity_bits::ORDER;
                        if had_sep {
                            push_norm(norm_compact, &digits);
                        }
                        i = j;
                        continue;
                    }
                }
                let _ = start;
            }
        }
        i += 1;
    }
}

/// Fast zero-regex scan for IPv4 addresses even inside URLs or DSNs (`postgres://demo@198.51.100.42:5432/app`).
fn contains_embedded_ip(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'.'))
        {
            let mut j = i;
            let mut octets = 0usize;
            let mut valid = true;
            while octets < 4 {
                let o_start = j;
                let mut val: u16 = 0;
                while j < bytes.len() && bytes[j].is_ascii_digit() && j - o_start <= 3 {
                    val = val * 10 + (bytes[j] - b'0') as u16;
                    j += 1;
                }
                let o_len = j - o_start;
                if o_len == 0
                    || o_len > 3
                    || (o_len > 1 && bytes[o_start] == b'0')
                    || val > 255
                {
                    valid = false;
                    break;
                }
                octets += 1;
                if octets < 4 {
                    if bytes.get(j) == Some(&b'.') {
                        j += 1;
                    } else {
                        valid = false;
                        break;
                    }
                }
            }
            if valid
                && octets == 4
                && bytes
                    .get(j)
                    .is_none_or(|&b| !b.is_ascii_alphanumeric() && b != b'.')
            {
                return true;
            }
            i = j.max(i + 1);
            continue;
        }
        i += 1;
    }
    false
}

fn looks_like_ip_token(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    if let Some(port) = lower.strip_prefix("localhost:") {
        return !port.is_empty() && port.parse::<u16>().is_ok();
    }
    if lower == "::1" || (lower.starts_with('[') && lower.contains("::")) {
        return true;
    }
    // Strip optional CIDR `/24` or port `:8080`
    let base = if let Some((ip, cidr)) = tok.split_once('/') {
        if cidr.parse::<u8>().ok().is_none_or(|c| c > 32) {
            return false;
        }
        ip
    } else if let Some((ip, port)) = tok.split_once(':') {
        if port.is_empty() || port.parse::<u16>().is_err() {
            return false;
        }
        ip
    } else {
        tok
    };
    let mut parts = base.split('.');
    let mut count = 0usize;
    for p in &mut parts {
        if p.is_empty() || p.len() > 3 || (p.len() > 1 && p.starts_with('0')) {
            return false;
        }
        if p.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_uuid(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_git_hash(b: &[u8]) -> bool {
    let mut has_digit = false;
    let mut has_alpha = false;
    for &c in b {
        if c.is_ascii_digit() {
            has_digit = true;
        } else if (b'a'..=b'f').contains(&c) {
            has_alpha = true;
        } else {
            return false;
        }
    }
    has_digit && has_alpha
}

fn extract_identifier_norms(tok: &str, norm_compact: &mut String) {
    let bytes = tok.as_bytes();
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return;
    }
    let has_sep = bytes.contains(&b'_') || bytes.contains(&b'-');
    let has_camel = bytes
        .windows(2)
        .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
    if !has_sep && !has_camel {
        return;
    }
    // Must contain at least 2 ASCII letters (skip pure dates like `2026-12-15` and phone numbers `138-0100-5678`)
    let alpha_cnt = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count();
    if alpha_cnt < 2 {
        return;
    }

    // 1. Separator-stripped flattened lowercase form (`get_user_info` -> `getuserinfo`)
    if has_sep {
        let mut flat = String::with_capacity(tok.len());
        for &b in bytes {
            if b != b'_' && b != b'-' {
                flat.push((b as char).to_ascii_lowercase());
            }
        }
        if flat.len() >= 3 {
            push_norm(norm_compact, &flat);
        }
    }

    // 2. CamelCase / snake_case / kebab-case initials (`createOrderInvoiceDTO` -> `coid`, `user_auth_token` -> `uat`)
    let mut initials = String::new();
    for i in 0..bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_alphanumeric() {
            continue;
        }
        let is_start = if i == 0 {
            true
        } else {
            let prev = bytes[i - 1];
            prev == b'_'
                || prev == b'-'
                || (prev.is_ascii_lowercase() && b.is_ascii_uppercase())
                || (prev.is_ascii_uppercase()
                    && b.is_ascii_uppercase()
                    && bytes.get(i + 1).is_some_and(|n| n.is_ascii_lowercase()))
        };
        if is_start {
            initials.push((b as char).to_ascii_lowercase());
        }
    }
    if initials.len() >= 3 && initials.len() < tok.len() {
        push_norm(norm_compact, &initials);
    }
}

fn scan_amounts_and_numbers(
    raw: &str,
    _low: &str,
    entities: &mut u32,
    norm_compact: &mut String,
    numbers: &mut Vec<f64>,
) {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        // Skip hex / identifier-embedded digits (e.g. `a1b2c3`, `v2`, `UTF8`, `#D97757`)
        if i > 0 && (bytes[i - 1].is_ascii_alphabetic() || bytes[i - 1] == b'#' || bytes[i - 1] == b'_') {
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            continue;
        }
        let start = i;
        let mut has_comma = false;
        let mut has_dot = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                i += 1;
            } else if b == b','
                && !has_dot
                && i + 3 < bytes.len()
                && bytes[i + 1].is_ascii_digit()
                && bytes[i + 2].is_ascii_digit()
                && bytes[i + 3].is_ascii_digit()
                && !bytes.get(i + 4).is_some_and(|n| n.is_ascii_digit())
            {
                has_comma = true;
                i += 1;
            } else if b == b'.' && !has_dot && bytes.get(i + 1).is_some_and(|n| n.is_ascii_digit()) {
                has_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        let end = i;

        // Skip IP addresses (`192.0.2.10`), ISO dates (`2026-12-15`), phone hyphen runs (`138-0100-5678`)
        let next_b = bytes.get(end).copied();
        let prev_b = if start > 0 { Some(bytes[start - 1]) } else { None };
        let is_ip_or_version = next_b == Some(b'.') || (prev_b == Some(b'.') && has_dot);
        let is_date_or_phone_seg = (prev_b == Some(b'-')
            && start >= 2
            && bytes[start - 2].is_ascii_digit())
            || (next_b == Some(b'-') && bytes.get(end + 1).is_some_and(|n| n.is_ascii_digit()));
        if is_ip_or_version || is_date_or_phone_seg {
            continue;
        }

        let num_str = &raw[start..end];
        let clean: String = if has_comma {
            num_str.chars().filter(|&c| c != ',').collect()
        } else {
            num_str.to_string()
        };

        // Emit comma-stripped normalized numbers so "12800" matches "¥12,800.50" in O(1)!
        if has_comma {
            push_norm(norm_compact, &clean);
            if let Some((int_part, _)) = clean.split_once('.') {
                push_norm(norm_compact, int_part);
            }
        }

        // Check currency prefix before `start` (allowing optional single space & `-`)
        let before = raw[..start].trim_end_matches([' ', '-', '+']);
        let has_currency_prefix = before.ends_with('¥')
            || before.ends_with('￥')
            || before.ends_with('$')
            || before.ends_with('€')
            || before.ends_with('£')
            || ends_with_ascii_ci(before, "rmb")
            || ends_with_ascii_ci(before, "cny")
            || ends_with_ascii_ci(before, "usd")
            || ends_with_ascii_ci(before, "hkd")
            || ends_with_ascii_ci(before, "eur");

        // Check suffix right after `end`
        let after = &raw[end..];
        let mut mult = 1.0f64;
        let mut after_unit = after;
        if let Some(rest) = after.strip_prefix("亿") {
            mult = 100_000_000.0;
            after_unit = rest;
        } else if let Some(rest) = after.strip_prefix("万") {
            mult = 10_000.0;
            after_unit = rest;
        } else if let Some(rest) = after.strip_prefix("千") {
            mult = 1_000.0;
            after_unit = rest;
        }
        let has_currency_suffix = after_unit.starts_with('元')
            || after_unit.starts_with('块')
            || after_unit.starts_with("美元")
            || after_unit.starts_with("港币")
            || after_unit.starts_with("欧元")
            || after.starts_with("万元")
            || after.starts_with("千元");
        let is_percent = after.starts_with('%') || after.starts_with('％');

        if has_currency_prefix || has_currency_suffix {
            *entities |= entity_bits::AMOUNT | entity_bits::NUMBER;
        }
        if is_percent {
            *entities |= entity_bits::PERCENT | entity_bits::NUMBER;
        }

        // Skip 11-digit standalone phone numbers / 10-or-13-digit timestamps from numeric range pollution
        let is_phone_or_ts = !has_comma
            && !has_dot
            && !has_currency_prefix
            && !has_currency_suffix
            && (clean.len() >= 10);

        if !is_phone_or_ts {
            if let Ok(mut val) = clean.parse::<f64>() {
                if val.is_finite() {
                    if start > 0 && bytes[start - 1] == b'-' {
                        val = -val;
                    }
                    val *= mult;
                    *entities |= entity_bits::NUMBER;
                    if numbers.len() < 16 {
                        numbers.push(val);
                    }
                }
            }
        }
    }
}

fn ends_with_ascii_ci(s: &str, pat: &str) -> bool {
    if s.len() < pat.len() {
        return false;
    }
    let start = s.len() - pat.len();
    if !s.is_char_boundary(start) {
        return false;
    }
    let prev_ok = start == 0 || !s.as_bytes()[start - 1].is_ascii_alphabetic();
    prev_ok && s[start..].eq_ignore_ascii_case(pat)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppGroupMatchKind {
    None,
    App,
    Semantic,
    Text,
}

#[inline]
fn classify_app_group_match(entry: &IndexedEntry, grp: &AppGroupFilter) -> AppGroupMatchKind {
    if (entry.app_groups & grp.bit) != 0 {
        return AppGroupMatchKind::App;
    }
    if grp.include_semantic {
        let sem_hit = match grp.bit {
            app_group_bits::TERMINAL => (entry.entities & entity_bits::SHELL) != 0,
            app_group_bits::DOC => {
                (entry.categories & (MediaTag::Document.bit() | MediaTag::Pdf.bit())) != 0
            }
            app_group_bits::SHEET => (entry.categories & MediaTag::Sheet.bit()) != 0,
            app_group_bits::DESIGN => {
                entry.haystack_lower.contains("figma.com")
                    || entry.haystack_lower.contains("dribbble.com")
                    || entry.haystack_lower.contains("behance.net")
            }
            app_group_bits::FEISHU => {
                entry.haystack_lower.contains("feishu.cn")
                    || entry.haystack_lower.contains("larksuite.com")
                    || entry.haystack_lower.contains("larkoffice.com")
            }
            app_group_bits::DINGTALK => entry.haystack_lower.contains("dingtalk.com"),
            _ => false,
        };
        if sem_hit {
            return AppGroupMatchKind::Semantic;
        }
    }
    if let Some(ref raw) = grp.text_fallback {
        if !entry.item.is_encrypted
            && memmem::find(entry.haystack_lower.as_bytes(), raw.as_bytes()).is_some()
        {
            return AppGroupMatchKind::Text;
        }
    }
    AppGroupMatchKind::None
}

#[inline]
fn matches_app_group(entry: &IndexedEntry, grp: &AppGroupFilter) -> bool {
    classify_app_group_match(entry, grp) != AppGroupMatchKind::None
}

#[inline]
fn matches_app_filter(entry: &IndexedEntry, q: &ParsedQuery) -> bool {
    let Some(ref app) = q.app else {
        return true;
    };
    if entry.app_lower.contains(app.as_str())
        || (app == "wechat" && entry.app_lower.contains("weixin"))
    {
        return true;
    }
    if !q.app_strict && !entry.item.is_encrypted {
        if let Some(ref raw) = q.app_raw {
            if memmem::find(entry.haystack_lower.as_bytes(), raw.as_bytes()).is_some() {
                return true;
            }
        }
    }
    false
}

#[inline]
fn matches_predicates(
    entry: &IndexedEntry,
    q: &ParsedQuery,
    include_vault: bool,
    include_sensitive: bool,
) -> bool {
    if q.since_ms.is_some_and(|t| entry.item.last_used_at < t)
        || q.before_ms.is_some_and(|t| entry.item.last_used_at >= t)
    {
        return false;
    }
    if let Some(vf) = q.vault {
        if entry.item.is_encrypted != vf {
            return false;
        }
    } else if !include_vault && entry.item.is_encrypted {
        return false;
    }
    if !include_sensitive && entry.item.is_sensitive {
        return false;
    }
    if q.hidden.active() && q.hidden.excludes(entry.item.kind) {
        return false;
    }
    if q.media_only {
        if !matches!(entry.item.kind, ItemKind::Image | ItemKind::Files) {
            return false;
        }
        if q.media_tag
            .is_some_and(|tag| entry.categories & tag.bit() == 0)
        {
            return false;
        }
    }
    if let Some(kind) = q.kind {
        if entry.item.kind != kind {
            return false;
        }
    }
    if let Some(pinned) = q.pinned {
        if entry.item.pinned != pinned {
            return false;
        }
    }
    if q.required_entities != 0 && (entry.entities & q.required_entities) != q.required_entities {
        return false;
    }
    for grp in &q.app_groups {
        if !matches_app_group(entry, grp) {
            return false;
        }
    }
    if !matches_app_filter(entry, q) {
        return false;
    }
    if let Some(ref group) = q.group {
        if entry.group_lower != group.to_lowercase() {
            return false;
        }
    }
    if let Some(ref tag) = q.tag {
        if !entry.tags_lower.contains(tag.as_str()) {
            return false;
        }
    }
    if let Some(cf) = q.color_filter {
        let color_hit = cf.matches(ColorFamily::from_u8(entry.color_family));
        if q.color_strict {
            if !color_hit {
                return false;
            }
        } else if !color_hit {
            let text_hit = q
                .color_raw
                .as_deref()
                .is_some_and(|raw| entry.haystack_lower.contains(raw));
            if !text_hit {
                return false;
            }
        }
    }
    if let Some(rng) = q.numeric_range {
        if !entry.numbers.iter().any(|&v| rng.matches(v)) {
            return false;
        }
    }
    true
}

/// Explain concisely WHY `item` matched `q` (max 2 badges) for UI search cards.
///
/// SECURITY INVARIANT: Never inspects or echoes any Vault or sensitive/2FA secret bytes!
pub fn explain_item_match(item: &ClipItem, q: &ParsedQuery) -> Vec<MatchReason> {
    if item.is_encrypted {
        return vec![MatchReason {
            kind: "保险箱",
            detail: "已加密条目".into(),
        }];
    }
    if item.is_sensitive || auth_preview::is_auth_link(&item.preview_text) {
        let mut out = Vec::new();
        if auth_preview::is_auth_link(&item.preview_text) {
            let label = auth_preview::describe(&item.preview_text)
                .map(|d| d.title)
                .unwrap_or_else(|| "2FA 配置".into());
            out.push(MatchReason {
                kind: "2FA",
                detail: label,
            });
        } else {
            out.push(MatchReason {
                kind: "敏感",
                detail: "凭据已保护".into(),
            });
        }
        if let Some(ref app) = item.source_app {
            if q.app.is_some() || !q.app_groups.is_empty() {
                out.push(MatchReason {
                    kind: "应用",
                    detail: app.clone(),
                });
            }
        }
        return out;
    }

    let entry = build_entry(item.clone());
    let mut reasons: Vec<MatchReason> = Vec::with_capacity(3);

    // 1. Color match
    if let Some(cf) = q.color_filter {
        if let Some(fam) = ColorFamily::from_u8(entry.color_family) {
            if cf.matches(Some(fam)) {
                let hex = item
                    .meta
                    .color_hex
                    .clone()
                    .or_else(|| find_embedded_color(&item.preview_text).map(|(_, h)| h))
                    .unwrap_or_default();
                reasons.push(MatchReason {
                    kind: "色号",
                    detail: if hex.is_empty() {
                        fam.label_zh().to_string()
                    } else {
                        format!("{} {hex}", fam.label_zh())
                    },
                });
            }
        }
    } else if (q.required_entities & entity_bits::COLOR) != 0
        && (entry.entities & entity_bits::COLOR) != 0
    {
        let fam = ColorFamily::from_u8(entry.color_family)
            .map(ColorFamily::label_zh)
            .unwrap_or("色号");
        let hex = item
            .meta
            .color_hex
            .clone()
            .or_else(|| find_embedded_color(&item.preview_text).map(|(_, h)| h))
            .unwrap_or_default();
        reasons.push(MatchReason {
            kind: "色号",
            detail: if hex.is_empty() {
                fam.to_string()
            } else {
                format!("{fam} {hex}")
            },
        });
    }

    // 2. Numeric range match
    if let Some(rng) = q.numeric_range {
        if let Some(&v) = entry.numbers.iter().find(|&&n| rng.matches(n)) {
            let formatted = if (v - v.round()).abs() < 1e-6 {
                format!("{}", v.round() as i64)
            } else {
                format!("{v:.2}")
            };
            reasons.push(MatchReason {
                kind: "数值",
                detail: formatted,
            });
        }
    }

    // 3. Per-term specialized reason (phone tail, formatted number, Pinyin, filename, domain, typo)
    let preview_low = item.preview_text.to_lowercase();
    for term in &q.terms {
        if reasons.len() >= 2 {
            break;
        }
        let spec = TermSpec::new(term);
        let m = TermMatcher::from_spec(&spec);

        // Phone tail (4 digits matching a phone entry)
        if (entry.entities & entity_bits::PHONE) != 0
            && spec.raw_lower.len() == 4
            && spec.raw_lower.bytes().all(|b| b.is_ascii_digit())
            && (preview_low.contains(&spec.raw_lower) || entry.norm_compact.contains(&spec.raw_lower))
        {
            reasons.push(MatchReason {
                kind: "尾号",
                detail: spec.raw_lower.clone(),
            });
            continue;
        }

        // Filename match
        if let Some(f) = item
            .file_entries
            .iter()
            .find(|f| f.file_name.to_lowercase().contains(&spec.raw_lower))
        {
            reasons.push(MatchReason {
                kind: "文件名",
                detail: f.file_name.clone(),
            });
            continue;
        }

        // Normalized formatted number / phone / identifier / color match (NOT direct substring in raw preview)
        if !preview_low.contains(&spec.raw_lower)
            && !entry.norm_compact.is_empty()
            && (entry.norm_compact.contains(&spec.raw_lower)
                || spec
                    .norm_lower
                    .as_deref()
                    .is_some_and(|n| entry.norm_compact.contains(n)))
        {
            let kind = if spec.raw_lower.bytes().all(|b| b.is_ascii_digit()) {
                "数字归一"
            } else {
                "标识符"
            };
            reasons.push(MatchReason {
                kind,
                detail: term.clone(),
            });
            continue;
        }

        // Platform / URL domain match
        if (entry.entities & entity_bits::URL) != 0
            && !preview_low.contains(&spec.raw_lower)
            && entry.haystack_lower.contains(&spec.raw_lower)
        {
            reasons.push(MatchReason {
                kind: "域名",
                detail: term.clone(),
            });
            continue;
        }

        // Pinyin match
        if spec.is_pinyin
            && !preview_low.contains(&spec.raw_lower)
            && pinyin::matches_pinyin(
                &entry.pinyin_syllables,
                &entry.pinyin_initials,
                &spec.raw_lower,
            )
        {
            let excerpt = pinyin::find_matched_cjk_excerpt(&item.preview_text, &spec.raw_lower)
                .or_else(|| {
                    item.window_title
                        .as_deref()
                        .and_then(|t| pinyin::find_matched_cjk_excerpt(t, &spec.raw_lower))
                })
                .or_else(|| {
                    if item.kind == ItemKind::Image
                        && matches!(spec.raw_lower.as_str(), "jt" | "jietu")
                    {
                        Some("截图".into())
                    } else if (entry.app_groups & app_group_bits::WECHAT) != 0
                        && matches!(spec.raw_lower.as_str(), "wx" | "weixin")
                    {
                        Some("微信".into())
                    } else if (entry.app_groups & app_group_bits::FEISHU) != 0
                        && matches!(spec.raw_lower.as_str(), "fs" | "feishu")
                    {
                        Some("飞书".into())
                    } else if (entry.app_groups & app_group_bits::DINGTALK) != 0
                        && matches!(spec.raw_lower.as_str(), "dd" | "dingtalk")
                    {
                        Some("钉钉".into())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| term.clone());
            reasons.push(MatchReason {
                kind: "拼音",
                detail: excerpt,
            });
            continue;
        }

        // Typo / subsequence fallback
        if !m.matches_entry(&entry) && fuzzy_matches_term(&entry, &m) {
            reasons.push(MatchReason {
                kind: "模糊容错",
                detail: term.clone(),
            });
        }
    }

    // 4. Semantic entity badge
    if reasons.len() < 2 && q.required_entities != 0 {
        let mut eb = q.required_entities & !entity_bits::COLOR;
        if q.numeric_range.is_some() {
            eb &= !entity_bits::NUMBER;
        }
        if eb != 0 {
            let bit_idx = eb.trailing_zeros() as usize;
            reasons.push(MatchReason {
                kind: "实体",
                detail: entity_bits::label_zh(bit_idx).to_string(),
            });
        }
    }

    // 5. App group / App badge (accurately distinguish app match vs semantic match vs text fallback!)
    for grp in &q.app_groups {
        if reasons.len() >= 2 {
            break;
        }
        match classify_app_group_match(&entry, grp) {
            AppGroupMatchKind::App => {
                let detail = item
                    .source_app
                    .as_deref()
                    .map(|a| format!("{} · {a}", app_group_bits::label_zh(grp.bit)))
                    .unwrap_or_else(|| app_group_bits::label_zh(grp.bit).to_string());
                reasons.push(MatchReason { kind: "应用", detail });
            }
            AppGroupMatchKind::Semantic => {
                let (kind, detail) = match grp.bit {
                    app_group_bits::TERMINAL => ("实体", "命令".to_string()),
                    app_group_bits::DOC => ("文件", "文档".to_string()),
                    app_group_bits::SHEET => ("文件", "表格".to_string()),
                    _ => ("域名", app_group_bits::label_zh(grp.bit).to_string()),
                };
                reasons.push(MatchReason { kind, detail });
            }
            AppGroupMatchKind::Text => {
                if let Some(ref raw) = grp.text_fallback {
                    reasons.push(MatchReason {
                        kind: "文本",
                        detail: raw.clone(),
                    });
                }
            }
            AppGroupMatchKind::None => {}
        }
    }
    if reasons.len() < 2 {
        if let Some(ref app_q) = q.app {
            let matched_app = entry.app_lower.contains(app_q.as_str())
                || (app_q == "wechat" && entry.app_lower.contains("weixin"));
            if matched_app {
                if let Some(ref app) = item.source_app {
                    reasons.push(MatchReason {
                        kind: "应用",
                        detail: app.clone(),
                    });
                }
            } else if let Some(ref raw) = q.app_raw {
                reasons.push(MatchReason {
                    kind: "文本",
                    detail: raw.clone(),
                });
            }
        }
    }

    // 6. Natural time badge
    if reasons.len() < 2 {
        if let Some(ref lbl) = q.time_label {
            reasons.push(MatchReason {
                kind: "时间",
                detail: lbl.clone(),
            });
        }
    }

    reasons.truncate(2);
    reasons
}

#[inline]
fn pack_bigram(a: char, b: char) -> u64 {
    ((a as u64) << 32) | (b as u64)
}

fn collect_unique_bigrams(s: &str, out: &mut Vec<u64>) {
    let mut prev: Option<char> = None;
    if s.len() > 8192 {
        let mut seen = FxHashSet::default();
        for ch in s.chars() {
            if ch == '\0' {
                prev = None;
                continue;
            }
            if let Some(p) = prev {
                seen.insert(pack_bigram(p, ch));
            }
            prev = Some(ch);
        }
        out.extend(seen);
        out.sort_unstable();
        return;
    }
    for ch in s.chars() {
        if ch == '\0' {
            prev = None;
            continue;
        }
        if let Some(p) = prev {
            out.push(pack_bigram(p, ch));
        }
        prev = Some(ch);
    }
    out.sort_unstable();
    out.dedup();
}

/// Extract the longest guaranteed contiguous literal substring (>= 2 chars) from a simple regex
/// (no top-level `|`, and stops at regex metacharacters/quantifiers) to safely pre-prune via the
/// bigram inverted index! Guarantees zero false negatives.
fn extract_required_literal_from_regex(pat: &str) -> Option<String> {
    if pat.contains('|') {
        return None;
    }
    let chars: Vec<char> = pat.chars().collect();
    let mut best = String::new();
    let mut cur = String::new();
    let mut i = 0;
    let mut group_depth = 0usize;
    let mut in_class = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_class {
            if ch == '\\' {
                i += 2;
                continue;
            }
            if ch == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '[' => {
                flush_literal(&mut cur, &mut best);
                in_class = true;
                i += 1;
            }
            '(' => {
                flush_literal(&mut cur, &mut best);
                group_depth += 1;
                i += 1;
            }
            ')' => {
                flush_literal(&mut cur, &mut best);
                group_depth = group_depth.saturating_sub(1);
                i += 1;
            }
            '\\' => {
                flush_literal(&mut cur, &mut best);
                i += 2;
            }
            '.' | '*' | '+' | '?' | '{' | '}' | '^' | '$' => {
                flush_literal(&mut cur, &mut best);
                i += 1;
            }
            _ => {
                let next = chars.get(i + 1).copied();
                if group_depth == 0 && !matches!(next, Some('?') | Some('*') | Some('{')) {
                    cur.push(ch);
                } else {
                    flush_literal(&mut cur, &mut best);
                }
                i += 1;
            }
        }
    }
    flush_literal(&mut cur, &mut best);
    if best.chars().count() >= 2 {
        Some(best)
    } else {
        None
    }
}

fn flush_literal(cur: &mut String, best: &mut String) {
    if cur.chars().count() > best.chars().count() {
        *best = std::mem::take(cur);
    } else {
        cur.clear();
    }
}
