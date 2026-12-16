use crate::MediaTag;
use crate::error::Result;
use crate::models::{ClipItem, ItemKind};
use crate::query::{FeedFilter, ParsedQuery};
use memchr::memmem;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(crate) struct IndexedEntry {
    item: Arc<ClipItem>,
    categories: u16,
    app_lower: String,
    group_lower: String,
    tags_lower: String,
    /// Lowercased searchable text (`preview \0 app \0 title \0 tags`), empty for Vault items.
    haystack_lower: String,
    /// Unique character bigrams stored so delete/update can clean posting lists cleanly.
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

/// High-speed in-memory columnar + Unicode bigram inverted index synchronized with SQLite.
///
/// Eliminates SQLite lock contention, full-table `LIKE` scans, and per-row JSON deserialization
/// on interactive search & popup wakeup.
#[derive(Debug, Default)]
pub struct HotSearchIndex {
    /// Dense slot table (tombstoned as `None` on delete to keep u32 slot IDs stable).
    slots: Vec<Option<IndexedEntry>>,
    id_to_slot: FxHashMap<i64, u32>,
    /// Pre-sorted slot IDs for default popup feed: `(pinned DESC, last_used_at DESC)`.
    feed_order: Vec<u32>,
    /// Pre-sorted slot IDs for active search: `(last_used_at DESC)`.
    recency_order: Vec<u32>,
    /// Unicode 2-char bigram -> sorted/unique slot IDs (only non-vault items!).
    bigrams: FxHashMap<u64, Vec<u32>>,
    /// Exact O(1) incremental counters for instant `StoreStats`.
    counters: IndexCounters,
    // Ordered subsets for popup tabs. Ordinary tabs never contain a vault ID.
    tabs: [Vec<u32>; 6 + MediaTag::ALL.len()],
    filtered: parking_lot::Mutex<FilteredFeed>,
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
            counters: IndexCounters::default(),
            tabs: Default::default(),
            filtered: Default::default(),
        };

        for item in items {
            let slot = idx.slots.len() as u32;
            let entry = build_entry(item);
            idx.add_counters(&entry.item);
            if !entry.item.is_encrypted {
                for &bg in &entry.bigrams {
                    idx.bigrams.entry(bg).or_default().push(slot);
                }
            }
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

    /// Insert a new item or update an existing item in place, maintaining sorted order & bigrams.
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
            if !entry.item.is_encrypted {
                for &bg in &entry.bigrams {
                    self.bigrams.entry(bg).or_default().push(slot);
                }
            }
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
        if !entry.item.is_encrypted {
            for &bg in &entry.bigrams {
                self.bigrams.entry(bg).or_default().push(slot);
            }
        }
        self.id_to_slot.insert(entry.item.id, slot);
        self.slots.push(Some(entry));
        self.insert_into_orders(slot);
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

        // Use a contiguous slice only when the subset implements every predicate.
        // External searches excluding sensitive data always run the full checks.
        if include_sensitive
            && !q.hidden.active()
            && q.app.is_none()
            && q.group.is_none()
            && q.tag.is_none()
            && q.terms.is_empty()
            && regex.is_none()
            && q.since_ms.is_none()
            && q.before_ms.is_none()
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

        // Build lowercase terms + optional literal hint extracted from regex pattern!
        let lower_terms: Vec<String> = q.terms.iter().map(|t| t.to_lowercase()).collect();
        let regex_literal = q
            .regex_pattern
            .as_deref()
            .and_then(extract_required_literal_from_regex);

        // Collect all bigrams from >=2-char free-text terms and regex literal hints.
        let mut query_bigrams: Vec<u64> = Vec::new();
        for term in &lower_terms {
            collect_bigrams_into(term, &mut query_bigrams);
        }
        if let Some(ref lit) = regex_literal {
            let lit_lower = lit.to_lowercase();
            collect_bigrams_into(&lit_lower, &mut query_bigrams);
        }

        // Pre-compile SIMD `memmem::Finder` for each free-text term.
        let finders: Vec<memmem::Finder<'_>> = lower_terms
            .iter()
            .map(|t| memmem::Finder::new(t.as_bytes()))
            .collect();

        // Fast path 2: Inverted Bigram Index lookup (sub-10µs for 2-char CJK, 3+char, and literal regex!)
        if !query_bigrams.is_empty() && q.vault != Some(true) {
            // Find the rarest (shortest) posting list first (Lucene rare-term driver).
            let mut lists: Vec<&[u32]> = Vec::with_capacity(query_bigrams.len());
            for bg in &query_bigrams {
                match self.bigrams.get(bg) {
                    Some(list) if !list.is_empty() => lists.push(list.as_slice()),
                    _ => return Ok(Vec::new()), // Impossible match: bigram absent from entire corpus!
                }
            }
            lists.sort_unstable_by_key(|l| l.len());

            // High-frequency queries are cheaper in recency order. Stop as
            // soon as the requested page is complete instead of sorting all hits.
            if lists[0].len() > q.limit.saturating_add(q.offset).saturating_mul(4)
                && lists[0].len() >= self.recency_order.len() / 5
            {
                return self.scan_recent(
                    q,
                    include_vault,
                    include_sensitive,
                    &finders,
                    regex.as_ref(),
                );
            }

            // Start from the smallest posting list; intersect with up to 3 next-smallest lists if large.
            let mut candidates: Vec<u32> = lists[0].to_vec();
            if candidates.len() > 64 && lists.len() > 1 {
                for other in lists.iter().skip(1).take(3) {
                    if other.len() <= 2048 {
                        let set: FxHashSet<u32> = other.iter().copied().collect();
                        candidates.retain(|s| set.contains(s));
                    }
                    if candidates.len() <= 32 {
                        break;
                    }
                }
            }

            let mut matched = Vec::with_capacity(candidates.len().min(q.limit));
            for slot in candidates {
                let Some(entry) = self.slots[slot as usize].as_ref() else {
                    continue;
                };
                if !matches_predicates(entry, q, include_vault, include_sensitive) {
                    continue;
                }
                if entry.item.is_encrypted {
                    continue;
                }
                let hay = entry.haystack_lower.as_bytes();
                if !finders.iter().all(|f| f.find(hay).is_some()) {
                    continue;
                }
                if let Some(ref re) = regex {
                    if !re.is_match(&entry.item.preview_text) {
                        continue;
                    }
                }
                matched.push(&entry.item);
            }

            matched.sort_unstable_by(|a, b| (b.last_used_at, b.id).cmp(&(a.last_used_at, a.id)));
            return Ok(matched
                .into_iter()
                .skip(q.offset)
                .take(q.limit)
                .cloned()
                .collect());
        }

        self.scan_recent(
            q,
            include_vault,
            include_sensitive,
            &finders,
            regex.as_ref(),
        )
    }

    fn scan_recent(
        &self,
        q: &ParsedQuery,
        include_vault: bool,
        include_sensitive: bool,
        finders: &[memmem::Finder<'_>],
        regex: Option<&regex::Regex>,
    ) -> Result<Vec<Arc<ClipItem>>> {
        // Fast path 3: Linear cache-hot scan over `recency_order` (1-char queries, pure filter tags, or pure wildcard regex).
        let mut out = Vec::with_capacity(q.limit);
        let mut skipped = 0usize;
        for &slot in &self.recency_order {
            let Some(entry) = self.slots[slot as usize].as_ref() else {
                continue;
            };
            if !matches_predicates(entry, q, include_vault, include_sensitive) {
                continue;
            }
            if !finders.is_empty() {
                if entry.item.is_encrypted {
                    continue;
                }
                let hay = entry.haystack_lower.as_bytes();
                if !finders.iter().all(|f| f.find(hay).is_some()) {
                    continue;
                }
            }
            if let Some(ref re) = regex {
                if entry.item.is_encrypted {
                    continue;
                }
                if !re.is_match(&entry.item.preview_text) {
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

        // Fast check: newly captured items almost always belong at index 0 (or right after pinned items)!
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

pub(crate) fn build_entry(item: ClipItem) -> IndexedEntry {
    let app_lower = item
        .source_app
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let group_lower = item.group_name.as_deref().unwrap_or("").to_lowercase();
    let tags_lower = item.tags.join(" ").to_lowercase();

    let (haystack_lower, bigrams) = if item.is_encrypted {
        // Strict Vault invariant: never populate plaintext haystack or bigram index!
        (String::new(), Vec::new())
    } else {
        let mut hay =
            String::with_capacity(item.preview_text.len() + app_lower.len() + tags_lower.len() + 8);
        hay.push_str(&item.preview_text.to_lowercase());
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
        let mut bgs = Vec::new();
        collect_unique_bigrams(&hay, &mut bgs);
        (hay, bgs)
    };

    IndexedEntry {
        categories: category_bits(&item),
        item: Arc::new(item),
        app_lower,
        group_lower,
        tags_lower,
        haystack_lower,
        bigrams,
    }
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
    if let Some(ref app) = q.app {
        if !entry.app_lower.contains(app.as_str())
            && !(app == "wechat" && entry.app_lower.contains("weixin"))
        {
            return false;
        }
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
    true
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

fn collect_bigrams_into(s: &str, out: &mut Vec<u64>) {
    let mut prev: Option<char> = None;
    for ch in s.chars() {
        if let Some(p) = prev {
            out.push(pack_bigram(p, ch));
        }
        prev = Some(ch);
    }
}

/// Extract the longest guaranteed contiguous literal substring (>= 2 chars) from a simple regex
/// (no top-level `|`, and stops at regex metacharacters/quantifiers) to safely pre-prune via the
/// bigram inverted index! Guarantees zero false negatives.
fn extract_required_literal_from_regex(pat: &str) -> Option<String> {
    // If regex has top-level alternation `|` or optional groups, skip literal pruning for 100% soundness.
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
                // Escaped metachar or shorthand class (\d, \w, \s)
                flush_literal(&mut cur, &mut best);
                i += 2;
            }
            '.' | '*' | '+' | '?' | '{' | '}' | '^' | '$' => {
                flush_literal(&mut cur, &mut best);
                i += 1;
            }
            _ => {
                // Lookahead: if next char is `?` or `*` or `{`, this char is optional -> don't include!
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
