use crate::{MediaTag, auth_preview, error::Result, pinyin};
use crate::models::{ClipItem, ColorFamily, ItemKind, MatchReason, app_group_bits, entity_bits};
use crate::query::{AppGroupFilter, FeedFilter, ParsedQuery, classify_app_groups};
use crate::transforms::{classify_color_family, find_embedded_color};
use memchr::memmem;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(crate) struct IndexedEntry {
    item: Arc<ClipItem>, categories: u16, entities: u32, color_family: u8, app_groups: u16,
    app_lower: String, group_lower: String, tags_lower: String,
    /// Lowercased searchable text; empty for Vault, redacted for sensitive/2FA.
    haystack_lower: String,
    /// Separator-stripped normalized tokens (amounts, phones, tracking codes, CamelCase/snake_case, hex).
    norm_compact: String,
    pinyin_syllables: String, pinyin_initials: String, numbers: Vec<f64>, bigrams: Vec<u64>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct IndexCounters {
    pub total_items: u64, pub pinned_items: u64, pub vault_items: u64,
    pub image_items: u64, pub file_items: u64, pub cas_raw_bytes: u64,
}

#[derive(Debug, Default)]
struct FilteredFeed { filter: FeedFilter, scanned: usize, slots: Vec<u32> }
impl FilteredFeed { fn invalidate(&mut self) { self.scanned = 0; self.slots.clear(); } }

const ORDINARY: usize = 0; const PINNED: usize = 1; const IMAGES: usize = 2;
const FILES: usize = 3; const VAULT: usize = 4; const MEDIA: usize = 5;

/// High-speed in-memory columnar + Unicode bigram + Pinyin + semantic entity inverted index.
#[derive(Debug)]
pub struct HotSearchIndex {
    slots: Vec<Option<IndexedEntry>>,
    id_to_slot: FxHashMap<i64, u32>,
    /// Pre-sorted slot IDs for default feed: `(pinned DESC, last_used_at DESC, id DESC)`.
    feed_order: Vec<u32>,
    /// Pre-sorted slot IDs for active search: `(last_used_at DESC, id DESC)`.
    recency_order: Vec<u32>,
    bigrams: FxHashMap<u64, Vec<u32>>,
    pinyin_bigrams: Box<[Vec<u32>; 676]>,
    entity_slots: [Vec<u32>; entity_bits::COUNT],
    counters: IndexCounters,
    // Ordered subsets for popup tabs. Ordinary tabs never contain a vault ID.
    tabs: [Vec<u32>; 6 + MediaTag::ALL.len()],
    filtered: parking_lot::Mutex<FilteredFeed>,
}

impl Default for HotSearchIndex {
    fn default() -> Self {
        Self {
            slots: Vec::new(), id_to_slot: FxHashMap::default(), feed_order: Vec::new(), recency_order: Vec::new(),
            bigrams: FxHashMap::default(), pinyin_bigrams: empty_pinyin_buckets(),
            entity_slots: std::array::from_fn(|_| Vec::new()), counters: IndexCounters::default(),
            tabs: Default::default(), filtered: Default::default(),
        }
    }
}

fn empty_pinyin_buckets() -> Box<[Vec<u32>; 676]> {
    vec![Vec::new(); 676].into_boxed_slice().try_into().expect("676 pinyin bigram buckets")
}

fn category_bits(item: &ClipItem) -> u16 {
    if item.is_encrypted { return 0; }
    match item.kind {
        ItemKind::Image => MediaTag::Picture.bit(),
        ItemKind::Files => {
            let mut tags = item.meta.bulk_tags;
            for f in &item.file_entries {
                tags |= if f.is_dir { MediaTag::Other } else { MediaTag::from_ext(MediaTag::ext(&f.file_name)) }.bit();
            }
            if tags == 0 { MediaTag::Other.bit() } else { tags }
        }
        _ => 0,
    }
}

fn for_each_bit32(mut mask: u32, mut f: impl FnMut(usize)) {
    while mask != 0 { let b = mask.trailing_zeros() as usize; mask &= mask - 1; f(b); }
}

fn memberships(entry: &IndexedEntry) -> impl Iterator<Item = usize> {
    let item = &entry.item;
    let mut bits = if item.is_encrypted { 1u32 << VAULT } else {
        let mut v = (1u32 << ORDINARY) | ((item.pinned as u32) << PINNED);
        v |= match item.kind { ItemKind::Image => (1 << IMAGES) | (1 << MEDIA), ItemKind::Files => (1 << FILES) | (1 << MEDIA), _ => 0 };
        v | ((entry.categories as u32) << 6)
    };
    std::iter::from_fn(move || {
        if bits == 0 { return None; }
        let id = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        Some(id)
    })
}

#[inline]
fn order_key(item: &ClipItem, pin_first: bool) -> (bool, i64, i64) {
    (pin_first && item.pinned, item.last_used_at, item.id)
}

fn edit_posting(list: &mut Vec<u32>, slot: u32, add: bool) {
    if add { list.push(slot); }
    else if let Some(pos) = list.iter().position(|&s| s == slot) { list.swap_remove(pos); }
}

impl HotSearchIndex {
    pub fn build_from_items(items: Vec<ClipItem>) -> Self {
        let n = items.len();
        let mut idx = Self {
            slots: Vec::with_capacity(n),
            id_to_slot: FxHashMap::with_capacity_and_hasher(n, Default::default()),
            feed_order: Vec::with_capacity(n),
            recency_order: Vec::with_capacity(n),
            bigrams: FxHashMap::with_capacity_and_hasher(n * 4, Default::default()),
            pinyin_bigrams: empty_pinyin_buckets(),
            entity_slots: std::array::from_fn(|_| Vec::new()),
            counters: IndexCounters::default(),
            tabs: Default::default(),
            filtered: Default::default(),
        };
        for item in items {
            let slot = idx.slots.len() as u32;
            let entry = build_entry(item);
            idx.adjust_counters(&entry.item, true);
            idx.update_postings(slot, &entry, true);
            idx.id_to_slot.insert(entry.item.id, slot);
            idx.feed_order.push(slot);
            idx.recency_order.push(slot);
            idx.slots.push(Some(entry));
        }
        idx.resort_orders();
        for &slot in &idx.feed_order {
            if !idx.slots[slot as usize].as_ref().unwrap().item.is_encrypted { idx.tabs[ORDINARY].push(slot); }
        }
        for &slot in &idx.recency_order {
            for tab in memberships(idx.slots[slot as usize].as_ref().unwrap()) {
                if tab != ORDINARY { idx.tabs[tab].push(slot); }
            }
        }
        idx
    }

    pub fn counters(&self) -> IndexCounters { self.counters }

    /// O(1) count of indexed items possessing `entity_bits` bit.
    pub fn entity_count(&self, bit: u32) -> usize {
        if bit == 0 { 0 } else { self.entity_slots.get(bit.trailing_zeros() as usize).map_or(0, Vec::len) }
    }

    /// Insert a new item or update an existing item in place, maintaining sorted order & indices.
    pub fn upsert(&mut self, mut item: ClipItem) {
        let Some(&slot) = self.id_to_slot.get(&item.id) else { self.insert_prepared(build_entry(item)); return; };
        let prev = &self.slots[slot as usize].as_ref().unwrap().item;
        if item.meta.bulk_count > 0 && item.meta.bulk_names.is_none() && item.content_hash == prev.content_hash {
            item.meta.bulk_names = prev.meta.bulk_names.clone();
            item.meta.bulk_tags = prev.meta.bulk_tags;
        }
        let meta_only = prev.preview_text == item.preview_text && prev.source_app == item.source_app
            && prev.window_title == item.window_title && prev.is_encrypted == item.is_encrypted
            && prev.is_sensitive == item.is_sensitive && prev.file_entries == item.file_entries
            && prev.tags == item.tags && prev.group_name == item.group_name
            && prev.kind == item.kind && prev.formats == item.formats;
        if meta_only {
            let still_first = self.recency_order.first() == Some(&slot) && item.last_used_at >= prev.last_used_at;
            let reorder = prev.pinned != item.pinned || (item.last_used_at != prev.last_used_at && !still_first);
            if reorder { self.remove_from_orders(slot); }
            let entry = self.slots[slot as usize].as_mut().unwrap();
            self.counters.pinned_items = self.counters.pinned_items - entry.item.pinned as u64 + item.pinned as u64;
            entry.item = Arc::new(item);
            if reorder { self.insert_into_orders(slot); }
            return;
        }
        self.remove_slot_internal(slot);
        let entry = build_entry(item);
        self.adjust_counters(&entry.item, true);
        self.update_postings(slot, &entry, true);
        self.slots[slot as usize] = Some(entry);
        self.insert_into_orders(slot);
    }

    pub(crate) fn insert_prepared(&mut self, entry: IndexedEntry) {
        if self.id_to_slot.contains_key(&entry.item.id) { self.upsert((*entry.item).clone()); return; }
        let slot = self.slots.len() as u32;
        self.adjust_counters(&entry.item, true);
        self.update_postings(slot, &entry, true);
        self.id_to_slot.insert(entry.item.id, slot);
        self.slots.push(Some(entry));
        self.insert_into_orders(slot);
    }

    fn update_postings(&mut self, slot: u32, entry: &IndexedEntry, add: bool) {
        if entry.item.is_encrypted { return; }
        for &bg in &entry.bigrams {
            if add { self.bigrams.entry(bg).or_default().push(slot); }
            else if let Some(list) = self.bigrams.get_mut(&bg) { edit_posting(list, slot, false); }
        }
        if !entry.pinyin_syllables.is_empty() || !entry.pinyin_initials.is_empty() {
            let mut bits = [0u64; 11];
            pinyin::collect_pinyin_bigrams(&entry.pinyin_syllables, &entry.pinyin_initials, &mut bits);
            for (wi, mut w) in bits.into_iter().enumerate() {
                while w != 0 {
                    let b = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let idx = (wi << 6) | b;
                    if idx < 676 { edit_posting(&mut self.pinyin_bigrams[idx], slot, add); }
                }
            }
        }
        for_each_bit32(entry.entities, |b| {
            if b < entity_bits::COUNT { edit_posting(&mut self.entity_slots[b], slot, add); }
        });
    }

    pub fn remove(&mut self, item_id: i64) {
        if let Some(slot) = self.id_to_slot.remove(&item_id) { self.remove_slot_internal(slot); }
    }

    pub fn get_arc(&self, item_id: i64) -> Option<Arc<ClipItem>> {
        let &slot = self.id_to_slot.get(&item_id)?;
        self.slots.get(slot as usize)?.as_ref().map(|e| Arc::clone(&e.item))
    }

    fn filtered_page(&self, q: &ParsedQuery) -> Vec<Arc<ClipItem>> {
        let mut cache = self.filtered.lock();
        if cache.filter != q.hidden { cache.invalidate(); cache.filter = q.hidden; }
        let target = q.offset.saturating_add(q.limit);
        for &slot in &self.tabs[ORDINARY][cache.scanned..] {
            if cache.slots.len() >= target { break; }
            cache.scanned += 1;
            if !q.hidden.excludes(self.slots[slot as usize].as_ref().unwrap().item.kind) { cache.slots.push(slot); }
        }
        cache.slots.get(q.offset..).unwrap_or_default().iter().take(q.limit)
            .map(|&slot| self.slots[slot as usize].as_ref().unwrap().item.clone()).collect()
    }

    /// Ultra-fast search returning `Arc<ClipItem>` directly from L2/L3 cache.
    pub fn search_arc(&self, q: &ParsedQuery, include_vault: bool, include_sensitive: bool) -> Result<Vec<Arc<ClipItem>>> {
        let regex = q.compiled_regex()?;
        if q.vault == Some(true) && !include_vault { return Ok(Vec::new()); }
        if q.hidden.active() && !include_vault && include_sensitive && q.is_empty_filter() { return Ok(self.filtered_page(q)); }

        // Fast path 0: Contiguous pre-sorted tab slice.
        if include_sensitive && !q.hidden.active() && q.app.is_none() && q.app_groups.is_empty()
            && q.group.is_none() && q.tag.is_none() && q.terms.is_empty() && regex.is_none()
            && q.since_ms.is_none() && q.before_ms.is_none() && q.required_entities == 0
            && q.color_filter.is_none() && q.numeric_range.is_none()
        {
            let tab = if let Some(tag) = q.media_tag {
                (q.kind.is_none() && q.vault.is_none() && q.pinned.is_none()).then_some(6 + tag as usize)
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
                return Ok(self.tabs[tab].get(q.offset..).unwrap_or_default().iter().take(q.limit)
                    .map(|&slot| Arc::clone(&self.slots[slot as usize].as_ref().unwrap().item)).collect());
            }
        }

        // Fast path 1: Default empty feed (Win+V wakeup path).
        if q.is_empty_filter() {
            let (mut out, mut skipped) = (Vec::with_capacity(q.limit), 0usize);
            for &slot in &self.feed_order {
                let Some(entry) = self.slots[slot as usize].as_ref() else { continue; };
                if (!include_vault && entry.item.is_encrypted) || (!include_sensitive && entry.item.is_sensitive) || q.hidden.excludes(entry.item.kind) { continue; }
                if skipped < q.offset { skipped += 1; continue; }
                out.push(Arc::clone(&entry.item));
                if out.len() >= q.limit { break; }
            }
            return Ok(out);
        }

        // Fast path 1.5: Pure entity / semantic filter query with selective entity posting list.
        if q.terms.is_empty() && regex.is_none() && q.vault != Some(true) {
            if let Some(driver) = self.rarest_entity_list(q) {
                let threshold = (self.recency_order.len() / 5).max(q.limit.saturating_add(q.offset).saturating_mul(4));
                if driver.len() < threshold {
                    let mut matched: Vec<_> = driver.iter().filter_map(|&s| self.slots[s as usize].as_ref())
                        .filter(|e| matches_predicates(e, q, include_vault, include_sensitive)).map(|e| &e.item).collect();
                    matched.sort_unstable_by(|a, b| (b.last_used_at, b.id).cmp(&(a.last_used_at, a.id)));
                    return Ok(matched.into_iter().skip(q.offset).take(q.limit).cloned().collect());
                }
            }
            return self.scan_recent(q, include_vault, include_sensitive, &[], None);
        }

        let term_specs: Vec<TermSpec> = q.terms.iter().map(|t| TermSpec::new(t)).collect();
        let matchers: Vec<TermMatcher<'_>> = term_specs.iter().map(TermMatcher::from_spec).collect();
        let regex_literal = q.regex_pattern.as_deref().and_then(extract_required_literal_from_regex);
        let fuzzy_or_empty = |res: Vec<Arc<ClipItem>>| {
            if res.is_empty() && q.offset == 0 && regex.is_none() && q.vault != Some(true) && can_try_fuzzy(&term_specs) {
                self.fuzzy_fallback(q, include_vault, include_sensitive, &matchers)
            } else { res }
        };

        // Fast path 2: Inverted Bigram + Pinyin Bigram + Entity Posting List lookup with multi-bigram intersection.
        if q.vault != Some(true) && (!matchers.is_empty() || regex_literal.is_some()) {
            let (mut best_driver, mut intersect_lists, mut impossible) = (self.rarest_entity_list(q).map(DriverPlan::Single), Vec::new(), false);
            if let Some(ref lit) = regex_literal {
                let mut lit_lists = Vec::new();
                if self.collect_text_postings(&lit.to_lowercase(), &mut lit_lists) {
                    lit_lists.sort_unstable_by_key(|l| l.len());
                    consider_driver(&mut best_driver, DriverPlan::Single(lit_lists[0]));
                    intersect_lists.extend(lit_lists.into_iter().take(4));
                } else { impossible = true; }
            }
            if !impossible {
                for m in &matchers {
                    if m.spec.raw_lower.chars().count() < 2 { continue; }
                    let mut raw_lists = Vec::new();
                    let raw_ok = self.collect_text_postings(&m.spec.raw_lower, &mut raw_lists);
                    if raw_ok { raw_lists.sort_unstable_by_key(|l| l.len()); }
                    let text_list = raw_ok.then(|| raw_lists[0]);
                    let norm_list = m.spec.norm_lower.as_deref().filter(|n| n.chars().count() >= 2).and_then(|n| self.shortest_text_posting(n));
                    let py_list = m.spec.is_pinyin.then(|| self.shortest_pinyin_posting(&m.spec.raw_lower)).flatten();
                    // Raw-only terms can safely intersect multiple bigrams.
                    if raw_ok && norm_list.is_none() && py_list.is_none() { intersect_lists.extend(raw_lists.iter().copied().take(4)); }
                    let plan = match (text_list, norm_list, py_list) {
                        (None, None, None) => { impossible = true; break; }
                        (Some(a), None, None) | (None, Some(a), None) | (None, None, Some(a)) => DriverPlan::Single(a),
                        (Some(a), Some(b), None) | (Some(a), None, Some(b)) | (None, Some(a), Some(b)) => DriverPlan::Union2(a, b),
                        (Some(a), Some(b), Some(c)) => DriverPlan::Union3(a, b, c),
                    };
                    consider_driver(&mut best_driver, plan);
                }
            }
            if impossible { return Ok(fuzzy_or_empty(Vec::new())); }
            if let Some(driver) = best_driver {
                let est = driver.len();
                if est > q.limit.saturating_add(q.offset).saturating_mul(4) && est >= self.recency_order.len() / 5 {
                    return Ok(fuzzy_or_empty(self.scan_recent(q, include_vault, include_sensitive, &matchers, regex.as_ref())?));
                }
                let mut candidates = Vec::with_capacity(est);
                driver.collect_into(&mut candidates);
                if candidates.len() > 64 && !intersect_lists.is_empty() {
                    intersect_lists.sort_unstable_by_key(|l| l.len());
                    let driver_ptr = match driver { DriverPlan::Single(a) => Some(a.as_ptr()), _ => None };
                    let mut done = 0usize;
                    for other in intersect_lists {
                        if driver_ptr == Some(other.as_ptr()) { continue; }
                        if other.len() <= 4096 {
                            let set: FxHashSet<u32> = other.iter().copied().collect();
                            candidates.retain(|s| set.contains(s));
                            done += 1;
                        }
                        if candidates.len() <= 32 || done >= 3 { break; }
                    }
                }
                let mut matched = Vec::with_capacity(candidates.len().min(q.limit));
                for slot in candidates {
                    let Some(entry) = self.slots[slot as usize].as_ref() else { continue; };
                    if entry.item.is_encrypted || !matches_predicates(entry, q, include_vault, include_sensitive)
                        || !matchers.iter().all(|m| m.matches_entry(entry))
                        || regex.as_ref().is_some_and(|re| !regex_matches_entry(entry, re)) { continue; }
                    matched.push(&entry.item);
                }
                if matched.is_empty() { return Ok(fuzzy_or_empty(Vec::new())); }
                matched.sort_unstable_by(|a, b| (b.last_used_at, b.id).cmp(&(a.last_used_at, a.id)));
                return Ok(matched.into_iter().skip(q.offset).take(q.limit).cloned().collect());
            }
        }
        Ok(fuzzy_or_empty(self.scan_recent(q, include_vault, include_sensitive, &matchers, regex.as_ref())?))
    }

    fn rarest_entity_list(&self, q: &ParsedQuery) -> Option<&[u32]> {
        let mask = q.required_entities | if q.color_filter.is_some() && q.color_strict { entity_bits::COLOR } else { 0 };
        let mut best: Option<&[u32]> = None;
        for_each_bit32(mask, |b| {
            if let Some(list) = self.entity_slots.get(b) {
                if best.is_none_or(|cur| list.len() < cur.len()) { best = Some(list.as_slice()); }
            }
        });
        best
    }

    fn collect_text_postings<'a>(&'a self, lower: &str, out: &mut Vec<&'a [u32]>) -> bool {
        let (mut prev, mut seen) = (None, false);
        for ch in lower.chars() {
            if let Some(p) = prev {
                seen = true;
                match self.bigrams.get(&pack_bigram(p, ch)) {
                    Some(list) if !list.is_empty() => out.push(list.as_slice()),
                    _ => return false,
                }
            }
            prev = Some(ch);
        }
        seen
    }

    fn shortest_text_posting(&self, lower: &str) -> Option<&[u32]> {
        let mut lists = Vec::new();
        self.collect_text_postings(lower, &mut lists).then(|| lists.into_iter().min_by_key(|l| l.len())).flatten()
    }

    fn shortest_pinyin_posting(&self, lower: &str) -> Option<&[u32]> {
        let bytes = lower.as_bytes();
        if bytes.len() < 2 { return None; }
        let mut best: Option<&[u32]> = None;
        for w in bytes.windows(2) {
            let list = &self.pinyin_bigrams[pinyin::ascii_bigram_index(w[0], w[1])?];
            if list.is_empty() { return None; }
            if best.is_none_or(|cur| list.len() < cur.len()) { best = Some(list.as_slice()); }
        }
        best
    }

    fn scan_recent(&self, q: &ParsedQuery, include_vault: bool, include_sensitive: bool, matchers: &[TermMatcher<'_>], regex: Option<&regex::Regex>) -> Result<Vec<Arc<ClipItem>>> {
        let (mut out, mut skipped) = (Vec::with_capacity(q.limit), 0usize);
        for &slot in &self.recency_order {
            let Some(entry) = self.slots[slot as usize].as_ref() else { continue; };
            if !matches_predicates(entry, q, include_vault, include_sensitive) { continue; }
            if (!matchers.is_empty() && (entry.item.is_encrypted || !matchers.iter().all(|m| m.matches_entry(entry))))
                || regex.is_some_and(|re| entry.item.is_encrypted || !regex_matches_entry(entry, re)) { continue; }
            if skipped < q.offset { skipped += 1; continue; }
            out.push(Arc::clone(&entry.item));
            if out.len() >= q.limit { break; }
        }
        Ok(out)
    }

    /// Bounded typo-tolerant & subsequence fallback (runs only when strict/norm/pinyin returns 0 hits).
    fn fuzzy_fallback(&self, q: &ParsedQuery, include_vault: bool, include_sensitive: bool, matchers: &[TermMatcher<'_>]) -> Vec<Arc<ClipItem>> {
        let max_hits = q.limit.min(16);
        let mut out = Vec::with_capacity(max_hits);
        for &slot in self.recency_order.iter().take(2_000) {
            let Some(entry) = self.slots[slot as usize].as_ref() else { continue; };
            if entry.item.is_encrypted || entry.item.is_sensitive || !matches_predicates(entry, q, include_vault, include_sensitive) { continue; }
            if matchers.iter().all(|m| m.matches_entry(entry) || fuzzy_matches_term(entry, m)) {
                out.push(Arc::clone(&entry.item));
                if out.len() >= max_hits { break; }
            }
        }
        out
    }

    fn remove_slot_internal(&mut self, slot: u32) {
        self.remove_from_orders(slot);
        if let Some(old) = self.slots[slot as usize].take() {
            self.adjust_counters(&old.item, false);
            self.update_postings(slot, &old, false);
        }
    }

    fn remove_from_orders(&mut self, slot: u32) {
        self.filtered.get_mut().invalidate();
        let slots = &self.slots;
        let entry = slots[slot as usize].as_ref().unwrap();
        let remove = |v: &mut Vec<u32>, pin_first: bool| {
            let key = order_key(&entry.item, pin_first);
            let pos = v.partition_point(|&s| order_key(&slots[s as usize].as_ref().unwrap().item, pin_first) > key);
            debug_assert_eq!(v.get(pos), Some(&slot));
            v.remove(pos);
        };
        remove(&mut self.feed_order, true);
        remove(&mut self.recency_order, false);
        for tab in memberships(entry) { remove(&mut self.tabs[tab], tab == ORDINARY); }
    }

    fn insert_into_orders(&mut self, slot: u32) {
        self.filtered.get_mut().invalidate();
        let Some(entry) = self.slots[slot as usize].as_ref() else { return; };
        let slots = &self.slots;
        let insert = |v: &mut Vec<u32>, pin_first: bool| {
            let key = order_key(&entry.item, pin_first);
            let pos = v.partition_point(|&s| slots[s as usize].as_ref().is_some_and(|e| order_key(&e.item, pin_first) > key));
            v.insert(pos, slot);
        };
        insert(&mut self.recency_order, false);
        insert(&mut self.feed_order, true);
        for tab in memberships(entry) { insert(&mut self.tabs[tab], tab == ORDINARY); }
    }

    fn resort_orders(&mut self) {
        let slots = &self.slots;
        let sort_vec = |v: &mut Vec<u32>, pin_first: bool| {
            v.sort_unstable_by(|&a, &b| {
                order_key(&slots[b as usize].as_ref().unwrap().item, pin_first)
                    .cmp(&order_key(&slots[a as usize].as_ref().unwrap().item, pin_first))
            });
        };
        sort_vec(&mut self.feed_order, true);
        sort_vec(&mut self.recency_order, false);
    }

    fn adjust_counters(&mut self, item: &ClipItem, add: bool) {
        let adj = |v: &mut u64, d: u64| *v = if add { v.saturating_add(d) } else { v.saturating_sub(d) };
        adj(&mut self.counters.total_items, 1);
        if item.pinned { adj(&mut self.counters.pinned_items, 1); }
        if item.is_encrypted { adj(&mut self.counters.vault_items, 1); }
        match item.kind { ItemKind::Image => adj(&mut self.counters.image_items, 1), ItemKind::Files => adj(&mut self.counters.file_items, 1), _ => {} }
        for f in &item.formats { adj(&mut self.counters.cas_raw_bytes, f.raw_size); }
    }
}

#[derive(Clone, Copy)]
enum DriverPlan<'a> { Single(&'a [u32]), Union2(&'a [u32], &'a [u32]), Union3(&'a [u32], &'a [u32], &'a [u32]) }

impl<'a> DriverPlan<'a> {
    fn len(self) -> usize {
        match self { Self::Single(a) => a.len(), Self::Union2(a, b) => a.len() + b.len(), Self::Union3(a, b, c) => a.len() + b.len() + c.len() }
    }
    fn collect_into(self, out: &mut Vec<u32>) {
        match self {
            Self::Single(a) => out.extend_from_slice(a),
            Self::Union2(a, b) => { out.extend_from_slice(a); out.extend_from_slice(b); out.sort_unstable(); out.dedup(); }
            Self::Union3(a, b, c) => { out.extend_from_slice(a); out.extend_from_slice(b); out.extend_from_slice(c); out.sort_unstable(); out.dedup(); }
        }
    }
}

fn consider_driver<'a>(best: &mut Option<DriverPlan<'a>>, cand: DriverPlan<'a>) {
    if best.is_none_or(|cur| cand.len() < cur.len()) { *best = Some(cand); }
}

struct TermSpec { raw_lower: String, norm_lower: Option<String>, is_pinyin: bool }
impl TermSpec {
    fn new(term: &str) -> Self {
        let raw_lower = term.to_lowercase();
        let stripped = normalize_query_token(&raw_lower);
        let norm_lower = (stripped != raw_lower && !stripped.is_empty()).then_some(stripped);
        let is_pinyin = pinyin::is_pinyin_query(&raw_lower);
        Self { raw_lower, norm_lower, is_pinyin }
    }
}

struct TermMatcher<'a> { spec: &'a TermSpec, finder_raw: memmem::Finder<'a>, finder_norm: Option<memmem::Finder<'a>> }
impl<'a> TermMatcher<'a> {
    fn from_spec(spec: &'a TermSpec) -> Self {
        Self { spec, finder_raw: memmem::Finder::new(spec.raw_lower.as_bytes()), finder_norm: spec.norm_lower.as_deref().map(|n| memmem::Finder::new(n.as_bytes())) }
    }
    #[inline]
    fn matches_entry(&self, entry: &IndexedEntry) -> bool {
        let hay = entry.haystack_lower.as_bytes();
        if self.finder_raw.find(hay).is_some() { return true; }
        if !entry.norm_compact.is_empty() {
            let nh = entry.norm_compact.as_bytes();
            if self.finder_raw.find(nh).is_some() || self.finder_norm.as_ref().is_some_and(|f| f.find(nh).is_some()) { return true; }
        }
        self.finder_norm.as_ref().is_some_and(|f| f.find(hay).is_some())
            || (self.spec.is_pinyin && pinyin::matches_pinyin(&entry.pinyin_syllables, &entry.pinyin_initials, &self.spec.raw_lower))
    }
}

fn regex_matches_entry(entry: &IndexedEntry, re: &regex::Regex) -> bool {
    if entry.item.is_encrypted { return false; }
    re.is_match(if entry.item.is_sensitive || auth_preview::is_auth_link(&entry.item.preview_text) { &entry.haystack_lower } else { &entry.item.preview_text })
}

fn normalize_query_token(lower: &str) -> String {
    lower.chars().filter(|&c| !matches!(c, ',' | '_' | '-' | '#' | ' ' | '¥' | '￥' | '$')).collect()
}

fn can_try_fuzzy(specs: &[TermSpec]) -> bool {
    !specs.is_empty() && specs.iter().any(|m| m.raw_lower.chars().count() >= 3) && specs.iter().all(|m| m.raw_lower.chars().count() >= 2)
}

fn fuzzy_matches_term(entry: &IndexedEntry, m: &TermMatcher<'_>) -> bool {
    let q = m.spec.norm_lower.as_deref().unwrap_or(&m.spec.raw_lower);
    let q_chars: Vec<char> = q.chars().collect();
    if q_chars.len() < 3 { return false; }
    let alpha_count = q.bytes().filter(|b| b.is_ascii_alphabetic()).count();
    if q.is_ascii() && q.len() >= 4 && alpha_count * 2 >= q.len() {
        let (max_dist, qb) = (if q.len() >= 8 { 2 } else { 1 }, q.as_bytes());
        for src in [entry.haystack_lower.as_str(), entry.norm_compact.as_str()] {
            let (sb, mut p) = (src.as_bytes(), 0);
            while p < sb.len() {
                while p < sb.len() && !sb[p].is_ascii_alphanumeric() { p += 1; }
                let start = p;
                while p < sb.len() && sb[p].is_ascii_alphanumeric() { p += 1; }
                let wlen = p - start;
                if !(4..=48).contains(&wlen) || wlen.abs_diff(qb.len()) > max_dist { continue; }
                let wb = &sb[start..p];
                if wb[0] != qb[0] && wb.get(1) != Some(&qb[0]) && qb.get(1) != Some(&wb[0]) { continue; }
                if damerau_levenshtein_bounded(qb, wb, max_dist) <= max_dist && !differs_only_in_digits(qb, wb) { return true; }
            }
        }
        // Zero-alloc Pinyin typo rescue (e.g. "baoxaio" -> "baoxiao" for "报销").
        if !entry.pinyin_syllables.is_empty() && qb.len() <= 24 && qb.iter().all(|b| b.is_ascii_lowercase()) && !has_non_pinyin_cluster(qb) {
            let mut buf = [0u8; 40];
            for seg in entry.pinyin_syllables.split('|') {
                let (mut starts, mut ends, mut ntok, sb, mut p) = ([0usize; 32], [0usize; 32], 0usize, seg.as_bytes(), 0);
                while p < sb.len() && ntok < 32 {
                    while p < sb.len() && sb[p] == b' ' { p += 1; }
                    if p >= sb.len() { break; }
                    let (s, mut e) = (p, p);
                    while e < sb.len() && sb[e] != b' ' && sb[e] != b'/' { e += 1; }
                    while p < sb.len() && sb[p] != b' ' { p += 1; }
                    if e > s { starts[ntok] = s; ends[ntok] = e; ntok += 1; }
                }
                for i in 0..ntok {
                    let s0 = sb[starts[i]];
                    if s0 != qb[0] && qb.get(1) != Some(&s0) && sb.get(starts[i] + 1) != Some(&qb[0]) { continue; }
                    let mut len = 0usize;
                    for j in i..ntok.min(i + 6) {
                        let slice = &sb[starts[j]..ends[j]];
                        if len + slice.len() > buf.len() { break; }
                        buf[len..len + slice.len()].copy_from_slice(slice);
                        len += slice.len();
                        if len >= 4 && len.abs_diff(qb.len()) <= max_dist && damerau_levenshtein_bounded(qb, &buf[..len], max_dist) <= max_dist {
                            return true;
                        }
                        if len > qb.len() + max_dist { break; }
                    }
                }
            }
        }
    }
    if !q.is_ascii() {
        let hay_chars: Vec<char> = entry.haystack_lower.chars().take(512).collect();
        if tight_subsequence_match(&hay_chars, &q_chars, 4) { return true; }
    }
    false
}

fn has_non_pinyin_cluster(qb: &[u8]) -> bool {
    if !qb.iter().any(|&b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'v' | b'y')) { return true; }
    let mut run = 0usize;
    for &b in qb {
        if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'v' | b'y' | b'n' | b'g' | b'h') { run = 0; }
        else { run += 1; if run >= 3 { return true; } }
    }
    false
}

fn differs_only_in_digits(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && {
        let mut saw = false;
        for (&x, &y) in a.iter().zip(b.iter()) {
            if x != y { saw = true; if !(x.is_ascii_digit() && y.is_ascii_digit()) { return false; } }
        }
        saw
    }
}

fn damerau_levenshtein_bounded(a: &[u8], b: &[u8], max_dist: usize) -> usize {
    let (m, n) = (a.len(), b.len());
    if m.abs_diff(n) > max_dist || m >= 64 || n >= 64 { return max_dist + 1; }
    let (mut prev2, mut prev1, mut cur) = ([0usize; 64], [0usize; 64], [0usize; 64]);
    for j in 0..=n { prev1[j] = j; }
    for i in 1..=m {
        cur[0] = i;
        let mut row_min = i;
        for j in 1..=n {
            let mut val = (prev1[j] + 1).min(cur[j - 1] + 1).min(prev1[j - 1] + usize::from(a[i - 1] != b[j - 1]));
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] { val = val.min(prev2[j - 2] + 1); }
            cur[j] = val;
            row_min = row_min.min(val);
        }
        if row_min > max_dist { return max_dist + 1; }
        prev2[..=n].copy_from_slice(&prev1[..=n]);
        prev1[..=n].copy_from_slice(&cur[..=n]);
    }
    prev1[n]
}

fn tight_subsequence_match(hay: &[char], needle: &[char], max_slack: usize) -> bool {
    if needle.is_empty() || hay.len() < needle.len() { return false; }
    let max_span = needle.len() + max_slack;
    for start in 0..hay.len() {
        if hay[start] != needle[0] { continue; }
        let mut ni = 1;
        for &ch in &hay[start + 1..(start + max_span).min(hay.len())] {
            if ch == '\0' { break; }
            if ch == needle[ni] { ni += 1; if ni == needle.len() { return true; } }
        }
    }
    false
}

/// Shared matcher used by `ClipStore::search_sqlite` so hot index & readonly SQLite agree identically.
pub(crate) fn entry_matches_query(entry: &IndexedEntry, q: &ParsedQuery, include_vault: bool, include_sensitive: bool, regex: Option<&regex::Regex>) -> bool {
    if !matches_predicates(entry, q, include_vault, include_sensitive) { return false; }
    if !q.terms.is_empty() {
        if entry.item.is_encrypted { return false; }
        let specs: Vec<TermSpec> = q.terms.iter().map(|t| TermSpec::new(t)).collect();
        if !specs.iter().map(TermMatcher::from_spec).all(|m| m.matches_entry(entry)) { return false; }
    }
    regex.is_none_or(|re| regex_matches_entry(entry, re))
}

fn push_sep(dst: &mut String, part: &str) {
    if part.is_empty() { return; }
    if !dst.is_empty() { dst.push('\0'); }
    dst.push_str(part);
}

pub(crate) fn build_entry(item: ClipItem) -> IndexedEntry {
    let app_lower = item.source_app.as_deref().unwrap_or("").to_ascii_lowercase();
    let app_groups = classify_app_groups(&app_lower);
    let group_lower = item.group_name.as_deref().unwrap_or("").to_lowercase();
    let tags_lower = item.tags.join(" ").to_lowercase();
    let categories = category_bits(&item);
    let mk = |item, categories, entities, color_family, app_lower, group_lower, tags_lower, hay, norm, py_syl, py_init, numbers, bgs| IndexedEntry {
        item: Arc::new(item), categories, entities, color_family, app_groups,
        app_lower, group_lower, tags_lower, haystack_lower: hay, norm_compact: norm,
        pinyin_syllables: py_syl, pinyin_initials: py_init, numbers, bigrams: bgs,
    };

    // 1. Strict Vault isolation: zero plaintext metadata indexed.
    if item.is_encrypted { return mk(item, 0, 0, 0, app_lower, group_lower, tags_lower, String::new(), String::new(), String::new(), String::new(), Vec::new(), Vec::new()); }

    // 2. Strict Sensitive / 2FA secret isolation: never index raw secret or otpauth account/secret.
    let is_auth = auth_preview::is_auth_link(&item.preview_text);
    if item.is_sensitive || is_auth {
        let (mut hay, mut entities) = (String::with_capacity(app_lower.len() + tags_lower.len() + 32), 0u32);
        if is_auth {
            entities |= entity_bits::OTP;
            if let Some(d) = auth_preview::describe(&item.preview_text) { push_sep(&mut hay, &d.title.to_lowercase()); }
            push_sep(&mut hay, "2fa\0otp");
        } else if item.meta.is_jwt { hay.push_str("jwt"); }
        for part in [app_lower.as_str(), tags_lower.as_str(), group_lower.as_str()] { push_sep(&mut hay, part); }
        let mut bgs = Vec::new();
        collect_unique_bigrams(&hay, &mut bgs);
        let (py_syl, py_init) = encode_entry_pinyin(&hay, item.kind, app_groups);
        return mk(item, categories, entities, 0, app_lower, group_lower, tags_lower, hay, String::new(), py_syl, py_init, Vec::new(), bgs);
    }

    // 3. Ordinary item: semantic extraction + normalized tokens + Pinyin.
    let preview_lower = item.preview_text.to_lowercase();
    let sem = analyze_semantics(&item, &preview_lower, categories);
    let mut hay = String::with_capacity(preview_lower.len() + app_lower.len() + tags_lower.len() + sem.platform_aliases.len() * 8 + 16);
    hay.push_str(&preview_lower);
    for part in [app_lower.as_str(), &item.window_title.as_deref().unwrap_or("").to_lowercase(), tags_lower.as_str()] { push_sep(&mut hay, part); }
    for file in &item.file_entries { hay.push('\0'); hay.push_str(&file.file_name.to_lowercase()); }
    if let Some(names) = &item.meta.bulk_names { hay.push('\0'); hay.push_str(names); }
    for alias in &sem.platform_aliases { hay.push('\0'); hay.push_str(alias); }

    let mut bgs = Vec::new();
    collect_unique_bigrams(&hay, &mut bgs);
    if !sem.norm_compact.is_empty() { collect_unique_bigrams(&sem.norm_compact, &mut bgs); bgs.sort_unstable(); bgs.dedup(); }
    let (py_syl, py_init) = encode_entry_pinyin(slice_char_boundary(&hay, 4096), item.kind, app_groups);
    mk(item, categories, sem.entities, sem.color_family, app_lower, group_lower, tags_lower, hay, sem.norm_compact, py_syl, py_init, sem.numbers, bgs)
}

fn slice_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes { return s; }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) { end -= 1; }
    &s[..end]
}

fn encode_entry_pinyin(hay: &str, kind: ItemKind, app_groups: u16) -> (String, String) {
    const HINTS: &[(u16, &str, &str)] = &[
        (app_group_bits::WECHAT, "wei xin", "wx"), (app_group_bits::FEISHU, "fei shu", "fs"),
        (app_group_bits::DINGTALK, "ding ding", "dd"), (app_group_bits::BROWSER, "liu lan qi", "llq"),
        (app_group_bits::IDE, "bian ji qi", "bjq"), (app_group_bits::TERMINAL, "zhong duan", "zd"),
        (app_group_bits::DESIGN, "she ji", "sj"), (app_group_bits::SHEET, "biao ge", "bg"),
    ];
    let (mut syl, mut init) = pinyin::encode_text(hay);
    let mut append = |cs: &str, ci: &str| {
        if !syl.is_empty() { syl.push('|'); }
        if !init.is_empty() { init.push('|'); }
        syl.push_str(cs); init.push_str(ci);
    };
    if kind == ItemKind::Image { append("jie tu", "jt"); }
    for &(bit, cs, ci) in HINTS { if (app_groups & bit) != 0 { append(cs, ci); } }
    (syl, init)
}

struct SemanticScan { entities: u32, color_family: u8, norm_compact: String, numbers: Vec<f64>, platform_aliases: Vec<&'static str> }

fn push_norm(norm: &mut String, tok: &str) { if tok.len() >= 2 { push_sep(norm, tok); } }

fn analyze_semantics(item: &ClipItem, preview_lower: &str, categories: u16) -> SemanticScan {
    let (mut entities, mut color_family) = (0u32, 0u8);
    let (mut norm_compact, mut numbers, mut platform_aliases) = (String::new(), Vec::new(), Vec::new());
    let raw = item.preview_text.as_str();
    let (raw_scan, low_scan) = (slice_char_boundary(raw, 4096), slice_char_boundary(preview_lower, 4096));

    if matches!(item.kind, ItemKind::Text | ItemKind::RichText | ItemKind::Snippet) {
        let chars = if item.meta.char_count > 0 { item.meta.char_count as usize } else { raw.chars().count() };
        let lines = if item.meta.line_count > 0 { item.meta.line_count as usize }
            else if raw.is_empty() { 0 } else { memchr::memchr_iter(b'\n', raw.as_bytes()).count() + 1 };
        if chars >= 120 || raw.len() >= 180 || lines >= 4 { entities |= entity_bits::LONG_TEXT; }
        else if chars > 0 && chars <= 40 && lines <= 1 { entities |= entity_bits::SHORT_TEXT; }
    }
    if item.meta.unix_timestamp_ms.is_some() { entities |= entity_bits::TIMESTAMP; }

    if item.kind == ItemKind::Image {
        let (dims, raw_size) = extract_image_dims(item);
        if let Some((w, h)) = dims.filter(|&(w, h)| w > 0 && h > 0) {
            let (wu, hu) = (w as u64, h as u64);
            if w > h && wu * 10 >= hu * 11 { entities |= entity_bits::IMG_LANDSCAPE; }
            if h > w && hu * 10 >= wu * 11 { entities |= entity_bits::IMG_PORTRAIT; }
            if (h >= w.saturating_mul(2) && h >= 1000) || (w >= h.saturating_mul(3) && w >= 1200) || hu * 10 >= wu * 22 { entities |= entity_bits::IMG_LONG; }
            if wu * 11 >= hu * 10 && hu * 11 >= wu * 10 { entities |= entity_bits::IMG_SQUARE; }
            let px = wu * hu;
            if w.max(h) >= 3840 || px >= 8_000_000 { entities |= entity_bits::IMG_4K | entity_bits::IMG_LARGE; }
            else if w.max(h) >= 1920 || px >= 2_000_000 || raw_size >= 1_000_000 { entities |= entity_bits::IMG_LARGE; }
        } else if raw_size >= 1_000_000 { entities |= entity_bits::IMG_LARGE; }
    }
    if item.kind == ItemKind::Files {
        entities |= entity_bits::PATH | if (categories & MediaTag::Code.bit()) != 0 { entity_bits::CODE } else { 0 };
    }

    let color_info = item.meta.color_rgba.map(|rgba| (rgba, item.meta.color_hex.clone().unwrap_or_else(|| format!("#{:02X}{:02X}{:02X}", rgba[0], rgba[1], rgba[2]))))
        .or_else(|| {
            (matches!(item.kind, ItemKind::Text | ItemKind::RichText | ItemKind::Snippet)
                && raw_scan.len() <= 200 && memchr::memchr2(b'#', b'(', raw_scan.as_bytes()).is_some())
                .then(|| find_embedded_color(raw_scan)).flatten()
        });
    if let Some((rgba, hex)) = color_info {
        entities |= entity_bits::COLOR;
        color_family = classify_color_family(rgba) as u8;
        let hex_low = hex.to_ascii_lowercase();
        if let Some(bare) = hex_low.strip_prefix('#') { push_norm(&mut norm_compact, bare); push_norm(&mut norm_compact, &hex_low); }
    }

    if item.meta.is_url || ["http://", "https://", "www."].iter().any(|p| low_scan.contains(p)) {
        entities |= entity_bits::URL;
        extract_platform_aliases(low_scan, &mut platform_aliases);
    }
    if memchr::memchr(b'@', low_scan.as_bytes()).is_some() && contains_email(low_scan) { entities |= entity_bits::EMAIL; }
    if item.meta.is_file_path || contains_file_path(raw_scan) { entities |= entity_bits::PATH; }

    let trimmed = raw_scan.trim();
    if item.meta.is_json || ((2..=65_536).contains(&trimmed.len())
        && ((trimmed.starts_with('{') && trimmed.ends_with('}')) || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()) { entities |= entity_bits::JSON | entity_bits::CODE; }

    if looks_like_sql(low_scan) { entities |= entity_bits::SQL | entity_bits::CODE; }
    if looks_like_shell_cmd(low_scan) { entities |= entity_bits::SHELL | entity_bits::CODE; }
    if looks_like_env_key(raw_scan) { entities |= entity_bits::ENV_KEY | entity_bits::CODE; }
    if looks_like_error_or_stack(low_scan) { entities |= entity_bits::ERROR; }
    if (entities & entity_bits::CODE) == 0 && looks_like_code(raw_scan) { entities |= entity_bits::CODE; }

    scan_tokens_and_numbers(raw_scan, low_scan, &mut entities, &mut norm_compact, &mut numbers);
    SemanticScan { entities, color_family, norm_compact, numbers, platform_aliases }
}

fn extract_image_dims(item: &ClipItem) -> (Option<(u32, u32)>, u64) {
    if let Some(fmt) = item.formats.iter().find(|f| f.format_kind == "image") {
        return (fmt.width.zip(fmt.height).or_else(|| parse_dims_from_preview(&item.preview_text)), fmt.raw_size);
    }
    (parse_dims_from_preview(&item.preview_text), 0)
}

fn parse_dims_from_preview(s: &str) -> Option<(u32, u32)> {
    let (bytes, mut i) = (s.as_bytes(), 0);
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() { i += 1; continue; }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() { i += 1; }
        let sep_len = if s[i..].starts_with(['x', 'X']) { 1 } else if s[i..].starts_with('×') { '×'.len_utf8() } else { 0 };
        if sep_len > 0 {
            let h_start = i + sep_len;
            let mut h_end = h_start;
            while h_end < bytes.len() && bytes[h_end].is_ascii_digit() { h_end += 1; }
            if let (Ok(w), Ok(h)) = (s[start..i].parse::<u32>(), s[h_start..h_end].parse::<u32>()) {
                if (16..=32768).contains(&w) && (16..=32768).contains(&h) { return Some((w, h)); }
            }
        }
    }
    None
}

fn extract_platform_aliases(low: &str, out: &mut Vec<&'static str>) {
    const HOST_MAP: &[(&str, &[&str])] = &[
        ("bilibili.com", &["b站", "bilibili"]), ("b23.tv", &["b站", "bilibili"]),
        ("youtube.com", &["youtube", "油管"]), ("youtu.be", &["youtube", "油管"]),
        ("figma.com", &["figma", "设计"]), ("xiaohongshu.com", &["小红书", "xhs"]), ("xhslink.com", &["小红书", "xhs"]),
        ("douyin.com", &["抖音", "douyin"]), ("iesdouyin.com", &["抖音", "douyin"]),
        ("github.com", &["github"]), ("githubusercontent.com", &["github"]), ("gitlab.com", &["gitlab"]),
        ("zhihu.com", &["知乎"]), ("weibo.com", &["微博"]), ("weibo.cn", &["微博"]), ("weixin.qq.com", &["微信", "公众号"]),
        ("feishu.cn", &["飞书", "lark"]), ("larksuite.com", &["飞书", "lark"]), ("larkoffice.com", &["飞书", "lark"]),
        ("dingtalk.com", &["钉钉"]), ("notion.so", &["notion"]), ("notion.site", &["notion"]),
        ("taobao.com", &["淘宝"]), ("tmall.com", &["天猫", "淘宝"]), ("jd.com", &["京东"]),
        ("pinduoduo.com", &["拼多多"]), ("yangkeduo.com", &["拼多多"]),
        ("docs.rs", &["rust"]), ("crates.io", &["rust"]), ("stackoverflow.com", &["stackoverflow"]),
    ];
    for &(domain, aliases) in HOST_MAP {
        if low.contains(domain) { for &a in aliases { if !out.contains(&a) { out.push(a); } } }
    }
}

fn contains_email(low: &str) -> bool {
    let bytes = low.as_bytes();
    for pos in memchr::memchr_iter(b'@', bytes) {
        if pos == 0 || pos + 4 >= bytes.len() { continue; }
        let mut l = pos;
        while l > 0 && (bytes[l - 1].is_ascii_alphanumeric() || matches!(bytes[l - 1], b'.' | b'_' | b'%' | b'+' | b'-')) { l -= 1; }
        if l == pos || (l >= 3 && &bytes[l - 3..l] == b"://") { continue; }
        let (mut r, mut dots, mut last_dot) = (pos + 1, 0usize, 0usize);
        while r < bytes.len() && (bytes[r].is_ascii_alphanumeric() || matches!(bytes[r], b'.' | b'-')) {
            if bytes[r] == b'.' { dots += 1; last_dot = r; }
            r += 1;
        }
        let tld = if dots >= 1 && last_dot > pos + 1 { &bytes[last_dot + 1..r] } else { continue };
        if (2..=16).contains(&tld.len()) && tld.iter().all(|b| b.is_ascii_alphabetic()) { return true; }
    }
    false
}

fn contains_file_path(raw: &str) -> bool {
    let b = raw.as_bytes();
    if raw.starts_with("\\\\") && b.len() >= 5 { return true; }
    if memchr::memchr_iter(b':', b).any(|pos| {
        pos >= 1 && b[pos - 1].is_ascii_alphabetic() && (pos == 1 || !b[pos - 2].is_ascii_alphanumeric())
            && b.get(pos + 1).is_some_and(|&c| matches!(c, b'\\' | b'/'))
    }) { return true; }
    ["/mnt/", "/users/", "/Users/", "/home/", "/var/", "/etc/", "/usr/", "/opt/"].iter().any(|p| raw.contains(p))
}

fn looks_like_sql(low: &str) -> bool {
    const KWS: &[(&str, u16)] = &[
        ("select", 1 << 0), ("from", 1 << 1), ("insert", 1 << 2), ("into", 1 << 3), ("update", 1 << 4), ("set", 1 << 5),
        ("delete", 1 << 6), ("create", 1 << 7), ("alter", 1 << 8), ("drop", 1 << 9),
        ("table", 1 << 10), ("index", 1 << 10), ("view", 1 << 10), ("database", 1 << 10),
    ];
    let mut m = 0u16;
    for tok in slice_char_boundary(low, 512).split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if let Some(&(_, bit)) = KWS.iter().find(|&&(k, _)| k == tok) { m |= bit; }
    }
    let has = |bits: u16| (m & bits) == bits;
    has(0b000_0000_0011) || has(0b000_0000_1100) || has(0b000_0011_0000) || has(0b000_0100_0010)
        || ((m & 0b011_1000_0000) != 0 && (m & (1 << 10)) != 0)
}

fn looks_like_shell_cmd(low: &str) -> bool {
    const CMDS: &[&str] = &[
        "git", "docker", "docker-compose", "kubectl", "cargo", "rustc", "rustup", "npm", "npx", "pnpm", "yarn", "bun",
        "pip", "pip3", "uv", "python", "python3", "node", "go", "curl", "wget", "ssh", "scp", "rsync", "chmod", "chown",
        "systemctl", "journalctl", "grep", "rg", "awk", "sed", "find", "tar", "unzip", "ffmpeg", "ffprobe", "adb",
        "winget", "choco", "scoop", "brew", "apt", "apt-get", "yum", "pacman", "netstat", "ping", "nslookup", "dig",
        "tracert", "ipconfig", "ifconfig", "powershell", "pwsh", "cmd", "wsl", "ls", "cd", "mkdir", "rm", "cp", "mv",
        "cat", "tail", "head", "ps", "kill", "taskkill", "make", "cmake", "mvn", "gradle", "dotnet", "az", "aws",
        "gcloud", "terraform", "helm", "redis-cli", "psql", "mysql", "sqlite3", "nginx",
    ];
    let mut line = low.lines().next().unwrap_or("").trim();
    if line.is_empty() || line.len() > 512 { return false; }
    for p in ["$ ", "> ", "ps> ", "# ", "sudo "] { if let Some(r) = line.strip_prefix(p) { line = r.trim_start(); } }
    line.split_once(char::is_whitespace).is_some_and(|(cmd, rest)| !rest.trim().is_empty() && CMDS.contains(&cmd))
}

fn looks_like_env_key(raw: &str) -> bool {
    raw.lines().take(8).any(|line| {
        let t = line.trim();
        t.strip_prefix("export ").unwrap_or(t).trim_start().split_once('=').is_some_and(|(k, v)| {
            !v.is_empty() && (4..=64).contains(&k.len()) && k.contains('_') && k.as_bytes()[0].is_ascii_uppercase()
                && k.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
    })
}

fn looks_like_error_or_stack(low: &str) -> bool {
    const SIGNALS: &[&str] = &[
        "traceback", "exception", "panicked at", "panic:", "stack trace", "stacktrace", "econnrefused", "econnreset",
        "etimedout", "enotfound", "enoent", "eacces", "err_", "syntaxerror", "typeerror", "referenceerror", "keyerror",
        "valueerror", "nullpointer", "segfault", "502 bad gateway", "504 gateway", "500 internal", "403 forbidden",
        "error[e", "fatal:", "errno",
    ];
    SIGNALS.iter().any(|s| low.contains(s))
}

fn looks_like_code(raw: &str) -> bool {
    const SIGNALS: &[&str] = &[
        "pub fn ", "async fn ", "fn ", "impl ", "struct ", "enum ", "def ", "class ", "function ", "const ", "let ",
        "import ", "export ", "interface ", "package ", "#include", " => ", "::", " -> ", "try {", "catch (", "<?php", "#!/",
    ];
    SIGNALS.iter().any(|s| raw.contains(s) && (s.len() >= 4 || raw.contains(['\n', ';'])))
}

fn scan_tokens_and_numbers(raw: &str, low: &str, entities: &mut u32, norm_compact: &mut String, numbers: &mut Vec<f64>) {
    let has_otp_kw = ["验证码", "动态码", "校验码", "verification code", "passcode", "otp"].iter().any(|k| low.contains(k));
    let has_order_kw = ["订单号", "运单号", "快递单号", "物流单号", "单号", "发票号"].iter().any(|k| low.contains(k));
    scan_phones_and_orders(raw, low, has_order_kw, entities, norm_compact);
    if contains_embedded_ip(raw) { *entities |= entity_bits::IP; }

    let mut seen_otp = false;
    for tok in raw.split(|c: char| c.is_whitespace() || "()[]{},;\"'<>=@，。；（）【】".contains(c)) {
        let tok = tok.trim_matches(['.', ':', '!', '?']);
        if tok.is_empty() { continue; }
        if looks_like_ip_token(tok) { *entities |= entity_bits::IP; }
        if tok.len() == 36 && is_uuid(tok.as_bytes()) {
            *entities |= entity_bits::UUID;
            push_norm(norm_compact, &tok.replace('-', "").to_ascii_lowercase());
        }
        if (7..=40).contains(&tok.len()) && !tok.starts_with('#') && is_git_hash(tok.as_bytes()) { *entities |= entity_bits::GIT_HASH; }
        if has_otp_kw && (4..=8).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_digit()) { seen_otp = true; }
        if (3..=80).contains(&tok.len()) && tok.is_ascii() { extract_identifier_norms(tok, norm_compact); }
    }
    if seen_otp { *entities |= entity_bits::OTP; }
    scan_amounts_and_numbers(raw, entities, norm_compact, numbers);
}

fn scan_digit_run(bytes: &[u8], mut j: usize, max_out: usize, allow_underscore: bool, out: &mut String) -> (usize, bool) {
    let mut had_sep = false;
    while j < bytes.len() && out.len() < max_out {
        let b = bytes[j];
        if b.is_ascii_digit() { out.push(b as char); j += 1; }
        else if (matches!(b, b'-' | b' ') || (allow_underscore && b == b'_')) && bytes.get(j + 1).is_some_and(|n| n.is_ascii_digit()) {
            had_sep = true; j += 1;
        } else { break; }
    }
    (j, had_sep)
}

fn scan_phones_and_orders(raw: &str, low: &str, has_order_kw: bool, entities: &mut u32, norm_compact: &mut String) {
    const PREFIXES: &[&str] = &["sf", "yt", "zt", "zto", "yd", "sto", "jd", "ems", "jt", "dbl", "ord", "inv", "po", "so", "tk", "no"];
    let (bytes, mut i) = (raw.as_bytes(), 0);
    while i < bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if prev_ok && bytes[i].is_ascii_alphabetic() {
            let mut pe = i;
            while pe < bytes.len() && bytes[pe].is_ascii_alphabetic() && pe - i <= 4 { pe += 1; }
            let prefix = &low[i..pe];
            if PREFIXES.contains(&prefix) {
                let mut compact = String::from(prefix);
                let (j, had_sep) = scan_digit_run(bytes, pe, 32, true, &mut compact);
                if (j == bytes.len() || !bytes[j].is_ascii_alphanumeric()) && compact.len() - prefix.len() >= 6 {
                    *entities |= entity_bits::ORDER;
                    if had_sep { push_norm(norm_compact, &compact); push_norm(norm_compact, &compact[prefix.len()..]); }
                    i = j; continue;
                }
            }
        }
        if prev_ok && (bytes[i].is_ascii_digit() || (bytes[i] == b'+' && bytes.get(i + 1) == Some(&b'8'))) {
            let mut digits = String::with_capacity(16);
            let (j, had_sep) = scan_digit_run(bytes, i + usize::from(bytes[i] == b'+'), 17, false, &mut digits);
            if j == bytes.len() || !bytes[j].is_ascii_alphanumeric() {
                let db = digits.as_bytes();
                let cn_mob = if db.len() == 11 && db[0] == b'1' && (b'3'..=b'9').contains(&db[1]) { Some(digits.as_str()) }
                    else if db.len() == 13 && db.starts_with(b"861") && (b'3'..=b'9').contains(&db[3]) { Some(&digits[2..]) } else { None };
                let cn_land = had_sep && matches!(db.len(), 10 | 11) && (db[0] == b'0' || db.starts_with(b"400") || db.starts_with(b"800"));
                if let Some(mob) = cn_mob {
                    *entities |= entity_bits::PHONE;
                    if had_sep || db.len() == 13 { push_norm(norm_compact, mob); if db.len() == 13 { push_norm(norm_compact, &digits); } }
                    i = j; continue;
                } else if cn_land { *entities |= entity_bits::PHONE; push_norm(norm_compact, &digits); i = j; continue; }
                else if has_order_kw && digits.len() >= 8 { *entities |= entity_bits::ORDER; if had_sep { push_norm(norm_compact, &digits); } i = j; continue; }
            }
        }
        i += 1;
    }
}

/// Fast zero-regex scan for IPv4 addresses even inside URLs or DSNs.
fn contains_embedded_ip(raw: &str) -> bool {
    let (bytes, mut i) = (raw.as_bytes(), 0);
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() || (i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.')) { i += 1; continue; }
        let (mut j, mut octets, mut valid) = (i, 0usize, true);
        while octets < 4 {
            let (o_start, mut val) = (j, 0u16);
            while j < bytes.len() && bytes[j].is_ascii_digit() && j - o_start <= 3 { val = val * 10 + (bytes[j] - b'0') as u16; j += 1; }
            let o_len = j - o_start;
            if o_len == 0 || o_len > 3 || (o_len > 1 && bytes[o_start] == b'0') || val > 255 { valid = false; break; }
            octets += 1;
            if octets < 4 { if bytes.get(j) == Some(&b'.') { j += 1; } else { valid = false; break; } }
        }
        if valid && octets == 4 && bytes.get(j).is_none_or(|&b| !b.is_ascii_alphanumeric() && b != b'.') { return true; }
        i = j.max(i + 1);
    }
    false
}

fn looks_like_ip_token(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    if let Some(port) = lower.strip_prefix("localhost:") { return port.parse::<u16>().is_ok(); }
    if lower == "::1" || (lower.starts_with('[') && lower.contains("::")) { return true; }
    let base = if let Some((ip, cidr)) = tok.split_once('/') {
        if cidr.parse::<u8>().ok().is_none_or(|c| c > 32) { return false; } ip
    } else if let Some((ip, port)) = tok.split_once(':') {
        if port.parse::<u16>().is_err() { return false; } ip
    } else { tok };
    let mut parts = base.split('.');
    (0..4).all(|_| parts.next().is_some_and(|p| !p.is_empty() && p.len() <= 3 && !(p.len() > 1 && p.starts_with('0')) && p.parse::<u8>().is_ok())) && parts.next().is_none()
}

fn is_uuid(b: &[u8]) -> bool {
    b.len() == 36 && b.iter().enumerate().all(|(i, &c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() })
}

fn is_git_hash(b: &[u8]) -> bool {
    let (mut digit, mut alpha) = (false, false);
    for &c in b {
        if c.is_ascii_digit() { digit = true; } else if (b'a'..=b'f').contains(&c) { alpha = true; } else { return false; }
    }
    digit && alpha
}

fn extract_identifier_norms(tok: &str, norm_compact: &mut String) {
    let bytes = tok.as_bytes();
    if !bytes.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) { return; }
    let has_sep = bytes.contains(&b'_') || bytes.contains(&b'-');
    let has_camel = bytes.windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
    if (!has_sep && !has_camel) || bytes.iter().filter(|b| b.is_ascii_alphabetic()).count() < 2 { return; }
    if has_sep {
        let flat: String = bytes.iter().filter(|&&b| !matches!(b, b'_' | b'-')).map(|&b| (b as char).to_ascii_lowercase()).collect();
        if flat.len() >= 3 { push_norm(norm_compact, &flat); }
    }
    let initials: String = bytes.iter().enumerate().filter_map(|(i, &b)| {
        if !b.is_ascii_alphanumeric() { return None; }
        let start = i == 0 || matches!(bytes[i - 1], b'_' | b'-')
            || (bytes[i - 1].is_ascii_lowercase() && b.is_ascii_uppercase())
            || (bytes[i - 1].is_ascii_uppercase() && b.is_ascii_uppercase() && bytes.get(i + 1).is_some_and(|n| n.is_ascii_lowercase()));
        start.then(|| (b as char).to_ascii_lowercase())
    }).collect();
    if initials.len() >= 3 && initials.len() < tok.len() { push_norm(norm_compact, &initials); }
}

fn scan_amounts_and_numbers(raw: &str, entities: &mut u32, norm_compact: &mut String, numbers: &mut Vec<f64>) {
    let (bytes, mut i) = (raw.as_bytes(), 0);
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() { i += 1; continue; }
        if i > 0 && (bytes[i - 1].is_ascii_alphabetic() || matches!(bytes[i - 1], b'#' | b'_')) {
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() { i += 1; }
            continue;
        }
        let (start, mut has_comma, mut has_dot) = (i, false, false);
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() { i += 1; }
            else if b == b',' && !has_dot && i + 3 < bytes.len() && bytes[i + 1..i + 4].iter().all(|c| c.is_ascii_digit())
                && !bytes.get(i + 4).is_some_and(|n| n.is_ascii_digit()) { has_comma = true; i += 1; }
            else if b == b'.' && !has_dot && bytes.get(i + 1).is_some_and(|n| n.is_ascii_digit()) { has_dot = true; i += 1; }
            else { break; }
        }
        let end = i;
        let (prev_b, next_b) = (start.checked_sub(1).map(|p| bytes[p]), bytes.get(end).copied());
        if next_b == Some(b'.') || (prev_b == Some(b'.') && has_dot)
            || (prev_b == Some(b'-') && start >= 2 && bytes[start - 2].is_ascii_digit())
            || (next_b == Some(b'-') && bytes.get(end + 1).is_some_and(|n| n.is_ascii_digit())) { continue; }
        let clean: String = if has_comma { raw[start..end].chars().filter(|&c| c != ',').collect() } else { raw[start..end].to_string() };
        if has_comma {
            push_norm(norm_compact, &clean);
            if let Some((int_part, _)) = clean.split_once('.') { push_norm(norm_compact, int_part); }
        }
        let before = raw[..start].trim_end_matches([' ', '-', '+']);
        let has_prefix = ["¥", "￥", "$", "€", "£"].iter().any(|s| before.ends_with(s))
            || ["rmb", "cny", "usd", "hkd", "eur"].iter().any(|s| ends_with_ascii_ci(before, s));
        let after = &raw[end..];
        let (mult, after_unit) = [("亿", 1e8), ("万", 1e4), ("千", 1e3)].into_iter()
            .find_map(|(u, m)| after.strip_prefix(u).map(|r| (m, r))).unwrap_or((1.0, after));
        let has_suffix = ["元", "块", "美元", "港币", "欧元"].iter().any(|s| after_unit.starts_with(s))
            || after.starts_with("万元") || after.starts_with("千元");
        if has_prefix || has_suffix { *entities |= entity_bits::AMOUNT | entity_bits::NUMBER; }
        if after.starts_with(['%', '％']) { *entities |= entity_bits::PERCENT | entity_bits::NUMBER; }
        if has_comma || has_dot || has_prefix || has_suffix || clean.len() < 10 {
            if let Ok(mut val) = clean.parse::<f64>() {
                if val.is_finite() {
                    if prev_b == Some(b'-') { val = -val; }
                    *entities |= entity_bits::NUMBER;
                    if numbers.len() < 16 { numbers.push(val * mult); }
                }
            }
        }
    }
}

fn ends_with_ascii_ci(s: &str, pat: &str) -> bool {
    let Some(start) = s.len().checked_sub(pat.len()) else { return false; };
    s.is_char_boundary(start) && (start == 0 || !s.as_bytes()[start - 1].is_ascii_alphabetic()) && s[start..].eq_ignore_ascii_case(pat)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppGroupMatchKind { None, App, Semantic, Text }

#[inline]
fn classify_app_group_match(entry: &IndexedEntry, grp: &AppGroupFilter) -> AppGroupMatchKind {
    if (entry.app_groups & grp.bit) != 0 { return AppGroupMatchKind::App; }
    if grp.include_semantic {
        let h = entry.haystack_lower.as_str();
        let sem_hit = match grp.bit {
            app_group_bits::TERMINAL => (entry.entities & entity_bits::SHELL) != 0,
            app_group_bits::DOC => (entry.categories & (MediaTag::Document.bit() | MediaTag::Pdf.bit())) != 0,
            app_group_bits::SHEET => (entry.categories & MediaTag::Sheet.bit()) != 0,
            app_group_bits::DESIGN => ["figma.com", "dribbble.com", "behance.net"].iter().any(|d| h.contains(d)),
            app_group_bits::FEISHU => ["feishu.cn", "larksuite.com", "larkoffice.com"].iter().any(|d| h.contains(d)),
            app_group_bits::DINGTALK => h.contains("dingtalk.com"),
            _ => false,
        };
        if sem_hit { return AppGroupMatchKind::Semantic; }
    }
    if grp.text_fallback.as_deref().is_some_and(|raw| !entry.item.is_encrypted && memmem::find(entry.haystack_lower.as_bytes(), raw.as_bytes()).is_some()) {
        return AppGroupMatchKind::Text;
    }
    AppGroupMatchKind::None
}

#[inline]
fn matches_app_filter(entry: &IndexedEntry, q: &ParsedQuery) -> bool {
    let Some(ref app) = q.app else { return true; };
    entry.app_lower.contains(app.as_str()) || (app == "wechat" && entry.app_lower.contains("weixin"))
        || (!q.app_strict && !entry.item.is_encrypted && q.app_raw.as_deref().is_some_and(|raw| memmem::find(entry.haystack_lower.as_bytes(), raw.as_bytes()).is_some()))
}

#[inline]
fn matches_predicates(entry: &IndexedEntry, q: &ParsedQuery, include_vault: bool, include_sensitive: bool) -> bool {
    let it = &entry.item;
    if q.since_ms.is_some_and(|t| it.last_used_at < t) || q.before_ms.is_some_and(|t| it.last_used_at >= t) { return false; }
    if q.vault.map_or(!include_vault && it.is_encrypted, |vf| it.is_encrypted != vf) { return false; }
    if (!include_sensitive && it.is_sensitive) || (q.hidden.active() && q.hidden.excludes(it.kind)) { return false; }
    if q.media_only && (!matches!(it.kind, ItemKind::Image | ItemKind::Files) || q.media_tag.is_some_and(|t| entry.categories & t.bit() == 0)) { return false; }
    if q.kind.is_some_and(|k| it.kind != k) || q.pinned.is_some_and(|p| it.pinned != p) { return false; }
    if q.required_entities != 0 && (entry.entities & q.required_entities) != q.required_entities { return false; }
    if !q.app_groups.iter().all(|g| classify_app_group_match(entry, g) != AppGroupMatchKind::None) || !matches_app_filter(entry, q) { return false; }
    if q.group.as_deref().is_some_and(|g| entry.group_lower != g.to_lowercase()) || q.tag.as_deref().is_some_and(|t| !entry.tags_lower.contains(t)) { return false; }
    if let Some(cf) = q.color_filter {
        let hit = cf.matches(ColorFamily::from_u8(entry.color_family));
        if !hit && (q.color_strict || q.color_raw.as_deref().is_none_or(|raw| !entry.haystack_lower.contains(raw))) { return false; }
    }
    q.numeric_range.is_none_or(|rng| entry.numbers.iter().any(|&v| rng.matches(v)))
}

fn color_reason(item: &ClipItem, fam_label: &str) -> MatchReason {
    let hex = item.meta.color_hex.clone().or_else(|| find_embedded_color(&item.preview_text).map(|(_, h)| h)).unwrap_or_default();
    MatchReason { kind: "色号", detail: if hex.is_empty() { fam_label.to_string() } else { format!("{fam_label} {hex}") } }
}

/// Explain concisely WHY `item` matched `q` (max 2 badges). Never leaks Vault/2FA/sensitive secrets.
pub fn explain_item_match(item: &ClipItem, q: &ParsedQuery) -> Vec<MatchReason> {
    if item.is_encrypted { return vec![MatchReason { kind: "保险箱", detail: "已加密条目".into() }]; }
    if item.is_sensitive || auth_preview::is_auth_link(&item.preview_text) {
        let mut out = vec![if auth_preview::is_auth_link(&item.preview_text) {
            MatchReason { kind: "2FA", detail: auth_preview::describe(&item.preview_text).map(|d| d.title).unwrap_or_else(|| "2FA 配置".into()) }
        } else { MatchReason { kind: "敏感", detail: "凭据已保护".into() } }];
        if let Some(app) = item.source_app.as_ref().filter(|_| q.app.is_some() || !q.app_groups.is_empty()) {
            out.push(MatchReason { kind: "应用", detail: app.clone() });
        }
        return out;
    }

    let entry = build_entry(item.clone());
    let mut reasons = Vec::with_capacity(3);
    if let Some(cf) = q.color_filter {
        if let Some(fam) = ColorFamily::from_u8(entry.color_family).filter(|&f| cf.matches(Some(f))) { reasons.push(color_reason(item, fam.label_zh())); }
    } else if (q.required_entities & entity_bits::COLOR) != 0 && (entry.entities & entity_bits::COLOR) != 0 {
        reasons.push(color_reason(item, ColorFamily::from_u8(entry.color_family).map_or("色号", ColorFamily::label_zh)));
    }
    if let Some(&v) = q.numeric_range.and_then(|rng| entry.numbers.iter().find(|&&n| rng.matches(n))) {
        let detail = if (v - v.round()).abs() < 1e-6 { format!("{}", v.round() as i64) } else { format!("{v:.2}") };
        reasons.push(MatchReason { kind: "数值", detail });
    }

    let preview_low = item.preview_text.to_lowercase();
    for term in &q.terms {
        if reasons.len() >= 2 { break; }
        let spec = TermSpec::new(term);
        let m = TermMatcher::from_spec(&spec);
        let low = spec.raw_lower.as_str();
        if (entry.entities & entity_bits::PHONE) != 0 && low.len() == 4 && low.bytes().all(|b| b.is_ascii_digit())
            && (preview_low.contains(low) || entry.norm_compact.contains(low)) {
            reasons.push(MatchReason { kind: "尾号", detail: spec.raw_lower });
        } else if let Some(f) = item.file_entries.iter().find(|f| f.file_name.to_lowercase().contains(low)) {
            reasons.push(MatchReason { kind: "文件名", detail: f.file_name.clone() });
        } else if !preview_low.contains(low) && !entry.norm_compact.is_empty()
            && (entry.norm_compact.contains(low) || spec.norm_lower.as_deref().is_some_and(|n| entry.norm_compact.contains(n))) {
            reasons.push(MatchReason { kind: if low.bytes().all(|b| b.is_ascii_digit()) { "数字归一" } else { "标识符" }, detail: term.clone() });
        } else if (entry.entities & entity_bits::URL) != 0 && !preview_low.contains(low) && entry.haystack_lower.contains(low) {
            reasons.push(MatchReason { kind: "域名", detail: term.clone() });
        } else if spec.is_pinyin && !preview_low.contains(low) && pinyin::matches_pinyin(&entry.pinyin_syllables, &entry.pinyin_initials, low) {
            let excerpt = pinyin::find_matched_cjk_excerpt(&item.preview_text, low)
                .or_else(|| item.window_title.as_deref().and_then(|t| pinyin::find_matched_cjk_excerpt(t, low)))
                .or_else(|| {
                    [
                        (item.kind == ItemKind::Image, &["jt", "jietu"][..], "截图"),
                        ((entry.app_groups & app_group_bits::WECHAT) != 0, &["wx", "weixin"][..], "微信"),
                        ((entry.app_groups & app_group_bits::FEISHU) != 0, &["fs", "feishu"][..], "飞书"),
                        ((entry.app_groups & app_group_bits::DINGTALK) != 0, &["dd", "dingtalk"][..], "钉钉"),
                    ].into_iter().find(|&(ok, keys, _)| ok && keys.contains(&low)).map(|(_, _, lbl)| lbl.to_string())
                })
                .unwrap_or_else(|| term.clone());
            reasons.push(MatchReason { kind: "拼音", detail: excerpt });
        } else if !m.matches_entry(&entry) && fuzzy_matches_term(&entry, &m) {
            reasons.push(MatchReason { kind: "模糊容错", detail: term.clone() });
        }
    }

    if reasons.len() < 2 && q.required_entities != 0 {
        let eb = q.required_entities & !entity_bits::COLOR & if q.numeric_range.is_some() { !entity_bits::NUMBER } else { !0 };
        if eb != 0 { reasons.push(MatchReason { kind: "实体", detail: entity_bits::label_zh(eb.trailing_zeros() as usize).to_string() }); }
    }
    for grp in &q.app_groups {
        if reasons.len() >= 2 { break; }
        match classify_app_group_match(&entry, grp) {
            AppGroupMatchKind::App => {
                let lbl = app_group_bits::label_zh(grp.bit);
                let detail = item.source_app.as_deref().map_or_else(|| lbl.to_string(), |a| format!("{lbl} · {a}"));
                reasons.push(MatchReason { kind: "应用", detail });
            }
            AppGroupMatchKind::Semantic => {
                let (kind, detail) = match grp.bit {
                    app_group_bits::TERMINAL => ("实体", "命令"), app_group_bits::DOC => ("文件", "文档"),
                    app_group_bits::SHEET => ("文件", "表格"), _ => ("域名", app_group_bits::label_zh(grp.bit)),
                };
                reasons.push(MatchReason { kind, detail: detail.to_string() });
            }
            AppGroupMatchKind::Text => if let Some(ref raw) = grp.text_fallback { reasons.push(MatchReason { kind: "文本", detail: raw.clone() }); },
            AppGroupMatchKind::None => {}
        }
    }
    if reasons.len() < 2 {
        if let Some(ref app_q) = q.app {
            if entry.app_lower.contains(app_q.as_str()) || (app_q == "wechat" && entry.app_lower.contains("weixin")) {
                if let Some(ref app) = item.source_app { reasons.push(MatchReason { kind: "应用", detail: app.clone() }); }
            } else if let Some(ref raw) = q.app_raw { reasons.push(MatchReason { kind: "文本", detail: raw.clone() }); }
        }
    }
    if reasons.len() < 2 {
        if let Some(ref lbl) = q.time_label { reasons.push(MatchReason { kind: "时间", detail: lbl.clone() }); }
    }
    reasons.truncate(2);
    reasons
}

#[inline]
fn pack_bigram(a: char, b: char) -> u64 { ((a as u64) << 32) | (b as u64) }

fn collect_unique_bigrams(s: &str, out: &mut Vec<u64>) {
    let mut prev = None;
    let mut seen = (s.len() > 8192).then(FxHashSet::default);
    for ch in s.chars() {
        if ch == '\0' { prev = None; continue; }
        if let Some(p) = prev {
            let bg = pack_bigram(p, ch);
            if let Some(set) = seen.as_mut() { set.insert(bg); } else { out.push(bg); }
        }
        prev = Some(ch);
    }
    if let Some(set) = seen { out.extend(set); }
    out.sort_unstable();
    out.dedup();
}

/// Extract the longest guaranteed literal (>= 2 chars) from a simple regex for safe index pre-pruning.
fn extract_required_literal_from_regex(pat: &str) -> Option<String> {
    if pat.contains('|') { return None; }
    let chars: Vec<char> = pat.chars().collect();
    let (mut best, mut cur, mut i, mut depth, mut in_class) = (String::new(), String::new(), 0, 0usize, false);
    let flush = |cur: &mut String, best: &mut String| {
        if cur.chars().count() > best.chars().count() { *best = std::mem::take(cur); } else { cur.clear(); }
    };
    while i < chars.len() {
        let ch = chars[i];
        if in_class { if ch == '\\' { i += 2; continue; } if ch == ']' { in_class = false; } i += 1; continue; }
        match ch {
            '[' => { flush(&mut cur, &mut best); in_class = true; }
            '(' => { flush(&mut cur, &mut best); depth += 1; }
            ')' => { flush(&mut cur, &mut best); depth = depth.saturating_sub(1); }
            '\\' => { flush(&mut cur, &mut best); i += 1; }
            '.' | '*' | '+' | '?' | '{' | '}' | '^' | '$' => flush(&mut cur, &mut best),
            _ if depth == 0 && !matches!(chars.get(i + 1), Some('?' | '*' | '{')) => cur.push(ch),
            _ => flush(&mut cur, &mut best),
        }
        i += 1;
    }
    flush(&mut cur, &mut best);
    (best.chars().count() >= 2).then_some(best)
}
