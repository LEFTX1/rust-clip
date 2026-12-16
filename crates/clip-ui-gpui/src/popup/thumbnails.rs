use super::*;
use gpui::RenderImage;

pub(super) const EDGE: u32 = 720;
const LIMIT: usize = 48;
const BYTE_LIMIT: usize = 48 * 1024 * 1024;
const WARM_LIMIT: usize = 8;
const IDLE: Duration = Duration::from_secs(30);

pub(super) struct Thumbnail {
    image: Arc<RenderImage>,
    hash: String,
    recent: u64,
    loaded: Instant,
    reusable: bool,
}

// Produce the final BGRA frame on the worker. Avoid a second PNG encode/decode
// and uploading full-resolution screenshots to the atlas for small cards.
pub(super) fn decode(bytes: &[u8], thumbnail: bool) -> Option<Arc<RenderImage>> {
    let source = image::load_from_memory_with_format(bytes, image::ImageFormat::Png).ok()?;
    let mut rgba = if thumbnail && source.width().max(source.height()) > EDGE {
        source.thumbnail(EDGE, EDGE).into_rgba8()
    } else {
        source.into_rgba8()
    };
    for pixel in rgba.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }
    Some(Arc::new(RenderImage::new([image::Frame::new(rgba)])))
}

fn reusable(item: &ClipItem) -> bool {
    item.kind == ItemKind::Image
        && !item.is_encrypted
        && !item.is_sensitive
        && item.expires_at.is_none()
}

impl ClipboardPopup {
    pub(super) fn cached_thumbnail(&mut self, item: &ClipItem) -> Option<Arc<RenderImage>> {
        let thumb = self.image_cache.get_mut(&item.id)?;
        if item.content_hash != thumb.hash || reusable(item) != thumb.reusable {
            return None;
        }
        self.image_clock = self.image_clock.wrapping_add(1);
        thumb.recent = self.image_clock;
        Some(thumb.image.clone())
    }

    pub(super) fn thumbnail_opacity(&self, id: i64, window: &mut Window, cx: &App) -> f32 {
        let Some(thumb) = self.image_cache.get(&id) else {
            return 1.;
        };
        let t = thumb.loaded.elapsed().as_secs_f32() / 0.09;
        if t >= 1. || cx.reduce_motion() {
            return 1.;
        }
        window.request_animation_frame();
        1. - 0.6 * (1. - t).powi(2)
    }

    pub(super) fn forget_thumbnail(&mut self, id: i64, cx: &mut Context<Self>) {
        self.image_dims.remove(&id);
        if let Some(thumb) = self.image_cache.remove(&id) {
            cx.drop_image(thumb.image, None);
        }
    }

    fn trim_thumbnails(&mut self, limit: usize, cx: &mut Context<Self>) {
        let mut total: usize = self
            .image_cache
            .values()
            .map(|t| t.image.as_bytes(0).map_or(0, |b| b.len()))
            .sum();
        while self.image_cache.len() > limit || total > BYTE_LIMIT {
            let Some((&id, thumb)) = self.image_cache.iter().min_by_key(|(_, t)| t.recent) else {
                break;
            };
            total -= thumb.image.as_bytes(0).map_or(0, |b| b.len());
            self.forget_thumbnail(id, cx);
        }
    }

    pub(super) fn cool_thumbnails(&mut self, cx: &mut Context<Self>) {
        let remove: Vec<_> = self
            .image_cache
            .iter()
            .filter(|(_, t)| !t.reusable)
            .map(|(&id, _)| id)
            .collect();
        for id in remove {
            self.forget_thumbnail(id, cx);
        }
        self.trim_thumbnails(WARM_LIMIT, cx);
        self.image_dims
            .retain(|id, _| self.image_cache.contains_key(id));
        let generation = self.open_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(IDLE).await;
            let _ = this.update(cx, |view, cx| {
                if !view.visible && view.open_gen == generation {
                    view.trim_thumbnails(0, cx);
                    trim_working_set();
                }
            });
        })
        .detach();
    }

    pub(super) fn load_image_cached(
        &mut self,
        item: &Arc<ClipItem>,
        cx: &mut Context<Self>,
    ) -> Option<Arc<RenderImage>> {
        if let Some(img) = self.cached_thumbnail(item) {
            return Some(img);
        }
        let id = item.id;
        if self.image_failed.contains(&id)
            || self.image_pending.len() >= 2
            || !self.image_pending.insert(id)
        {
            return None;
        }
        let engine = self.engine.clone();
        let item = item.clone();
        let generation = self.open_gen;
        let task = cx.background_executor().spawn(async move {
            let (bytes, w, h) = engine.load_item_preview_png(&item, Some(EDGE)).ok()??;
            let image = decode(&bytes, true)?;
            Some((image, w, h, reusable(&item), item.content_hash.clone()))
        });
        cx.spawn(async move |this, cx| {
            let data = task.await;
            let _ = this.update(cx, |view, cx| {
                if !view.visible || view.open_gen != generation {
                    return;
                }
                view.image_pending.remove(&id);
                if let Some((image, w, h, reusable, hash)) = data {
                    view.forget_thumbnail(id, cx);
                    view.image_clock = view.image_clock.wrapping_add(1);
                    view.image_cache.insert(
                        id,
                        Thumbnail {
                            image,
                            hash,
                            recent: view.image_clock,
                            loaded: Instant::now(),
                            reusable,
                        },
                    );
                    if w > 0 && h > 0 {
                        view.image_dims.insert(id, (w, h));
                    }
                    view.trim_thumbnails(LIMIT, cx);
                } else {
                    view.image_failed.insert(id);
                }
                cx.notify();
            });
        })
        .detach();
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbnail_is_bounded_bgra_and_does_not_upscale() {
        for (w, h, expected) in [
            (3, 2, (3, 2)),
            (1440, 720, (720, 360)),
            (72, 1440, (36, 720)),
        ] {
            let png =
                clip_win32::dib::encode_rgb_to_png(&[33, 55, 77].repeat((w * h) as usize), w, h)
                    .unwrap();
            let full = decode(&png, false).unwrap();
            assert_eq!(
                (full.size(0).width.0 as u32, full.size(0).height.0 as u32),
                (w, h)
            );
            let frame = decode(&png, true).unwrap();
            assert_eq!((frame.size(0).width.0, frame.size(0).height.0), expected);
            assert_eq!(&frame.as_bytes(0).unwrap()[..4], &[77, 55, 33, 255]);
        }
        assert!(decode(b"invalid", true).is_none());
    }
}
