use super::*;
use clip_win32::paste::{MultiImageStrategy, classify_target_app};
use std::fs;
use std::io::Write;
use tempfile::{Builder, TempPath};

const EXPORT_LIFETIME: Duration = Duration::from_secs(3600);
const PREFIX: &str = "rustclip-attachment-";

// Clean up abandoned exports after an unclean exit. Never touch restored originals.
pub(super) fn discard_expired_exports(restored: &Path) {
    let Ok(files) = fs::read_dir(restored.join("image-attachments")) else { return; };
    for entry in files.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(PREFIX) || !clip_win32::dib::is_supported_image_ext(&entry.path()) {
            continue;
        }
        let expired = entry.metadata().ok().is_some_and(|m| {
            m.is_file() && m.modified().ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age >= EXPORT_LIFETIME)
        });
        if expired { let _ = fs::remove_file(entry.path()); }
    }
}

fn valid_path_str(path: &Path) -> Result<String> {
    path.to_str()
        .filter(|p| !p.contains(['\n', '\r', '\0']))
        .map(str::to_owned)
        .ok_or_else(|| CoreError::Other("图片路径无效".into()))
}

pub(super) fn write_attachment_temp(
    restored: &Path,
    index: usize,
    ext: &str,
    write: impl FnOnce(&mut fs::File) -> Result<()>,
) -> Result<(String, TempPath)> {
    let dir = restored.join("image-attachments");
    fs::create_dir_all(&dir)?;
    let mut file = Builder::new()
        .prefix(&format!("{PREFIX}{:04}-", index + 1))
        .suffix(&format!(".{ext}"))
        .tempfile_in(&dir)?;
    write(file.as_file_mut())?;
    file.flush()?;
    let export = file.into_temp_path();
    let path = valid_path_str(&export.to_path_buf())?;
    Ok((path, export))
}

struct ImageBatch {
    payload: ClipboardPayload,
    exports: Vec<TempPath>,
}

impl CoreEngine {
    pub(super) fn export_image_item_temp_png(&self, item: &ClipItem, index: usize) -> Result<(String, TempPath)> {
        let bytes = self.load_item_png_bytes(item)?.ok_or_else(|| CoreError::Other("图片数据不可用".into()))?;
        clip_win32::dib::read_png_dimensions(&bytes)?;
        write_attachment_temp(self.store.restore_dir(), index, "png", |f| Ok(f.write_all(&bytes)?))
    }

    // CF_HDROP carries distinct files in selection order for Explorer and copy-only batching.
    fn prepare_image_batch(&self, ids: &[i64], stage_files: bool) -> Result<ImageBatch> {
        if ids.len() < 2 { return Err(CoreError::Other("请至少选择两张图片".into())); }
        let (mut exports, mut paths) = (Vec::new(), Vec::new());
        for (index, &id) in ids.iter().enumerate() {
            let item = self.store.get_item(id)?;
            if item.kind == ItemKind::Image {
                let (exported, export) = self.export_image_item_temp_png(&item, index)?;
                exports.push(export);
                paths.push(exported);
                continue;
            }
            let original = self.resolve_single_image_file_path(&item)
                .ok_or_else(|| CoreError::Other(format!("第 {} 项不是可用的图片文件", index + 1)))?;
            if !stage_files {
                paths.push(valid_path_str(&original)?);
                continue;
            }
            // Explorer-style drops allow moves: offer disposable copies under one parent dir.
            let ext = original.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
            if !clip_win32::dib::is_supported_image_ext(&original) {
                return Err(CoreError::Other(format!("第 {} 项图片格式不支持", index + 1)));
            }
            let (exported, export) = write_attachment_temp(self.store.restore_dir(), index, &ext, |f| {
                if std::io::copy(&mut fs::File::open(&original)?, f)? == 0 {
                    return Err(CoreError::Other(format!("第 {} 项图片为空", index + 1)));
                }
                Ok(())
            })?;
            exports.push(export);
            paths.push(exported);
        }
        Ok(ImageBatch {
            payload: ClipboardPayload { kind: ClipboardFormatKind::FileList, bytes: paths.join("\n").into_bytes() },
            exports,
        })
    }

    /// Build a target-aware delivery plan for a multi-image selection:
    /// - Explorer / file managers / HdropBatch apps -> single `CF_HDROP` batch (1 Ctrl+V)
    /// - Web AI boxes, Electron (Antigravity/Codex/ChatGPT), WeChat, QQ, Office ->
    ///   ordered per-image `PNG + CF_DIB` phases with consumption confirmation!
    pub fn build_image_batch_plan(&self, ids: &[i64], target: Option<&WindowSnapshot>) -> Result<MergePlan> {
        if ids.len() < 2 { return Err(CoreError::Other("请至少选择两张图片".into())); }
        let use_hdrop = target.is_none_or(|w| {
            classify_target_app(&w.process_name, &w.window_class).multi_image_strategy == MultiImageStrategy::HdropBatch
        });
        if use_hdrop {
            let ImageBatch { payload, exports } = self.prepare_image_batch(ids, false)?;
            return Ok(MergePlan {
                phases: vec![PastePhase { kind: PastePhaseKind::Files, payloads: vec![payload], extra_file_paths: None }],
                summary: mixed_summary(1, 0, ids.len(), 0, 0),
                exports,
            });
        }

        let mut phases = Vec::with_capacity(ids.len());
        for (index, &id) in ids.iter().enumerate() {
            let item = self.store.get_item(id)?;
            if item.kind == ItemKind::Image {
                let (png, w, h) = self.load_item_preview_png(&item, None)?
                    .ok_or_else(|| CoreError::Other(format!("第 {} 张图片数据不可用", index + 1)))?;
                phases.push(image_bitmap_phase(png, w, h, None));
                continue;
            }
            let path = self.resolve_single_image_file_path(&item)
                .ok_or_else(|| CoreError::Other(format!("第 {} 项不是可用的图片文件", index + 1)))?;
            if clip_win32::dib::is_static_image_ext(&path)
                && let Ok((png, w, h)) = clip_win32::dib::load_image_file_as_png(&path, None)
            {
                phases.push(image_bitmap_phase(png, w, h, Some(vec![path.to_string_lossy().into_owned()])));
                continue;
            }
            let path_str = valid_path_str(&path)?;
            phases.push(file_list_phase(vec![path_str], true));
        }

        let count = phases.len();
        Ok(MergePlan { phases, summary: mixed_summary(count, 0, ids.len(), 0, 0), exports: Vec::new() })
    }

    /// Deliver every selected image to `target` using the best strategy for that app
    /// (single `CF_HDROP` batch for Explorer/copy-only, or confirmed per-image bitmaps
    /// for Web AI boxes / Electron / WeChat / QQ / Office).
    pub fn paste_image_batch(&self, ids: &[i64], target: Option<&WindowSnapshot>) -> Result<PasteOutcome> {
        let active_target = target.filter(|win| self.paste_driver.can_start_image_paste(win));
        let plan = self.build_image_batch_plan(ids, active_target)?;
        Ok(self.deliver_paste_plan(plan, active_target, active_target.is_none())?.1)
    }

    pub fn image_drag_copies(&self, ids: &[i64]) -> Result<Vec<TempPath>> {
        let batch = self.prepare_image_batch(ids, true)?;
        debug_assert_eq!(batch.exports.len(), ids.len());
        Ok(batch.exports)
    }

    /// Windows' multi-select Open dialog accepts a space-separated series of quoted names.
    pub fn copy_upload_paths(&self, ids: &[i64]) -> Result<()> {
        let copies = self.image_drag_copies(ids)?;
        let names = copies.iter().map(|p| format!(r#""{}""#, p.display())).collect::<Vec<_>>().join(" ");
        write_plain_text(&names, true)?;
        self.retain_image_exports(copies);
        Ok(())
    }

    pub fn retain_image_exports(&self, exports: Vec<TempPath>) {
        // Keep exports alive even on focus failure so consumers can open them or paste manually.
        if !exports.is_empty() {
            self.runtime.spawn(async move {
                tokio::time::sleep(EXPORT_LIFETIME).await;
                drop(exports);
            });
        }
    }
}
