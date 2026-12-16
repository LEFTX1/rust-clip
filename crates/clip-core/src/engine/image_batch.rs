use super::*;
use clip_win32::paste::{MultiImageStrategy, classify_target_app};
use std::fs;
use std::io::Write;
use tempfile::{Builder, TempPath};

const EXPORT_LIFETIME: Duration = Duration::from_secs(3600);
const PREFIX: &str = "rustclip-attachment-";

// Clean up abandoned exports after an unclean exit. Never touch restored originals.
pub(super) fn discard_expired_exports(restored: &Path) {
    let Ok(files) = fs::read_dir(restored.join("image-attachments")) else {
        return;
    };
    for entry in files.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(PREFIX) || !clip_win32::dib::is_supported_image_ext(&entry.path()) {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
            && meta
                .modified()
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age >= EXPORT_LIFETIME)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

struct ImageBatch {
    payload: ClipboardPayload,
    exports: Vec<TempPath>,
}

impl CoreEngine {
    pub(super) fn export_image_item_temp_png(
        &self,
        item: &ClipItem,
        index: usize,
    ) -> Result<(String, TempPath)> {
        let bytes = self
            .load_item_png_bytes(item)?
            .ok_or_else(|| CoreError::Other("图片数据不可用".into()))?;
        clip_win32::dib::read_png_dimensions(&bytes)?;
        let dir = self.store.restore_dir().join("image-attachments");
        fs::create_dir_all(&dir)?;
        let mut file = Builder::new()
            .prefix(&format!("{PREFIX}{:04}-", index + 1))
            .suffix(".png")
            .tempfile_in(&dir)?;
        file.write_all(&bytes)?;
        file.flush()?;
        let export = file.into_temp_path();
        let path = export
            .to_path_buf()
            .to_str()
            .filter(|p| !p.contains(['\n', '\r', '\0']))
            .ok_or_else(|| CoreError::Other("图片路径无效".into()))?
            .to_owned();
        Ok((path, export))
    }

    // CF_HDROP carries distinct files in selection order for Explorer and copy-only batching.
    fn prepare_image_batch(&self, ids: &[i64], stage_files: bool) -> Result<ImageBatch> {
        if ids.len() < 2 {
            return Err(CoreError::Other("请至少选择两张图片".into()));
        }
        let dir = self.store.restore_dir().join("image-attachments");
        let mut exports = Vec::new();
        let mut paths = Vec::new();
        for (index, &id) in ids.iter().enumerate() {
            let item = self.store.get_item(id)?;
            let path = if item.kind == ItemKind::Image {
                let (exported_path, export) = self.export_image_item_temp_png(&item, index)?;
                exports.push(export);
                paths.push(exported_path);
                continue;
            } else {
                let original = self.resolve_single_image_file_path(&item).ok_or_else(|| {
                    CoreError::Other(format!("第 {} 项不是可用的图片文件", index + 1))
                })?;
                if !stage_files {
                    original
                } else {
                    // Explorer-style drops allow moves. Only offer disposable copies
                    // and give all files the same parent, including mixed selections.
                    let ext = original.extension().and_then(|v| v.to_str()).unwrap_or("");
                    if !clip_win32::dib::is_supported_image_ext(&original) {
                        return Err(CoreError::Other(format!(
                            "第 {} 项图片格式不支持",
                            index + 1
                        )));
                    }
                    fs::create_dir_all(&dir)?;
                    let mut file = Builder::new()
                        .prefix(&format!("{PREFIX}{:04}-", index + 1))
                        .suffix(&format!(".{}", ext.to_ascii_lowercase()))
                        .tempfile_in(&dir)?;
                    let mut source = fs::File::open(&original)?;
                    if std::io::copy(&mut source, &mut file)? == 0 {
                        return Err(CoreError::Other(format!("第 {} 项图片为空", index + 1)));
                    }
                    file.flush()?;
                    let export = file.into_temp_path();
                    let path = export.to_path_buf();
                    exports.push(export);
                    path
                }
            };
            let path = path
                .to_str()
                .filter(|p| !p.contains(['\n', '\r', '\0']))
                .ok_or_else(|| CoreError::Other("图片路径无效".into()))?;
            paths.push(path.to_owned());
        }
        Ok(ImageBatch {
            payload: ClipboardPayload {
                kind: ClipboardFormatKind::FileList,
                bytes: paths.join("\n").into_bytes(),
            },
            exports,
        })
    }

    /// Build a target-aware delivery plan for a multi-image selection:
    /// - Explorer / file managers / HdropBatch apps -> single `CF_HDROP` batch (1 Ctrl+V)
    /// - Web AI boxes, Electron (Antigravity/Codex/ChatGPT), WeChat, QQ, Office ->
    ///   ordered per-image `PNG + CF_DIB` phases with consumption confirmation!
    pub fn build_image_batch_plan(
        &self,
        ids: &[i64],
        target: Option<&WindowSnapshot>,
    ) -> Result<MergePlan> {
        if ids.len() < 2 {
            return Err(CoreError::Other("请至少选择两张图片".into()));
        }
        let use_hdrop = match target {
            None => true,
            Some(win) => {
                classify_target_app(&win.process_name, &win.window_class).multi_image_strategy
                    == MultiImageStrategy::HdropBatch
            }
        };
        if use_hdrop {
            let ImageBatch { payload, exports } = self.prepare_image_batch(ids, false)?;
            return Ok(MergePlan {
                phases: vec![PastePhase {
                    kind: PastePhaseKind::Files,
                    payloads: vec![payload],
                    extra_file_paths: None,
                }],
                summary: MergeResult::Mixed {
                    phases: 1,
                    delivered_phases: 0,
                    text_chars: 0,
                    images: ids.len(),
                    files: 0,
                    omitted_duplicates: 0,
                },
                exports,
            });
        }

        let mut phases = Vec::with_capacity(ids.len());
        for (index, &id) in ids.iter().enumerate() {
            let item = self.store.get_item(id)?;
            if item.kind == ItemKind::Image {
                let (png, width, height) = self
                    .load_item_preview_png(&item, None)?
                    .ok_or_else(|| CoreError::Other(format!("第 {} 张图片数据不可用", index + 1)))?;
                phases.push(PastePhase {
                    kind: PastePhaseKind::ImageBitmap,
                    payloads: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::ImagePng { width, height },
                        bytes: png,
                    }],
                    extra_file_paths: None,
                });
            } else {
                let path = self.resolve_single_image_file_path(&item).ok_or_else(|| {
                    CoreError::Other(format!("第 {} 项不是可用的图片文件", index + 1))
                })?;
                let is_static = clip_win32::dib::is_static_image_ext(&path);
                if is_static {
                    if let Ok((png, width, height)) =
                        clip_win32::dib::load_image_file_as_png(&path, None)
                    {
                        phases.push(PastePhase {
                            kind: PastePhaseKind::ImageBitmap,
                            payloads: vec![ClipboardPayload {
                                kind: ClipboardFormatKind::ImagePng { width, height },
                                bytes: png,
                            }],
                            extra_file_paths: Some(vec![path.to_string_lossy().into_owned()]),
                        });
                        continue;
                    }
                }
                let path_str = path
                    .to_str()
                    .filter(|p| !p.contains(['\n', '\r', '\0']))
                    .ok_or_else(|| CoreError::Other("图片路径无效".into()))?
                    .to_owned();
                phases.push(PastePhase {
                    kind: PastePhaseKind::Files,
                    payloads: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::FileList,
                        bytes: path_str.as_bytes().to_vec(),
                    }],
                    extra_file_paths: Some(vec![path_str]),
                });
            }
        }

        let phase_count = phases.len();
        Ok(MergePlan {
            phases,
            summary: MergeResult::Mixed {
                phases: phase_count,
                delivered_phases: 0,
                text_chars: 0,
                images: ids.len(),
                files: 0,
                omitted_duplicates: 0,
            },
            exports: Vec::new(),
        })
    }

    /// Deliver every selected image to `target` using the best strategy for that app
    /// (single `CF_HDROP` batch for Explorer/copy-only, or confirmed per-image bitmaps
    /// for Web AI boxes / Electron / WeChat / QQ / Office).
    pub fn paste_image_batch(
        &self,
        ids: &[i64],
        target: Option<&WindowSnapshot>,
    ) -> Result<PasteOutcome> {
        let active_target = target.filter(|win| self.paste_driver.can_start_image_paste(win));
        let copy_only = active_target.is_none();
        let plan = self.build_image_batch_plan(ids, active_target)?;
        let (_, outcome) = self.deliver_paste_plan(plan, active_target, copy_only)?;
        Ok(outcome)
    }

    pub fn image_drag_copies(&self, ids: &[i64]) -> Result<Vec<TempPath>> {
        let batch = self.prepare_image_batch(ids, true)?;
        debug_assert_eq!(batch.exports.len(), ids.len());
        Ok(batch.exports)
    }

    /// Windows' multi-select Open dialog accepts a space-separated series of quoted names.
    pub fn copy_upload_paths(&self, ids: &[i64]) -> Result<()> {
        let copies = self.image_drag_copies(ids)?;
        let names = copies
            .iter()
            .map(|p| format!(r#""{}""#, p.display()))
            .collect::<Vec<_>>()
            .join(" ");
        write_plain_text(&names, true)?;
        self.retain_image_exports(copies);
        Ok(())
    }

    pub fn retain_image_exports(&self, exports: Vec<TempPath>) {
        // Clipboard consumers may open the paths long after Ctrl+V returns.
        // Keep them even on focus failure so the user can still paste manually.
        if !exports.is_empty() {
            self.runtime.spawn(async move {
                tokio::time::sleep(EXPORT_LIFETIME).await;
                drop(exports);
            });
        }
    }
}
