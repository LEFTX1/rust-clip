use super::*;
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
    // CF_HDROP carries distinct files in selection order. A bitmap would give
    // Chromium only one image even if several PNG formats were written.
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
                let bytes = self
                    .load_item_png_bytes(&item)?
                    .ok_or_else(|| CoreError::Other("图片数据不可用".into()))?;
                clip_win32::dib::read_png_dimensions(&bytes)?;
                fs::create_dir_all(&dir)?;
                let mut file = Builder::new()
                    .prefix(&format!("{PREFIX}{:04}-", index + 1))
                    .suffix(".png")
                    .tempfile_in(&dir)?;
                file.write_all(&bytes)?;
                file.flush()?;
                let export = file.into_temp_path();
                let path = export.to_path_buf();
                exports.push(export);
                path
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

    /// Offer every selected image in ONE paste. The receiving app owns the upload queue.
    pub fn paste_image_batch(
        &self,
        ids: &[i64],
        target: Option<&WindowSnapshot>,
    ) -> Result<PasteOutcome> {
        let payload = self.image_attachment_payload(ids)?;
        let active_target = target.filter(|win| self.paste_driver.can_start_image_paste(win));
        self.deliver_merged(&[payload], active_target, false)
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

    fn image_attachment_payload(&self, ids: &[i64]) -> Result<ClipboardPayload> {
        let ImageBatch { payload, exports } = self.prepare_image_batch(ids, false)?;
        self.retain_image_exports(exports);
        Ok(payload)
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
