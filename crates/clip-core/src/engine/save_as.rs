use super::*;
use std::fs::File;
use std::io::{self, Write};
use tempfile::NamedTempFile;

// Export the original payload, not a scaled thumbnail or a clipboard conversion.
fn extension(item: &ClipItem) -> Result<String> {
    if item.kind == ItemKind::Image {
        return Ok("png".into());
    }
    if CoreEngine::is_single_image_file(item) {
        if let Some(ext) = Path::new(&item.file_entries[0].file_name)
            .extension()
            .and_then(|v| v.to_str())
        {
            return Ok(ext.to_ascii_lowercase());
        }
    }
    Err(CoreError::Other("请选择截图或单张图片文件".into()))
}

fn publish(mut file: NamedTempFile, target: &Path) -> Result<PathBuf> {
    file.flush()?;
    let mut name = target.to_owned();
    for duplicate in 1..=10000 {
        match file.persist_noclobber(&name) {
            Ok(_) => return Ok(name),
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
                file = e.file;
                let mut stem = target.file_stem().unwrap_or_default().to_owned();
                stem.push(format!(" ({duplicate})."));
                stem.push(target.extension().unwrap_or_default());
                name = target.with_file_name(stem);
            }
            Err(e) => return Err(e.error.into()),
        }
    }
    Err(CoreError::Other("同名文件过多，请更换文件名".into()))
}

impl CoreEngine {
    pub fn save_long_image(out: &clip_win32::longshot::Output, path: &Path) -> Result<PathBuf> {
        let mut target = path.to_owned();
        match path.extension().and_then(|v| v.to_str()) {
            None | Some("") => {
                target.set_extension("png");
            }
            Some(ext) if !ext.eq_ignore_ascii_case("png") => {
                return Err(CoreError::Other("长图请保存为 PNG".into()));
            }
            _ => {}
        }
        let parent = target
            .parent()
            .filter(|p| p.is_dir())
            .ok_or_else(|| CoreError::Other("保存目录不存在".into()))?;
        let mut file = NamedTempFile::new_in(parent)?;
        file.write_all(&out.png)?;
        publish(file, &target)
    }

    pub fn image_save_extension(&self, id: i64) -> Result<String> {
        extension(&self.store.get_item(id)?)
    }

    /// An existing file is never replaced. Return the final path, including a collision suffix.
    pub fn save_original_image(&self, id: i64, target: &Path) -> Result<PathBuf> {
        let item = self.store.get_item(id)?;
        let ext = extension(&item)?;
        let mut path = target.to_owned();
        match path.extension().and_then(|x| x.to_str()) {
            None | Some("") => {
                path.set_extension(&ext);
            }
            Some(v) if !v.eq_ignore_ascii_case(&ext) => {
                return Err(CoreError::Other(format!("请保留原图扩展名 .{ext}")));
            }
            _ => {}
        }
        let parent = path
            .parent()
            .filter(|p| p.is_dir())
            .ok_or_else(|| CoreError::Other("保存目录不存在".into()))?;
        let mut out = NamedTempFile::new_in(parent)?;
        if item.kind == ItemKind::Image {
            let png = self
                .load_item_png_bytes(&item)?
                .ok_or_else(|| CoreError::Other("原图不可用".into()))?;
            clip_win32::dib::read_png_dimensions(&png)?;
            out.write_all(&png)?;
        } else {
            let source = self
                .resolve_single_image_file_path(&item)
                .ok_or_else(|| CoreError::Other("原图片文件已移除".into()))?;
            if io::copy(&mut File::open(source)?, &mut out)? == 0 {
                return Err(CoreError::Other("图片文件为空".into()));
            }
        }
        publish(out, &path)
    }

    /// Preserve selection order including gaps when an individual original is unavailable.
    pub fn save_image_set(&self, ids: &[i64], folder: &Path) -> Vec<Result<PathBuf>> {
        ids.iter()
            .enumerate()
            .map(|(i, &id)| {
                let name = format!("RustClip-{:04}", i + 1);
                self.save_original_image(id, &folder.join(name))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    fn ingest(engine: &CoreEngine, rgb: [u8; 3]) -> (i64, Vec<u8>) {
        let bytes = clip_win32::dib::encode_rgb_to_png(&rgb, 1, 1).unwrap();
        let (item, _) = engine
            .store
            .ingest(IngestItemRequest {
                kind: ItemKind::Image,
                preview_text: "test".into(),
                source_app: None,
                source_path: None,
                window_title: None,
                payloads: vec![NewPayloadInput {
                    format_kind: "image".into(),
                    bytes: bytes.clone(),
                    width: Some(1),
                    height: Some(1),
                }],
                file_entries: vec![],
                pinned: false,
                group_name: None,
                tags: vec![],
                hotkey_slot: None,
                encrypt_in_vault: false,
                expires_at: None,
            })
            .unwrap();
        (item.id, bytes)
    }
    #[test]
    fn long_image_exports_preview_bytes_without_overwriting() {
        use clip_win32::longshot::Mode;
        let dir = tempfile::tempdir().unwrap();
        let engine = CoreEngine::open(dir.path()).unwrap();
        let (a, _) = ingest(&engine, [10, 20, 30]);
        let (b, _) = ingest(&engine, [40, 50, 60]);
        let out = engine
            .compose_long_image(&[b, a], Mode::Original, false)
            .unwrap();
        assert_eq!(
            clip_win32::dib::decode_png_to_rgba(&out.png).unwrap().0,
            [40, 50, 60, 255, 10, 20, 30, 255]
        );
        let target = dir.path().join("组合.png");
        fs::write(&target, b"original").unwrap();
        let saved = CoreEngine::save_long_image(&out, &target).unwrap();
        assert_eq!(fs::read(target).unwrap(), b"original");
        assert_eq!(fs::read(saved).unwrap(), out.png);
        assert!(
            engine
                .compose_long_image(&[a, -1], Mode::Smart, false)
                .is_err()
        );
    }

    #[test]
    fn saves_in_order_without_clobbering_or_leaving_partial_files() {
        let dir = tempfile::tempdir().unwrap();
        let engine = CoreEngine::open(dir.path()).unwrap();
        let (a, raw_a) = ingest(&engine, [17, 33, 42]);
        let (b, raw_b) = ingest(&engine, [38, 74, 21]);
        let folder = dir.path().join("图片测试");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("RustClip-0001.png"), b"original").unwrap();
        let results = engine.save_image_set(&[b, -1, a], &folder);
        assert!(
            results[0].is_ok() && results[1].is_err() && results[2].is_ok(),
            "{results:?}"
        );
        assert_eq!(
            fs::read(folder.join("RustClip-0001.png")).unwrap(),
            b"original"
        );
        assert_eq!(
            fs::read(folder.join("RustClip-0001 (1).png")).unwrap(),
            raw_b
        );
        assert_eq!(fs::read(folder.join("RustClip-0003.png")).unwrap(), raw_a);
        assert!(
            engine
                .save_original_image(a, &folder.join("wrong.jpg"))
                .is_err()
        );
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 3);
    }
}
