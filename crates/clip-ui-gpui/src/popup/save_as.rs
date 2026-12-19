use super::*;
use std::path::{Path, PathBuf};

impl ClipboardPopup {
    pub(super) fn save_images_as(&mut self, ids: Vec<i64>, cx: &mut Context<Self>) {
        if ids.is_empty() || self.dialog_open || self.image_action != ImageAction::Idle || self.saving_images {
            return;
        }
        let one = ids.len() == 1;
        let suggested = if one {
            match self.engine.image_save_extension(ids[0]) {
                Ok(ext) => format!("RustClip-{}.{ext}", Local::now().format("%Y%m%d-%H%M%S")),
                Err(err) => { self.set_toast(format!("无法读取图片 {err}"), true, cx); return; }
            }
        } else {
            String::new()
        };
        let engine = self.engine.clone();
        self.dialog_open = true;
        self.saving_images = true;
        self.sync_outside_click_watch(None);
        let path = one.then(|| cx.prompt_for_new_path(Path::new(""), Some(&suggested)));
        let folder = (!one).then(|| cx.prompt_for_paths(gpui::PathPromptOptions {
            files: false, directories: true, multiple: false, prompt: Some("保存到此文件夹".into()),
        }));
        cx.spawn(async move |this, cx| {
            let picked: Result<Option<PathBuf>, String> = if let Some(d) = path {
                d.await.map_err(|e| e.to_string()).and_then(|r| r.map_err(|e| e.to_string()))
            } else if let Some(d) = folder {
                d.await.map_err(|e| e.to_string()).and_then(|r| r.map_err(|e| e.to_string()))
                    .map(|l| l.and_then(|v| v.into_iter().next()))
            } else { Ok(None) };
            let Ok(Some(target)) = this.update(cx, |v, cx| {
                v.dialog_open = false;
                v.sync_outside_click_watch(None);
                match picked {
                    Ok(Some(p)) => Some(p),
                    other => {
                        v.saving_images = false;
                        if let Err(e) = other { v.set_toast(format!("无法打开保存窗口 {e}"), true, cx); }
                        cx.notify();
                        None
                    }
                }
            }) else { return; };
            let result = cx.background_executor().spawn(async move {
                if one {
                    match engine.save_original_image(ids[0], &target) {
                        Ok(p) => (format!("已保存 {}", p.file_name().unwrap_or_default().to_string_lossy()), false),
                        Err(err) => (format!("保存失败 {err}"), true),
                    }
                } else {
                    let results = engine.save_image_set(&ids, &target);
                    let errors = results.iter().filter(|r| r.is_err()).count();
                    let saved = results.len() - errors;
                    if saved == 0 { (format!("保存失败 {}", results[0].as_ref().unwrap_err()), true) }
                    else if errors > 0 { (format!("已保存 {saved} 张，{errors} 张失败"), true) }
                    else { (format!("已保存 {saved} 张图片"), false) }
                }
            }).await;
            let _ = this.update(cx, |v, cx| { v.saving_images = false; v.set_toast(result.0, result.1, cx); });
        }).detach();
        cx.notify();
    }

    pub(super) fn save_image_button(&self, id: i64, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        ui::role_btn(("save-image", id as u64), "另存为")
            .h(px(if self.preview_image.is_some() { 32. } else { 28. })).px(px(8.)).rounded(px(7.))
            .bg(theme.accent_soft).text_color(theme.accent).text_size(px(11.5))
            .hover(move |s| s.bg(theme.pill_active))
            .on_click(cx.listener(move |this, _, _, cx| { cx.stop_propagation(); this.save_images_as(vec![id], cx); }))
            .child(if self.saving_images { "保存中" } else { "另存为" })
    }
}
