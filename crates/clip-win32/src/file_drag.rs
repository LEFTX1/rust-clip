//! Native outgoing file drag for disposable image exports.
use crate::error::{Result, Win32Error};
use std::path::PathBuf;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoTaskMemFree, IDataObject};
use windows::Win32::System::Ole::{
    DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_LINK, DROPEFFECT_MOVE, OleInitialize, OleUninitialize,
};
use windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
use windows::Win32::UI::Shell::{
    BHID_DataObject, Common::ITEMIDLIST, ILFindLastID, IShellFolder, SHBindToParent,
    SHCreateShellItemArrayFromIDLists, SHDoDragDrop, SHParseDisplayName,
};
use windows::core::HSTRING;

struct Apartment;
impl Apartment {
    fn open() -> Result<Self> {
        unsafe { OleInitialize(None) }.map_err(|e| Win32Error::api("OleInitialize", e))?;
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { OleUninitialize() }
    }
}

#[derive(Default)]
struct ItemIds(Vec<*const ITEMIDLIST>);
impl Drop for ItemIds {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            unsafe { CoTaskMemFree(Some(id.cast())) }
        }
    }
}

fn shell_files(paths: &[PathBuf]) -> Result<IDataObject> {
    if paths.is_empty() {
        return Err(Win32Error::InvalidArg("没有可拖动的图片".into()));
    }
    let mut ids = ItemIds::default();
    for path in paths {
        if !path.is_absolute() || !path.is_file() {
            return Err(Win32Error::InvalidArg("图片已不可用".into()));
        }
        let path = HSTRING::from(path.as_os_str());
        let mut id = std::ptr::null_mut();
        unsafe { SHParseDisplayName(&path, None, &mut id, 0, None) }
            .map_err(|e| Win32Error::api("SHParseDisplayName", e))?;
        ids.0.push(id);
    }
    // Request the folder's actual selection data object just as Explorer does.
    // Each child PIDL borrows from the absolute PIDLs, held by ids until return.
    if paths.iter().all(|p| p.parent() == paths[0].parent()) {
        let folder: windows::core::Result<IShellFolder> = unsafe { SHBindToParent(ids.0[0], None) };
        if let Ok(folder) = folder {
            let children: Vec<*const ITEMIDLIST> = ids
                .0
                .iter()
                .map(|id| unsafe { ILFindLastID(*id).cast_const() })
                .collect();
            if let Ok(data) =
                unsafe { folder.GetUIObjectOf::<IDataObject>(HWND::default(), &children, None) }
            {
                return Ok(data);
            }
        }
    }
    let items = unsafe { SHCreateShellItemArrayFromIDLists(&ids.0) }
        .map_err(|e| Win32Error::api("SHCreateShellItemArrayFromIDLists", e))?;
    unsafe { items.BindToHandler(None, &BHID_DataObject) }
        .map_err(|e| Win32Error::api("BHID_DataObject", e))
}

// The browser negotiates the final effect. Never give move access to source files.
fn allowed_effects() -> DROPEFFECT {
    DROPEFFECT_COPY | DROPEFFECT_MOVE | DROPEFFECT_LINK
}

/// Called on the OLE UI thread only after a user starts dragging a selection.
pub fn drag_exports(owner: isize, copies: &[tempfile::TempPath]) -> Result<bool> {
    let paths: Vec<_> = copies.iter().map(|p| p.to_path_buf()).collect();
    let _ole = Apartment::open()?;
    let files = shell_files(&paths)?;
    if !crate::dwm::is_left_mouse_down() {
        return Ok(false);
    }
    unsafe {
        let _ = ReleaseCapture();
        let effect = SHDoDragDrop(Some(HWND(owner as *mut _)), &files, None, allowed_effects())
            .map_err(|e| Win32Error::api("SHDoDragDrop", e))?;
        Ok((effect & allowed_effects()).0 != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Com::{DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL};
    use windows::Win32::System::Ole::ReleaseStgMedium;
    use windows::Win32::UI::Shell::{DragQueryFileW, HDROP};

    #[test]
    fn shell_drag_data_preserves_order_across_directories_without_starting_a_drag() {
        let _ole = Apartment::open().unwrap();
        assert!(shell_files(&[]).is_err());
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("图片");
        std::fs::create_dir(&sub).unwrap();
        let paths = [
            sub.join("03.png"),
            dir.path().join("01.png"),
            sub.join("02.png"),
        ];
        check_drop_list(&paths);
        let same_folder = [sub.join("03.png"), sub.join("01.png"), sub.join("02.png")];
        check_drop_list(&same_folder);
        assert_eq!(allowed_effects().0, 7);
    }

    fn check_drop_list(paths: &[PathBuf]) {
        for p in paths {
            std::fs::write(p, b"fixture").unwrap();
        }
        let files = shell_files(paths).unwrap();
        let fmt = FORMATETC {
            cfFormat: 15,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed: TYMED_HGLOBAL.0 as u32,
        };
        let mut medium = unsafe { files.GetData(&fmt) }.unwrap();
        let mut actual = Vec::new();
        unsafe {
            let h = HDROP(medium.u.hGlobal.0);
            for i in 0..DragQueryFileW(h, u32::MAX, None) {
                let mut name = [0u16; 1024];
                let len = DragQueryFileW(h, i, Some(&mut name));
                actual.push(PathBuf::from(
                    String::from_utf16(&name[..len as usize]).unwrap(),
                ));
            }
            ReleaseStgMedium(&mut medium);
        }
        let canonicalize_list = |items: &[PathBuf]| -> Vec<PathBuf> {
            items
                .iter()
                .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
                .collect()
        };
        assert!(
            actual
                .iter()
                .all(|p| !p.to_string_lossy().starts_with(r"\\?\")),
            "HDROP paths should remain Win32 shell paths without verbatim prefix: {actual:?}"
        );
        // Normalize Windows 8.3 short paths (e.g. RUNNER~1 on CI runners) vs shell-expanded long paths.
        assert_eq!(canonicalize_list(&actual), canonicalize_list(paths));
    }
}
