use crate::error::{Result, Win32Error};
use std::path::PathBuf;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
};
use windows::core::w;

/// Open a native Windows file dialog restricted to CSV files (for Edge / Chrome password export).
/// Should be invoked on a dedicated worker thread so the UI loop stays responsive.
pub fn pick_csv_file(owner_hwnd: Option<isize>) -> Result<Option<PathBuf>> {
    unsafe {
        let com_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        let should_uninit = com_init.is_ok();
        let result = (|| -> Result<Option<PathBuf>> {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| Win32Error::api("CoCreateInstance(FileOpenDialog)", e))?;
            dialog
                .SetTitle(w!("选择 Edge / Chrome 导出的密码 CSV"))
                .map_err(|e| Win32Error::api("SetTitle", e))?;
            let specs = [COMDLG_FILTERSPEC {
                pszName: w!("浏览器导出文件 (*.csv)"),
                pszSpec: w!("*.csv"),
            }];
            dialog
                .SetFileTypes(&specs)
                .map_err(|e| Win32Error::api("SetFileTypes", e))?;
            if let Ok(opts) = dialog.GetOptions() {
                let _ = dialog.SetOptions(opts | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM);
            }
            let owner = owner_hwnd
                .map(|h| HWND(h as *mut _))
                .unwrap_or(HWND::default());
            if let Err(err) = dialog.Show(Some(owner)) {
                // ERROR_CANCELLED = 0x800704C7
                if err.code().0 as u32 == 0x800704C7 {
                    return Ok(None);
                }
                return Err(Win32Error::api("IFileOpenDialog::Show", err));
            }
            let item = dialog
                .GetResult()
                .map_err(|e| Win32Error::api("GetResult", e))?;
            let pwstr = item
                .GetDisplayName(SIGDN_FILESYSPATH)
                .map_err(|e| Win32Error::api("GetDisplayName", e))?;
            let path_str = pwstr
                .to_string()
                .map_err(|e| Win32Error::InvalidArg(format!("Invalid UTF-16 path: {e}")))?;
            CoTaskMemFree(Some(pwstr.0 as *const _));
            Ok(Some(PathBuf::from(path_str)))
        })();
        if should_uninit {
            CoUninitialize();
        }
        result
    }
}
