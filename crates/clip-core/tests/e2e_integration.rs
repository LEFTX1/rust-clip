use clip_core::ipc::{IpcCommand, run_ipc_server, send_ipc_command};
use clip_core::mcp::handle_mcp_request;
use clip_core::{CoreEngine, Win32DpapiProtector};
use clip_store::{
    FileSnapshotConfig, IngestItemRequest, ItemKind, NewPayloadInput, TransformKind,
    inspect_and_snapshot_files,
};
use clip_win32::clipboard::{
    ClipboardMonitor, DEFAULT_MAX_FORMAT_BYTES, write_clipboard, write_plain_text,
    write_private_text_for_test,
};
use clip_win32::paste::PasteDriver;
use clip_win32::{
    ClipboardFormatKind, ClipboardPayload, PasteKeyChord, PasteOutcome, WindowSnapshot,
};
use serde_json::json;
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;

#[derive(Default)]
struct RecordingPasteDriver {
    delivered: std::sync::Mutex<Vec<std::time::Instant>>,
}

impl PasteDriver for RecordingPasteDriver {
    fn restore_and_paste(
        &self,
        _target: &WindowSnapshot,
        _chord_override: Option<PasteKeyChord>,
    ) -> clip_win32::Result<PasteOutcome> {
        self.delivered.lock().unwrap().push(std::time::Instant::now());
        Ok(PasteOutcome::Pasted {
            chord: PasteKeyChord::CtrlV,
            focus_restored: true,
        })
    }
}

// Give the independent test reader its own HWND. With two OpenClipboard(NULL)
// callers, Windows may treat the listener and the reader as the same opener.
// A listener CloseClipboard could then invalidate the reader's HDROP mid-query.
struct ClipboardReader(windows::Win32::Foundation::HWND);

impl ClipboardReader {
    fn open() -> Self {
        use windows::Win32::System::DataExchange::OpenClipboard;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HWND_MESSAGE, WINDOW_EX_STYLE, WINDOW_STYLE,
        };
        use windows::core::w;

        unsafe {
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0), w!("STATIC"), w!("RustClip test reader"), WINDOW_STYLE(0),
                0, 0, 0, 0, Some(HWND_MESSAGE), None, None, None,
            ).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            loop {
                match OpenClipboard(Some(hwnd)) {
                    Ok(()) => return Self(hwnd),
                    Err(e) if std::time::Instant::now() >= deadline => {
                        let _ = DestroyWindow(hwnd);
                        panic!("Test reader could not open the private clipboard: {e}");
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(2)),
                }
            }
        }
    }
}

impl Drop for ClipboardReader {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::System::DataExchange::CloseClipboard();
            let _ = windows::Win32::UI::WindowsAndMessaging::DestroyWindow(self.0);
        }
    }
}

#[test]
#[ignore = "Run with scripts/test_private_clipboard.py on a private window station"]
fn e2e_live_windows_clipboard_privacy_and_antiloop() {
    // A desktop alone does not isolate clipboard state. Verify the actual
    // station inside the child, before any clipboard access.
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetProcessWindowStation() -> isize;
        fn GetUserObjectInformationW(
            h: isize,
            index: i32,
            buf: *mut u16,
            bytes: u32,
            needed: *mut u32,
        ) -> i32;
    }
    let mut name = [0u16; 128];
    let ok = unsafe {
        GetUserObjectInformationW(
            GetProcessWindowStation(),
            2,
            name.as_mut_ptr(),
            256,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0);
    let station = String::from_utf16_lossy(&name[..name.iter().position(|&v| v == 0).unwrap()]);
    assert!(
        station.starts_with("RustClipTest") && station.len() == 44,
        "Refusing clipboard access outside isolated test station"
    );
    assert_eq!(station, std::env::var("RUSTCLIP_TEST_STATION").unwrap());
    println!("Verified private station {station}");

    let dir = tempdir().unwrap();
    let driver = Arc::new(RecordingPasteDriver::default());
    let engine = CoreEngine::open_with_driver(
        dir.path(),
        Some(Arc::new(Win32DpapiProtector)),
        driver.clone(),
    )
    .unwrap();

    let monitor = ClipboardMonitor::start(DEFAULT_MAX_FORMAT_BYTES).unwrap();
    // Drain any initial notification
    std::thread::sleep(Duration::from_millis(80));
    while monitor.receiver().try_recv().is_ok() {}

    // 1. Write normal multi-format HTML + PlainText (external copy: mark_internal = false)
    let unique_marker = format!("RustClip_E2E_Live_{}", std::process::id());
    write_clipboard(
        &[
            ClipboardPayload {
                kind: ClipboardFormatKind::PlainText,
                bytes: unique_marker.as_bytes().to_vec(),
            },
            ClipboardPayload {
                kind: ClipboardFormatKind::Html,
                bytes: format!("<b>{unique_marker}</b>").into_bytes(),
            },
        ],
        false,
    )
    .unwrap();

    let captured = monitor
        .receiver()
        .recv_timeout(Duration::from_secs(2))
        .expect("ClipboardMonitor should capture normal external clipboard write");
    let item = engine
        .handle_captured_clipboard(captured)
        .unwrap()
        .expect("normal clipboard item should be ingested");
    assert_eq!(item.kind, ItemKind::RichText);
    assert!(item.preview_text.contains(&unique_marker));
    assert!(item.formats.iter().any(|f| f.format_kind == "html"));

    // 2. Write privacy-marked payload (simulating 1Password/KeePass/Windows private clip)
    let secret_marker = format!("PRIVATE_SECRET_NEVER_STORE_{}", std::process::id());
    write_private_text_for_test(&secret_marker).unwrap();
    if let Ok(priv_cap) = monitor.receiver().recv_timeout(Duration::from_millis(600)) {
        assert!(priv_cap.privacy.should_skip_history());
        assert!(
            engine
                .handle_captured_clipboard(priv_cap)
                .unwrap()
                .is_none()
        );
    }
    let leaked = engine
        .store()
        .search(&secret_marker, 10, true, true)
        .unwrap();
    assert!(
        leaked.is_empty(),
        "privacy-marked text must NEVER enter store"
    );

    // 3. Self-write anti-loop test (mark_internal = true)
    let self_marker = format!("SELF_WRITE_ANTILOOP_{}", std::process::id());
    write_plain_text(&self_marker, true).unwrap();
    assert!(
        monitor
            .receiver()
            .recv_timeout(Duration::from_millis(350))
            .is_err(),
        "internal self-write must be suppressed and not re-emitted"
    );

    // A delayed restore must not replace a newer copy.
    let old = write_plain_text("first", true).unwrap();
    let recent = write_plain_text("second", true).unwrap();
    let restore = [ClipboardPayload {
        kind: ClipboardFormatKind::PlainText,
        bytes: self_marker.into_bytes(),
    }];
    assert!(!clip_win32::clipboard::restore_if_unchanged(&restore, old).unwrap());
    assert!(clip_win32::clipboard::restore_if_unchanged(&restore, recent).unwrap());
    // Exercise the same copy-only path as the image card, without a foreground target.
    let png = clip_win32::dib::encode_rgb_to_png(&[17; 48 * 24 * 3], 48, 24).unwrap();
    write_clipboard(
        &[ClipboardPayload {
            kind: ClipboardFormatKind::ImagePng {
                width: 48,
                height: 24,
            },
            bytes: png.clone(),
        }],
        false,
    )
    .unwrap();
    let capture = monitor
        .receiver()
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let image = engine.handle_captured_clipboard(capture).unwrap().unwrap();
    assert_eq!(image.kind, ItemKind::Image);
    let loaded = engine.load_item_png_bytes(&image).unwrap().unwrap();
    assert!(loaded.starts_with(&png));
    engine.copy_only(image.id, None).unwrap();
    // Check the bytes exported for other apps, independently of our anti-loop rules.
    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClipboardFormatW(name: *const u16) -> u32;
        fn GetClipboardData(format: u32) -> isize;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalLock(handle: isize) -> *const u8;
        fn GlobalUnlock(handle: isize) -> i32;
        fn GlobalSize(handle: isize) -> usize;
    }
    assert!(
        monitor
            .receiver()
            .recv_timeout(Duration::from_millis(180))
            .is_err()
    );
    let format: Vec<u16> = "PNG\0".encode_utf16().collect();
    unsafe {
        let _reader = ClipboardReader::open();
        let data = GetClipboardData(RegisterClipboardFormatW(format.as_ptr()));
        assert_ne!(data, 0);
        assert!(GlobalSize(data) >= png.len());
        let ptr = GlobalLock(data);
        assert!(!ptr.is_null());
        let identical = std::slice::from_raw_parts(ptr, png.len()) == png;
        GlobalUnlock(data);
        assert!(identical);
    }
    // The station check at the beginning protects this test as well.
    let paths: Vec<_> = (0..10000)
        .map(|i| format!(r"C:\测试文件\批次_{i}.dat"))
        .collect();
    write_clipboard(
        &[ClipboardPayload {
            kind: ClipboardFormatKind::FileList,
            bytes: paths.join("\n").into_bytes(),
        }],
        false,
    )
    .unwrap();
    let cap = monitor
        .receiver()
        .recv_timeout(Duration::from_secs(4))
        .unwrap();
    assert_eq!(cap.file_paths, paths);
    assert_eq!(cap.payloads.len(), 1);
    let bulk = engine.handle_captured_clipboard(cap).unwrap().unwrap();
    assert_eq!(engine.store().original_paths(&bulk).unwrap(), paths);
    engine.copy_only(bulk.id, None).unwrap();
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn DragQueryFileW(drop: isize, index: u32, path: *mut u16, len: u32) -> u32;
    }
    unsafe {
        let _reader = ClipboardReader::open();
        let h = GetClipboardData(15);
        assert_ne!(h, 0);
        assert_eq!(DragQueryFileW(h, u32::MAX, std::ptr::null_mut(), 0), 10000);
        for index in [0, 5080, 9999] {
            let mut name = [0u16; 256];
            let count = DragQueryFileW(h, index, name.as_mut_ptr(), 256);
            assert_eq!(
                String::from_utf16(&name[..count as usize]).unwrap(),
                paths[index as usize]
            );
        }
    }
    // One clipboard transfer carries screenshot + existing picture + screenshot.
    // This never sends input to an application or uses the interactive clipboard.
    let photo = dir.path().join("测试图片.png");
    let second = clip_win32::dib::encode_rgb_to_png(&[99; 12 * 7 * 3], 12, 7).unwrap();
    fs::write(&photo, &second).unwrap();
    write_clipboard(&[ClipboardPayload {
        kind: ClipboardFormatKind::FileList,
        bytes: photo.to_string_lossy().as_bytes().to_vec(),
    }], false).unwrap();
    let cap = monitor.receiver().recv_timeout(Duration::from_secs(3)).unwrap();
    let photo_item = engine.handle_captured_clipboard(cap).unwrap().unwrap();
    let ids = [image.id, photo_item.id, image.id];
    assert!(engine.paste_image_batch(&ids, None).is_ok());
    let mut names = Vec::new();
    unsafe {
        let _reader = ClipboardReader::open();
        let h = GetClipboardData(15);
        assert_ne!(h, 0);
        assert_eq!(DragQueryFileW(h, u32::MAX, std::ptr::null_mut(), 0), 3);
        for index in 0..3 {
            let mut buf = [0u16; 1024];
            let len = DragQueryFileW(h, index, buf.as_mut_ptr(), 1024);
            names.push(String::from_utf16(&buf[..len as usize]).unwrap());
        }
    }
    assert_ne!(names[0], names[2]);
    assert_eq!(names[1], photo.to_string_lossy());
    assert_eq!(fs::read(&names[0]).unwrap(), loaded);
    assert_eq!(fs::read(&names[1]).unwrap(), second);
    assert_eq!(fs::read(&names[2]).unwrap(), loaded);
    assert!(monitor.receiver().recv_timeout(Duration::from_millis(230)).is_err());
    assert_eq!(engine.paste_stack_len(), 0);
    let export_dir = engine.store().restore_dir().join("image-attachments");
    assert!(engine.paste_image_batch(&[image.id, item.id], None).is_err());
    assert_eq!(fs::read_dir(&export_dir).unwrap().count(), 2);
    // Preparing a native drag must not disturb the user's clipboard.
    write_plain_text("keep-original-text", false).unwrap();
    let _ = monitor.receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    let dragged = engine.image_drag_copies(&ids).unwrap();
    assert_eq!(dragged.len(), 3);
    assert!(dragged.iter().all(|p| p.parent() == Some(export_dir.as_path())));
    assert_ne!(dragged[1].to_path_buf(), photo);
    assert_ne!(dragged[0].to_path_buf(), dragged[2].to_path_buf());
    assert_eq!(fs::read(&dragged[1]).unwrap(), second);
    let moved = dir.path().join("moved.png");
    fs::rename(&dragged[1], &moved).unwrap();
    assert_eq!(fs::read(&photo).unwrap(), second);
    let canceled_path = dragged[0].to_path_buf();
    assert_eq!(fs::read(&dragged[0]).unwrap(), loaded);
    drop(dragged);
    assert!(!canceled_path.exists());
    let clipboard = clip_win32::clipboard::read_current_clipboard(1024).unwrap().unwrap();
    assert_eq!(clipboard.plain_text(), Some("keep-original-text"));
    engine.copy_upload_paths(&ids).unwrap();
    {
        let _reader = ClipboardReader::open();
        let names = unsafe {
            let data = GetClipboardData(13); // CF_UNICODETEXT
            assert_ne!(data, 0);
            let ptr = GlobalLock(data).cast::<u16>();
            assert!(!ptr.is_null());
            let text = std::slice::from_raw_parts(ptr, GlobalSize(data) / 2);
            let decoded = String::from_utf16(&text[..text.iter().position(|x| *x == 0).unwrap()]);
            GlobalUnlock(data);
            decoded.unwrap()
        };
        let list = names.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
        let paths: Vec<_> = list.split(r#"" ""#).collect();
        assert_eq!(paths.len(), 3);
        assert_eq!(fs::read(paths[0]).unwrap(), loaded);
        assert_eq!(fs::read(paths[1]).unwrap(), second);
        assert_eq!(fs::read(paths[2]).unwrap(), loaded);
    }
    // Deliver all three images to a mock target with exactly one paste request.
    let target = WindowSnapshot {
        hwnd_raw: 1, pid: 42, process_name: "fixture.exe".into(), window_class: String::new(),
        window_title: String::new(), is_elevated: false,
    };
    let before = driver.delivered.lock().unwrap().len();
    engine.paste_image_batch(&ids, Some(&target)).unwrap();
    assert_eq!(driver.delivered.lock().unwrap().len(), before + 1);
    assert_eq!(engine.paste_stack_len(), 0);
    drop(engine);
    assert!(photo.is_file());
    assert!(!std::path::Path::new(&names[0]).exists());
}

#[test]
fn e2e_deleted_file_cas_restore_transforms_and_named_pipe_ipc() {
    let dir = tempdir().unwrap();
    let engine = CoreEngine::open_with_driver(
        dir.path(),
        Some(Arc::new(Win32DpapiProtector)),
        Arc::new(RecordingPasteDriver::default()),
    )
    .unwrap();

    // 1. File snapshot + deletion + transparent CAS materialization
    let temp_doc = dir.path().join("design_spec.md");
    fs::write(
        &temp_doc,
        b"# RustClip Architecture\nSnapshot survives deletion!",
    )
    .unwrap();
    let entries = inspect_and_snapshot_files(
        &[temp_doc.to_string_lossy().into_owned()],
        engine.store().cas(),
        FileSnapshotConfig::default(),
    );
    let (file_item, _) = engine
        .store()
        .ingest(IngestItemRequest {
            kind: ItemKind::Files,
            preview_text: temp_doc.to_string_lossy().into_owned(),
            source_app: Some("explorer.exe".into()),
            source_path: None,
            window_title: Some("Explorer".into()),
            payloads: vec![NewPayloadInput {
                format_kind: "file".into(),
                bytes: temp_doc.to_string_lossy().as_bytes().to_vec(),
                width: None,
                height: None,
            }],
            file_entries: entries,
            pinned: false,
            group_name: None,
            tags: Vec::new(),
            hotkey_slot: None,
            encrypt_in_vault: false,
            expires_at: None,
        })
        .unwrap();

    fs::remove_file(&temp_doc).unwrap();
    assert!(!temp_doc.exists());
    let resolved = engine.store().resolve_item_files(&file_item).unwrap();
    assert_eq!(resolved.len(), 1);
    assert_eq!(
        fs::read(&resolved[0]).unwrap(),
        b"# RustClip Architecture\nSnapshot survives deletion!"
    );

    // 2. Transform verification (URL tracking strip + JSON pretty)
    let dirty_url = "https://example.com/article?id=42&utm_source=twitter&spm_id_from=333";
    let clean =
        clip_store::apply_transform(TransformKind::UrlStripTracking, dirty_url, None).unwrap();
    assert_eq!(clean, "https://example.com/article?id=42");

    // 3. Named Pipe IPC live roundtrip
    let pipe_name = format!(r"\\.\pipe\RustClip.E2E.Test.{}", std::process::id());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let engine_ipc = Arc::clone(&engine);
    let pipe_srv = pipe_name.clone();
    rt.spawn(async move {
        run_ipc_server(pipe_srv, move |cmd| engine_ipc.handle_ipc_command(cmd)).await;
    });
    std::thread::sleep(Duration::from_millis(80));

    let pong = rt
        .block_on(send_ipc_command(&pipe_name, &IpcCommand::Ping))
        .unwrap();
    assert!(pong.ok);
    assert_eq!(pong.message, "pong");

    let status = rt
        .block_on(send_ipc_command(&pipe_name, &IpcCommand::Status))
        .unwrap();
    assert!(status.ok);
    assert!(status.data.is_some());

    // 4. MCP initialize + tools/list + stats
    let cfg = engine.config();
    let init = handle_mcp_request(
        engine.store(),
        &cfg,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
    )
    .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "rust-clip-mcp");
}
