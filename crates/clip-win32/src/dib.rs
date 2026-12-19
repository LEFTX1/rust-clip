use crate::error::{Result, Win32Error};
use crate::to_wide;
use std::ffi::c_void;
use std::io::Cursor;
use std::path::Path;
use std::sync::OnceLock;

const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;

fn has_ext(path: &Path, exts: &[&str]) -> bool {
    path.extension().and_then(|e| e.to_str())
        .is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

/// Whether a file path looks like a common raster image file we can preview.
pub fn is_supported_image_ext(path: &Path) -> bool {
    has_ext(path, &["png", "jpg", "jpeg", "bmp", "gif", "tif", "tiff", "webp", "ico"])
}

/// Whether a file path is a static raster image safe to decode into clipboard PNG + CF_DIB.
pub fn is_static_image_ext(path: &Path) -> bool {
    has_ext(path, &["png", "jpg", "jpeg", "bmp", "tif", "tiff"])
}

/// Inspect PNG dimensions cleanly without decoding the full pixel buffer.
pub fn read_png_dimensions(png_bytes: &[u8]) -> Result<(u32, u32)> {
    if png_bytes.len() >= 24 && &png_bytes[0..8] == b"\x89PNG\r\n\x1a\n" && &png_bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes(png_bytes[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(png_bytes[20..24].try_into().unwrap());
        if w > 0 && h > 0 { return Ok((w, h)); }
    }
    let reader = png::Decoder::new(Cursor::new(png_bytes)).read_info()
        .map_err(|e| Win32Error::Image(format!("invalid PNG header: {e}")))?;
    Ok((reader.info().width, reader.info().height))
}

fn read_u32_le(b: &[u8], at: usize) -> u32 { u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) }

fn bgra_or_bgr_to_rgb(pixels: &[u8], w: usize, h: usize, stride: usize, bpp: usize, top_down: bool) -> Vec<u8> {
    let mut rgb = vec![0u8; w * h * 3];
    for y in 0..h {
        let sy = if top_down { y } else { h - 1 - y };
        for (s, d) in pixels[sy * stride..sy * stride + w * bpp].chunks_exact(bpp).zip(rgb[y * w * 3..(y + 1) * w * 3].chunks_exact_mut(3)) {
            d[0] = s[2]; d[1] = s[1]; d[2] = s[0];
        }
    }
    rgb
}

/// Convert Windows `CF_DIB` / `CF_DIBV5` raw memory bytes into lossless PNG bytes.
pub fn dib_to_png(dib: &[u8]) -> Result<(Vec<u8>, u32, u32)> {
    if dib.len() < 40 { return Err(Win32Error::Image("DIB shorter than BITMAPINFOHEADER (40B)".into())); }
    let header_size = read_u32_le(dib, 0) as usize;
    if header_size < 40 || dib.len() < header_size {
        return Err(Win32Error::Image(format!("invalid DIB header size {header_size} (buf={})", dib.len())));
    }
    let (wi, hi) = (i32::from_le_bytes(dib[4..8].try_into().unwrap()), i32::from_le_bytes(dib[8..12].try_into().unwrap()));
    let bit_count = u16::from_le_bytes(dib[14..16].try_into().unwrap());
    let (compression, clr_used) = (read_u32_le(dib, 16), read_u32_le(dib, 32) as usize);
    if wi <= 0 || hi == 0 { return Err(Win32Error::Image(format!("invalid DIB dimensions {wi}x{hi}"))); }
    let (width, top_down, height) = (wi as u32, hi < 0, hi.unsigned_abs());
    if width > 16384 || height > 16384 {
        return Err(Win32Error::Image(format!("DIB dimensions {width}x{height} exceed 16384px safety cap")));
    }
    let (mut r_m, mut g_m, mut b_m, mut a_m) = (0x00FF_0000u32, 0x0000_FF00u32, 0x0000_00FFu32, 0xFF00_0000u32);
    let extra_masks = if header_size == 40 && compression == BI_BITFIELDS {
        if dib.len() < 52 { return Err(Win32Error::Image("truncated BI_BITFIELDS masks".into())); }
        (r_m, g_m, b_m) = (read_u32_le(dib, 40), read_u32_le(dib, 44), read_u32_le(dib, 48));
        a_m = !(r_m | g_m | b_m);
        12
    } else {
        if header_size >= 56 && (compression == BI_BITFIELDS || header_size >= 108) {
            (r_m, g_m, b_m, a_m) = (read_u32_le(dib, 40), read_u32_le(dib, 44), read_u32_le(dib, 48), read_u32_le(dib, 52));
        }
        0
    };
    let palette_bytes = if bit_count <= 8 && clr_used == 0 { (1usize << bit_count) * 4 } else { clr_used * 4 };
    let pixel_offset = header_size + extra_masks + palette_bytes;
    let stride = (((width as usize) * (bit_count as usize) + 31) / 32) * 4;
    let required = pixel_offset + stride * (height as usize);
    if dib.len() < required {
        return Err(Win32Error::Image(format!("truncated DIB pixels: have {}, need {required}", dib.len())));
    }
    let (pixels, w, h) = (&dib[pixel_offset..required], width as usize, height as usize);
    let png_bytes = match (bit_count, compression) {
        (24, BI_RGB) => encode_rgb_to_png(&bgra_or_bgr_to_rgb(pixels, w, h, stride, 3, top_down), width, height)?,
        (32, BI_RGB) => {
            let (any_nz, any_n255) = scan_alpha_32bpp_swar(pixels);
            if !any_nz || !any_n255 {
                encode_rgb_to_png(&bgra_or_bgr_to_rgb(pixels, w, h, stride, 4, top_down), width, height)?
            } else {
                let mut rgba = vec![0u8; w * h * 4];
                for y in 0..h {
                    let sy = if top_down { y } else { h - 1 - y };
                    swizzle_bgra_to_rgba_swar(&pixels[sy * stride..sy * stride + w * 4], &mut rgba[y * w * 4..(y + 1) * w * 4]);
                }
                encode_rgba_to_png(&rgba, width, height)?
            }
        }
        (32, BI_BITFIELDS) => {
            let (rs, gs, bs, as_) = (r_m.trailing_zeros(), g_m.trailing_zeros(), b_m.trailing_zeros(), a_m.trailing_zeros());
            let (mut any_nz, mut rgba) = (false, vec![0u8; w * h * 4]);
            for y in 0..h {
                let sy = if top_down { y } else { h - 1 - y };
                for (s, d) in pixels[sy * stride..sy * stride + w * 4].chunks_exact(4).zip(rgba[y * w * 4..(y + 1) * w * 4].chunks_exact_mut(4)) {
                    let v = u32::from_le_bytes(s.try_into().unwrap());
                    let a = if a_m != 0 { ((v & a_m) >> as_) as u8 } else { 255 };
                    d.copy_from_slice(&[((v & r_m) >> rs) as u8, ((v & g_m) >> gs) as u8, ((v & b_m) >> bs) as u8, a]);
                    any_nz |= a != 0;
                }
            }
            if a_m != 0 && !any_nz { for px in rgba.chunks_exact_mut(4) { px[3] = 255; } }
            encode_rgba_to_png(&rgba, width, height)?
        }
        _ => return Err(Win32Error::Image(format!("unsupported DIB format: bpp={bit_count}, compression={compression}"))),
    };
    Ok((png_bytes, width, height))
}

#[inline]
fn scan_alpha_32bpp_swar(bytes: &[u8]) -> (bool, bool) {
    const MASK: u64 = 0xFF00_0000_FF00_0000;
    let (mut or_acc, mut and_acc) = (0u64, MASK);
    let mut chunks = bytes.chunks_exact(8);
    for c in chunks.by_ref() {
        let w = u64::from_le_bytes(c.try_into().unwrap()) & MASK;
        or_acc |= w; and_acc &= w;
    }
    let (mut r_nz, mut r_n255) = (false, false);
    for px in chunks.remainder().chunks_exact(4) { r_nz |= px[3] != 0; r_n255 |= px[3] != 255; }
    (or_acc != 0 || r_nz, and_acc != MASK || r_n255)
}

#[inline]
fn swizzle_bgra_to_rgba_swar(src: &[u8], dst: &mut [u8]) {
    let (mut sc, mut dc) = (src.chunks_exact(8), dst.chunks_exact_mut(8));
    for (s, d) in sc.by_ref().zip(dc.by_ref()) {
        let w = u64::from_le_bytes(s.try_into().unwrap());
        let swapped = (w & 0xFF00_FF00_FF00_FF00) | ((w & 0x00FF_0000_00FF_0000) >> 16) | ((w & 0x0000_00FF_0000_00FF) << 16);
        d.copy_from_slice(&swapped.to_le_bytes());
    }
    for (s, d) in sc.remainder().chunks_exact(4).zip(dc.into_remainder().chunks_exact_mut(4)) {
        d.copy_from_slice(&[s[2], s[1], s[0], s[3]]);
    }
}

fn encode_png(data: &[u8], width: u32, height: u32, color: png::ColorType) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((width as usize * height as usize / 2).min(2 * 1024 * 1024));
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(color);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_compression(png::Compression::Fast);
        enc.set_filter(png::Filter::Sub);
        let mut w = enc.write_header().map_err(|e| Win32Error::Image(format!("PNG header write failed: {e}")))?;
        w.write_image_data(data).map_err(|e| Win32Error::Image(format!("PNG encode failed: {e}")))?;
    }
    Ok(out)
}

pub fn encode_rgb_to_png(rgb: &[u8], w: u32, h: u32) -> Result<Vec<u8>> { encode_png(rgb, w, h, png::ColorType::Rgb) }
pub fn encode_rgba_to_png(rgba: &[u8], w: u32, h: u32) -> Result<Vec<u8>> { encode_png(rgba, w, h, png::ColorType::Rgba) }

fn decode_png_frame(png_bytes: &[u8]) -> Result<(Vec<u8>, png::OutputInfo)> {
    let mut dec = png::Decoder::new(Cursor::new(png_bytes));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = dec.read_info().map_err(|e| Win32Error::Image(format!("PNG decode info failed: {e}")))?;
    let size = reader.output_buffer_size().ok_or_else(|| Win32Error::Image("PNG output buffer size overflow".into()))?;
    let mut raw = vec![0u8; size];
    let info = reader.next_frame(&mut raw).map_err(|e| Win32Error::Image(format!("PNG frame decode failed: {e}")))?;
    raw.truncate(info.buffer_size());
    Ok((raw, info))
}

fn write_4bpp(color: png::ColorType, src: &[u8], dst: &mut [u8], swap_rb: bool) -> Result<()> {
    match color {
        png::ColorType::Rgba if swap_rb => swizzle_bgra_to_rgba_swar(src, dst),
        png::ColorType::Rgba => dst.copy_from_slice(src),
        png::ColorType::Rgb => for (s, d) in src.chunks_exact(3).zip(dst.chunks_exact_mut(4)) {
            d.copy_from_slice(&if swap_rb { [s[2], s[1], s[0], 255] } else { [s[0], s[1], s[2], 255] });
        },
        png::ColorType::GrayscaleAlpha => for (s, d) in src.chunks_exact(2).zip(dst.chunks_exact_mut(4)) {
            d.copy_from_slice(&[s[0], s[0], s[0], s[1]]);
        },
        png::ColorType::Grayscale => for (&g, d) in src.iter().zip(dst.chunks_exact_mut(4)) {
            d.copy_from_slice(&[g, g, g, 255]);
        },
        other => return Err(Win32Error::Image(format!("unexpected decoded PNG color type: {other:?}"))),
    }
    Ok(())
}

/// Decode PNG bytes to a 32-bit bottom-up `CF_DIB` buffer (for broad Win32 paste compatibility).
pub fn png_to_dib(png_bytes: &[u8]) -> Result<Vec<u8>> {
    let (bytes, info) = decode_png_frame(png_bytes)?;
    let (w, h) = (info.width as usize, info.height as usize);
    let stride = w * 4;
    let bpp = info.buffer_size() / (w * h);
    let mut dib = vec![0u8; 40 + stride * h];
    dib[0..4].copy_from_slice(&40u32.to_le_bytes());
    dib[4..8].copy_from_slice(&(info.width as i32).to_le_bytes());
    dib[8..12].copy_from_slice(&(info.height as i32).to_le_bytes());
    dib[12..14].copy_from_slice(&1u16.to_le_bytes());
    dib[14..16].copy_from_slice(&32u16.to_le_bytes());
    dib[20..24].copy_from_slice(&((stride * h) as u32).to_le_bytes());
    for y in 0..h {
        write_4bpp(info.color_type, &bytes[y * w * bpp..(y + 1) * w * bpp], &mut dib[40 + (h - 1 - y) * stride..40 + (h - y) * stride], true)?;
    }
    Ok(dib)
}

pub fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<(Vec<u8>, u32, u32)> {
    let (bytes, info) = decode_png_frame(png_bytes)?;
    let (w, h) = (info.width, info.height);
    let pixels = (w as usize).checked_mul(h as usize).ok_or_else(|| Win32Error::Image("PNG dimension overflow".into()))?;
    let mut rgba = vec![0u8; pixels.saturating_mul(4)];
    write_4bpp(info.color_type, &bytes, &mut rgba, false)?;
    Ok((rgba, w, h))
}

/// Stitch multiple PNG images vertically into one lossless long PNG.
pub fn stitch_pngs_vertical(pngs: &[&[u8]], gap_px: u32, bg_rgba: [u8; 4]) -> Result<(Vec<u8>, u32, u32)> {
    if pngs.is_empty() { return Err(Win32Error::InvalidArg("没有可拼接的图片".into())); }
    if pngs.len() == 1 {
        let (w, h) = read_png_dimensions(pngs[0])?;
        return Ok((pngs[0].to_vec(), w, h));
    }
    let (mut decoded, mut max_w, mut total_h) = (Vec::with_capacity(pngs.len()), 0u32, 0u64);
    for (idx, bytes) in pngs.iter().enumerate() {
        let (rgba, w, h) = decode_png_to_rgba(bytes)?;
        max_w = max_w.max(w);
        total_h += h as u64 + if idx > 0 { gap_px as u64 } else { 0 };
        decoded.push((rgba, w, h));
    }
    if max_w == 0 || total_h == 0 || max_w > 16_384 || total_h > 24_000 {
        return Err(Win32Error::Image(format!("拼接后的长图尺寸过大（{max_w}×{total_h}），请减少选中图片数量")));
    }
    let (out_h, out_bytes) = (total_h as u32, max_w as u64 * total_h * 4);
    if out_bytes > 128 * 1024 * 1024 {
        return Err(Win32Error::Image(format!("拼接后的长图占用内存超过 128 MB（{max_w}×{out_h}），请减少选中图片数量")));
    }
    let mut canvas = vec![0u8; out_bytes as usize];
    for px in canvas.chunks_exact_mut(4) { px.copy_from_slice(&bg_rgba); }
    let (dst_stride, mut cur_y) = (max_w as usize * 4, 0usize);
    for (rgba, w, h) in decoded {
        let (src_stride, x_off) = (w as usize * 4, ((max_w - w) as usize / 2) * 4);
        for row in 0..h as usize {
            let (ss, ds) = (row * src_stride, (cur_y + row) * dst_stride + x_off);
            canvas[ds..ds + src_stride].copy_from_slice(&rgba[ss..ss + src_stride]);
        }
        cur_y += h as usize + gap_px as usize;
    }
    Ok((encode_rgba_to_png(&canvas, max_w, out_h)?, max_w, out_h))
}

// ---- Windows built-in GDI+ zero-dependency raster image loader ----
#[repr(C)]
struct GdiplusStartupInput { gdiplus_version: u32, debug_event_callback: *const c_void, suppress_background_thread: i32, suppress_external_codecs: i32 }
#[repr(C)]
struct GpRect { x: i32, y: i32, width: i32, height: i32 }
#[repr(C)]
struct BitmapData { width: u32, height: u32, stride: i32, pixel_format: i32, scan0: *mut u8, reserved: usize }
#[repr(C)]
struct PropertyItemHeader { id: u32, length: u32, type_: u16, value: *const u8 }

const PIXEL_FORMAT_32BPP_ARGB: i32 = 0x0026_200A;

#[link(name = "gdiplus")]
unsafe extern "system" {
    fn GdiplusStartup(token: *mut usize, input: *const GdiplusStartupInput, output: *mut c_void) -> i32;
    fn GdipCreateBitmapFromFile(filename: *const u16, bitmap: *mut *mut c_void) -> i32;
    fn GdipCreateBitmapFromScan0(w: i32, h: i32, stride: i32, format: i32, scan0: *mut u8, bitmap: *mut *mut c_void) -> i32;
    fn GdipGetImageWidth(image: *mut c_void, width: *mut u32) -> i32;
    fn GdipGetImageHeight(image: *mut c_void, height: *mut u32) -> i32;
    fn GdipGetPropertyItemSize(image: *mut c_void, prop_id: u32, size: *mut u32) -> i32;
    fn GdipGetPropertyItem(image: *mut c_void, prop_id: u32, prop_size: u32, buffer: *mut c_void) -> i32;
    fn GdipImageRotateFlip(image: *mut c_void, rf_type: i32) -> i32;
    fn GdipGetImageGraphicsContext(image: *mut c_void, graphics: *mut *mut c_void) -> i32;
    fn GdipSetInterpolationMode(graphics: *mut c_void, mode: i32) -> i32;
    fn GdipDrawImageRectI(g: *mut c_void, img: *mut c_void, x: i32, y: i32, w: i32, h: i32) -> i32;
    fn GdipDeleteGraphics(graphics: *mut c_void) -> i32;
    fn GdipBitmapLockBits(bmp: *mut c_void, rect: *const GpRect, flags: u32, fmt: i32, data: *mut BitmapData) -> i32;
    fn GdipBitmapUnlockBits(bmp: *mut c_void, data: *mut BitmapData) -> i32;
    fn GdipDisposeImage(image: *mut c_void) -> i32;
}

struct GpGuard<const GFX: bool>(*mut c_void);
impl<const GFX: bool> Drop for GpGuard<GFX> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { if GFX { let _ = GdipDeleteGraphics(self.0); } else { let _ = GdipDisposeImage(self.0); } }
        }
    }
}

fn ensure_gdiplus() -> Result<()> {
    static INIT: OnceLock<std::result::Result<usize, i32>> = OnceLock::new();
    match INIT.get_or_init(|| {
        let input = GdiplusStartupInput { gdiplus_version: 1, debug_event_callback: std::ptr::null(), suppress_background_thread: 0, suppress_external_codecs: 0 };
        let mut token = 0usize;
        let st = unsafe { GdiplusStartup(&mut token, &input, std::ptr::null_mut()) };
        if st == 0 { Ok(token) } else { Err(st) }
    }) {
        Ok(_) => Ok(()),
        Err(c) => Err(Win32Error::Image(format!("GdiplusStartup failed ({c})"))),
    }
}

fn apply_exif_orientation(bitmap: *mut c_void) {
    let mut size = 0u32;
    if unsafe { GdipGetPropertyItemSize(bitmap, 0x0112, &mut size) } != 0 || size < std::mem::size_of::<PropertyItemHeader>() as u32 || size > 1024 { return; }
    let mut buf = vec![0u8; size as usize];
    if unsafe { GdipGetPropertyItem(bitmap, 0x0112, size, buf.as_mut_ptr().cast()) } != 0 { return; }
    let hdr = unsafe { &*(buf.as_ptr() as *const PropertyItemHeader) };
    if hdr.length < 2 || hdr.value.is_null() { return; }
    let rf = match unsafe { u16::from_le_bytes([*hdr.value, *hdr.value.add(1)]) } {
        2 => 4, 3 => 2, 4 => 6, 5 => 5, 6 => 1, 7 => 7, 8 => 3, _ => return,
    };
    unsafe { let _ = GdipImageRotateFlip(bitmap, rf); }
}

/// Load a raster image file via built-in Windows GDI+ and encode it as PNG.
pub fn load_image_file_as_png(path: &Path, max_edge: Option<u32>) -> Result<(Vec<u8>, u32, u32)> {
    let meta = std::fs::metadata(path).map_err(|e| Win32Error::Image(format!("无法读取图片文件: {e}")))?;
    if !meta.is_file() || meta.len() == 0 { return Err(Win32Error::Image("图片文件为空或不存在".into())); }
    if meta.len() > 32 * 1024 * 1024 { return Err(Win32Error::Image(format!("图片文件过大（{} MB）", meta.len() / (1024 * 1024)))); }
    if max_edge.is_none() && has_ext(path, &["png"]) {
        let raw = std::fs::read(path).map_err(|e| Win32Error::Image(format!("读取 PNG 失败: {e}")))?;
        if let Ok((w, h)) = read_png_dimensions(&raw) { return Ok((raw, w, h)); }
    }
    ensure_gdiplus()?;
    let wide = to_wide(&path.to_string_lossy());
    let mut raw_bmp: *mut c_void = std::ptr::null_mut();
    let st = unsafe { GdipCreateBitmapFromFile(wide.as_ptr(), &mut raw_bmp) };
    if st != 0 || raw_bmp.is_null() { return Err(Win32Error::Image(format!("GDI+ 打开图片失败 (code={st})"))); }
    let src_guard = GpGuard::<false>(raw_bmp);
    apply_exif_orientation(src_guard.0);
    let (mut orig_w, mut orig_h) = (0u32, 0u32);
    if unsafe { GdipGetImageWidth(src_guard.0, &mut orig_w) != 0 || GdipGetImageHeight(src_guard.0, &mut orig_h) != 0 } || orig_w == 0 || orig_h == 0 {
        return Err(Win32Error::Image("无法获取图片尺寸".into()));
    }
    if orig_w > 16_384 || orig_h > 16_384 { return Err(Win32Error::Image(format!("图片尺寸 {orig_w}×{orig_h} 超出安全上限"))); }
    let (dst_w, dst_h) = match max_edge {
        Some(cap) if cap > 0 && orig_w.max(orig_h) > cap => {
            if orig_w >= orig_h { (cap, ((orig_h as u64 * cap as u64 + orig_w as u64 / 2) / orig_w as u64).max(1) as u32) }
            else { (((orig_w as u64 * cap as u64 + orig_h as u64 / 2) / orig_h as u64).max(1) as u32, cap) }
        }
        _ => (orig_w, orig_h),
    };
    let mut scaled_guard: Option<GpGuard<false>> = None;
    let lock_bmp = if (dst_w, dst_h) != (orig_w, orig_h) {
        let mut dst_bmp: *mut c_void = std::ptr::null_mut();
        let st = unsafe { GdipCreateBitmapFromScan0(dst_w as i32, dst_h as i32, 0, PIXEL_FORMAT_32BPP_ARGB, std::ptr::null_mut(), &mut dst_bmp) };
        if st != 0 || dst_bmp.is_null() { return Err(Win32Error::Image(format!("创建缩略图失败 (code={st})"))); }
        let guard = GpGuard::<false>(dst_bmp);
        let mut gfx: *mut c_void = std::ptr::null_mut();
        let sg = unsafe { GdipGetImageGraphicsContext(guard.0, &mut gfx) };
        if sg != 0 || gfx.is_null() { return Err(Win32Error::Image(format!("创建绘制上下文失败 (code={sg})"))); }
        let gfx_guard = GpGuard::<true>(gfx);
        unsafe {
            let _ = GdipSetInterpolationMode(gfx_guard.0, 7);
            let sd = GdipDrawImageRectI(gfx_guard.0, src_guard.0, 0, 0, dst_w as i32, dst_h as i32);
            if sd != 0 { return Err(Win32Error::Image(format!("缩放图片失败 (code={sd})"))); }
        }
        let ptr = guard.0;
        scaled_guard = Some(guard);
        ptr
    } else { src_guard.0 };
    let rect = GpRect { x: 0, y: 0, width: dst_w as i32, height: dst_h as i32 };
    let mut bd = BitmapData { width: 0, height: 0, stride: 0, pixel_format: 0, scan0: std::ptr::null_mut(), reserved: 0 };
    let st = unsafe { GdipBitmapLockBits(lock_bmp, &rect, 1, PIXEL_FORMAT_32BPP_ARGB, &mut bd) };
    if st != 0 || bd.scan0.is_null() { return Err(Win32Error::Image(format!("锁定图片像素失败 (code={st})"))); }
    let (w, h, row_bytes) = (dst_w as usize, dst_h as usize, dst_w as usize * 4);
    let mut bgra = vec![0u8; row_bytes * h];
    for y in 0..h {
        let row = unsafe { std::slice::from_raw_parts(bd.scan0.offset((y as isize) * (bd.stride as isize)), row_bytes) };
        bgra[y * row_bytes..(y + 1) * row_bytes].copy_from_slice(row);
    }
    unsafe { let _ = GdipBitmapUnlockBits(lock_bmp, &mut bd); }
    drop(scaled_guard);
    drop(src_guard);
    let (any_nz, any_n255) = scan_alpha_32bpp_swar(&bgra);
    let png = if !any_nz || !any_n255 {
        encode_rgb_to_png(&bgra_or_bgr_to_rgb(&bgra, w, h, row_bytes, 4, true), dst_w, dst_h)?
    } else {
        let mut rgba = vec![0u8; row_bytes * h];
        swizzle_bgra_to_rgba_swar(&bgra, &mut rgba);
        encode_rgba_to_png(&rgba, dst_w, dst_h)?
    };
    Ok((png, orig_w, orig_h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_png_dib_png_preserves_dimensions_and_pixels() {
        let rgba: Vec<u8> = (0..8u8).flat_map(|i| [i * 30, 255 - i * 20, i * 15, 255]).collect();
        let png = encode_rgba_to_png(&rgba, 4, 2).unwrap();
        assert_eq!(read_png_dimensions(&png).unwrap(), (4, 2));
        let (png2, w, h) = dib_to_png(&png_to_dib(&png).unwrap()).unwrap();
        assert_eq!(((w, h), read_png_dimensions(&png2).unwrap()), ((4, 2), (4, 2)));
    }

    #[test]
    fn zero_alpha_32bpp_gdi_dib_becomes_opaque() {
        let mut dib = vec![0u8; 44];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&1i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[40..44].copy_from_slice(&[10, 20, 30, 0]);
        let (png, w, h) = dib_to_png(&dib).unwrap();
        assert_eq!((w, h), (1, 1));
        let mut dec = png::Decoder::new(Cursor::new(&png)).read_info().unwrap();
        let mut out = vec![0u8; dec.output_buffer_size().unwrap()];
        dec.next_frame(&mut out).unwrap();
        assert_eq!(&out[..3], &[30, 20, 10]);
    }

    #[test]
    fn stitch_pngs_vertical_merges_mixed_widths_cleanly() {
        let a = encode_rgba_to_png(&[255, 0, 0, 255].repeat(2), 2, 1).unwrap();
        let b = encode_rgba_to_png(&[0, 255, 0, 255].repeat(4), 4, 1).unwrap();
        let (stitched, w, h) = stitch_pngs_vertical(&[&a, &b], 2, [255, 255, 255, 255]).unwrap();
        assert_eq!((w, h), (4, 4));
        let (rgba, dw, dh) = decode_png_to_rgba(&stitched).unwrap();
        assert_eq!(((dw, dh), &rgba[0..4], &rgba[4..8], &rgba[48..52]), ((4, 4), &[255, 255, 255, 255][..], &[255, 0, 0, 255][..], &[0, 255, 0, 255][..]));
    }

    #[test]
    fn load_image_file_as_png_decodes_and_scales_bmp_and_png() {
        let tmp = std::env::temp_dir().join(format!("rust_clip_img_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let png_path = tmp.join("sample.png");
        std::fs::write(&png_path, encode_rgba_to_png(&[20, 140, 240, 255].repeat(64 * 32), 64, 32).unwrap()).unwrap();
        let (full, ow, oh) = load_image_file_as_png(&png_path, None).unwrap();
        assert_eq!(((ow, oh), read_png_dimensions(&full).unwrap()), ((64, 32), (64, 32)));
        let (thumb, tw, th) = load_image_file_as_png(&png_path, Some(16)).unwrap();
        assert_eq!(((tw, th), read_png_dimensions(&thumb).unwrap()), ((64, 32), (16, 8)));
        let bmp_path = tmp.join("sample.bmp");
        let dib = png_to_dib(&encode_rgba_to_png(&[200u8, 50, 10, 255].repeat(16), 4, 4).unwrap()).unwrap();
        let mut bmp = Vec::with_capacity(14 + dib.len());
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&((14 + dib.len()) as u32).to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&dib);
        std::fs::write(&bmp_path, &bmp).unwrap();
        let (bmp_png, bw, bh) = load_image_file_as_png(&bmp_path, None).unwrap();
        let (dec, dw, dh) = decode_png_to_rgba(&bmp_png).unwrap();
        assert_eq!(((bw, bh), (dw, dh), &dec[0..3]), ((4, 4), (4, 4), &[200, 50, 10][..]));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
