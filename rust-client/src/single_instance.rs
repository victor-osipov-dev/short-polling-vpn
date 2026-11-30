//! One tray icon per user session.
//!
//! A local named mutex is owned for the whole lifetime of the GUI process.
//! A second launch cannot acquire it and instead asks the running instance to
//! show its window, then exits. The request travels through a small file in
//! the config directory because a file is readable and writable from both a
//! normal and an elevated process of the same user, while window messages are
//! blocked between different integrity levels (UIPI). CLI commands (`status`,
//! `stop`, …) deliberately do not take the mutex: they talk to the running
//! instance through the local control API.

#![cfg(windows)]

use std::path::Path;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND, TRUE,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GetWindowTextLengthW, GetWindowTextW, SetForegroundWindow,
    ShowWindow, SW_RESTORE, SW_SHOW,
};

const MUTEX_NAME: &str = r"Local\SPVPN_SingleInstance";
const SHOW_REQUEST: &str = "show-window.request";
const TITLES: [&str; 2] = ["Интернет", "Internet"];

/// Guard for the named mutex. Dropped only when the GUI process exits.
pub struct InstanceGuard {
    handle: HANDLE,
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.handle);
            CloseHandle(self.handle);
        }
    }
}

/// Returns `None` when another GUI instance already owns the mutex.
pub fn acquire() -> Option<InstanceGuard> {
    let name: Vec<u16> = MUTEX_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let handle = CreateMutexW(std::ptr::null(), TRUE, name.as_ptr());
        if handle.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return None;
        }
        Some(InstanceGuard { handle })
    }
}

/// Asks the running instance to bring its window back from the tray.
///
/// Files are used instead of window messages so the request also works when
/// one of the processes is elevated: a medium-integrity process may not send
/// messages to a high-integrity window, but it can still create a file in the
/// user's own config directory.
pub fn request_show(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join(SHOW_REQUEST), b"1");
}

/// Consumes a pending show request. Called from the GUI logic pass, which
/// keeps running while the window sits in the tray.
pub fn take_show_request(dir: &Path) -> bool {
    let path = dir.join(SHOW_REQUEST);
    if path.exists() {
        let _ = std::fs::remove_file(&path);
        true
    } else {
        false
    }
}

fn is_app_title(title: &str) -> bool {
    let trimmed = title.trim();
    TITLES.iter().any(|expected| {
        trimmed == *expected
            || trimmed.starts_with(&format!("{expected} "))
            || trimmed.starts_with(&format!("{expected} —"))
    })
}

unsafe extern "system" fn enum_windows(hwnd: HWND, _param: isize) -> i32 {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return TRUE;
    }
    let mut buf = vec![0u16; len as usize + 1];
    let read = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if read <= 0 {
        return TRUE;
    }
    let title = String::from_utf16_lossy(&buf[..read as usize]);
    if is_app_title(&title) {
        // A window hidden in the tray is still enumerable: it has a title but
        // is not visible. Show and restore it, then bring it to the front.
        ShowWindow(hwnd, SW_SHOW);
        ShowWindow(hwnd, SW_RESTORE);
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);
        return 0;
    }
    TRUE
}

/// Fallback for the file request: directly un-hide a matching native window.
pub fn raise_existing_window() {
    unsafe {
        EnumWindows(Some(enum_windows), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::{is_app_title, request_show, take_show_request};

    #[test]
    fn recognizes_localized_window_titles() {
        assert!(is_app_title("Интернет"));
        assert!(is_app_title("Internet"));
        assert!(is_app_title("Интернет — подключено"));
        assert!(!is_app_title("Диспетчер задач"));
        assert!(!is_app_title(""));
    }

    #[test]
    fn show_request_is_consumed_once() {
        let dir = std::env::temp_dir().join(format!("spvpn-show-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!take_show_request(&dir));
        request_show(&dir);
        assert!(take_show_request(&dir));
        assert!(!take_show_request(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
