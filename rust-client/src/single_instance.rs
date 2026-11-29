//! One tray icon per user session.
//!
//! A local named mutex is owned for the whole lifetime of the GUI process.
//! A second launch cannot acquire it, raises the existing window instead of
//! creating another tray icon, and exits. CLI commands (`status`, `stop`, …)
//! deliberately do not take the mutex: they talk to the running instance
//! through the local control API.

#![cfg(windows)]

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, FALSE, HANDLE, HWND, TRUE,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextLengthW, GetWindowTextW, IsWindowVisible, SetForegroundWindow,
    ShowWindow, SW_RESTORE,
};

const MUTEX_NAME: &str = r"Local\SPVPN_SingleInstance";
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

fn is_app_title(title: &str) -> bool {
    let trimmed = title.trim();
    TITLES.iter().any(|expected| {
        trimmed == *expected
            || trimmed.starts_with(&format!("{expected} "))
            || trimmed.starts_with(&format!("{expected} —"))
    })
}

unsafe extern "system" fn enum_windows(hwnd: HWND, _param: isize) -> i32 {
    if IsWindowVisible(hwnd) == FALSE {
        return TRUE;
    }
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
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
        return FALSE;
    }
    TRUE
}

/// Brings the already running window back from the tray.
pub fn raise_existing_window() {
    unsafe {
        EnumWindows(Some(enum_windows), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::is_app_title;

    #[test]
    fn recognizes_localized_window_titles() {
        assert!(is_app_title("Интернет"));
        assert!(is_app_title("Internet"));
        assert!(is_app_title("Интернет — подключено"));
        assert!(!is_app_title("Диспетчер задач"));
        assert!(!is_app_title(""));
    }
}
