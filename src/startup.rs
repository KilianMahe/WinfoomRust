// Start with the Windows session, and only one instance at a time
use crate::tray;
use anyhow::Result;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND};
use windows_sys::Win32::System::Registry::{
    RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Threading::CreateMutexW;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "WinfoomRust";
const INSTANCE_NAME: &str = r"Local\WinfoomRust";

/// Tells whether Windows starts this very executable.
pub fn starts_with_windows() -> bool {
    command().is_ok_and(|command| read(RUN_VALUE).is_some_and(|saved| saved.eq_ignore_ascii_case(&command)))
}

pub fn set_start_with_windows(enabled: bool) -> Result<()> {
    if enabled {
        write(RUN_VALUE, &command()?)
    } else {
        delete(RUN_VALUE)
    }
}

fn command() -> Result<String> {
    Ok(format!("\"{}\"", std::env::current_exe()?.display()))
}

/// Returns false when the application is already running: its window is shown, and
/// this process must end.
pub fn is_first_instance() -> bool {
    let name = tray::to_wide(INSTANCE_NAME);
    // The other instance may still be starting, or ending
    for _ in 0..20 {
        // SAFETY: the name ends with a zero, and the handle is only closed here.
        // The first instance keeps its handle until it ends.
        unsafe {
            let mutex = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            let exists = mutex.is_null() || GetLastError() == ERROR_ALREADY_EXISTS;
            // Versions before 1.3 only have the window
            if tray::show_running_instance() {
                return false;
            }
            if !exists {
                return true;
            }
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    false
}

fn read(value: &str) -> Option<String> {
    let mut buffer = [0u16; 1024];
    let mut size = std::mem::size_of_val(&buffer) as u32;
    // SAFETY: the size given is the one of the buffer
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            tray::to_wide(RUN_KEY).as_ptr(),
            tray::to_wide(value).as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as _,
            &mut size,
        )
    };
    // The size counts the final zero
    (status == 0).then(|| String::from_utf16_lossy(&buffer[..(size as usize / 2).saturating_sub(1)]))
}

fn write(value: &str, data: &str) -> Result<()> {
    let data = tray::to_wide(data);
    // SAFETY: the size given is the one of the data, with its final zero
    let status = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            tray::to_wide(RUN_KEY).as_ptr(),
            tray::to_wide(value).as_ptr(),
            REG_SZ,
            data.as_ptr() as _,
            std::mem::size_of_val(data.as_slice()) as u32,
        )
    };
    check(status)
}

fn delete(value: &str) -> Result<()> {
    // SAFETY: both names end with a zero
    let status = unsafe {
        RegDeleteKeyValueW(
            HKEY_CURRENT_USER,
            tray::to_wide(RUN_KEY).as_ptr(),
            tray::to_wide(value).as_ptr(),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    check(status)
}

fn check(status: u32) -> Result<()> {
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{delete, read, write};

    #[test]
    fn the_run_value_is_written_and_removed() {
        let value = format!("WinfoomRustTest{}", std::process::id());
        let command = r#""C:\Dossier é\winfoomrust.exe""#;
        write(&value, command).unwrap();
        assert_eq!(read(&value).as_deref(), Some(command));
        delete(&value).unwrap();
        assert_eq!(read(&value), None);
        delete(&value).unwrap();
    }
}
