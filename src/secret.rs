// Protects the saved password with the Windows account (DPAPI)
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::ptr::null;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

/// Only the same Windows account, on the same computer, can read the result.
pub fn protect(secret: &str) -> Result<String> {
    Ok(STANDARD.encode(convert(secret.as_bytes(), true)?))
}

pub fn unprotect(protected: &str) -> Result<String> {
    Ok(String::from_utf8(convert(&STANDARD.decode(protected)?, false)?)?)
}

fn convert(input: &[u8], protect: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };

    // SAFETY: both blobs live through the call, and Windows allocates the output
    unsafe {
        let done = if protect {
            CryptProtectData(&input, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if done == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData as _);
        Ok(bytes)
    }
}
