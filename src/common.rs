//! Shared helpers: error reporting, logging, and the PEM label. The key model
//! and the owning libcrypto wrappers live in `model` and `owned`, re-exported
//! here.

use std::ffi::{CStr, CString, c_char};
use std::sync::OnceLock;

use crate::ffi;

pub use crate::model::*;
pub use crate::owned::*;

/// Longest message text passed to `ERR_set_error`; longer text is cut and
/// marked with "...".
const MAX_ERR_MSG_LEN: usize = 1000;

/// Cap `msg` at [`MAX_ERR_MSG_LEN`] bytes on a UTF-8 boundary, marking a cut
/// with "...", and replace interior NULs (which would end the C string early).
fn err_msg_for_openssl(msg: &str) -> CString {
    let mut s = msg.replace('\0', "?");
    if s.len() > MAX_ERR_MSG_LEN {
        let mut end = MAX_ERR_MSG_LEN - "...".len();
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("...");
    }
    CString::new(s).unwrap_or_default()
}

// Error reporting - equivalent of ERR_raise_data(lib, reason, "%s", msg)
pub fn raise_error(reason: i32, msg: &str) {
    let cmsg = err_msg_for_openssl(msg);
    unsafe {
        ffi::ERR_new();
        ffi::ERR_set_debug(c"".as_ptr(), 0, c"".as_ptr());
        ffi::ERR_set_error(ffi::ERR_LIB_PROV, reason, c"%s".as_ptr(), cmsg.as_ptr());
    }
}

/// Raise with no message text (like plain ERR_raise).
pub fn raise(reason: i32) {
    unsafe {
        ffi::ERR_new();
        ffi::ERR_set_debug(c"".as_ptr(), 0, c"".as_ptr());
        ffi::ERR_set_error(ffi::ERR_LIB_PROV, reason, std::ptr::null());
    }
}

// KMS_SIGNER_LOG (OFF|ERROR|DEBUG, case-insensitive) sets the level of the
// tracing subscriber that OSSL_provider_init installs for provider and AWS SDK
// logs. OFF (default) installs none.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum LogLevel {
    Off,
    Error,
    Debug,
}

static LOG_LEVEL: OnceLock<LogLevel> = OnceLock::new();

/// Parse a `KMS_SIGNER_LOG` value into a `LogLevel`. Case-insensitive and
/// whitespace-trimmed (e.g. `debug`, `DEBUG`, and ` Debug `) are equivalent.
/// Unrecognized or empty values fall back to `Off` (silent).
fn parse_log_level(value: &str) -> LogLevel {
    match value.trim().to_ascii_uppercase().as_str() {
        "DEBUG" => LogLevel::Debug,
        "ERROR" => LogLevel::Error,
        _ => LogLevel::Off,
    }
}

pub fn log_level() -> LogLevel {
    *LOG_LEVEL.get_or_init(|| parse_log_level(&std::env::var("KMS_SIGNER_LOG").unwrap_or_default()))
}

/// tracing `EnvFilter` string for `KMS_SIGNER_LOG`, covering the provider and
/// the AWS SDK crates, or `None` when logging is off (no subscriber is installed).
pub fn log_filter() -> Option<String> {
    let lvl = match log_level() {
        LogLevel::Debug => "debug",
        LogLevel::Error => "error",
        LogLevel::Off => return None,
    };
    Some(format!(
        "kmssigner={lvl},aws_config={lvl},aws_smithy_runtime={lvl},aws_sigv4={lvl},aws_sdk_kms={lvl}"
    ))
}

/// PEM armor label for the custom "KMS KEY" format.
pub const KMS_PEM_LABEL: &std::ffi::CStr = c"KMS KEY";

/// Get a `&str` from a C string pointer (empty on NULL / invalid UTF-8).
///
/// # Safety
/// If non-null, `p` must point to a NUL-terminated string in a single
/// allocation, not modified while the returned `&str` is used. The caller
/// picks `'a`, so it must not outlive that string.
pub unsafe fn cstr_to_str<'a>(p: *const c_char) -> &'a str {
    if p.is_null() {
        return "";
    }
    unsafe { CStr::from_ptr(p).to_str().unwrap_or("") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_level_parsing_is_case_insensitive() {
        // Accept any case, trimmed.
        for s in ["debug", "DEBUG", "Debug", " debug ", "\tDeBuG\n"] {
            assert_eq!(parse_log_level(s), LogLevel::Debug, "{s:?}");
        }
        assert_eq!(parse_log_level("Error"), LogLevel::Error);
        assert_eq!(parse_log_level("off"), LogLevel::Off);
        // Unknown / empty / removed levels fall back to the silent default (Off).
        assert_eq!(parse_log_level("info"), LogLevel::Off);
        assert_eq!(parse_log_level("WARN"), LogLevel::Off);
        assert_eq!(parse_log_level(""), LogLevel::Off);
        assert_eq!(parse_log_level("verbose"), LogLevel::Off);
    }

    /// The 1000-byte cap on error messages, checked against the real OpenSSL error queue.
    mod err_message_cap {
        use super::*;
        use std::ffi::c_int;

        unsafe extern "C" {
            fn ERR_clear_error();
            fn ERR_get_error_all(
                file: *mut *const c_char,
                line: *mut c_int,
                func: *mut *const c_char,
                data: *mut *const c_char,
                flags: *mut c_int,
            ) -> std::ffi::c_ulong;
        }

        /// Pop the oldest queued error and return its data string.
        fn pop_error_data() -> String {
            let mut data: *const c_char = std::ptr::null();
            let mut flags: c_int = 0;
            let code = unsafe {
                ERR_get_error_all(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut data,
                    &mut flags,
                )
            };
            assert_ne!(code, 0, "expected a queued error");
            if data.is_null() {
                return String::new();
            }
            unsafe { CStr::from_ptr(data) }
                .to_string_lossy()
                .into_owned()
        }

        #[test]
        fn short_messages_are_unchanged() {
            let c = err_msg_for_openssl("KMS DescribeKey failed");
            assert_eq!(c.to_str().unwrap(), "KMS DescribeKey failed");
        }

        #[test]
        fn long_messages_are_capped_with_a_marker() {
            let c = err_msg_for_openssl(&"x".repeat(1500));
            let s = c.to_str().unwrap();
            assert!(s.len() <= MAX_ERR_MSG_LEN, "len {}", s.len());
            assert!(s.starts_with("xxx") && s.ends_with("..."));
        }

        #[test]
        fn cap_never_splits_a_utf8_character() {
            // 3-byte chars force the boundary walk-back.
            let c = err_msg_for_openssl(&"é字".repeat(400));
            let s = c.to_str().expect("valid UTF-8 after the cut");
            assert!(s.len() <= MAX_ERR_MSG_LEN && s.ends_with("..."));
        }

        #[test]
        fn interior_nul_is_replaced_not_truncating() {
            let c = err_msg_for_openssl("before\0after");
            assert_eq!(c.to_str().unwrap(), "before?after");
        }

        /// A >1023-byte message must reach the OpenSSL
        /// error queue with its text, not as an empty string.
        #[test]
        fn long_message_survives_the_openssl_error_queue() {
            unsafe { ERR_clear_error() };
            raise_error(1, &format!("KMS error: {}", "x".repeat(1500)));
            let data = pop_error_data();
            assert!(
                data.starts_with("KMS error: xxx") && data.ends_with("..."),
                "provider message lost or not capped: {:?}",
                &data[..data.len().min(40)]
            );
        }

        /// Without the cap, OpenSSL does store an empty string for an over-long message.
        #[test]
        fn uncapped_long_message_is_dropped_by_openssl() {
            let long = CString::new("y".repeat(1500)).unwrap();
            unsafe {
                ERR_clear_error();
                ffi::ERR_new();
                ffi::ERR_set_debug(c"".as_ptr(), 0, c"".as_ptr());
                ffi::ERR_set_error(ffi::ERR_LIB_PROV, 1, c"%s".as_ptr(), long.as_ptr());
            }
            assert_eq!(pop_error_data(), "", "OpenSSL kept an over-long message");
        }
    }
}
