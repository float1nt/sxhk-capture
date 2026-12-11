/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 */

//! Optional, non-standard JA4 input-component output.
//!
//! This module deliberately exposes the normalized strings *before* JA4
//! hashes them.  It is not used by the standard JA4 hash or rule buffer.

#[cfg(feature = "ja4")]
use crate::handshake::HandshakeParams;
#[cfg(feature = "ja4")]
use std::ffi::c_char;
#[cfg(feature = "ja4")]
use std::ptr;
#[cfg(feature = "ja4")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "ja4")]
use tls_parser::TlsExtensionType;

#[derive(Debug, PartialEq)]
pub(crate) struct Ja4RawComponents {
    pub(crate) b: String,
    pub(crate) c: String,
}

#[cfg(feature = "ja4")]
static JA4_RAW_OUTPUT_ENABLED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "ja4")]
pub(crate) fn output_enabled() -> bool {
    JA4_RAW_OUTPUT_ENABLED.load(Ordering::Relaxed)
}

/// Enables retention of raw JA4 components in QUIC transactions.  This is
/// intentionally one-way because output configuration is immutable at runtime.
#[cfg(feature = "ja4")]
#[no_mangle]
pub extern "C" fn SCJA4RawOutputEnable() {
    JA4_RAW_OUTPUT_ENABLED.store(true, Ordering::Relaxed);
}

#[cfg(feature = "ja4")]
impl Ja4RawComponents {
    pub(crate) fn from_handshake(hs: &HandshakeParams) -> Self {
        let mut sorted_ciphers = hs.ciphersuites.to_vec();
        sorted_ciphers.sort_by(|a, b| u16::from(*a).cmp(&u16::from(*b)));
        let b = sorted_ciphers
            .iter()
            .map(|v| format!("{:04x}", u16::from(*v)))
            .collect::<Vec<String>>()
            .join(",");

        let mut extensions = hs
            .extensions
            .iter()
            .filter(|&ext| {
                *ext != TlsExtensionType::ApplicationLayerProtocolNegotiation
                    && *ext != TlsExtensionType::ServerName
            })
            .collect::<Vec<&TlsExtensionType>>();
        extensions.sort_by(|&a, &b| u16::from(*a).cmp(&u16::from(*b)));
        let extension_part = extensions
            .into_iter()
            .map(|&v| format!("{:04x}", u16::from(v)))
            .collect::<Vec<String>>()
            .join(",");
        let signature_part = hs
            .signature_algorithms
            .iter()
            .map(|v| format!("{:04x}", *v))
            .collect::<Vec<String>>()
            .join(",");

        Self {
            b,
            c: format!("{}_{}", extension_part, signature_part),
        }
    }
}

#[cfg(feature = "ja4")]
unsafe fn copy_to_c_string(value: &str) -> *mut c_char {
    let len = value.len() + 1;
    let output = libc::malloc(len) as *mut c_char;
    if output.is_null() {
        return ptr::null_mut();
    }
    ptr::copy_nonoverlapping(value.as_ptr(), output as *mut u8, value.len());
    *(output as *mut u8).add(value.len()) = 0;
    output
}

/// Copies raw JA4_b and JA4_c input strings into C-owned allocations.
/// The caller releases successful results with `SCJA4FreeRawComponent`
/// (or `Ja4RawOutputFreeComponent` from C).
#[cfg(feature = "ja4")]
pub(crate) unsafe fn copy_components_to_c(
    raw: &Ja4RawComponents, ja4_b_raw: *mut *mut c_char, ja4_c_raw: *mut *mut c_char,
) -> bool {
    if ja4_b_raw.is_null() || ja4_c_raw.is_null() {
        return false;
    }
    *ja4_b_raw = ptr::null_mut();
    *ja4_c_raw = ptr::null_mut();
    let b = copy_to_c_string(&raw.b);
    let c = copy_to_c_string(&raw.c);
    if b.is_null() || c.is_null() {
        libc::free(b as *mut libc::c_void);
        libc::free(c as *mut libc::c_void);
        return false;
    }
    *ja4_b_raw = b;
    *ja4_c_raw = c;
    true
}

/// Frees a raw JA4 component string previously allocated by `copy_to_c_string`.
/// Null pointers are safely ignored.
#[cfg(feature = "ja4")]
#[no_mangle]
pub unsafe extern "C" fn SCJA4FreeRawComponent(ptr: *mut c_char) {
    if !ptr.is_null() {
        libc::free(ptr as *mut libc::c_void);
    }
}
