// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the MD6 operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};
use ::md6 as _;
use std::ffi::c_int;

// md6's build script supplies a static C archive. Explicit linkage avoids
// dllimport references to __imp_md6_* when compiling on native Windows.
#[link(name = "md6", kind = "static")]
unsafe extern "C" {
    fn md6_default_r(d: c_int, keylen: c_int) -> c_int;
    fn md6_full_hash(
        d: c_int,
        data: *const u8,
        databitlen: u64,
        key: *const u8,
        keylen: c_int,
        levels: c_int,
        rounds: c_int,
        hashval: *mut u8,
    ) -> c_int;
}

/// MD6 operation
struct MD6;

impl MD6 {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let size = args.first().and_then(|v| v.as_f64()).unwrap_or(256.0) as usize;
        let levels = args.get(1).and_then(|v| v.as_f64()).unwrap_or(64.0) as usize;
        let key = args.get(2).and_then(|v| v.as_str()).unwrap_or("");

        if !(1..=512).contains(&size) {
            return Err(Failure::InvalidArgument {
                name: "Size".to_string(),
                reason: "Size must be between 1 and 512".to_string(),
            });
        }
        if levels > 255 {
            return Err(Failure::InvalidArgument {
                name: "Levels".to_string(),
                reason: "Levels must be between 0 and 255".to_string(),
            });
        }
        if key.len() > 64 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: "Key must be at most 64 UTF-8 bytes".to_string(),
            });
        }

        let mut digest = vec![0_u8; size.div_ceil(8)];
        let key_bytes = key.as_bytes();
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        // The C library has shared initialization state.
        let _guard = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: all pointers refer to live slices for the duration of the call;
        // lengths and the MD6 parameters have been validated above. The linked C
        // implementation is the bundled MD6 reference implementation.
        let status = unsafe {
            let rounds = md6_default_r(size as c_int, key_bytes.len() as c_int);
            md6_full_hash(
                size as c_int,
                input.as_ptr(),
                (input.len() as u64) * 8,
                key_bytes.as_ptr(),
                key_bytes.len() as c_int,
                levels as c_int,
                rounds,
                digest.as_mut_ptr(),
            )
        };
        if status != 0 {
            return Err(Failure::ProcessingError(format!(
                "MD6 reference implementation failed with status {status}"
            )));
        }

        Ok(hex::encode(digest).into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 1, max = 512))]
    size: i64,
    #[schemars(range(min = 0, max = 255))]
    levels: i64,
    key: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            size: 256,
            levels: 64,
            key: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=512).contains(&self.size) {
            return Err(super::invalid("size outside 1..512"));
        }
        if !(0..=255).contains(&self.levels) {
            return Err(super::invalid("levels outside 0..255"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("md6", self, data, max, |input, args| {
            MD6.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("md6",4720,super::Bytes,super::Text).with_metadata(info!("hash","Compute an MD6 digest with optional tree levels and UTF-8 key.",["摘要"],"abc","text"))}
