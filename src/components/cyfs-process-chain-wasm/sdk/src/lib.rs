//! Rust guest helpers for a single-use wasm32 instance of the pc-v1 ABI.
//! See [`export_functions!`] for positional and tuple arguments.
use std::cell::RefCell;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Use this identifier in the host module configuration.
pub const ABI: &str = "pc-v1";

thread_local! {
    // The guest owns both buffers until the host discards this instance.
    static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[doc(hidden)]
pub fn allocate(len: u32) -> u32 {
    BUFFER.with_borrow_mut(|buf| {
        buf.resize(len as usize, 0);
        buf.as_mut_ptr() as u32
    })
}

// Kept for guests using the original low-level tuple adapter directly.
#[doc(hidden)]
pub fn dispatch<A: DeserializeOwned, T: Serialize>(
    ptr: u32,
    len: u32,
    f: impl FnOnce(A) -> Result<T, String>,
) -> u64 {
    dispatch_bytes(ptr, len, |input| invoke(input, f))
}

#[doc(hidden)]
pub fn dispatch_bytes(ptr: u32, len: u32, call: impl FnOnce(&[u8]) -> Vec<u8>) -> u64 {
    BUFFER.with_borrow_mut(|buf| {
        assert_eq!((ptr, len), (buf.as_ptr() as u32, buf.len() as u32));
        *buf = call(buf);
        ((buf.as_ptr() as u64) << 32) | buf.len() as u64
    })
}

// Decode exactly the positional argument array supplied by the host. Serialize
// borrowed results while the original input is still live, before replacing it.
#[doc(hidden)]
pub fn invoke<'a, A: Deserialize<'a>, T: Serialize, E: Serialize>(
    input: &'a [u8],
    f: impl FnOnce(A) -> Result<T, E>,
) -> Vec<u8> {
    let args = match input.first() {
        Some(0x90..=0x9f | 0xdc | 0xdd) => rmp_serde::from_slice(input).ok(),
        _ => None,
    };
    match args.map(f) {
        Some(Ok(value)) => rmp_serde::to_vec_named(&(true, value)),
        Some(Err(error)) => rmp_serde::to_vec_named(&(false, error)),
        None => rmp_serde::to_vec_named(&(false, "invalid arguments")),
    }
    .expect("encode pc-v1 result")
}

/// Declare all public entry points once at the root of a wasm32 cdylib.
///
/// List the parameter names for ordinary functions, including empty parentheses
/// for zero arguments. A bare name keeps the original single-tuple convention.
/// Success and business error values must both serialize to pc-v1 values.
///
/// ```
/// use cyfs_process_chain_wasm_sdk::export_functions;
///
/// fn version() -> Result<i64, String> { Ok(1) }
/// fn matches_prefix(path: &str, prefix: &str) -> Result<bool, String> {
///     Ok(path.starts_with(prefix))
/// }
/// fn legacy((s,): (String,)) -> Result<String, String> { Ok(s) }
///
/// export_functions!(version(), matches_prefix(path, prefix), legacy);
/// # fn main() {
/// # #[cfg(not(target_arch = "wasm32"))]
/// # assert_eq!(pc_exports::version(&[0x90]), [0x92, 0xc3, 1]);
/// # }
/// ```
///
/// ```compile_fail
/// use cyfs_process_chain_wasm_sdk::export_functions;
/// fn memory() -> Result<i64, String> { Ok(0) }
/// export_functions!(memory());
/// # fn main() {}
/// ```
///
/// On native targets the generated `pc_exports` module exposes the same codecs
/// as byte-slice functions, without exporting C symbols or using wasm32 pointers.
#[macro_export]
macro_rules! export_functions {
    (@adapter $name:ident) => { super::$name };
    (@adapter $name:ident ()) => { |_: [(); 0]| super::$name() };
    (@adapter $name:ident ($($arg:ident),+)) => {
        |($($arg,)+)| super::$name($($arg),+)
    };
    (@check pc_alloc) => { compile_error!("pc_alloc is reserved by pc-v1"); };
    (@check memory) => { compile_error!("memory is reserved by pc-v1"); };
    (@check $name:ident) => {};
    ($($name:ident $(($($arg:ident),* $(,)?))?),+ $(,)?) => {
        mod pc_exports {
            #[cfg(target_arch = "wasm32")]
            #[unsafe(no_mangle)]
            pub extern "C" fn pc_alloc(len: u32) -> u32 {
                $crate::allocate(len)
            }

            $(
                $crate::export_functions!(@check $name);
                #[cfg(target_arch = "wasm32")]
                #[unsafe(no_mangle)]
                pub extern "C" fn $name(ptr: u32, len: u32) -> u64 {
                    $crate::dispatch_bytes(ptr, len, |input| {
                        $crate::invoke(input, $crate::export_functions!(@adapter $name $(($($arg),*))?))
                    })
                }

                #[cfg(not(target_arch = "wasm32"))]
                #[allow(dead_code)]
                pub fn $name(input: &[u8]) -> ::std::vec::Vec<u8> {
                    $crate::invoke(input, $crate::export_functions!(@adapter $name $(($($arg),*))?))
                }
            )+
        }
    };
}
