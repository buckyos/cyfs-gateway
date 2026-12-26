//! Guest helpers for a single-use wasm32 instance of the pc-v1 ABI.
//! Pass ordinary functions taking one argument tuple to export_functions!.
use std::cell::RefCell;

use serde::{Serialize, de::DeserializeOwned};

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

#[doc(hidden)]
pub fn dispatch<A: DeserializeOwned, T: Serialize>(
    ptr: u32,
    len: u32,
    f: impl FnOnce(A) -> Result<T, String>,
) -> u64 {
    BUFFER.with_borrow_mut(|buf| {
        assert_eq!((ptr, len), (buf.as_ptr() as u32, buf.len() as u32));
        let result = rmp_serde::from_slice(buf)
            .map_err(|_| "invalid arguments".to_owned())
            .and_then(f);
        *buf = match result {
            Ok(value) => rmp_serde::to_vec_named(&(true, value)),
            Err(error) => rmp_serde::to_vec_named(&(false, error)),
        }
        .expect("encode pc-v1 result");
        ((buf.as_ptr() as u64) << 32) | buf.len() as u64
    })
}

/// Declare all public entry points once at the root of a wasm32 cdylib.
/// Arguments are decoded as a tuple, including (T,) for one and [(); 0] for none.
#[macro_export]
macro_rules! export_functions {
    ($($name:ident),+ $(,)?) => {
        mod pc_exports {
            #[unsafe(no_mangle)]
            pub extern "C" fn pc_alloc(len: u32) -> u32 {
                $crate::allocate(len)
            }

            $(
                #[unsafe(no_mangle)]
                pub extern "C" fn $name(ptr: u32, len: u32) -> u64 {
                    $crate::dispatch(ptr, len, super::$name)
                }
            )+
        }
    };
}
