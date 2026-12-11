//! Crate-wide macros.

/// Build an OSSL_DISPATCH entry from a function id and a Rust fn coerced to
/// its dispatch fn-pointer type: `dispatch_entry!(ID, my_fn as ffi::SomeFn)`.
#[macro_export]
macro_rules! dispatch_entry {
    ($id:expr, $f:expr) => {
        $crate::ffi::OSSL_DISPATCH {
            function_id: $id,
            function: $f as *mut ::std::ffi::c_void,
        }
    };
}
