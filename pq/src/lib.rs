pub mod note;
#[cfg(any(test, target_arch = "wasm32"))]
mod paged;
pub mod proof;

pub type Result<T> = std::result::Result<T, &'static str>;

pub fn entropy<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    #[cfg(not(target_arch = "wasm32"))]
    getrandom::fill(&mut bytes).map_err(|_| "System randomness is unavailable.")?;
    #[cfg(target_arch = "wasm32")]
    {
        #[link(wasm_import_module = "swift")]
        unsafe extern "C" {
            fn random(ptr: *mut u8, len: usize) -> i32;
        }
        if unsafe { random(bytes.as_mut_ptr(), N) } != 1 {
            return Err("Browser randomness is unavailable.");
        }
    }
    Ok(bytes)
}
#[cfg(not(target_arch = "wasm32"))]
mod ffi;
#[cfg(not(target_arch = "wasm32"))]
pub mod migration;
pub mod wallet;
#[cfg(target_arch = "wasm32")]
mod wasm;
pub mod wire;
