#![no_std]
#![no_main]

use core::{mem::MaybeUninit, panic::PanicInfo};
use ml_kem::{
    DecapsulationKey1024, EncapsulationKey1024, ExpandedDecapsulationKey, InvalidKey, Key,
    MlKem1024,
};

// The runner supplies both buffers. Keep the entire imported key observable
// and return whether the real parser accepted the test vector.
#[unsafe(no_mangle)]
pub extern "C" fn import_ek(
    encoded: &Key<EncapsulationKey1024>,
    out: &mut MaybeUninit<Result<EncapsulationKey1024, InvalidKey>>,
) -> bool {
    out.write(EncapsulationKey1024::new(encoded)).is_ok()
}

#[unsafe(no_mangle)]
#[allow(deprecated, reason = "measure expanded-key import")]
pub extern "C" fn import_dk(
    encoded: &ExpandedDecapsulationKey<MlKem1024>,
    out: &mut MaybeUninit<Result<DecapsulationKey1024, InvalidKey>>,
) -> bool {
    out.write(DecapsulationKey1024::from_expanded(encoded))
        .is_ok()
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
