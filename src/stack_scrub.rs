//! Zeroes the stack beneath a call that leaves key material in it.
//!
//! `hmac` 0.13 has no zeroize support: the 64-byte block it pads a key
//! into stays in its dead stack frame, on the caller's own stack, until
//! something happens to overwrite it. [`run`] overwrites it at once.
//!
//! This is for short calls on whatever thread the caller or the refresher
//! runs them: the derivations a session's reveal makes, and the PRF of a
//! KEK held in software (`provider::software_prf`). `delivery::wiped_stack`,
//! which gives a call a locked stack of its own, does not fit there: it
//! starts a thread and holds every `fork` off while it runs, and a reveal
//! must not wait on, or be waited on by, the session cache's own fork
//! handlers.

use zeroize::Zeroize;

/// How much of the stack beneath [`run`] is zeroed. One HMAC-SHA-256 call
/// uses a few kilobytes even in an unoptimised build; the tests that scan
/// for what is left (`aead::tests`, `tests/security_review_2026_12.rs`)
/// fail if that outgrows this.
const SCRUBBED: usize = 16 * 1024;

/// Runs `f`, then zeroes the stack its frames were in. `f` must reach what
/// is secret by reference, and return nothing secret: its captures and its
/// result are in this function's frame, which is not zeroed.
#[inline(never)]
pub(crate) fn run<R>(f: impl FnOnce() -> R) -> R {
    // Both calls are made from this one frame and neither is inlined, so
    // their frames start at the same address and the second covers the first.
    let result = call(f);
    zero_beneath();
    result
}

#[inline(never)]
fn call<R>(f: impl FnOnce() -> R) -> R {
    f()
}

#[inline(never)]
fn zero_beneath() {
    let mut frame = [0u8; SCRUBBED];
    frame.zeroize(); // volatile, so never optimised away
    std::hint::black_box(&mut frame);
}
