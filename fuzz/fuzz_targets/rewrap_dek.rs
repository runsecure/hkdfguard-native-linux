//! `hkdfguard_rewrap_dek`: a genuine payload, edited copies of it and
//! arbitrary bytes, under every shape of service string and output buffer,
//! with a NULL payload, a length below 1, and an output buffer overlapping
//! the payload.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::os::raw::c_int;
use std::ptr;

#[path = "common.rs"]
mod common;
use common::*;
use hkdfguard::{hkdfguard_rewrap_dek, status};

#[derive(Arbitrary, Debug)]
enum Body {
    Genuine,
    Raw(Vec<u8>),
    Patched { ops: Vec<(u16, u8)>, truncate: Option<u16>, extend: Vec<u8> },
}

/// How the payload is presented.
#[derive(Arbitrary, Debug)]
enum Shape {
    Whole,
    /// NULL, with the payload's length.
    Null,
    /// A length below 1: this, negated.
    NotPositive(u16),
    /// `out` starts this far into the payload.
    Overlapping(u16),
}

#[derive(Arbitrary, Debug)]
struct Input {
    service: Service,
    body: Body,
    call: Call,
    shape: Shape,
}

fn service_ptr(svc: &Option<std::ffi::CString>) -> *const std::os::raw::c_char {
    svc.as_ref().map_or(ptr::null(), |c| c.as_ptr())
}

fuzz_target!(|input: Input| {
    setup();
    let genuine = genuine_payload();
    let bytes: Vec<u8> = match &input.body {
        Body::Genuine => genuine.clone(),
        Body::Raw(b) => b.clone(),
        Body::Patched { ops, truncate, extend } => {
            let mut b = genuine.clone();
            for (off, x) in ops {
                let i = *off as usize % b.len();
                b[i] ^= x;
            }
            if let Some(t) = truncate {
                b.truncate(*t as usize);
            }
            b.extend_from_slice(extend);
            b
        }
    };
    let svc = input.service.cstring();

    // One buffer holding the payload, with `out` inside it: refused before
    // anything is read or written.
    if let Shape::Overlapping(at) = input.shape {
        if bytes.is_empty() {
            return;
        }
        let at = at as usize % bytes.len();
        let mut shared = bytes.clone();
        shared.resize(bytes.len() + BIG, FILL);
        let before = shared.clone();
        let mut out_len = BIG as c_int;
        let base = shared.as_mut_ptr();
        // SAFETY: `at` is inside `shared`, with BIG bytes after it.
        let out = unsafe { base.add(at) };
        let rc = hkdfguard_rewrap_dek(service_ptr(&svc), base, bytes.len() as c_int, out, &mut out_len);
        assert_eq!(rc, status::INVALID_ARGUMENT, "an overlapping `out` was accepted");
        assert!(shared == before, "a refused call wrote over the caller's payload");
        return;
    }

    let (payload, len) = match input.shape {
        Shape::Null => (ptr::null(), bytes.len() as c_int),
        Shape::NotPositive(n) => (bytes.as_ptr(), -(n as c_int)),
        _ => (bytes.as_ptr(), bytes.len() as c_int),
    };
    let ret = with_buffer(&input.call, |out, out_len| hkdfguard_rewrap_dek(service_ptr(&svc), payload, len, out, out_len));
    check_contract(&ret, &input.call, false);

    let args_ok = !payload.is_null() && len >= 1 && !input.call.out_len_null && input.call.cap >= 0 && !(input.call.out_null && input.call.cap > 0);
    assert_eq!(ret.rc == status::INVALID_ARGUMENT, !args_ok, "INVALID_ARGUMENT exactly for the documented arguments (rc {})", ret.rc);
    match ret.rc {
        status::OK => {
            assert!(input.service.is_fuzz(), "re-wrapped under service {:?}", input.service);
            assert_eq!(bytes, *genuine, "a payload other than the genuine one was re-wrapped");
            let new = ret.written();
            assert!(new != &genuine[..], "the same payload came back");
            let back = unwrap(&input.service, new, &Call { cap: 32, out_null: false, out_len_null: false });
            assert_eq!(back.rc, status::OK, "the new payload does not unwrap");
            assert_eq!(back.written(), &known_dek()[..], "the DEK changed");
        }
        // Refused before the capacity was known to be enough: untouched.
        status::INVALID_ARGUMENT | status::INVALID_SERVICE_NAME => assert!(ret.untouched(), "rc {} wrote to `out`", ret.rc),
        status::BUFFER_TOO_SMALL => {
            assert!(ret.untouched(), "BUFFER_TOO_SMALL wrote to `out`");
            assert!((input.call.cap as usize) < WRAPPED_MAX_LEN);
            assert_eq!(ret.out_len, Some(WRAPPED_MAX_LEN as c_int), "BUFFER_TOO_SMALL must ask for what always fits");
        }
        _ => assert!(ret.zeroed(), "failure (rc {}) left bytes in the caller's buffer", ret.rc),
    }
    if args_ok && input.service.is_fuzz() && bytes == *genuine && input.call.cap as usize >= WRAPPED_MAX_LEN {
        assert_eq!(ret.rc, status::OK, "the genuine payload failed to re-wrap");
    }
});
