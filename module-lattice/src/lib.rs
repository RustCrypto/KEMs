#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(test)]
extern crate std;

/// Linear algebra with polynomials over a prime-order field, vectors of such
/// polynomials, and transform-domain polynomials and vectors.
mod algebra;

/// Packing of polynomials into coefficients with a specified number of bits.
mod encoding;

/// Fixed-width coefficients and their packed polynomial and vector encodings.
mod fixed_width;

#[cfg(feature = "gaussian")]
pub mod gaussian;

/// Support for optional heap offload gated on the `alloc` feature.
mod maybe_box;

pub mod montgomery;

pub mod ntt;

pub mod simd;

/// Integer truncation support.
mod truncate;

pub use algebra::{
    Elem, Field, FullySplitNtt, MultiplyNtt, NttMatrix, NttPolynomial, NttVector, Polynomial,
    Vector,
};
pub use encoding::{
    ArraySize, DecodedValue, Encode, EncodedPolynomial, EncodedPolynomialSize, EncodedVector,
    EncodedVectorSize, EncodingSize, VectorEncodingSize, byte_decode, byte_encode,
};
pub use fixed_width::{
    FixedWidthInt, FixedWidthPolynomial, FixedWidthSize, FixedWidthVector, decode_fixed_width,
    encode_fixed_width,
};
pub use maybe_box::MaybeBox;
pub use truncate::Truncate;

pub use array::{Array, typenum};
pub use ctutils;
