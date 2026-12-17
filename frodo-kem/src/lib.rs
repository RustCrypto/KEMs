#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::doc_markdown,
    clippy::integer_division_remainder_used,
    clippy::missing_errors_doc,
    clippy::trivially_copy_pass_by_ref,
    clippy::undocumented_unsafe_blocks,
    reason = "TODO"
)]

//! ## Usage
//!
//! Choose a parameter set at compile time and use the traits re-exported
//! from [`kem`]. The recipient generates a decapsulation key `dk` and
//! shares the encapsulation key `ek` with the sender. The sender returns
//! the ciphertext `ct` to the recipient.
//!
//! This example uses the `getrandom` and `frodo640shake` features.
//!
#![cfg_attr(all(feature = "getrandom", feature = "frodo640shake"), doc = "```")]
#![cfg_attr(
    not(all(feature = "getrandom", feature = "frodo640shake")),
    doc = "```ignore"
)]
//! use frodo_kem::{
//!     FrodoKem640Shake,
//!     kem::{Decapsulate, Encapsulate, Kem},
//! };
//!
//! let (dk, ek) = FrodoKem640Shake::generate_keypair();
//! let (ct, sent) = ek.encapsulate();
//! let received = dk.decapsulate(&ct);
//! assert_eq!(sent, received);
//! ```
//!
//! To supply your own random number generator, use
//! [`Kem::generate_keypair_from_rng`] and [`Encapsulate::encapsulate_with_rng`].
//!
#![cfg_attr(feature = "frodo640shake", doc = "```")]
#![cfg_attr(not(feature = "frodo640shake"), doc = "```ignore")]
//! use frodo_kem::{Decapsulate, Encapsulate, FrodoKem640Shake, Kem};
//! use getrandom::{SysRng, rand_core::UnwrapErr};
//!
//! let mut rng = UnwrapErr(SysRng);
//! let (dk, ek) = FrodoKem640Shake::generate_keypair_from_rng(&mut rng);
//! let (ct, sent) = ek.encapsulate_with_rng(&mut rng);
//! assert_eq!(sent, dk.decapsulate(&ct));
//! ```
//!
//! Decapsulation uses implicit rejection. If re-encryption fails, the
//! recipient gets a fallback shared key. Use authenticated encryption for
//! application data.
//!
//! ## Saving and restoring keys
//!
//! [`DecapsulationKey`] exports its secret seed with [`KeyExport::to_bytes`].
//! Store the parameter set alongside the seed. [`FromSeed::from_seed`]
//! regenerates both keys from it.
//!
#![cfg_attr(all(feature = "getrandom", feature = "frodo640shake"), doc = "```")]
#![cfg_attr(
    not(all(feature = "getrandom", feature = "frodo640shake")),
    doc = "```ignore"
)]
//! use frodo_kem::{FromSeed, FrodoKem640Shake, Kem, KeyExport, Seed};
//!
//! let (dk, ek) = FrodoKem640Shake::generate_keypair();
//! let seed: Seed<FrodoKem640Shake> = dk.to_bytes();
//! let (_restored_dk, restored_ek) = FrodoKem640Shake::from_seed(&seed);
//! assert_eq!(restored_ek, ek);
//! ```
//!
//! Use [`dynamic`] for expanded private keys or to select a parameter set
//! at runtime. The `serde` feature enables serialization of the
//! algorithm-tagged values in that module.
//! The `hazmat` feature exposes the low-level traits and types for custom
//! implementations.

#[cfg(not(any(
    feature = "efrodo640aes",
    feature = "frodo640aes",
    feature = "efrodo976aes",
    feature = "frodo976aes",
    feature = "efrodo1344aes",
    feature = "frodo1344aes",
    feature = "efrodo640shake",
    feature = "frodo640shake",
    feature = "efrodo976shake",
    feature = "frodo976shake",
    feature = "efrodo1344shake",
    feature = "frodo1344shake",
)))]
compile_error!("no algorithm feature enabled");

#[macro_use]
extern crate alloc;

pub mod dynamic;
mod error;
#[cfg(feature = "hazmat")]
pub mod hazmat;
#[cfg(not(feature = "hazmat"))]
mod hazmat;
mod typed;

pub use error::{Error, FrodoResult};
pub use kem::{
    self, Ciphertext, Decapsulate, Decapsulator, Encapsulate, FromSeed, Generate, InvalidKey, Kem,
    Key, KeyExport, KeyInit, KeySizeUser, Seed, SharedKey, TryDecapsulate, TryKeyInit,
};
pub use typed::*;
