//! File-format parsers and decoders (§3).

pub(crate) mod base64;
pub(crate) mod budget;
pub(crate) mod bytes;
pub mod bzip2;
pub(crate) mod carrier;
pub mod cpio;
pub mod decode;
pub mod der_entitlements;
pub mod disk_image;
pub(crate) mod distribution;
pub mod inflate;
pub mod macho;
pub mod plist;
pub mod png;
pub mod source;
pub(crate) mod textclass;
pub mod xar;
pub mod xml;
pub mod zip;
