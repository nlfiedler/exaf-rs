//
// Copyright (c) 2024 Nathan Fiedler
//

//!
//! The `exaf_rs` crate implements the EXtensible Archiver Format which is
//! designed for compressing and archiving files. Both data compression and
//! encryption are optional, with Zstandard compression enabled by default.
//! Encryption requires a passphrase from which a secret key will be derived,
//! and along with a unique nonce, each manifest and content pair will be
//! encrypted.
//!
//! ## Features
//!
//! * `scrypt`: Enable the **scrypt** key derivation function as an alternative
//!   to the default **Argon2id**.
//! * `xz`: Enable support for **Xz/LZMA2** compression, in addition to the
//!   default **Zstandard**. Requires the `liblzma` library.
//! * `ecc`: Enable optional **Reed-Solomon** erasure coding, allowing an
//!   archive to self-heal from localized data corruption, whether or not it
//!   is also encrypted.
//!
//! ## Examples
//!
//! To create an archive, use the `Writer` to add files, directories, and
//! symbolic links. It also can add an entire directory tree in one call.
//!
//! ```no_run
//! # use std::fs::File;
//! use exaf_rs::writer::Writer;
//!
//! let output = File::create("archive.exa").expect("create file");
//! let mut writer = Writer::new(output).expect("new writer");
//! writer.add_dir_all("important-docs").expect("add dir all");
//!
//! // You must call finish() in order to flush everything to the output.
//! writer.finish().expect("finish");
//! ```
//!
//! The code to list the entries of an archive might look like this (this
//! example assumes that the archive is not encrypted):
//!
//! ```no_run
//! let mut reader = exaf_rs::reader::Entries::new("archive.exa").expect("new entries");
//! for result in reader {
//!     match result {
//!         Ok(entry) => println!("{}", entry.name()),
//!         Err(err) => println!("error: {}", err),
//!     }
//! }
//! ```
//!
//! To extract everything within the archive, which may be encrypted, use the
//! `Reader` like so:
//!
//! ```no_run
//! # let passwd: Option<&str> = None;
//! let mut reader = exaf_rs::reader::from_file("archive.exa").expect("from file");
//! if reader.is_encrypted() && passwd.is_none() {
//!     println!("Archive is encrypted, please provide a password.");
//! } else {
//!     if let Some(password) = passwd {
//!         reader.enable_encryption(password).expect("enable crypto");
//!     }
//!     let path = std::env::current_dir().expect("no env?");
//!     reader.extract_all(&path).expect("extract all");
//! }
//! ```
//!
//! A more complete example of creating and extracting archives can be found in
//! the `src/main.rs` file in the source repository.
//!

use chrono::prelude::*;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

/// This type represents all possible errors that can occur within this crate.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum Error {
    /// Error occurred during IO related operation.
    #[error("I/O error: {0}")]
    IOError(#[from] std::io::Error),
    /// Error occurred decoding a UTF-8 string from bytes.
    #[error("UTF-8 error: {0}")]
    FromUtf8Error(#[from] std::string::FromUtf8Error),
    /// Error occurred attempting to manipulate a slice.
    #[error("Slice error: {0}")]
    SliceError(#[from] std::array::TryFromSliceError),
    /// The symbolic link bytes were not decipherable.
    #[error("symbolic link encoding was not recognized")]
    LinkTextEncoding,
    /// An entry in the archive attempted to escape the destination directory,
    /// typically by way of a symbolic link planted earlier in the archive.
    #[error("unsafe path in archive: {0}")]
    UnsafePath(String),
    /// Decompressed content exceeded the size declared by the manifest, which
    /// is indicative of a decompression bomb.
    #[error("decompressed content exceeds declared size (possible decompression bomb)")]
    DecompressionBomb,
    /// File header lacks the initial `E,X,A,F` bytes.
    #[error("missing magic 'EXAF' number")]
    MissingMagic,
    /// File/link entry referred to an unknown parent.
    #[error("unknown parent identifier {0}")]
    MissingParent(u32),
    /// Reached the end of file before reading all of the content.
    #[error("unexpectedly reached end of file")]
    UnexpectedEof,
    /// Version of EXAF not currently supported by this crate.
    #[error("unsupported EXAF version")]
    UnsupportedVersion,
    /// Encountered and entry header that was not recognized.
    #[error("unsupported header format")]
    UnsupportedHeader,
    /// Compression algorithm in archive is not supported.
    #[error("unsupported compression algorithm {0}")]
    UnsupportedCompAlgo(u8),
    /// Encryption algorithm in archive is not supported.
    #[error("unsupported encryption algorithm {0}")]
    UnsupportedEncAlgo(u8),
    /// Key derivation function in archive is not supported.
    #[error("unsupported key derivation function {0}")]
    UnsupportedKeyAlgo(u8),
    /// ECC (error correction) algorithm in archive is not supported.
    #[error("unsupported ECC algorithm {0}")]
    UnsupportedEccAlgo(u8),
    /// Key derivation parameters in the archive were outside the allowed range,
    /// or produced a key whose length does not match the cipher.
    #[error("invalid key derivation parameters: {0}")]
    InvalidKdfParams(String),
    /// ECC parameters in the archive were invalid (e.g. a zero shard count).
    #[error("invalid ECC parameters: {0}")]
    InvalidEccParams(String),
    /// Underlying error from the Reed-Solomon erasure coding implementation.
    #[error("ECC error: {0}")]
    EccError(String),
    /// More shards were corrupted or missing than the configured parity shards
    /// can repair.
    #[error("archive corruption exceeds ECC repair capacity")]
    EccUnrecoverable,
    /// An encrypted block failed authentication: either the passphrase is
    /// wrong, or the archive was corrupted, reordered, or tampered with.
    #[error("decryption failed: wrong passphrase, or archive is corrupt or was tampered with")]
    AuthenticationFailed,
    /// An encrypted archive ended before its final block; it has been
    /// truncated, either accidentally or deliberately.
    #[error("encrypted archive is truncated (final block is missing)")]
    TruncatedArchive,
    /// An encrypted archive contained a block that was not encrypted, which
    /// is not permitted since such a block could have been injected.
    #[error("unencrypted block found in encrypted archive")]
    UnencryptedBlock,
    /// A header was missing a required tag row.
    #[error("missing required tag from header: {0}")]
    MissingTag(String),
    /// A usage error
    #[error("error: {0}")]
    Usage(String),
    /// An unexpected error occurred that would otherwise have been a panic.
    #[error("something bad happened: {0}")]
    InternalError(String),
}

///
/// Return the last part of the path, converting to a String.
///
fn get_file_name<P: AsRef<Path>>(path: P) -> String {
    // ignore any paths that end in '..'
    if let Some(p) = path.as_ref().file_name() {
        // ignore any paths that failed UTF-8 translation
        if let Some(pp) = p.to_str() {
            return pp.to_owned();
        }
    }
    // normal conversion failed, return whatever garbage is there
    path.as_ref().to_string_lossy().into_owned()
}

///
/// Read the symbolic link value and convert to raw bytes.
///
fn read_link(path: &Path) -> Result<Vec<u8>, Error> {
    // convert whatever value returned by the OS into raw bytes without string conversion
    use os_str_bytes::OsStringBytes;
    let value = fs::read_link(path)?;
    Ok(value.into_os_string().into_raw_vec())
}

///
/// Create a symbolic link using the given raw bytes.
///
fn write_link(contents: &[u8], filepath: &Path) -> Result<(), Error> {
    use os_str_bytes::OsStringBytes;
    // this may panic if the bytes are not valid for this platform
    let target =
        std::ffi::OsString::from_io_vec(contents.to_owned()).ok_or(Error::LinkTextEncoding)?;
    // cfg! macro will not work in this OS-specific import case
    {
        #[cfg(target_family = "unix")]
        use std::os::unix::fs;
        #[cfg(target_family = "windows")]
        use std::os::windows::fs;
        #[cfg(target_family = "unix")]
        fs::symlink(target, filepath)?;
        #[cfg(target_family = "windows")]
        fs::symlink_file(target, filepath)?;
    }
    Ok(())
}

///
/// Return the Unix file mode for the given path.
///
#[cfg(target_family = "unix")]
fn unix_mode<P: AsRef<Path>>(path: P) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = fs::symlink_metadata(path) {
        Some(meta.mode())
    } else {
        None
    }
}

#[cfg(target_family = "windows")]
fn unix_mode<P: AsRef<Path>>(_path: P) -> Option<u32> {
    None
}

///
/// Return the Windows file attributes for the given path.
///
#[cfg(target_family = "unix")]
fn file_attrs<P: AsRef<Path>>(_path: P) -> Option<u32> {
    None
}

#[cfg(target_family = "windows")]
fn file_attrs<P: AsRef<Path>>(path: P) -> Option<u32> {
    use std::os::windows::prelude::*;
    if let Ok(meta) = fs::symlink_metadata(path) {
        Some(meta.file_attributes())
    } else {
        None
    }
}

///
/// Return a sanitized version of the path, with any non-normal components
/// removed. Roots and prefixes are especially problematic for extracting an
/// archive, so those are always removed. Note also that path components which
/// refer to the parent directory will be stripped ("foo/../bar" will become
/// "foo/bar").
///
fn sanitize_path<P: AsRef<Path>>(dirty: P) -> PathBuf {
    let components = dirty.as_ref().components();
    let allowed = components.filter(|c| matches!(c, Component::Normal(_)));
    let mut path = PathBuf::new();
    for component in allowed {
        path = path.join(component);
    }
    path
}

///
/// Generate a salt appropriate for the given key derivation function.
///
fn generate_salt(kd: &KeyDerivation) -> Result<Vec<u8>, Error> {
    match kd {
        KeyDerivation::Argon2id => {
            use argon2::password_hash::{SaltString, rand_core::OsRng};
            let salt = SaltString::generate(&mut OsRng);
            let mut buf: Vec<u8> = vec![0; salt.len()];
            let bytes = salt
                .decode_b64(&mut buf)
                .map_err(|e| Error::InternalError(format!("argon2 failed: {}", e)))?;
            Ok(bytes.to_vec())
        }
        #[cfg(feature = "scrypt")]
        KeyDerivation::Scrypt => {
            // scrypt imposes no salt encoding; use 16 random bytes
            use argon2::password_hash::rand_core::{OsRng, RngCore};
            let mut salt = vec![0u8; 16];
            OsRng.fill_bytes(&mut salt);
            Ok(salt)
        }
        KeyDerivation::None => Err(Error::UnsupportedKeyAlgo(255)),
    }
}

// Upper bounds on the key-derivation parameters that are read from an
// (untrusted) archive header. These prevent a malicious archive from requesting
// an absurd amount of memory or CPU during key derivation, which would
// otherwise be a denial-of-service for anyone opening the archive.
const MAX_KDF_MEM_COST: u32 = 1 << 20; // 1 GiB, expressed in 1 KiB blocks
const MAX_KDF_TIME_COST: u32 = 64;
const MAX_KDF_PARA_COST: u32 = 16;
const MAX_KDF_TAG_LENGTH: u32 = 1024;

// Upper bounds specific to scrypt, whose cost parameters scale differently from
// Argon2's: the work factor N is 2^log_n and the working memory is roughly
// 128 * r * N bytes, so these are bounded both individually and in combination.
#[cfg(feature = "scrypt")]
const MAX_SCRYPT_LOG_N: u32 = 20; // N up to 2^20; also guards the 1<<log_n shift
#[cfg(feature = "scrypt")]
const MAX_SCRYPT_R: u32 = 32;
#[cfg(feature = "scrypt")]
const MAX_SCRYPT_PARA: u32 = 16;
#[cfg(feature = "scrypt")]
const MAX_KDF_MEM_BYTES: u64 = 1 << 30; // 1 GiB ceiling on scrypt working memory

///
/// Produce a secret key from a passphrase and random salt.
///
fn derive_key(
    kd: &KeyDerivation,
    password: &str,
    salt: &[u8],
    params: &KeyDerivationParams,
) -> Result<Vec<u8>, Error> {
    match kd {
        KeyDerivation::Argon2id => {
            use argon2::{Algorithm, ParamsBuilder, Version};
            // reject out-of-range parameters before performing the (potentially
            // very expensive) derivation
            if params.mem_cost > MAX_KDF_MEM_COST {
                return Err(Error::InvalidKdfParams(format!(
                    "memory cost {} exceeds maximum {}",
                    params.mem_cost, MAX_KDF_MEM_COST
                )));
            }
            if params.time_cost > MAX_KDF_TIME_COST {
                return Err(Error::InvalidKdfParams(format!(
                    "time cost {} exceeds maximum {}",
                    params.time_cost, MAX_KDF_TIME_COST
                )));
            }
            if params.para_cost > MAX_KDF_PARA_COST {
                return Err(Error::InvalidKdfParams(format!(
                    "parallelism {} exceeds maximum {}",
                    params.para_cost, MAX_KDF_PARA_COST
                )));
            }
            if params.tag_length > MAX_KDF_TAG_LENGTH {
                return Err(Error::InvalidKdfParams(format!(
                    "tag length {} exceeds maximum {}",
                    params.tag_length, MAX_KDF_TAG_LENGTH
                )));
            }
            let mut output: Vec<u8> = vec![0; params.tag_length as usize];
            let mut builder: ParamsBuilder = ParamsBuilder::new();
            builder.t_cost(params.time_cost);
            builder.m_cost(params.mem_cost);
            builder.p_cost(params.para_cost);
            builder.output_len(params.tag_length as usize);
            let kdf = builder
                .context(Algorithm::Argon2id, Version::V0x13)
                .map_err(|e| Error::InternalError(format!("argon2 failed: {}", e)))?;
            kdf.hash_password_into(password.as_bytes(), salt, output.as_mut_slice())
                .map_err(|e| Error::InternalError(format!("argon2 failed: {}", e)))?;
            Ok(output)
        }
        #[cfg(feature = "scrypt")]
        KeyDerivation::Scrypt => {
            // the shared cost fields are reinterpreted for scrypt: time_cost is
            // log2(N), mem_cost is the block size (r), and para_cost is the
            // parallelism (p); reject out-of-range values before deriving
            let log_n = params.time_cost;
            let r = params.mem_cost;
            let p = params.para_cost;
            if log_n > MAX_SCRYPT_LOG_N {
                return Err(Error::InvalidKdfParams(format!(
                    "scrypt log_n {} exceeds maximum {}",
                    log_n, MAX_SCRYPT_LOG_N
                )));
            }
            if r == 0 || r > MAX_SCRYPT_R {
                return Err(Error::InvalidKdfParams(format!(
                    "scrypt block size {} out of range (1..={})",
                    r, MAX_SCRYPT_R
                )));
            }
            if p == 0 || p > MAX_SCRYPT_PARA {
                return Err(Error::InvalidKdfParams(format!(
                    "scrypt parallelism {} out of range (1..={})",
                    p, MAX_SCRYPT_PARA
                )));
            }
            if params.tag_length > MAX_KDF_TAG_LENGTH {
                return Err(Error::InvalidKdfParams(format!(
                    "tag length {} exceeds maximum {}",
                    params.tag_length, MAX_KDF_TAG_LENGTH
                )));
            }
            // bound the worst-case working memory (~128 * r * 2^log_n bytes);
            // log_n is already capped, so the shift cannot overflow
            let mem_bytes = 128u64 * (r as u64) * (1u64 << log_n);
            if mem_bytes > MAX_KDF_MEM_BYTES {
                return Err(Error::InvalidKdfParams(format!(
                    "scrypt memory {} bytes exceeds maximum {}",
                    mem_bytes, MAX_KDF_MEM_BYTES
                )));
            }
            let mut output: Vec<u8> = vec![0; params.tag_length as usize];
            let sparams = scrypt::Params::new(log_n as u8, r, p, params.tag_length as usize)
                .map_err(|e| Error::InvalidKdfParams(format!("scrypt params: {}", e)))?;
            scrypt::scrypt(password.as_bytes(), salt, &sparams, output.as_mut_slice())
                .map_err(|e| Error::InternalError(format!("scrypt failed: {}", e)))?;
            Ok(output)
        }
        KeyDerivation::None => Err(Error::UnsupportedKeyAlgo(255)),
    }
}

///
/// Encrypt the given data, returning a newly allocated vector of bytes
/// containing the cipher text, and the nonce that was generated. The `aad`
/// (associated data) is authenticated along with the data but not encrypted,
/// and the exact same bytes must be given to `decrypt_data()`.
///
fn encrypt_data(
    ea: &Encryption,
    key: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    match ea {
        Encryption::AES256GCM => {
            use aes_gcm::{
                Aes256Gcm, Key,
                aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
            };
            if key.len() != 32 {
                return Err(Error::InvalidKdfParams(format!(
                    "AES-256-GCM requires a 32-byte key, got {}",
                    key.len()
                )));
            }
            let key: &Key<Aes256Gcm> = key.into();
            let cipher = Aes256Gcm::new(key);
            let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
            let ciphertext = cipher
                .encrypt(&nonce, Payload { msg: data, aad })
                .map_err(|e| Error::InternalError(format!("aes_gcm failed: {}", e)))?;
            Ok((ciphertext, nonce.to_vec()))
        }
        Encryption::ChaCha20Poly1305 => {
            use chacha20poly1305::{
                ChaCha20Poly1305, Key,
                aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
            };
            if key.len() != 32 {
                return Err(Error::InvalidKdfParams(format!(
                    "ChaCha20-Poly1305 requires a 32-byte key, got {}",
                    key.len()
                )));
            }
            let key: &Key = key.into();
            let cipher = ChaCha20Poly1305::new(key);
            let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
            let ciphertext = cipher
                .encrypt(&nonce, Payload { msg: data, aad })
                .map_err(|e| Error::InternalError(format!("chacha20poly1305 failed: {}", e)))?;
            Ok((ciphertext, nonce.to_vec()))
        }
        Encryption::None => Err(Error::UnsupportedEncAlgo(255)),
    }
}

///
/// Decrypt the given data, returning a newly allocated vector of bytes
/// containing the plain text. The `aad` must be identical to that given to
/// `encrypt_data()`, otherwise authentication fails.
///
fn decrypt_data(
    ea: &Encryption,
    key: &[u8],
    data: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    match ea {
        Encryption::AES256GCM => {
            use aes_gcm::{
                Aes256Gcm, Key,
                aead::{
                    Aead, AeadCore, KeyInit, Payload,
                    generic_array::{GenericArray, typenum::Unsigned},
                },
            };
            if key.len() != 32 {
                return Err(Error::InvalidKdfParams(format!(
                    "AES-256-GCM requires a 32-byte key, got {}",
                    key.len()
                )));
            }
            let key: &Key<Aes256Gcm> = key.into();
            let cipher = Aes256Gcm::new(key);
            // the nonce comes from the (untrusted) archive header; verify its
            // length matches the cipher to avoid a panic on conversion
            let nonce_size = <Aes256Gcm as AeadCore>::NonceSize::to_usize();
            if nonce.len() != nonce_size {
                return Err(Error::InvalidKdfParams(format!(
                    "AES-256-GCM requires a {}-byte nonce, got {}",
                    nonce_size,
                    nonce.len()
                )));
            }
            let nonce: &GenericArray<u8, <Aes256Gcm as AeadCore>::NonceSize> = nonce.into();
            let plaintext = cipher
                .decrypt(nonce, Payload { msg: data, aad })
                .map_err(|_| Error::AuthenticationFailed)?;
            Ok(plaintext)
        }
        Encryption::ChaCha20Poly1305 => {
            use chacha20poly1305::{
                ChaCha20Poly1305, Key,
                aead::{
                    Aead, AeadCore, KeyInit, Payload,
                    generic_array::{GenericArray, typenum::Unsigned},
                },
            };
            if key.len() != 32 {
                return Err(Error::InvalidKdfParams(format!(
                    "ChaCha20-Poly1305 requires a 32-byte key, got {}",
                    key.len()
                )));
            }
            let key: &Key = key.into();
            let cipher = ChaCha20Poly1305::new(key);
            // the nonce comes from the (untrusted) archive header; verify its
            // length matches the cipher to avoid a panic on conversion
            let nonce_size = <ChaCha20Poly1305 as AeadCore>::NonceSize::to_usize();
            if nonce.len() != nonce_size {
                return Err(Error::InvalidKdfParams(format!(
                    "ChaCha20-Poly1305 requires a {}-byte nonce, got {}",
                    nonce_size,
                    nonce.len()
                )));
            }
            let nonce: &GenericArray<u8, <ChaCha20Poly1305 as AeadCore>::NonceSize> = nonce.into();
            let plaintext = cipher
                .decrypt(nonce, Payload { msg: data, aad })
                .map_err(|_| Error::AuthenticationFailed)?;
            Ok(plaintext)
        }
        Encryption::None => Err(Error::UnsupportedEncAlgo(255)),
    }
}

// Major format version at which every encrypted manifest/content pair is
// bound to the archive header, its position in the archive, and whether it is
// the final pair, by way of the AEAD associated data (see `pair_aad()`).
const VERSION_AUTHENTICATED: u8 = 3;

// Length in bytes of the AEAD key for every supported cipher.
const CIPHER_KEY_LENGTH: u32 = 32;

///
/// Build the AEAD associated data for an encrypted manifest/content pair in a
/// version 3 (or later) archive: the exact bytes of the archive header (magic,
/// version, and header rows), followed by the zero-based index of the pair as
/// a big-endian `u64`, followed by a single byte that is `1` for the final
/// pair in the archive and `0` otherwise.
///
/// This prevents encrypted pairs from being reordered, dropped, duplicated,
/// or moved between archives, prevents the archive from being truncated, and
/// prevents the archive header from being altered, without detection.
///
fn pair_aad(archive_header: &[u8], index: u64, final_pair: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(archive_header.len() + 9);
    aad.extend_from_slice(archive_header);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(u8::from(final_pair));
    aad
}

///
/// Type of compression used on a specific content block.
///
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[non_exhaustive]
pub enum Compression {
    /// No compression; content is stored verbatim.
    None,
    /// Compress content using [Zstandard](http://facebook.github.io/zstd/);
    /// _default_.
    #[default]
    ZStandard,
    /// Compress content using XZ (LZMA2). Requires the `xz` crate feature.
    #[cfg(feature = "xz")]
    Xz,
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Compression::None => write!(f, "none"),
            Compression::ZStandard => write!(f, "zstd"),
            #[cfg(feature = "xz")]
            Compression::Xz => write!(f, "xz"),
        }
    }
}

impl From<Compression> for u8 {
    fn from(val: Compression) -> Self {
        match val {
            Compression::None => 0,
            Compression::ZStandard => 1,
            #[cfg(feature = "xz")]
            Compression::Xz => 2,
        }
    }
}

impl TryFrom<u8> for Compression {
    type Error = self::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Compression::None),
            1 => Ok(Compression::ZStandard),
            #[cfg(feature = "xz")]
            2 => Ok(Compression::Xz),
            v => Err(self::Error::UnsupportedCompAlgo(v)),
        }
    }
}

///
/// Algorithm for encrypting the archive data.
///
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum Encryption {
    /// No encryption; _default_
    None,
    /// Use the AES 256 bit GCM AEAD cipher.
    AES256GCM,
    /// Use the ChaCha20-Poly1305 AEAD cipher.
    ChaCha20Poly1305,
}

impl fmt::Display for Encryption {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Encryption::None => write!(f, "none"),
            Encryption::AES256GCM => write!(f, "AES256GCM"),
            Encryption::ChaCha20Poly1305 => write!(f, "ChaCha20-Poly1305"),
        }
    }
}

impl From<Encryption> for u8 {
    fn from(val: Encryption) -> Self {
        match val {
            Encryption::None => 0,
            Encryption::AES256GCM => 1,
            Encryption::ChaCha20Poly1305 => 2,
        }
    }
}

impl TryFrom<u8> for Encryption {
    type Error = self::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Encryption::None),
            1 => Ok(Encryption::AES256GCM),
            2 => Ok(Encryption::ChaCha20Poly1305),
            v => Err(self::Error::UnsupportedEncAlgo(v)),
        }
    }
}

///
/// Algorithm for deriving a key from a passphrase.
///
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum KeyDerivation {
    /// No derivation function, _default_
    None,
    /// Use the Argon2id KDF
    Argon2id,
    /// Use the scrypt KDF. Requires the `scrypt` crate feature.
    #[cfg(feature = "scrypt")]
    Scrypt,
}

impl fmt::Display for KeyDerivation {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            KeyDerivation::None => write!(f, "none"),
            KeyDerivation::Argon2id => write!(f, "Argon2id"),
            #[cfg(feature = "scrypt")]
            KeyDerivation::Scrypt => write!(f, "scrypt"),
        }
    }
}

impl From<KeyDerivation> for u8 {
    fn from(val: KeyDerivation) -> Self {
        match val {
            KeyDerivation::None => 0,
            KeyDerivation::Argon2id => 1,
            #[cfg(feature = "scrypt")]
            KeyDerivation::Scrypt => 2,
        }
    }
}

impl TryFrom<u8> for KeyDerivation {
    type Error = self::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(KeyDerivation::None),
            1 => Ok(KeyDerivation::Argon2id),
            #[cfg(feature = "scrypt")]
            2 => Ok(KeyDerivation::Scrypt),
            v => Err(self::Error::UnsupportedKeyAlgo(v)),
        }
    }
}

///
/// Algorithm used for forward error correction, allowing an archive to
/// self-heal from localized data corruption.
///
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum Ecc {
    /// No error correction; _default_
    None,
    /// Reed-Solomon erasure coding over GF(2^8). Requires the `ecc` crate
    /// feature.
    #[cfg(feature = "ecc")]
    ReedSolomon,
}

impl fmt::Display for Ecc {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Ecc::None => write!(f, "none"),
            #[cfg(feature = "ecc")]
            Ecc::ReedSolomon => write!(f, "Reed-Solomon"),
        }
    }
}

impl From<Ecc> for u8 {
    fn from(val: Ecc) -> Self {
        match val {
            Ecc::None => 0,
            #[cfg(feature = "ecc")]
            Ecc::ReedSolomon => 1,
        }
    }
}

impl TryFrom<u8> for Ecc {
    type Error = self::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Ecc::None),
            #[cfg(feature = "ecc")]
            1 => Ok(Ecc::ReedSolomon),
            v => Err(self::Error::UnsupportedEccAlgo(v)),
        }
    }
}

///
/// Parameters to be provided to the key derivation function. These are fairly
/// common to most such functions.
///
#[derive(Clone, Debug)]
pub struct KeyDerivationParams {
    /// Number of iterations for key derivation function
    time_cost: u32,
    /// Number of 1 kb memory blocks for key derivation function
    mem_cost: u32,
    /// Degree of parallelism for key derivation function
    para_cost: u32,
    /// Output length for key derivation function
    tag_length: u32,
}

impl KeyDerivationParams {
    ///
    /// Default parameters appropriate for the given key derivation function.
    ///
    /// The shared cost fields are interpreted differently per KDF. For Argon2id
    /// they are the OWASP-recommended time/memory/parallelism costs. For scrypt
    /// the fields are reinterpreted as `log2(N)` (time cost), the block size `r`
    /// (memory cost), and the parallelism `p` (parallelism cost).
    ///
    pub fn for_algorithm(kd: &KeyDerivation) -> Self {
        match kd {
            #[cfg(feature = "scrypt")]
            KeyDerivation::Scrypt => Self {
                time_cost: 15, // log2(N), so N = 32768
                mem_cost: 8,   // block size (r)
                para_cost: 1,  // parallelism (p)
                tag_length: 32,
            },
            // Argon2id and None use the Argon2-oriented defaults
            _ => Self::default(),
        }
    }

    ///
    /// Set the time cost from the optional value found in the archive.
    ///
    pub fn time_cost(mut self, time_cost: Option<u32>) -> Self {
        if let Some(tc) = time_cost {
            self.time_cost = tc;
        }
        self
    }

    ///
    /// Set the memory cost from the optional value found in the archive.
    ///
    pub fn mem_cost(mut self, mem_cost: Option<u32>) -> Self {
        if let Some(tc) = mem_cost {
            self.mem_cost = tc;
        }
        self
    }

    ///
    /// Set the degree of parallelism from the optional value found in the
    /// archive.
    ///
    pub fn para_cost(mut self, para_cost: Option<u32>) -> Self {
        if let Some(tc) = para_cost {
            self.para_cost = tc;
        }
        self
    }

    ///
    /// Set the output length from the optional value found in the archive.
    ///
    pub fn tag_length(mut self, tag_length: Option<u32>) -> Self {
        if let Some(tc) = tag_length {
            self.tag_length = tc;
        }
        self
    }
}

impl Default for KeyDerivationParams {
    fn default() -> Self {
        Self {
            time_cost: 2,
            mem_cost: 19_456,
            para_cost: 1,
            tag_length: 32,
        }
    }
}

///
/// Represents a file, directory, or symbolic link within an archive.
///
#[derive(Clone, Debug)]
pub struct Entry {
    // name of the file, directory, or symbolic link
    name: String,
    // true if this entry is a symbolic link
    is_link: bool,
    // identifier for directory entries
    dir_id: Option<u32>,
    // identifier of the parent directory
    parent: Option<u32>,
    // size of the content for files and links
    size: Option<u64>,
    // Unix file mode
    mode: Option<u32>,
    // Windows file attributes
    attrs: Option<u32>,
    // Unix user identifier
    uid: Option<u32>,
    // name of the owning user
    user: Option<String>,
    // Unix group identifier
    gid: Option<u32>,
    // name of the owning group
    group: Option<String>,
    // created time
    ctime: Option<DateTime<Utc>>,
    // modification time
    mtime: Option<DateTime<Utc>>,
    // last accessed time
    atime: Option<DateTime<Utc>>,
}

impl Entry {
    ///
    /// Create an instance of `Entry` based on the given path.
    ///
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        let name = get_file_name(path.as_ref());
        let metadata = fs::symlink_metadata(path.as_ref());
        let mtime = match metadata.as_ref() {
            Ok(attr) => {
                let mt = attr.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                Some(DateTime::<Utc>::from(mt))
            }
            Err(_) => None,
        };
        let ctime = match metadata.as_ref() {
            Ok(attr) => {
                let ct = attr.created().unwrap_or(SystemTime::UNIX_EPOCH);
                Some(DateTime::<Utc>::from(ct))
            }
            Err(_) => None,
        };
        let atime = match metadata.as_ref() {
            Ok(attr) => {
                let at = attr.accessed().unwrap_or(SystemTime::UNIX_EPOCH);
                Some(DateTime::<Utc>::from(at))
            }
            Err(_) => None,
        };
        let is_link = match metadata.as_ref() {
            Ok(attr) => attr.is_symlink(),
            Err(_) => false,
        };
        let mode = unix_mode(path.as_ref());
        let attrs = file_attrs(path.as_ref());
        let em = Self {
            name,
            is_link,
            dir_id: None,
            parent: None,
            size: None,
            mode,
            attrs,
            uid: None,
            gid: None,
            user: None,
            group: None,
            ctime,
            mtime,
            atime,
        };
        em.owners(path.as_ref())
    }

    ///
    /// Create an instance of `Entry` with just the given name.
    ///
    pub fn with_name<S: Into<String>>(name: S) -> Self {
        Self {
            name: name.into(),
            is_link: false,
            dir_id: None,
            parent: None,
            size: None,
            mode: None,
            attrs: None,
            uid: None,
            gid: None,
            user: None,
            group: None,
            ctime: None,
            mtime: None,
            atime: None,
        }
    }

    ///
    /// Set the user and group ownership of the given path.
    ///
    #[cfg(target_family = "unix")]
    fn owners<P: AsRef<Path>>(mut self, path: P) -> Self {
        use std::ffi::CStr;
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            self.uid = Some(meta.uid());
            self.gid = Some(meta.gid());
            // get the user name
            let username: String = unsafe {
                let passwd = libc::getpwuid(meta.uid());
                if passwd.is_null() {
                    String::new()
                } else {
                    let c_buf = (*passwd).pw_name;
                    if c_buf.is_null() {
                        String::new()
                    } else {
                        CStr::from_ptr(c_buf).to_string_lossy().into_owned()
                    }
                }
            };
            self.user = Some(username);
            // get the group name
            let groupname = unsafe {
                let group = libc::getgrgid(meta.gid());
                if group.is_null() {
                    String::new()
                } else {
                    let c_buf = (*group).gr_name;
                    if c_buf.is_null() {
                        String::new()
                    } else {
                        CStr::from_ptr(c_buf).to_string_lossy().into_owned()
                    }
                }
            };
            self.group = Some(groupname);
        }
        self
    }

    #[cfg(target_family = "windows")]
    fn owners(self, _path: &Path) -> Self {
        self
    }

    /// Name of the entry, will be the full path when returned from `Entries`.
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    pub fn size(&self) -> Option<u64> {
        self.size
    }

    /// Unix file mode
    pub fn mode(&self) -> Option<u32> {
        self.mode
    }

    /// Windows file attributes
    pub fn attrs(&self) -> Option<u32> {
        self.attrs
    }

    /// Unix user identifier
    pub fn uid(&self) -> Option<u32> {
        self.uid
    }

    /// Name of the owning user
    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    /// Unix group identifier
    pub fn gid(&self) -> Option<u32> {
        self.gid
    }

    /// Name of the owning group
    pub fn group(&self) -> Option<&str> {
        self.group.as_deref()
    }

    /// Created time
    pub fn ctime(&self) -> Option<DateTime<Utc>> {
        self.ctime
    }

    /// Modification time
    pub fn mtime(&self) -> Option<DateTime<Utc>> {
        self.mtime
    }

    /// Last accessed time
    pub fn atime(&self) -> Option<DateTime<Utc>> {
        self.atime
    }
}

///
/// The type of an entry that has content, such as a file or symbolic link.
///
#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    /// Item represents a file an its entirety.
    File,
    /// Item represents a symbolic link.
    Link,
    /// Item represents a portion of a file at the given offset.
    Slice(u64),
}

impl Kind {
    /// Return `true` if this kind represents a file slice.
    pub fn is_slice(&self) -> bool {
        matches!(*self, Kind::Slice(_))
    }
}

// tags for archive header rows
const TAG_ENC_ALGO: u16 = 0x4541;
const TAG_KEY_DERIV: u16 = 0x4b44;
const TAG_SALT: u16 = 0x5341;
const TAG_TIME_COST: u16 = 0x5443;
const TAG_MEM_COST: u16 = 0x4d43;
const TAG_PARA_COST: u16 = 0x5043;
const TAG_TAG_LENGTH: u16 = 0x544c;
// (needed even without the `ecc` feature, so the reader can reject ECC archives)
const TAG_ECC_ALGO: u16 = 0x4543;
#[cfg(feature = "ecc")]
const TAG_ECC_DATA_SHARDS: u16 = 0x4544;
#[cfg(feature = "ecc")]
const TAG_ECC_PARITY_SHARDS: u16 = 0x4550;

// tags for the per-pair ECC block that precedes a manifest/content pair
#[cfg(feature = "ecc")]
const TAG_ECC_PROTECTED_LEN: u16 = 0x504c;
#[cfg(feature = "ecc")]
const TAG_ECC_SHARD_CHECKSUMS: u16 = 0x5343;

// tags for manifest header rows
const TAG_NUM_ENTRIES: u16 = 0x4e45;
const TAG_COMP_ALGO: u16 = 0x4341;
const TAG_BLOCK_SIZE: u16 = 0x4253;

// tags for entry header rows
const TAG_NAME: u16 = 0x4e4d;
const TAG_PARENT: u16 = 0x5041;
const TAG_FILE_SIZE: u16 = 0x4c4e;
const TAG_DIRECTORY_ID: u16 = 0x4944;
const TAG_UNIX_MODE: u16 = 0x4d4f;
const TAG_FILE_ATTRS: u16 = 0x4641;
const TAG_MODIFY_TIME: u16 = 0x4d54;
const TAG_CREATE_TIME: u16 = 0x4354;
const TAG_ACCESS_TIME: u16 = 0x4154;
const TAG_USER_NAME: u16 = 0x554e;
const TAG_GROUP_NAME: u16 = 0x474e;
const TAG_USER_ID: u16 = 0x5549;
const TAG_GROUP_ID: u16 = 0x4749;
const TAG_ITEM_POS: u16 = 0x4950;
const TAG_CONTENT_POS: u16 = 0x4350;
const TAG_ITEM_SIZE: u16 = 0x535a;
const TAG_SYM_LINK: u16 = 0x534c;

// tags for encryption header rows
const TAG_INIT_VECTOR: u16 = 0x4956;
const TAG_ENCRYPTED_SIZE: u16 = 0x4553;

// Desired size of the compressed bundle of file data.
//
// For the unit tests, which all use fairly small files, make the bundle size
// very small so that we can easily exercise the case of adding a file that
// pushes into another manifest/content pair.
#[cfg(test)]
const BUNDLE_SIZE: u64 = 2048;
#[cfg(not(test))]
const BUNDLE_SIZE: u64 = 16777216;

///
/// Return the size in bytes of the content block at which point a `Writer` will
/// create a new manifest and content pair.
///
pub fn content_size() -> u64 {
    BUNDLE_SIZE
}

pub mod reader;
pub mod writer;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::Options;
    use tempfile::tempdir;

    #[test]
    fn test_content_size() {
        assert_eq!(content_size(), 2048);
    }

    #[test]
    fn test_kind_is_slice() {
        assert!(!Kind::File.is_slice());
        assert!(!Kind::Link.is_slice());
        assert!(Kind::Slice(0).is_slice());
    }

    #[test]
    fn test_get_file_name() -> Result<(), Error> {
        assert_eq!(get_file_name(PathBuf::from("")), "");
        assert_eq!(get_file_name(PathBuf::from("path/to/file")), "file");
        assert_eq!(get_file_name(PathBuf::from("path/to/..")), "path/to/..");
        Ok(())
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn test_write_link_read_link() -> Result<(), Error> {
        let outdir = tempdir()?;
        let link = outdir.path().join("mylink");
        let target = "link_target_is_meaningless";
        write_link(target.as_bytes(), &link)?;
        let actual = read_link(&link)?;
        assert_eq!(actual, target.as_bytes());
        Ok(())
    }

    #[test]
    fn test_sanitize_path() -> Result<(), Error> {
        // need to use real paths for the canonicalize() call
        #[cfg(target_family = "windows")]
        {
            let result = sanitize_path(Path::new("C:\\Windows"));
            assert_eq!(result, PathBuf::from("Windows"));
        }
        #[cfg(target_family = "unix")]
        {
            let result = sanitize_path(Path::new("/etc"));
            assert_eq!(result, PathBuf::from("etc"));
        }
        let result = sanitize_path(Path::new("src/lib.rs"));
        assert_eq!(result, PathBuf::from("src/lib.rs"));

        let result = sanitize_path(Path::new("/usr/../src/./lib.rs"));
        assert_eq!(result, PathBuf::from("usr/src/lib.rs"));
        Ok(())
    }

    #[test]
    fn test_compression_try_from() {
        let result = Compression::try_from(0);
        assert!(result.is_ok());
        let value = result.unwrap();
        assert_eq!(value, Compression::None);

        let result = Compression::try_from(1);
        assert!(result.is_ok());
        let value = result.unwrap();
        assert_eq!(value, Compression::ZStandard);

        #[cfg(feature = "xz")]
        {
            let result = Compression::try_from(2);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), Compression::Xz);
        }
        #[cfg(not(feature = "xz"))]
        {
            // without the xz feature, value 2 is unsupported
            let result = Compression::try_from(2);
            assert!(result.is_err());
            let err_string = result.err().unwrap().to_string();
            assert_eq!(err_string, "unsupported compression algorithm 2");
        }

        let result = Compression::try_from(3);
        assert!(result.is_err());
        let err_string = result.err().unwrap().to_string();
        assert_eq!(err_string, "unsupported compression algorithm 3");
    }

    #[test]
    fn test_compression_into_u8() {
        let value: u8 = Compression::None.into();
        assert_eq!(value, 0);

        let value: u8 = Compression::ZStandard.into();
        assert_eq!(value, 1);

        #[cfg(feature = "xz")]
        {
            let value: u8 = Compression::Xz.into();
            assert_eq!(value, 2);
        }
    }

    #[test]
    fn test_encryption_try_from() {
        let result = Encryption::try_from(0);
        assert!(result.is_ok());
        let value = result.unwrap();
        assert_eq!(value, Encryption::None);

        let result = Encryption::try_from(1);
        assert!(result.is_ok());
        let value = result.unwrap();
        assert_eq!(value, Encryption::AES256GCM);

        let result = Encryption::try_from(2);
        assert!(result.is_ok());
        let value = result.unwrap();
        assert_eq!(value, Encryption::ChaCha20Poly1305);

        let result = Encryption::try_from(3);
        assert!(result.is_err());
        let err_string = result.err().unwrap().to_string();
        assert_eq!(err_string, "unsupported encryption algorithm 3");
    }

    #[test]
    fn test_encryption_into_u8() {
        let value: u8 = Encryption::None.into();
        assert_eq!(value, 0);

        let value: u8 = Encryption::AES256GCM.into();
        assert_eq!(value, 1);

        let value: u8 = Encryption::ChaCha20Poly1305.into();
        assert_eq!(value, 2);
    }

    #[test]
    fn test_ecc_try_from() {
        let result = Ecc::try_from(0);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), Ecc::None);

        #[cfg(feature = "ecc")]
        {
            let result = Ecc::try_from(1);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), Ecc::ReedSolomon);
        }
        #[cfg(not(feature = "ecc"))]
        {
            let result = Ecc::try_from(1);
            assert!(result.is_err());
        }

        let result = Ecc::try_from(2);
        assert!(result.is_err());
        let err_string = result.err().unwrap().to_string();
        assert_eq!(err_string, "unsupported ECC algorithm 2");
    }

    #[test]
    fn test_ecc_into_u8() {
        let value: u8 = Ecc::None.into();
        assert_eq!(value, 0);

        #[cfg(feature = "ecc")]
        {
            let value: u8 = Ecc::ReedSolomon.into();
            assert_eq!(value, 1);
        }
    }

    #[test]
    fn test_key_derivation_try_from() {
        let result = KeyDerivation::try_from(0);
        assert!(result.is_ok());
        let value = result.unwrap();
        assert_eq!(value, KeyDerivation::None);

        let result = KeyDerivation::try_from(1);
        assert!(result.is_ok());
        let value = result.unwrap();
        assert_eq!(value, KeyDerivation::Argon2id);

        #[cfg(feature = "scrypt")]
        {
            let result = KeyDerivation::try_from(2);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), KeyDerivation::Scrypt);
        }
        #[cfg(not(feature = "scrypt"))]
        {
            // without the scrypt feature, value 2 is unsupported
            let result = KeyDerivation::try_from(2);
            assert!(result.is_err());
            let err_string = result.err().unwrap().to_string();
            assert_eq!(err_string, "unsupported key derivation function 2");
        }

        let result = KeyDerivation::try_from(3);
        assert!(result.is_err());
        let err_string = result.err().unwrap().to_string();
        assert_eq!(err_string, "unsupported key derivation function 3");
    }

    #[test]
    fn test_key_derivation_into_u8() {
        let value: u8 = KeyDerivation::None.into();
        assert_eq!(value, 0);

        let value: u8 = KeyDerivation::Argon2id.into();
        assert_eq!(value, 1);

        #[cfg(feature = "scrypt")]
        {
            let value: u8 = KeyDerivation::Scrypt.into();
            assert_eq!(value, 2);
        }
    }

    #[test]
    fn test_generate_salt() -> Result<(), Error> {
        use argon2::password_hash::{SaltString, rand_core::OsRng};
        let salt = SaltString::generate(&mut OsRng);
        let mut buf: Vec<u8> = vec![0; salt.len()];
        let result = salt.decode_b64(&mut buf);
        assert!(result.is_ok());
        let bytes = result.unwrap();
        assert_eq!(bytes.len(), 16);
        Ok(())
    }

    #[test]
    fn test_derive_key_argon2() -> Result<(), Error> {
        let password = "keyboard cat";
        let salt = generate_salt(&KeyDerivation::Argon2id)?;
        let params: KeyDerivationParams = Default::default();
        let secret = derive_key(&KeyDerivation::Argon2id, password, &salt, &params)?;
        assert_eq!(secret.len(), 32);
        assert_ne!(password.as_bytes(), secret.as_slice());
        Ok(())
    }

    #[test]
    fn test_derive_key_rejects_excessive_params() -> Result<(), Error> {
        let password = "keyboard cat";
        let salt = generate_salt(&KeyDerivation::Argon2id)?;
        // an archive requesting a huge memory cost must be rejected quickly
        // rather than attempting a multi-gigabyte allocation
        let params = KeyDerivationParams::default().mem_cost(Some(MAX_KDF_MEM_COST + 1));
        let result = derive_key(&KeyDerivation::Argon2id, password, &salt, &params);
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        // an excessive tag length is likewise rejected before allocating
        let params = KeyDerivationParams::default().tag_length(Some(MAX_KDF_TAG_LENGTH + 1));
        let result = derive_key(&KeyDerivation::Argon2id, password, &salt, &params);
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        Ok(())
    }

    #[cfg(feature = "scrypt")]
    #[test]
    fn test_derive_key_scrypt() -> Result<(), Error> {
        let password = "keyboard cat";
        let salt = generate_salt(&KeyDerivation::Scrypt)?;
        assert_eq!(salt.len(), 16);
        let params = KeyDerivationParams::for_algorithm(&KeyDerivation::Scrypt);
        let secret = derive_key(&KeyDerivation::Scrypt, password, &salt, &params)?;
        assert_eq!(secret.len(), 32);
        assert_ne!(password.as_bytes(), secret.as_slice());
        // the same inputs must produce the same key
        let again = derive_key(&KeyDerivation::Scrypt, password, &salt, &params)?;
        assert_eq!(secret, again);
        Ok(())
    }

    #[cfg(feature = "scrypt")]
    #[test]
    fn test_derive_key_scrypt_rejects_excessive_params() -> Result<(), Error> {
        let password = "keyboard cat";
        let salt = generate_salt(&KeyDerivation::Scrypt)?;
        // an absurd cost factor (log_n) must be rejected before deriving
        let params = KeyDerivationParams::for_algorithm(&KeyDerivation::Scrypt)
            .time_cost(Some(MAX_SCRYPT_LOG_N + 1));
        let result = derive_key(&KeyDerivation::Scrypt, password, &salt, &params);
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        // a combination that would exceed the memory ceiling is also rejected
        let params = KeyDerivationParams::for_algorithm(&KeyDerivation::Scrypt)
            .time_cost(Some(MAX_SCRYPT_LOG_N))
            .mem_cost(Some(MAX_SCRYPT_R));
        let result = derive_key(&KeyDerivation::Scrypt, password, &salt, &params);
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        Ok(())
    }

    #[test]
    fn test_decrypt_rejects_bad_key_and_nonce_length() -> Result<(), Error> {
        // a wrong-length key must yield an error rather than panicking on the
        // conversion to an AES-256 key
        let short_key = vec![0u8; 16];
        let result = decrypt_data(
            &Encryption::AES256GCM,
            &short_key,
            &[0u8; 32],
            &[0u8; 12],
            &[],
        );
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        // a wrong-length nonce must likewise yield an error
        let good_key = vec![0u8; 32];
        let result = decrypt_data(
            &Encryption::AES256GCM,
            &good_key,
            &[0u8; 32],
            &[0u8; 8],
            &[],
        );
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        Ok(())
    }

    #[test]
    fn test_encrypt_decrypt() -> Result<(), Error> {
        let password = "keyboard cat";
        let salt = generate_salt(&KeyDerivation::Argon2id)?;
        let params: KeyDerivationParams = Default::default();
        let secret = derive_key(&KeyDerivation::Argon2id, password, &salt, &params)?;
        let input = "mary had a little lamb whose fleece was white as snow";
        assert_eq!(input.len(), 53);
        let (cipher, nonce) =
            encrypt_data(&Encryption::AES256GCM, &secret, input.as_bytes(), b"aad")?;
        // the cipher text will be larger than the input due to the
        // authentication tag, and possibly the encryption algorithm
        assert_eq!(cipher.len(), 69);
        // the nonce is usually around 12 bytes, not really important
        assert_eq!(nonce.len(), 12);
        let plain = decrypt_data(&Encryption::AES256GCM, &secret, &cipher, &nonce, b"aad")?;
        // the part that matters -- the data can make the roundtrip
        assert_eq!(plain, input.as_bytes());
        // different associated data must fail authentication
        let result = decrypt_data(&Encryption::AES256GCM, &secret, &cipher, &nonce, b"bad");
        assert!(matches!(result, Err(Error::AuthenticationFailed)));
        Ok(())
    }

    #[test]
    fn test_encrypt_decrypt_chacha() -> Result<(), Error> {
        let password = "keyboard cat";
        let salt = generate_salt(&KeyDerivation::Argon2id)?;
        let params: KeyDerivationParams = Default::default();
        let secret = derive_key(&KeyDerivation::Argon2id, password, &salt, &params)?;
        let input = "mary had a little lamb whose fleece was white as snow";
        assert_eq!(input.len(), 53);
        let (cipher, nonce) = encrypt_data(
            &Encryption::ChaCha20Poly1305,
            &secret,
            input.as_bytes(),
            b"aad",
        )?;
        // the cipher text is the input plus the 16-byte Poly1305 tag
        assert_eq!(cipher.len(), 69);
        // ChaCha20-Poly1305 uses a 96-bit (12-byte) nonce
        assert_eq!(nonce.len(), 12);
        let plain = decrypt_data(
            &Encryption::ChaCha20Poly1305,
            &secret,
            &cipher,
            &nonce,
            b"aad",
        )?;
        assert_eq!(plain, input.as_bytes());
        // different associated data must fail authentication
        let result = decrypt_data(
            &Encryption::ChaCha20Poly1305,
            &secret,
            &cipher,
            &nonce,
            b"bad",
        );
        assert!(matches!(result, Err(Error::AuthenticationFailed)));
        // a wrong-length key or nonce must error rather than panic
        let short_key = vec![0u8; 16];
        let result = decrypt_data(
            &Encryption::ChaCha20Poly1305,
            &short_key,
            &cipher,
            &nonce,
            b"aad",
        );
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        let result = decrypt_data(
            &Encryption::ChaCha20Poly1305,
            &secret,
            &cipher,
            &[0u8; 8],
            b"aad",
        );
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        Ok(())
    }

    #[test]
    fn test_create_list_extract() -> Result<(), Error> {
        // git does not track empty directories
        std::fs::create_dir_all("test/fixtures/version1/tiny_tree/sub/empty-dir")?;
        // create the archive
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.add_dir_all("test/fixtures/version1/tiny_tree")?;
        builder.finish()?;

        // verify the entries appear as expected
        let reader = super::reader::Entries::new(&archive)?;
        assert!(!reader.is_encrypted());
        let mut entries: Vec<String> = reader
            .filter_map(|e| e.ok())
            .map(|e| e.name().to_owned())
            .collect();
        entries.sort();
        assert_eq!(entries.len(), 9);
        #[cfg(target_family = "unix")]
        let expected: Vec<String> = vec![
            "tiny_tree".into(),
            "tiny_tree/file-a.txt".into(),
            "tiny_tree/file-b.txt".into(),
            "tiny_tree/file-c.txt".into(),
            "tiny_tree/link-to-c".into(),
            "tiny_tree/sub".into(),
            "tiny_tree/sub/empty-dir".into(),
            "tiny_tree/sub/empty-file".into(),
            "tiny_tree/sub/file-1.txt".into(),
        ];
        #[cfg(target_family = "windows")]
        let expected: Vec<String> = vec![
            "tiny_tree".into(),
            "tiny_tree\\file-a.txt".into(),
            "tiny_tree\\file-b.txt".into(),
            "tiny_tree\\file-c.txt".into(),
            "tiny_tree\\link-to-c".into(),
            "tiny_tree\\sub".into(),
            "tiny_tree\\sub\\empty-dir".into(),
            "tiny_tree\\sub\\empty-file".into(),
            "tiny_tree\\sub\\file-1.txt".into(),
        ];
        for (a, b) in entries.iter().zip(expected.iter()) {
            assert_eq!(a, b);
        }

        // extract the archive and verify everything
        let mut reader = super::reader::from_file(&archive)?;
        assert!(!reader.is_encrypted());
        reader.extract_all(outdir.path())?;

        // the symbolic link (has expected bytes)
        if cfg!(target_family = "unix") {
            // links do not work properly on windows, there are several issues
            // both in reading and writing symbolic links
            let link = outdir.path().join("tiny_tree").join("link-to-c");
            let link_bytes = read_link(&link)?;
            let expected_link: Vec<u8> = "file-c.txt".as_bytes().to_vec();
            assert_eq!(link_bytes, expected_link);
        }

        // the empty directory (should exist)
        let empty_dir = outdir
            .path()
            .join("tiny_tree")
            .join("sub")
            .join("empty-dir");
        let metadata = std::fs::metadata(&empty_dir)?;
        assert!(metadata.is_dir());

        // the empty file (is empty)
        let empty_file = outdir
            .path()
            .join("tiny_tree")
            .join("sub")
            .join("empty-file");
        let metadata = std::fs::metadata(&empty_file)?;
        assert_eq!(metadata.len(), 0);

        // the other files (have expected content)
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-a.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "mary had a little lamb\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "mary had a little lamb\r\n");
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-b.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "whose fleece was white as snow\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "whose fleece was white as snow\r\n");
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-c.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "and everywhere that Mary went\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "and everywhere that Mary went\r\n");
        let actual = std::fs::read_to_string(
            outdir
                .path()
                .join("tiny_tree")
                .join("sub")
                .join("file-1.txt"),
        )?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "the lamb was sure to go.\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "the lamb was sure to go.\r\n");
        Ok(())
    }

    #[test]
    fn test_create_list_file_size() -> Result<(), Error> {
        // git does not track empty directories
        std::fs::create_dir_all("test/fixtures/version1/tiny_tree/sub/empty-dir")?;
        // create the archive
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let options = Options::new().file_size(true);
        let mut builder = super::writer::Writer::with_options(output, options)?;
        builder.add_dir_all("test/fixtures/version1/tiny_tree")?;
        builder.finish()?;

        // verify the entries appear with file/link sizes
        let reader = super::reader::Entries::new(&archive)?;
        assert!(!reader.is_encrypted());
        let mut entries: Vec<(String, Option<u64>)> = reader
            .filter_map(|e| e.ok())
            .map(|e| (e.name().to_owned(), e.size()))
            .collect();
        entries.sort();
        assert_eq!(entries.len(), 9);
        #[cfg(target_family = "unix")]
        let expected: Vec<(String, Option<u64>)> = vec![
            ("tiny_tree".into(), None),
            ("tiny_tree/file-a.txt".into(), Some(23_u64)),
            ("tiny_tree/file-b.txt".into(), Some(31_u64)),
            ("tiny_tree/file-c.txt".into(), Some(30_u64)),
            ("tiny_tree/link-to-c".into(), Some(10_u64)),
            ("tiny_tree/sub".into(), None),
            ("tiny_tree/sub/empty-dir".into(), None),
            ("tiny_tree/sub/empty-file".into(), Some(0_u64)),
            ("tiny_tree/sub/file-1.txt".into(), Some(25_u64)),
        ];
        #[cfg(target_family = "windows")]
        let expected: Vec<(String, Option<u64>)> = vec![
            ("tiny_tree".into(), None),
            ("tiny_tree\\file-a.txt".into(), Some(24_u64)),
            ("tiny_tree\\file-b.txt".into(), Some(32_u64)),
            ("tiny_tree\\file-c.txt".into(), Some(31_u64)),
            ("tiny_tree\\link-to-c".into(), Some(10_u64)),
            ("tiny_tree\\sub".into(), None),
            ("tiny_tree\\sub\\empty-dir".into(), None),
            ("tiny_tree\\sub\\empty-file".into(), Some(0_u64)),
            ("tiny_tree\\sub\\file-1.txt".into(), Some(26_u64)),
        ];
        for (a, b) in entries.iter().zip(expected.iter()) {
            assert_eq!(a, b);
        }

        Ok(())
    }

    #[test]
    fn test_create_list_metadata() -> Result<(), Error> {
        // create the archive
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let options = Options::new().metadata(true);
        let mut builder = super::writer::Writer::with_options(output, options)?;
        builder.add_file("test/fixtures/version1/tiny_tree/file-a.txt", None)?;
        builder.finish()?;

        // verify the entries appear with metadata
        let reader = super::reader::Entries::new(&archive)?;
        assert!(!reader.is_encrypted());
        for result in reader {
            let entry = result?;
            // probably only mtime is reliable across platforms
            assert!(entry.mtime().is_some());
        }

        Ok(())
    }

    #[test]
    fn test_create_list_extract_encryption() -> Result<(), Error> {
        // git does not track empty directories
        std::fs::create_dir_all("test/fixtures/version1/tiny_tree/sub/empty-dir")?;
        // create the archive
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.enable_encryption(
            super::KeyDerivation::Argon2id,
            super::Encryption::AES256GCM,
            "Passw0rd!",
        )?;
        builder.add_dir_all("test/fixtures/version1/tiny_tree")?;
        builder.finish()?;

        // verify the entries appear as expected
        let mut reader = super::reader::Entries::new(&archive)?;
        assert!(reader.is_encrypted());
        reader.enable_encryption("Passw0rd!")?;
        let mut entries: Vec<String> = reader
            .filter_map(|e| e.ok())
            .map(|e| e.name().to_owned())
            .collect();
        entries.sort();
        assert_eq!(entries.len(), 9);
        #[cfg(target_family = "unix")]
        let expected: Vec<String> = vec![
            "tiny_tree".into(),
            "tiny_tree/file-a.txt".into(),
            "tiny_tree/file-b.txt".into(),
            "tiny_tree/file-c.txt".into(),
            "tiny_tree/link-to-c".into(),
            "tiny_tree/sub".into(),
            "tiny_tree/sub/empty-dir".into(),
            "tiny_tree/sub/empty-file".into(),
            "tiny_tree/sub/file-1.txt".into(),
        ];
        #[cfg(target_family = "windows")]
        let expected: Vec<String> = vec![
            "tiny_tree".into(),
            "tiny_tree\\file-a.txt".into(),
            "tiny_tree\\file-b.txt".into(),
            "tiny_tree\\file-c.txt".into(),
            "tiny_tree\\link-to-c".into(),
            "tiny_tree\\sub".into(),
            "tiny_tree\\sub\\empty-dir".into(),
            "tiny_tree\\sub\\empty-file".into(),
            "tiny_tree\\sub\\file-1.txt".into(),
        ];
        for (a, b) in entries.iter().zip(expected.iter()) {
            assert_eq!(a, b);
        }

        // extract the archive and verify everything
        let mut reader = super::reader::from_file(&archive)?;
        assert!(reader.is_encrypted());
        reader.enable_encryption("Passw0rd!")?;
        reader.extract_all(outdir.path())?;

        // the symbolic link (has expected bytes)
        if cfg!(target_family = "unix") {
            // links do not work properly on windows, there are several issues
            // both in reading and writing symbolic links
            let link = outdir.path().join("tiny_tree").join("link-to-c");
            let link_bytes = read_link(&link)?;
            let expected_link: Vec<u8> = "file-c.txt".as_bytes().to_vec();
            assert_eq!(link_bytes, expected_link);
        }

        // the empty directory (should exist)
        let empty_dir = outdir
            .path()
            .join("tiny_tree")
            .join("sub")
            .join("empty-dir");
        let metadata = std::fs::metadata(&empty_dir)?;
        assert!(metadata.is_dir());

        // the empty file (is empty)
        let empty_file = outdir
            .path()
            .join("tiny_tree")
            .join("sub")
            .join("empty-file");
        let metadata = std::fs::metadata(&empty_file)?;
        assert_eq!(metadata.len(), 0);

        // the other files (have expected content)
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-a.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "mary had a little lamb\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "mary had a little lamb\r\n");
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-b.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "whose fleece was white as snow\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "whose fleece was white as snow\r\n");
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-c.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "and everywhere that Mary went\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "and everywhere that Mary went\r\n");
        let actual = std::fs::read_to_string(
            outdir
                .path()
                .join("tiny_tree")
                .join("sub")
                .join("file-1.txt"),
        )?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "the lamb was sure to go.\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "the lamb was sure to go.\r\n");
        Ok(())
    }

    #[cfg(feature = "scrypt")]
    #[test]
    fn test_create_list_extract_scrypt() -> Result<(), Error> {
        // git does not track empty directories
        std::fs::create_dir_all("test/fixtures/version1/tiny_tree/sub/empty-dir")?;
        // create an archive whose key is derived with scrypt
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.enable_encryption(
            super::KeyDerivation::Scrypt,
            super::Encryption::AES256GCM,
            "Passw0rd!",
        )?;
        builder.add_dir_all("test/fixtures/version1/tiny_tree")?;
        builder.finish()?;

        // extract the archive and verify a file round-trips
        let mut reader = super::reader::from_file(&archive)?;
        assert!(reader.is_encrypted());
        reader.enable_encryption("Passw0rd!")?;
        reader.extract_all(outdir.path())?;
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-a.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "mary had a little lamb\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "mary had a little lamb\r\n");

        // the wrong passphrase must fail to decrypt
        let mut reader = super::reader::from_file(&archive)?;
        reader.enable_encryption("wrong")?;
        let bad = outdir.path().join("bad");
        std::fs::create_dir_all(&bad)?;
        assert!(reader.extract_all(&bad).is_err());
        Ok(())
    }

    #[test]
    fn test_create_list_extract_chacha() -> Result<(), Error> {
        // git does not track empty directories
        std::fs::create_dir_all("test/fixtures/version1/tiny_tree/sub/empty-dir")?;
        // create an archive encrypted with ChaCha20-Poly1305
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.enable_encryption(
            super::KeyDerivation::Argon2id,
            super::Encryption::ChaCha20Poly1305,
            "Passw0rd!",
        )?;
        builder.add_dir_all("test/fixtures/version1/tiny_tree")?;
        builder.finish()?;

        // the archive reports as encrypted and lists all entries once decrypted
        let mut reader = super::reader::Entries::new(&archive)?;
        assert!(reader.is_encrypted());
        reader.enable_encryption("Passw0rd!")?;
        let entries: Vec<String> = reader
            .filter_map(|e| e.ok())
            .map(|e| e.name().to_owned())
            .collect();
        assert_eq!(entries.len(), 9);

        // extract the archive and verify a representative file round-trips
        let mut reader = super::reader::from_file(&archive)?;
        assert!(reader.is_encrypted());
        reader.enable_encryption("Passw0rd!")?;
        reader.extract_all(outdir.path())?;
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-a.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "mary had a little lamb\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "mary had a little lamb\r\n");
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_create_list_extract_ecc() -> Result<(), Error> {
        // git does not track empty directories
        std::fs::create_dir_all("test/fixtures/version1/tiny_tree/sub/empty-dir")?;
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.enable_ecc(10, 4)?;
        builder.add_dir_all("test/fixtures/version1/tiny_tree")?;
        builder.finish()?;

        let reader = super::reader::Entries::new(&archive)?;
        assert!(reader.is_ecc_enabled());
        let entries: Vec<String> = reader
            .filter_map(|e| e.ok())
            .map(|e| e.name().to_owned())
            .collect();
        assert_eq!(entries.len(), 9);

        let mut reader = super::reader::from_file(&archive)?;
        assert!(reader.is_ecc_enabled());
        reader.extract_all(outdir.path())?;
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-a.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "mary had a little lamb\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "mary had a little lamb\r\n");
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_create_list_extract_ecc_encrypted() -> Result<(), Error> {
        // git does not track empty directories
        std::fs::create_dir_all("test/fixtures/version1/tiny_tree/sub/empty-dir")?;
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        // exercise combining both features, and in this order (ecc first),
        // to ensure enable_encryption() does not clobber the ecc header rows;
        // also use a non-"level" shard combination to prove the API accepts
        // arbitrary values, not just predefined presets
        builder.enable_ecc(7, 3)?;
        builder.enable_encryption(
            super::KeyDerivation::Argon2id,
            super::Encryption::AES256GCM,
            "Passw0rd!",
        )?;
        builder.add_dir_all("test/fixtures/version1/tiny_tree")?;
        builder.finish()?;

        let mut reader = super::reader::from_file(&archive)?;
        assert!(reader.is_encrypted());
        assert!(reader.is_ecc_enabled());
        reader.enable_encryption("Passw0rd!")?;
        reader.extract_all(outdir.path())?;
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-a.txt"))?;
        #[cfg(target_family = "unix")]
        assert_eq!(actual, "mary had a little lamb\n");
        #[cfg(target_family = "windows")]
        assert_eq!(actual, "mary had a little lamb\r\n");
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_ecc_recovers_from_corruption() -> Result<(), Error> {
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");

        // predictable, non-repeating content so a corrupted byte cannot be
        // silently masked (e.g. by compression, or by a coincidental repeat)
        let srcdir = tempdir()?;
        let srcfile = srcdir.path().join("data.bin");
        let content: Vec<u8> = (0..1800u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&srcfile, &content)?;

        let output = std::fs::File::create(&archive)?;
        let options = Options::new().compression(Compression::None);
        let mut builder = super::writer::Writer::with_options(output, options)?;
        builder.enable_ecc(10, 2)?;
        builder.add_file(&srcfile, None)?;
        builder.finish()?;

        // flip the final byte of the archive; the protected pair bytes
        // (manifest + content) are the last thing written for a pair, so this
        // lands within the tail data shard
        let mut bytes = std::fs::read(&archive)?;
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&archive, &bytes)?;

        // extraction should transparently repair the corrupted shard
        let mut reader = super::reader::from_file(&archive)?;
        reader.extract_all(outdir.path())?;
        let recovered = std::fs::read(outdir.path().join("data.bin"))?;
        assert_eq!(recovered, content);
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_ecc_unrecoverable_reports_error() -> Result<(), Error> {
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");

        let srcdir = tempdir()?;
        let srcfile = srcdir.path().join("data.bin");
        let content: Vec<u8> = (0..1800u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&srcfile, &content)?;

        let output = std::fs::File::create(&archive)?;
        let options = Options::new().compression(Compression::None);
        let mut builder = super::writer::Writer::with_options(output, options)?;
        builder.enable_ecc(10, 2)?;
        builder.add_file(&srcfile, None)?;
        builder.finish()?;

        // corrupt the last third of the file, spanning far more shards than
        // the two parity shards configured for `Low` can repair
        let mut bytes = std::fs::read(&archive)?;
        let start = bytes.len() * 2 / 3;
        for b in &mut bytes[start..] {
            *b ^= 0xff;
        }
        std::fs::write(&archive, &bytes)?;

        let mut reader = super::reader::from_file(&archive)?;
        let result = reader.extract_all(outdir.path());
        assert!(result.is_err());
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_enable_ecc_accepts_arbitrary_shard_counts() -> Result<(), Error> {
        // the API imposes no notion of predefined "levels" -- any data/parity
        // shard combination the underlying Reed-Solomon codec supports (i.e.
        // non-zero counts that fit within GF(2^8)) is valid
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        assert!(builder.enable_ecc(17, 3).is_ok());
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_enable_ecc_rejects_invalid_shard_counts() -> Result<(), Error> {
        let outdir = tempdir()?;

        let archive = outdir.path().join("zero_data.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        assert!(matches!(
            builder.enable_ecc(0, 2),
            Err(Error::InvalidEccParams(_))
        ));

        let archive = outdir.path().join("zero_parity.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        assert!(matches!(
            builder.enable_ecc(10, 0),
            Err(Error::InvalidEccParams(_))
        ));

        // total shard count must fit within GF(2^8)
        let archive = outdir.path().join("too_many.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        assert!(matches!(
            builder.enable_ecc(255, 10),
            Err(Error::InvalidEccParams(_))
        ));
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_ecc_bumps_major_version() -> Result<(), Error> {
        let outdir = tempdir()?;

        // without ECC, the archive reports major version 1, unchanged
        let plain = outdir.path().join("plain.exa");
        let output = std::fs::File::create(&plain)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.add_file("test/fixtures/version1/tiny_tree/file-a.txt", None)?;
        builder.finish()?;
        let bytes = std::fs::read(&plain)?;
        assert_eq!(bytes[4], 1);

        // with ECC enabled, the archive reports major version 2, so an older
        // reader rejects it outright instead of misparsing the ECC block
        let ecc = outdir.path().join("ecc.exa");
        let output = std::fs::File::create(&ecc)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.enable_ecc(10, 2)?;
        builder.add_file("test/fixtures/version1/tiny_tree/file-a.txt", None)?;
        builder.finish()?;
        let bytes = std::fs::read(&ecc)?;
        assert_eq!(bytes[4], 2);

        // the current reader accepts both major versions
        assert!(super::reader::from_file(&plain).is_ok());
        assert!(super::reader::from_file(&ecc).is_ok());
        Ok(())
    }

    #[test]
    fn test_reader_rejects_unknown_major_version() -> Result<(), Error> {
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.add_file("test/fixtures/version1/tiny_tree/file-a.txt", None)?;
        builder.finish()?;

        // simulate a hypothetical future/unknown major version
        let mut bytes = std::fs::read(&archive)?;
        bytes[4] = 99;
        std::fs::write(&archive, &bytes)?;

        let result = super::reader::from_file(&archive);
        assert!(matches!(result, Err(Error::UnsupportedVersion)));
        Ok(())
    }

    // A build without the `ecc` feature has no code path that understands the
    // ECC block, so it must reject a version-2 (ECC) archive outright at the
    // version check rather than attempt to parse it -- the archive header
    // rows are all valid, but the manifest/content pairs are preceded by an
    // ECC block this build knows nothing about.
    #[cfg(not(feature = "ecc"))]
    #[test]
    fn test_reader_rejects_ecc_version_without_feature() -> Result<(), Error> {
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        std::fs::write(&archive, [b'E', b'X', b'A', b'F', 2, 1, 0, 0])?;

        let result = super::reader::from_file(&archive);
        assert!(matches!(result, Err(Error::UnsupportedVersion)));
        Ok(())
    }

    // archive path, pair boundary offsets, and the content of each file
    type MultiPairArchive = (PathBuf, Vec<u64>, Vec<Vec<u8>>);

    // Build an encrypted archive (optionally with ECC) containing several
    // manifest/content pairs, returning the path to the archive along with
    // the byte offsets of the pair boundaries: the first offset is the end of
    // the archive header, the last is the end of the archive, and each one in
    // between is where a pair begins.
    fn build_multi_pair_encrypted(dir: &Path, ecc: bool) -> Result<MultiPairArchive, Error> {
        let srcdir = dir.join("src");
        std::fs::create_dir_all(&srcdir)?;
        let archive = dir.join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let options = super::writer::Options::new().compression(Compression::None);
        let mut builder = super::writer::Writer::with_options(output, options)?;
        if ecc {
            #[cfg(feature = "ecc")]
            builder.enable_ecc(10, 2)?;
        }
        builder.enable_encryption(KeyDerivation::Argon2id, Encryption::AES256GCM, "Passw0rd!")?;
        // the writer writes directly to the (unbuffered) file, so its length
        // reveals where each pair ends as content is added
        let mut offsets = vec![std::fs::metadata(&archive)?.len()];
        let mut contents = vec![];
        for i in 0..5u32 {
            let file = srcdir.join(format!("file-{}.bin", i));
            let content: Vec<u8> = (0..1500u32).map(|j| ((i * 7 + j) % 251) as u8).collect();
            std::fs::write(&file, &content)?;
            contents.push(content);
            builder.add_file(&file, None)?;
            let len = std::fs::metadata(&archive)?.len();
            if len != *offsets.last().unwrap() {
                offsets.push(len);
            }
        }
        builder.finish()?;
        offsets.push(std::fs::metadata(&archive)?.len());
        // need at least three pairs for the reordering tests to be meaningful
        assert!(offsets.len() >= 4, "too few pairs: {:?}", offsets);
        Ok((archive, offsets, contents))
    }

    fn extract_encrypted(archive: &Path, outdir: &Path) -> Result<u64, Error> {
        let mut reader = super::reader::from_file(archive)?;
        reader.enable_encryption("Passw0rd!")?;
        reader.extract_all(outdir)
    }

    fn list_encrypted(archive: &Path) -> Result<Vec<Entry>, Error> {
        let mut reader = super::reader::Entries::new(archive)?;
        reader.enable_encryption("Passw0rd!")?;
        reader.collect()
    }

    #[test]
    fn test_encrypted_archive_is_version_3() -> Result<(), Error> {
        let workdir = tempdir()?;
        let (archive, _, contents) = build_multi_pair_encrypted(workdir.path(), false)?;
        let bytes = std::fs::read(&archive)?;
        assert_eq!(bytes[4], VERSION_AUTHENTICATED);
        assert_eq!(list_encrypted(&archive)?.len(), 5);
        let outdir = tempdir()?;
        assert_eq!(extract_encrypted(&archive, outdir.path())?, 5);
        for (i, expected) in contents.iter().enumerate() {
            let actual = std::fs::read(outdir.path().join(format!("file-{}.bin", i)))?;
            assert_eq!(&actual, expected);
        }
        Ok(())
    }

    #[test]
    fn test_encrypted_empty_archive() -> Result<(), Error> {
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.enable_encryption(
            KeyDerivation::Argon2id,
            Encryption::ChaCha20Poly1305,
            "Passw0rd!",
        )?;
        builder.finish()?;
        // calling finish() again is harmless
        builder.finish()?;
        assert!(list_encrypted(&archive)?.is_empty());
        assert_eq!(extract_encrypted(&archive, outdir.path())?, 0);
        Ok(())
    }

    #[test]
    fn test_encrypted_no_content_after_finish() -> Result<(), Error> {
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.enable_encryption(KeyDerivation::Argon2id, Encryption::AES256GCM, "Passw0rd!")?;
        builder.add_file("test/fixtures/version1/tiny_tree/file-a.txt", None)?;
        builder.finish()?;
        builder.add_file("test/fixtures/version1/tiny_tree/file-b.txt", None)?;
        assert!(matches!(builder.finish(), Err(Error::Usage(_))));
        Ok(())
    }

    #[test]
    fn test_encrypted_truncation_detected() -> Result<(), Error> {
        let workdir = tempdir()?;
        let (archive, offsets, _) = build_multi_pair_encrypted(workdir.path(), false)?;
        let original = std::fs::read(&archive)?;
        let truncated = workdir.path().join("truncated.exa");

        // drop the final pair, cleanly on a pair boundary
        let cut = offsets[offsets.len() - 2] as usize;
        std::fs::write(&truncated, &original[..cut])?;
        let outdir = tempdir()?;
        let result = extract_encrypted(&truncated, outdir.path());
        assert!(matches!(result, Err(Error::AuthenticationFailed)));
        assert!(list_encrypted(&truncated).is_err());

        // drop every pair, leaving only the archive header
        std::fs::write(&truncated, &original[..offsets[0] as usize])?;
        let result = extract_encrypted(&truncated, outdir.path());
        assert!(matches!(result, Err(Error::TruncatedArchive)));
        assert!(matches!(
            list_encrypted(&truncated),
            Err(Error::TruncatedArchive)
        ));
        // the error is reported once, and then the iterator ends
        let mut reader = super::reader::Entries::new(&truncated)?;
        reader.enable_encryption("Passw0rd!")?;
        assert!(matches!(reader.next(), Some(Err(Error::TruncatedArchive))));
        assert!(reader.next().is_none());

        // cut off part way through the final pair
        std::fs::write(&truncated, &original[..original.len() - 1])?;
        assert!(extract_encrypted(&truncated, outdir.path()).is_err());
        Ok(())
    }

    #[test]
    fn test_encrypted_trailing_garbage_detected() -> Result<(), Error> {
        let workdir = tempdir()?;
        let (archive, _, _) = build_multi_pair_encrypted(workdir.path(), false)?;
        let mut bytes = std::fs::read(&archive)?;
        // append an empty (zero row) header after the final pair, so the
        // final pair is no longer the last thing in the archive
        bytes.extend_from_slice(&[0, 0]);
        std::fs::write(&archive, &bytes)?;
        let outdir = tempdir()?;
        let result = extract_encrypted(&archive, outdir.path());
        assert!(matches!(result, Err(Error::AuthenticationFailed)));
        Ok(())
    }

    #[test]
    fn test_encrypted_wrong_password_listing_terminates() -> Result<(), Error> {
        let workdir = tempdir()?;
        let (archive, _, _) = build_multi_pair_encrypted(workdir.path(), false)?;
        let mut reader = super::reader::Entries::new(&archive)?;
        reader.enable_encryption("wrong")?;
        // every pair fails to decrypt, then iteration ends
        let results: Vec<Result<Entry, Error>> = reader.take(100).collect();
        assert!(results.len() < 100);
        assert!(!results.is_empty());
        // and truncation is not misreported on top of the failures
        assert!(
            results
                .iter()
                .all(|r| matches!(r, Err(Error::AuthenticationFailed)))
        );
        Ok(())
    }

    #[test]
    fn test_encrypted_reordering_detected() -> Result<(), Error> {
        let workdir = tempdir()?;
        let (archive, offsets, _) = build_multi_pair_encrypted(workdir.path(), false)?;
        let original = std::fs::read(&archive)?;
        let pair = |i: usize| &original[offsets[i] as usize..offsets[i + 1] as usize];
        let header = &original[..offsets[0] as usize];
        let tail = &original[offsets[2] as usize..];
        let tampered = workdir.path().join("tampered.exa");
        let outdir = tempdir()?;

        // swap the first two pairs
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(pair(1));
        bytes.extend_from_slice(pair(0));
        bytes.extend_from_slice(tail);
        std::fs::write(&tampered, &bytes)?;
        let result = extract_encrypted(&tampered, outdir.path());
        assert!(matches!(result, Err(Error::AuthenticationFailed)));

        // drop the first pair
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&original[offsets[1] as usize..]);
        std::fs::write(&tampered, &bytes)?;
        let result = extract_encrypted(&tampered, outdir.path());
        assert!(matches!(result, Err(Error::AuthenticationFailed)));

        // duplicate the first pair
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(pair(0));
        bytes.extend_from_slice(&original[offsets[0] as usize..]);
        std::fs::write(&tampered, &bytes)?;
        let result = extract_encrypted(&tampered, outdir.path());
        assert!(matches!(result, Err(Error::AuthenticationFailed)));
        Ok(())
    }

    #[test]
    fn test_encrypted_header_tampering_detected() -> Result<(), Error> {
        let workdir = tempdir()?;
        let (archive, _, _) = build_multi_pair_encrypted(workdir.path(), false)?;
        let mut bytes = std::fs::read(&archive)?;
        // altering the (unused) minor version byte changes only the header
        bytes[5] ^= 0xff;
        let tampered = workdir.path().join("tampered.exa");
        std::fs::write(&tampered, &bytes)?;
        let outdir = tempdir()?;
        let result = extract_encrypted(&tampered, outdir.path());
        assert!(matches!(result, Err(Error::AuthenticationFailed)));
        Ok(())
    }

    #[test]
    fn test_encrypted_rejects_unencrypted_pair() -> Result<(), Error> {
        let workdir = tempdir()?;
        let (archive, offsets, _) = build_multi_pair_encrypted(workdir.path(), false)?;
        let original = std::fs::read(&archive)?;

        // build a plain archive whose single pair will be injected
        let plain = workdir.path().join("plain.exa");
        let output = std::fs::File::create(&plain)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.add_file("test/fixtures/version1/tiny_tree/file-a.txt", None)?;
        builder.finish()?;
        let plain_bytes = std::fs::read(&plain)?;
        // an empty archive header is the 6 byte prelude plus 2 byte row count
        let plain_pair = &plain_bytes[8..];

        let mut bytes = original[..offsets[0] as usize].to_vec();
        bytes.extend_from_slice(plain_pair);
        bytes.extend_from_slice(&original[offsets[0] as usize..]);
        let tampered = workdir.path().join("tampered.exa");
        std::fs::write(&tampered, &bytes)?;
        let outdir = tempdir()?;
        let result = extract_encrypted(&tampered, outdir.path());
        assert!(matches!(result, Err(Error::UnencryptedBlock)));
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_encrypted_ecc_truncation_detected() -> Result<(), Error> {
        let workdir = tempdir()?;
        let (archive, offsets, contents) = build_multi_pair_encrypted(workdir.path(), true)?;
        let original = std::fs::read(&archive)?;
        assert_eq!(original[4], VERSION_AUTHENTICATED);
        let outdir = tempdir()?;
        assert_eq!(extract_encrypted(&archive, outdir.path())?, 5);
        let actual = std::fs::read(outdir.path().join("file-4.bin"))?;
        assert_eq!(actual, contents[4]);

        let truncated = workdir.path().join("truncated.exa");
        let cut = offsets[offsets.len() - 2] as usize;
        std::fs::write(&truncated, &original[..cut])?;
        let outdir = tempdir()?;
        let result = extract_encrypted(&truncated, outdir.path());
        assert!(matches!(result, Err(Error::AuthenticationFailed)));

        std::fs::write(&truncated, &original[..offsets[0] as usize])?;
        let result = extract_encrypted(&truncated, outdir.path());
        assert!(matches!(result, Err(Error::TruncatedArchive)));
        Ok(())
    }

    #[test]
    fn test_read_legacy_encrypted_v1_archive() -> Result<(), Error> {
        // written by exaf-rs 3.2.0, before pairs were bound via associated data
        let archive = Path::new("test/fixtures/version1/encrypted_tiny_tree.exa");
        assert_eq!(std::fs::read(archive)?[4], 1);
        let outdir = tempdir()?;
        extract_encrypted(archive, outdir.path())?;
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-a.txt"))?;
        assert_eq!(actual, "mary had a little lamb\n");
        Ok(())
    }

    #[cfg(feature = "ecc")]
    #[test]
    fn test_read_legacy_encrypted_v2_ecc_archive() -> Result<(), Error> {
        // written by exaf-rs 3.2.0, before pairs were bound via associated data
        let archive = Path::new("test/fixtures/version2/encrypted_ecc_tiny_tree.exa");
        assert_eq!(std::fs::read(archive)?[4], 2);
        let outdir = tempdir()?;
        extract_encrypted(archive, outdir.path())?;
        let actual = std::fs::read_to_string(outdir.path().join("tiny_tree").join("file-a.txt"))?;
        assert_eq!(actual, "mary had a little lamb\n");
        Ok(())
    }

    #[test]
    fn test_reader_rejects_bad_tag_length() -> Result<(), Error> {
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let mut bytes: Vec<u8> = vec![b'E', b'X', b'A', b'F', 3, 1, 0, 4];
        bytes.extend_from_slice(&[0x45, 0x41, 0, 1, 1]); // EA = AES256-GCM
        bytes.extend_from_slice(&[0x4b, 0x44, 0, 1, 1]); // KD = Argon2id
        bytes.extend_from_slice(&[0x53, 0x41, 0, 16]); // SA = 16 bytes
        bytes.extend_from_slice(&[0u8; 16]);
        bytes.extend_from_slice(&[0x54, 0x4c, 0, 1, 16]); // TL = 16
        std::fs::write(&archive, &bytes)?;
        let mut reader = super::reader::from_file(&archive)?;
        let result = reader.enable_encryption("Passw0rd!");
        assert!(matches!(result, Err(Error::InvalidKdfParams(_))));
        Ok(())
    }

    // A build without the `ecc` feature must reject a version 3 archive that
    // has an ECC block ahead of each pair, as signaled by the `EC` row.
    #[cfg(not(feature = "ecc"))]
    #[test]
    fn test_reader_rejects_v3_ecc_without_feature() -> Result<(), Error> {
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        std::fs::write(
            &archive,
            [b'E', b'X', b'A', b'F', 3, 1, 0, 1, 0x45, 0x43, 0, 1, 1],
        )?;
        let result = super::reader::from_file(&archive);
        assert!(matches!(result, Err(Error::UnsupportedEccAlgo(1))));
        Ok(())
    }
}
