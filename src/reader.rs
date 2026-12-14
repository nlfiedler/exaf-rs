//
// Copyright (c) 2024 Nathan Fiedler
//

//!
//! Read an archive, decrypting and decompressing as needed.
//!
//! The `reader` module provides the functions needed to read an archive which
//! may have optional encryption enabled. The `Entries` iterator provides a
//! simple means of examining all of the entries contained in the archive.
//!
//! To extract the contents of the archive, use the `extract_all()` function of
//! the `Reader` implementation.
//!

use super::*;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;

//
// Concerning the versioned reader API, it seems like a good idea but it has not
// been fleshed out yet, so it looks incomplete at the moment.
//

///
/// A reader of the EXAF format for one version or another.
///
trait VersionedReader {
    // Read the header starting at the current position.
    fn read_next_header(&mut self) -> Result<HeaderMap, Error>;

    // Skip some content in the input stream (such as compressed content).
    #[allow(dead_code)]
    fn skip_n_bytes(&mut self, skip: u32) -> Result<(), Error>;

    // Read the given number of bytes into a new vector.
    fn read_n_bytes(&mut self, count: u64) -> Result<Vec<u8>, Error>;

    // Return `true` if there are no more bytes remaining in the input.
    fn at_eof(&mut self) -> Result<bool, Error>;
}

//
// Helper for building up the full path for entries in the archive.
//
struct PathBuilder {
    // directories encountered so far; key is ID, value is (PA, NM)
    // (if PA is zero, the entry is at the root of the tree)
    parents: HashMap<u32, (u32, String)>,
    // full paths of the directory with the given identifier; built lazily when
    // get_full_path() is called
    full_paths: HashMap<u32, PathBuf>,
}

impl PathBuilder {
    fn new() -> Self {
        Self {
            parents: HashMap::new(),
            full_paths: HashMap::new(),
        }
    }

    // insert a mapping for the given directory to its parent
    fn insert<S: Into<String>>(&mut self, dir_id: u32, parent: u32, name: S) {
        self.parents.insert(dir_id, (parent, name.into()));
    }

    // follow the parent chain to build up a path
    fn get_full_path(&mut self, mut parent: u32) -> Result<PathBuf, Error> {
        let fullpath = if let Some(cached_path) = self.full_paths.get(&parent) {
            cached_path.to_owned()
        } else {
            let mut paths: Vec<String> = vec![];
            let entry_parent = parent;
            while parent != 0 {
                if let Some(pair) = self.parents.get(&parent) {
                    parent = pair.0;
                    paths.push(pair.1.clone());
                } else {
                    return Err(Error::MissingParent(parent));
                }
            }
            let mut fullpath: PathBuf = PathBuf::new();
            while let Some(path) = paths.pop() {
                fullpath = fullpath.join(path);
            }
            self.full_paths.insert(entry_parent, fullpath.clone());
            fullpath
        };
        Ok(fullpath)
    }
}

//
// Create the directory described by `relative` underneath `base`, creating any
// intermediate directories as needed. Refuses to traverse a symbolic link (or
// any non-directory) encountered along the way, which prevents a malicious
// archive from redirecting writes outside of the destination directory via a
// symlink planted by an earlier entry.
//
fn safe_create_dir(base: &Path, relative: &Path) -> Result<PathBuf, Error> {
    let mut current = base.to_path_buf();
    for component in relative.components() {
        if let std::path::Component::Normal(name) = component {
            current.push(name);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(Error::UnsafePath(current.to_string_lossy().into_owned()));
                    }
                }
                Err(_) => fs::create_dir(&current).with_path(&current)?,
            }
        }
    }
    Ok(current)
}

//
// Resolve the full output path for a file or symbolic link entry, safely
// creating the parent directories. Returns `None` if the sanitized path has no
// file name component. Returns an error if the final destination already exists
// as a symbolic link, since writing to (or through) it could place data at an
// arbitrary location outside of the destination directory.
//
fn safe_output_path(base: &Path, relative: &Path) -> Result<Option<PathBuf>, Error> {
    let parent = match relative.parent() {
        Some(p) => safe_create_dir(base, p)?,
        None => base.to_path_buf(),
    };
    let name = match relative.file_name() {
        Some(n) => n,
        None => return Ok(None),
    };
    let full = parent.join(name);
    if let Ok(meta) = fs::symlink_metadata(&full)
        && meta.file_type().is_symlink()
    {
        return Err(Error::UnsafePath(full.to_string_lossy().into_owned()));
    }
    Ok(Some(full))
}

// describes a file/link that will be extracted from the content block
#[derive(Debug)]
struct OutboundContent {
    // offset within the content for this chunk of file
    contentpos: u64,
    // offset within the file where this chunk belongs
    itempos: u64,
    // size of the file chunk
    size: u64,
    // content is either for a file or symbolic link
    kind: Kind,
}

impl TryFrom<HeaderMap> for OutboundContent {
    type Error = super::Error;

    fn try_from(value: HeaderMap) -> Result<Self, Self::Error> {
        let kind: Kind = if get_header_str(&value, &TAG_NAME)?.is_some() {
            Kind::File
        } else if get_header_str(&value, &TAG_SYM_LINK)?.is_some() {
            Kind::Link
        } else {
            return Err(Error::MissingTag("NM or SL".into()));
        };
        let contentpos = get_header_u32(&value, &TAG_CONTENT_POS)?
            .ok_or_else(|| Error::MissingTag("CP".into()))?;
        let itempos =
            get_header_u64(&value, &TAG_ITEM_POS)?.ok_or_else(|| Error::MissingTag("IP".into()))?;
        let size = get_header_u32(&value, &TAG_ITEM_SIZE)?
            .ok_or_else(|| Error::MissingTag("SZ".into()))?;
        Ok(Self {
            contentpos: contentpos as u64,
            itempos,
            size: size as u64,
            kind,
        })
    }
}

/// Raw header rows consisting of the tags and values without interpretation.
type HeaderMap = HashMap<u16, Vec<u8>>;

// Read a complete header from the stream.
fn read_header<R: Read>(mut input: R) -> Result<HeaderMap, Error> {
    let mut rows: HeaderMap = HashMap::new();
    // read in the number of rows in this header
    let mut row_count_bytes = [0; 2];
    input.read_exact(&mut row_count_bytes)?;
    let row_count = u16::from_be_bytes(row_count_bytes);
    // read that many tag/size/value tuples into the map
    for _ in 0..row_count {
        // read tag bytes, convert to u16
        let mut tag_bytes = [0; 2];
        input.read_exact(&mut tag_bytes)?;
        let tag = u16::from_be_bytes(tag_bytes);
        // read size bytes, convert to u16
        let mut size_bytes = [0; 2];
        input.read_exact(&mut size_bytes)?;
        let size = u16::from_be_bytes(size_bytes);
        // read N bytes into a Vec<u8>
        let mut chunk = input.take(size as u64);
        let mut value: Vec<u8> = vec![];
        chunk.read_to_end(&mut value)?;
        input = chunk.into_inner();
        rows.insert(tag, value);
    }
    Ok(rows)
}

fn get_header_str(rows: &HeaderMap, key: &u16) -> Result<Option<String>, Error> {
    if let Some(row) = rows.get(key) {
        let s = String::from_utf8(row.to_owned())?;
        Ok(Some(s))
    } else {
        Ok(None)
    }
}

fn get_header_u8(rows: &HeaderMap, key: &u16) -> Result<Option<u8>, Error> {
    if let Some(row) = rows.get(key) {
        // a zero-length value is treated as absent rather than panicking on a
        // malformed (empty) row
        Ok(row.first().copied())
    } else {
        Ok(None)
    }
}

// Right-align up to `N` bytes from `row` into a big-endian array, padding the
// front with zeros. Any bytes beyond the first `N` are ignored. This tolerates
// malformed (short, empty, or odd-length) rows without panicking.
fn pad_be<const N: usize>(row: &[u8]) -> [u8; N] {
    let mut raw = [0u8; N];
    let len = row.len().min(N);
    raw[N - len..].copy_from_slice(&row[..len]);
    raw
}

#[allow(dead_code)]
fn pad_to_u16(row: &[u8]) -> [u8; 2] {
    pad_be(row)
}

#[allow(dead_code)]
fn get_header_u16(rows: &HeaderMap, key: &u16) -> Result<Option<u16>, Error> {
    if let Some(row) = rows.get(key) {
        let raw: [u8; 2] = pad_to_u16(row);
        let v = u16::from_be_bytes(raw);
        Ok(Some(v))
    } else {
        Ok(None)
    }
}

fn pad_to_u32(row: &[u8]) -> [u8; 4] {
    pad_be(row)
}

fn get_header_u32(rows: &HeaderMap, key: &u16) -> Result<Option<u32>, Error> {
    if let Some(row) = rows.get(key) {
        let raw: [u8; 4] = pad_to_u32(row);
        let v = u32::from_be_bytes(raw);
        Ok(Some(v))
    } else {
        Ok(None)
    }
}

fn pad_to_u64(row: &[u8]) -> [u8; 8] {
    pad_be(row)
}

fn get_header_u64(rows: &HeaderMap, key: &u16) -> Result<Option<u64>, Error> {
    if let Some(row) = rows.get(key) {
        let raw: [u8; 8] = pad_to_u64(row);
        let v = u64::from_be_bytes(raw);
        Ok(Some(v))
    } else {
        Ok(None)
    }
}

fn get_header_time(rows: &HeaderMap, key: &u16) -> Result<Option<DateTime<Utc>>, Error> {
    if let Some(row) = rows.get(key) {
        // four bytes (or fewer) are interpreted as a signed 32-bit timestamp so
        // that pre-epoch times round-trip; anything larger uses 64 bits. The
        // safe padders tolerate malformed lengths without panicking.
        let secs = if row.len() <= 4 {
            i32::from_be_bytes(pad_to_u32(row)) as i64
        } else {
            i64::from_be_bytes(pad_to_u64(row))
        };
        Ok(DateTime::from_timestamp(secs, 0))
    } else {
        Ok(None)
    }
}

fn get_header_bytes(rows: &HeaderMap, key: &u16) -> Result<Option<Vec<u8>>, Error> {
    if let Some(row) = rows.get(key) {
        Ok(Some(row.to_owned()))
    } else {
        Ok(None)
    }
}

// Parse a serialized ECC block header (one of its two duplicated copies),
// returning the protected length and the shard checksums blob.
#[cfg(feature = "ecc")]
fn parse_ecc_header(bytes: &[u8]) -> Result<(u32, Vec<u8>), Error> {
    let mut cursor = std::io::Cursor::new(bytes);
    let rows = read_header(&mut cursor)?;
    let protected_len = get_header_u32(&rows, &TAG_ECC_PROTECTED_LEN)?
        .ok_or_else(|| Error::MissingTag("PL".into()))?;
    let checksums = get_header_bytes(&rows, &TAG_ECC_SHARD_CHECKSUMS)?
        .ok_or_else(|| Error::MissingTag("SC".into()))?;
    Ok((protected_len, checksums))
}

///
/// Optional values read from the archive header.
///
struct ArchiveHeader {
    /// Encryption algorithm
    enc_algo: Encryption,
    /// Key derivation algorithm
    key_algo: KeyDerivation,
    /// Salt for deriving the key from a passphrase
    salt: Option<Vec<u8>>,
    /// Number of iterations for key derivation function
    time_cost: Option<u32>,
    /// Number of 1 kb memory blocks for key derivation function
    mem_cost: Option<u32>,
    /// Degree of parallelism for key derivation function
    para_cost: Option<u32>,
    /// Output length for key derivation function
    tag_length: Option<u32>,
    /// ECC (self-healing) algorithm
    #[cfg(feature = "ecc")]
    ecc_algo: Ecc,
    /// Number of data shards used for ECC, if enabled
    #[cfg(feature = "ecc")]
    ecc_data_shards: u8,
    /// Number of parity shards used for ECC, if enabled
    #[cfg(feature = "ecc")]
    ecc_parity_shards: u8,
}

impl TryFrom<HeaderMap> for ArchiveHeader {
    type Error = super::Error;

    fn try_from(value: HeaderMap) -> Result<Self, Self::Error> {
        let enc_algo = get_header_u8(&value, &TAG_ENC_ALGO)?
            .map_or(Ok(Encryption::None), Encryption::try_from)?;
        let key_algo = get_header_u8(&value, &TAG_KEY_DERIV)?
            .map_or(Ok(KeyDerivation::None), KeyDerivation::try_from)?;
        let salt = get_header_bytes(&value, &TAG_SALT)?;
        let time_cost = get_header_u32(&value, &TAG_TIME_COST)?;
        let mem_cost = get_header_u32(&value, &TAG_MEM_COST)?;
        let para_cost = get_header_u32(&value, &TAG_PARA_COST)?;
        let tag_length = get_header_u32(&value, &TAG_TAG_LENGTH)?;
        // a build without the `ecc` feature cannot read the ECC block that
        // precedes each pair; since a version 3 archive may or may not use
        // ECC, the version check alone is not sufficient to reject it
        #[cfg(not(feature = "ecc"))]
        if let Some(algo) = get_header_u8(&value, &TAG_ECC_ALGO)?
            && algo != 0
        {
            return Err(Error::UnsupportedEccAlgo(algo));
        }
        #[cfg(feature = "ecc")]
        let ecc_algo =
            get_header_u8(&value, &TAG_ECC_ALGO)?.map_or(Ok(Ecc::None), Ecc::try_from)?;
        #[cfg(feature = "ecc")]
        let ecc_data_shards = get_header_u8(&value, &TAG_ECC_DATA_SHARDS)?.unwrap_or(0);
        #[cfg(feature = "ecc")]
        let ecc_parity_shards = get_header_u8(&value, &TAG_ECC_PARITY_SHARDS)?.unwrap_or(0);
        #[cfg(feature = "ecc")]
        if ecc_algo != Ecc::None && ecc_data_shards == 0 {
            return Err(Error::InvalidEccParams(
                "data shard count must be non-zero".into(),
            ));
        }
        Ok(Self {
            enc_algo,
            key_algo,
            salt,
            time_cost,
            mem_cost,
            para_cost,
            tag_length,
            #[cfg(feature = "ecc")]
            ecc_algo,
            #[cfg(feature = "ecc")]
            ecc_data_shards,
            #[cfg(feature = "ecc")]
            ecc_parity_shards,
        })
    }
}

impl TryFrom<HeaderMap> for Entry {
    type Error = super::Error;

    fn try_from(value: HeaderMap) -> Result<Self, Self::Error> {
        let (is_link, name): (bool, String) = if let Some(nm) = get_header_str(&value, &TAG_NAME)? {
            (false, nm)
        } else if let Some(sl) = get_header_str(&value, &TAG_SYM_LINK)? {
            (true, sl)
        } else {
            return Err(Error::MissingTag("NM or SL".into()));
        };
        let dir_id = get_header_u32(&value, &TAG_DIRECTORY_ID)?;
        let parent = get_header_u32(&value, &TAG_PARENT)?;
        let size = get_header_u64(&value, &TAG_FILE_SIZE)?;
        let mode = get_header_u32(&value, &TAG_UNIX_MODE)?;
        let attrs = get_header_u32(&value, &TAG_FILE_ATTRS)?;
        let uid = get_header_u32(&value, &TAG_USER_ID)?;
        let gid = get_header_u32(&value, &TAG_GROUP_ID)?;
        let user = get_header_str(&value, &TAG_USER_NAME)?;
        let group = get_header_str(&value, &TAG_GROUP_NAME)?;
        let ctime = get_header_time(&value, &TAG_CREATE_TIME)?;
        let mtime = get_header_time(&value, &TAG_MODIFY_TIME)?;
        let atime = get_header_time(&value, &TAG_ACCESS_TIME)?;
        Ok(Self {
            name,
            is_link,
            dir_id,
            parent,
            size,
            mode,
            attrs,
            uid,
            gid,
            user,
            group,
            ctime,
            mtime,
            atime,
        })
    }
}

///
/// Represents the properties related to a content block that holds one or more
/// files (or parts of files).
///
#[derive(Debug)]
struct Manifest {
    /// Number of directory, file, or symbolic links in the content block.
    num_entries: u32,
    /// Compression algorithm for this content block.
    comp_algo: Compression,
    /// Size in bytes of the (compressed) content block.
    block_size: u32,
}

impl fmt::Display for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "num_entries: {}, comp_algo: {}, block_size: {}",
            self.num_entries, self.comp_algo, self.block_size
        )
    }
}

impl TryFrom<HeaderMap> for Manifest {
    type Error = super::Error;

    fn try_from(value: HeaderMap) -> Result<Self, Self::Error> {
        let num_entries = get_header_u32(&value, &TAG_NUM_ENTRIES)?
            .ok_or_else(|| Error::MissingTag("NE".into()))?;
        // an absent compression tag defaults to "none" per the format spec
        let comp_num = get_header_u8(&value, &TAG_COMP_ALGO)?.unwrap_or(0);
        let block_size = get_header_u32(&value, &TAG_BLOCK_SIZE)?
            .ok_or_else(|| Error::MissingTag("BS".into()))?;
        let comp_algo = Compression::try_from(comp_num)?;
        Ok(Self {
            num_entries,
            comp_algo,
            block_size,
        })
    }
}

///
/// Parameters related to the subsequent encrypted data.
///
struct Encrypted {
    // nonce, or initialization vector, depending on who you ask
    init_vector: Vec<u8>,
    // size in bytes of the encrypted data following the header
    block_size: u32,
}

impl TryFrom<HeaderMap> for Encrypted {
    type Error = super::Error;

    fn try_from(value: HeaderMap) -> Result<Self, Self::Error> {
        let block_size = get_header_u32(&value, &TAG_ENCRYPTED_SIZE)?
            .ok_or_else(|| Error::MissingTag("ES".into()))?;
        let init_vector = get_header_bytes(&value, &TAG_INIT_VECTOR)?
            .ok_or_else(|| Error::MissingTag("IV".into()))?;
        Ok(Self {
            init_vector,
            block_size,
        })
    }
}

//
// The use of a versioned reader seemed like a good idea but it has not been
// fully realized as yet; for now it's just convenient to use the code in this
// way (that is, the ref cells and boxes and helpful).
//
struct ReaderV1<R: ?Sized> {
    input: RefCell<R>,
}

impl<R: Read> ReaderV1<R> {
    fn new(input: R) -> Self {
        Self {
            input: RefCell::new(input),
        }
    }
}

impl<R: Read + Seek> VersionedReader for ReaderV1<R> {
    fn read_next_header(&mut self) -> Result<HeaderMap, Error> {
        let input = self.input.get_mut();
        read_header(input)
    }

    #[allow(dead_code)]
    fn skip_n_bytes(&mut self, skip: u32) -> Result<(), Error> {
        let input = self.input.get_mut();
        input.seek(SeekFrom::Current(skip as i64))?;
        Ok(())
    }

    fn read_n_bytes(&mut self, count: u64) -> Result<Vec<u8>, Error> {
        let input = self.input.get_mut();
        // reject a count that exceeds the bytes actually remaining in the input
        // before allocating, so a crafted size field in the archive cannot
        // trigger a multi-gigabyte allocation from a tiny file
        let current = input.stream_position()?;
        let end = input.seek(SeekFrom::End(0))?;
        input.seek(SeekFrom::Start(current))?;
        if count > end - current {
            return Err(Error::UnexpectedEof);
        }
        let mut taker = input.take(count);
        let mut content = Vec::with_capacity(count as usize);
        let bytes_read = taker.read_to_end(&mut content)? as u64;
        if bytes_read != count {
            return Err(Error::UnexpectedEof);
        }
        Ok(content)
    }

    fn at_eof(&mut self) -> Result<bool, Error> {
        let input = self.input.get_mut();
        let current = input.stream_position()?;
        let end = input.seek(SeekFrom::End(0))?;
        input.seek(SeekFrom::Start(current))?;
        Ok(current >= end)
    }
}

///
/// Generic archive reader that returns manifest headers, entry headers, and
/// compressed output.
///
/// The caller should check if the archive is encrypted by calling the
/// `is_encrypted()` function, and if it returns `true`, then call
/// `enable_encryption()` with a password provided by the user.
///
pub struct Reader {
    // underlying reader for a specific file format
    reader: Box<dyn VersionedReader>,
    // archive header read from the input data
    header: ArchiveHeader,
    // secret key for encrypting files, if encryption is enabled
    secret_key: Option<Vec<u8>>,
    // number of bytes to read for the block after the manifest (if none, the
    // manifest has not yet been read, or the block has already been read)
    block_size: Option<u32>,
    // buffered content, if any (this includes entries and file content)
    // content: Option<Vec<u8>>,
    content: Option<std::io::Cursor<Vec<u8>>>,
    // major version number of the archive format
    major: u8,
    // exact bytes of the archive header, bound to each encrypted pair via the
    // AEAD associated data in version 3 (and later) archives
    header_bytes: Vec<u8>,
    // zero-based index of the next encrypted pair
    pair_index: u64,
    // set once the final pair of an authenticated archive has been read
    saw_final: bool,
    // set once the end of the input has been reached, after which there are
    // no more manifests to be read (and any truncation was already reported)
    reached_end: bool,
    // set if any encrypted pair failed authentication, in which case an error
    // has already been reported and truncation is not reported in addition
    auth_failed: bool,
}

impl Reader {
    ///
    /// Create a new Reader with the given versioned reader.
    ///
    fn new(
        input: Box<dyn VersionedReader>,
        rows: HeaderMap,
        major: u8,
        header_bytes: Vec<u8>,
    ) -> Result<Self, Error> {
        let header = ArchiveHeader::try_from(rows)?;
        Ok(Self {
            reader: input,
            header,
            secret_key: None,
            block_size: None,
            content: None,
            major,
            header_bytes,
            pair_index: 0,
            saw_final: false,
            reached_end: false,
            auth_failed: false,
        })
    }

    // Return `true` if this is an encrypted archive in which every pair must
    // be encrypted and bound to the header, its index, and the final flag.
    fn is_authenticated(&self) -> bool {
        self.major >= VERSION_AUTHENTICATED && self.is_encrypted()
    }

    // Called when the input has no further pairs: for an authenticated
    // archive, the final pair must have been seen, otherwise the archive was
    // truncated (possibly to nothing more than the archive header). This is
    // reported only once, so that iterating callers do not loop forever.
    fn end_of_pairs(&mut self) -> Result<Option<Manifest>, Error> {
        if self.reached_end {
            return Ok(None);
        }
        self.reached_end = true;
        if self.is_authenticated() && !self.saw_final && !self.auth_failed {
            Err(Error::TruncatedArchive)
        } else {
            Ok(None)
        }
    }

    ///
    /// Return `true` if the archive appears to have encrypted content.
    ///
    pub fn is_encrypted(&self) -> bool {
        self.header.key_algo != KeyDerivation::None
    }

    ///
    /// Return `true` if the archive was written with ECC (self-healing) data.
    ///
    #[cfg(feature = "ecc")]
    pub fn is_ecc_enabled(&self) -> bool {
        self.header.ecc_algo != Ecc::None
    }

    ///
    /// Enable encryption when reading the archive, using the given passphrase.
    ///
    pub fn enable_encryption(&mut self, password: &str) -> Result<(), Error> {
        let kd = self.header.key_algo;
        if let Some(ref salt) = self.header.salt {
            let params = KeyDerivationParams::for_algorithm(&kd)
                .time_cost(self.header.time_cost)
                .mem_cost(self.header.mem_cost)
                .para_cost(self.header.para_cost)
                .tag_length(self.header.tag_length);
            // every supported cipher takes a 256-bit key; reject anything else
            // before performing the (expensive) key derivation
            if params.tag_length != CIPHER_KEY_LENGTH {
                return Err(Error::InvalidKdfParams(format!(
                    "tag length must be {}, got {}",
                    CIPHER_KEY_LENGTH, params.tag_length
                )));
            }
            self.secret_key = Some(derive_key(&kd, password, salt, &params)?);
            Ok(())
        } else {
            Err(Error::InternalError(
                "called enable_encryption() on plain archive".into(),
            ))
        }
    }

    ///
    /// Extracts all of the entries in the archive to the current directory.
    ///
    pub fn extract_all(&mut self, output_dir: &Path) -> Result<u64, Error> {
        // allocate a large buffer for decompressing content to save time
        let mut buffer: Vec<u8> = Vec::with_capacity(BUNDLE_SIZE as usize);
        let mut path_builder = PathBuilder::new();
        let mut file_count: u64 = 0;
        // loop until the end of the file is reached
        loop {
            // try to read the next manifest header, if any
            match self.read_next_manifest()? {
                Some(manifest) => {
                    // collect all files/links into a list to process them a bit later
                    let mut files: Vec<(OutboundContent, PathBuf)> = vec![];
                    for _ in 0..manifest.num_entries {
                        let entry_rows = self.read_next_entry()?;
                        let entry = Entry::try_from(entry_rows.clone())?;
                        if let Some(dir_id) = entry.dir_id {
                            let entry_parent = entry.parent.unwrap_or(0);
                            path_builder.insert(dir_id, entry_parent, entry.name.clone());
                        }
                        let path = if let Some(parent) = entry.parent {
                            path_builder.get_full_path(parent)?.join(entry.name)
                        } else {
                            PathBuf::from(entry.name)
                        };
                        if entry.dir_id.is_some() {
                            // ensure directories exist, even the empty ones,
                            // refusing to traverse any planted symbolic link
                            let safe_path = super::sanitize_path(path);
                            safe_create_dir(output_dir, &safe_path)?;
                        } else {
                            let oc = OutboundContent::try_from(entry_rows.clone())?;
                            files.push((oc, path));
                        }
                    }

                    // the manifest entries declare how many bytes the content
                    // block occupies once decompressed; use that as a hard limit
                    // when decompressing to guard against decompression bombs
                    let expected_len: u64 = files
                        .iter()
                        .map(|(oc, _)| oc.contentpos + oc.size)
                        .max()
                        .unwrap_or(0);
                    let mut content = self.read_content()?;
                    if manifest.comp_algo == Compression::None {
                        // no decompression needed, simply copy (keep the larger
                        // buffer to optimize memory management)
                        if buffer.len() > content.len() {
                            buffer.append(&mut content);
                        } else {
                            buffer = content;
                        }
                    } else {
                        // decompress, limiting output to the declared size as a
                        // hard guard against decompression bombs
                        let decoder: Box<dyn Read> = match manifest.comp_algo {
                            Compression::ZStandard => {
                                Box::new(zstd::stream::read::Decoder::new(content.as_slice())?)
                            }
                            #[cfg(feature = "xz")]
                            Compression::Xz => {
                                Box::new(xz2::read::XzDecoder::new(content.as_slice()))
                            }
                            // None handled above; try_from rejects unknown algos
                            _ => unreachable!("unsupported compression reached decode"),
                        };
                        let mut limited = decoder.take(expected_len + 1);
                        limited.read_to_end(&mut buffer)?;
                        if buffer.len() as u64 > expected_len {
                            return Err(Error::DecompressionBomb);
                        }
                    }

                    // process each of the outbound content elements
                    for (entry, path) in files.iter() {
                        // sanitize the path and resolve it safely, refusing to
                        // follow any symbolic link that could redirect the write
                        // outside of the destination directory
                        let safe_path = super::sanitize_path(path);
                        let fpath = match safe_output_path(output_dir, &safe_path)? {
                            Some(p) => p,
                            None => continue,
                        };
                        if entry.kind == Kind::File {
                            // make sure the file exists and is writable
                            let mut output = fs::OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(&fpath)
                                .with_path(&fpath)?;
                            let file_len = fs::metadata(&fpath).with_path(&fpath)?.len();
                            if file_len == 0 {
                                // just created a new file, count it
                                file_count += 1;
                            }
                            // if the file was an empty file, then we are already done
                            if entry.size > 0 {
                                // ensure the file has the appropriate length for writing this
                                // content chunk into the file, extending it if necessary
                                if file_len < entry.itempos {
                                    output.set_len(entry.itempos).with_path(&fpath)?;
                                }
                                // seek to the correct position within the file for this chunk
                                if entry.itempos > 0 {
                                    output
                                        .seek(SeekFrom::Start(entry.itempos))
                                        .with_path(&fpath)?;
                                }
                                let mut cursor = std::io::Cursor::new(&buffer);
                                cursor.seek(SeekFrom::Start(entry.contentpos))?;
                                let mut chunk = cursor.take(entry.size);
                                io::copy(&mut chunk, &mut output).with_path(&fpath)?;
                            }
                        } else if entry.kind == Kind::Link {
                            // links are always captured in whole, never chunks
                            let mut cursor = std::io::Cursor::new(&buffer);
                            cursor.seek(SeekFrom::Start(entry.contentpos))?;
                            let mut chunk = cursor.take(entry.size);
                            let mut raw_bytes: Vec<u8> = vec![];
                            chunk.read_to_end(&mut raw_bytes)?;
                            write_link(&raw_bytes, &fpath)?;
                        }
                    }
                    buffer.clear();
                }
                None => return Ok(file_count),
            }
        }
    }

    // Decrypt the given cipher text using the parameters from `encrypted`,
    // then parse the manifest header from the resulting plain text and cache
    // the remaining bytes (entries and content) in `self.content` for the
    // subsequent read_next_entry()/read_content() calls. Shared by the plain
    // and ECC-aware halves of read_next_manifest(), which differ only in how
    // they obtain the cipher text bytes.
    fn decrypt_and_cache_manifest(
        &mut self,
        encrypted: &Encrypted,
        cipher: &[u8],
    ) -> Result<Manifest, Error> {
        let Some(ref secret) = self.secret_key else {
            return Err(Error::InternalError(
                "encrypted archive, call enable_encryption()".into(),
            ));
        };
        // in version 3 (and later) archives, each pair is bound to the archive
        // header, its index, and whether it is the last thing in the archive;
        // whether this is the final pair is inferred from reaching the end of
        // the input, such that a truncated archive fails authentication
        let (aad, final_pair) = if self.is_authenticated() {
            if self.saw_final {
                return Err(Error::AuthenticationFailed);
            }
            let final_pair = self.reader.at_eof()?;
            (
                pair_aad(&self.header_bytes, self.pair_index, final_pair),
                final_pair,
            )
        } else {
            (vec![], false)
        };
        let plain = decrypt_data(
            &self.header.enc_algo,
            secret,
            cipher,
            &encrypted.init_vector,
            &aad,
        )
        .inspect_err(|_| self.auth_failed = true)?;
        self.pair_index += 1;
        self.saw_final = final_pair;
        let mut cursor = std::io::Cursor::new(plain);
        let rows = read_header(&mut cursor)?;
        let manifest = Manifest::try_from(rows)?;
        let mut buffer: Vec<u8> = vec![];
        cursor.read_to_end(&mut buffer)?;
        self.content = Some(std::io::Cursor::new(buffer));
        self.block_size = None;
        Ok(manifest)
    }

    ///
    /// Attempt to read the next manifest header from the archive.
    ///
    /// Returns `None` if the end of the file has been reached.
    ///
    /// If the archive is encrypted and `enable_encryption()` has been called,
    /// then the encrypted block of entries and file content will be decrypted.
    ///
    /// Call `read_next_entry()` to get the next entry in the manifest, doing so
    /// `manifest.num_entries` times. Then call `read_content()` to get the
    /// compressed file data. Failing to do so will result in strange errors.
    ///
    fn read_next_manifest(&mut self) -> Result<Option<Manifest>, Error> {
        if self.content.is_some() || self.block_size.is_some() {
            return Err(Error::InternalError(
                "you forgot to call read_content()".into(),
            ));
        }
        if self.reached_end {
            return Ok(None);
        }
        #[cfg(feature = "ecc")]
        if self.header.ecc_algo != Ecc::None {
            return self.read_next_manifest_with_ecc();
        }
        match self.reader.read_next_header() {
            Ok(rows) => {
                if rows.contains_key(&TAG_ENCRYPTED_SIZE) {
                    // an encrypted block of entries and file data, must be
                    // decrypted and the plain text content cached for later
                    let encrypted = Encrypted::try_from(rows)?;
                    let cipher = self.reader.read_n_bytes(encrypted.block_size as u64)?;
                    let manifest = self.decrypt_and_cache_manifest(&encrypted, &cipher)?;
                    Ok(Some(manifest))
                } else {
                    if self.is_authenticated() {
                        return Err(Error::UnencryptedBlock);
                    }
                    let manifest = Manifest::try_from(rows)?;
                    // discard any previously cached content and set the next
                    // block size so that we know how to read the content
                    self.block_size = Some(manifest.block_size);
                    self.content = None;
                    Ok(Some(manifest))
                }
            }
            Err(err) => match err {
                Error::UnexpectedEof => self.end_of_pairs(),
                Error::IOError(ioerr) => {
                    if ioerr.kind() == ErrorKind::UnexpectedEof {
                        self.end_of_pairs()
                    } else {
                        Err(Error::from(ioerr))
                    }
                }
                _ => Err(err),
            },
        }
    }

    //
    // ECC-aware equivalent of the second half of read_next_manifest(): reads
    // and verifies (repairing if necessary) the ECC-protected pair bytes into
    // memory first, then parses the manifest (and, if present, the encryption
    // header) out of that recovered buffer instead of the raw file stream.
    //
    #[cfg(feature = "ecc")]
    fn read_next_manifest_with_ecc(&mut self) -> Result<Option<Manifest>, Error> {
        let payload = match self.read_ecc_block()? {
            Some(p) => p,
            None => return self.end_of_pairs(),
        };
        let mut cursor = std::io::Cursor::new(payload);
        let rows = read_header(&mut cursor)?;
        if rows.contains_key(&TAG_ENCRYPTED_SIZE) {
            let encrypted = Encrypted::try_from(rows)?;
            let mut cipher = vec![0u8; encrypted.block_size as usize];
            cursor.read_exact(&mut cipher)?;
            let manifest = self.decrypt_and_cache_manifest(&encrypted, &cipher)?;
            Ok(Some(manifest))
        } else {
            if self.is_authenticated() {
                return Err(Error::UnencryptedBlock);
            }
            let manifest = Manifest::try_from(rows)?;
            let mut buffer: Vec<u8> = vec![];
            cursor.read_to_end(&mut buffer)?;
            self.content = Some(std::io::Cursor::new(buffer));
            self.block_size = None;
            Ok(Some(manifest))
        }
    }

    //
    // Read one ECC block from the archive: the (duplicated) small header
    // giving the protected length and per-shard checksums, the parity shard
    // bytes, and finally the protected pair bytes themselves. Verifies each
    // shard's checksum and, if any are wrong, reconstructs them via
    // Reed-Solomon before returning the (possibly repaired) pair bytes.
    //
    // Returns `None` if the end of the archive has been cleanly reached.
    //
    #[cfg(feature = "ecc")]
    fn read_ecc_block(&mut self) -> Result<Option<Vec<u8>>, Error> {
        // a clean end-of-archive is only expected right here, at the start of
        // an ECC block, so only this first read maps EOF to None
        let len_bytes = match self.reader.read_n_bytes(2) {
            Ok(b) => b,
            Err(Error::UnexpectedEof) => return Ok(None),
            Err(e) => return Err(e),
        };
        let header_a = self.read_length_prefixed(&len_bytes)?;
        let len_bytes = self.reader.read_n_bytes(2)?;
        let header_b = self.read_length_prefixed(&len_bytes)?;
        let (protected_len, checksums) =
            parse_ecc_header(&header_a).or_else(|_| parse_ecc_header(&header_b))?;

        let data_shards = self.header.ecc_data_shards as usize;
        let parity_shards = self.header.ecc_parity_shards as usize;
        let protected_len = protected_len as usize;
        let shard_size = protected_len.div_ceil(data_shards).max(1);
        if checksums.len() != (data_shards + parity_shards) * 4 {
            return Err(Error::InvalidEccParams(
                "shard checksum count does not match shard counts".into(),
            ));
        }

        let parity_bytes = self
            .reader
            .read_n_bytes((parity_shards * shard_size) as u64)?;
        let payload_bytes = self.reader.read_n_bytes(protected_len as u64)?;

        let mut shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(data_shards + parity_shards);
        for i in 0..data_shards {
            let start = i * shard_size;
            let mut shard = vec![0u8; shard_size];
            if start < payload_bytes.len() {
                let end = (start + shard_size).min(payload_bytes.len());
                shard[..end - start].copy_from_slice(&payload_bytes[start..end]);
            }
            shards.push(Some(shard));
        }
        for i in 0..parity_shards {
            let start = i * shard_size;
            shards.push(Some(parity_bytes[start..start + shard_size].to_vec()));
        }

        let mut erasures = 0usize;
        for (i, shard) in shards.iter_mut().enumerate() {
            let offset = i * 4;
            let expected = u32::from_be_bytes(
                checksums[offset..offset + 4]
                    .try_into()
                    .expect("checksum slice is 4 bytes"),
            );
            let actual = crc32fast::hash(shard.as_ref().expect("shard just populated"));
            if actual != expected {
                *shard = None;
                erasures += 1;
            }
        }

        if erasures > 0 {
            if erasures > parity_shards {
                return Err(Error::EccUnrecoverable);
            }
            use reed_solomon_erasure::galois_8::ReedSolomon;
            let rs: ReedSolomon = ReedSolomon::new(data_shards, parity_shards)
                .map_err(|e| Error::EccError(e.to_string()))?;
            rs.reconstruct(&mut shards)
                .map_err(|e| Error::EccError(e.to_string()))?;
        }

        let mut recovered = Vec::with_capacity(protected_len);
        for shard in shards.into_iter().take(data_shards) {
            recovered.extend_from_slice(&shard.expect("shard reconstructed or verified"));
        }
        recovered.truncate(protected_len);
        Ok(Some(recovered))
    }

    // Read a u16 big-endian length prefix (already read into `len_bytes`)
    // followed by that many bytes.
    #[cfg(feature = "ecc")]
    fn read_length_prefixed(&mut self, len_bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as u64;
        self.reader.read_n_bytes(len)
    }

    ///
    /// Read the next set of header rows from the archive.
    ///
    /// This can be called at most `num_entries` times before it starts to
    /// return garbage, or an error.
    ///
    fn read_next_entry(&mut self) -> Result<HeaderMap, Error> {
        if let Some(reader) = self.content.as_mut() {
            read_header(reader)
        } else {
            self.reader.read_next_header()
        }
    }

    ///
    /// Read the upcoming block of compressed file content from the archive.
    ///
    /// This only yields expected results if `read_next_entry()` has been called
    /// the appropriate number of times.
    ///
    fn read_content(&mut self) -> Result<Vec<u8>, Error> {
        if let Some(mut reader) = self.content.take() {
            let pos = reader.stream_position()? as usize;
            let mut buffer = reader.into_inner();
            buffer.drain(..pos);
            Ok(buffer)
        } else if let Some(count) = self.block_size.take() {
            self.reader.read_n_bytes(count as u64)
        } else {
            Err(Error::InternalError(
                "should call read_next_manifest() first".into(),
            ))
        }
    }
}

// Calculate the hash value for a given string.
fn calculate_hash(name: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut s = DefaultHasher::new();
    name.hash(&mut s);
    s.finish()
}

///
/// An iterator over the entries within an archive.
///
/// The caller should check if the archive is encrypted by calling the
/// `is_encrypted()` function, and if it returns `true`, then call
/// `enable_encryption()` with a password provided by the user.
///
pub struct Entries {
    reader: Reader,
    path_builder: PathBuilder,
    entries_remaining: Option<u32>,
    visited: HashSet<u64>,
}

impl Entries {
    ///
    /// Create an `Entries` iterator for the given file.
    ///
    pub fn new<P: AsRef<Path>>(infile: P) -> Result<Entries, Error> {
        let reader = from_file(infile)?;
        let path_builder = PathBuilder::new();
        Ok(Self {
            reader,
            path_builder,
            entries_remaining: None,
            visited: HashSet::new(),
        })
    }

    ///
    /// Return `true` if the archive appears to have encrypted content.
    ///
    pub fn is_encrypted(&self) -> bool {
        self.reader.is_encrypted()
    }

    ///
    /// Enable encryption when reading the archive, using the given passphrase.
    ///
    pub fn enable_encryption(&mut self, password: &str) -> Result<(), Error> {
        self.reader.enable_encryption(password)
    }

    ///
    /// Return `true` if the archive was written with ECC (self-healing) data.
    ///
    #[cfg(feature = "ecc")]
    pub fn is_ecc_enabled(&self) -> bool {
        self.reader.is_ecc_enabled()
    }

    // Retrieve the next entry from the manifest, reading the next manifest if
    // needed, and skipping content once the end of the manifest is reached.
    // Once the end of the input is reached, returns `Ok(None)` indefinitely.
    fn get_next_entry(&mut self) -> Result<Option<Entry>, Error> {
        loop {
            match self.entries_remaining.take() {
                Some(0) => {
                    // throw away the compressed content since we are only listing
                    self.reader.read_content()?;
                }
                Some(remaining) => {
                    // get the next entry from the manifest
                    let entry_rows = self.reader.read_next_entry()?;
                    let mut entry = Entry::try_from(entry_rows)?;
                    if let Some(dir_id) = entry.dir_id {
                        let entry_parent = entry.parent.unwrap_or(0);
                        self.path_builder
                            .insert(dir_id, entry_parent, entry.name.clone());
                    }
                    if let Some(parent) = entry.parent {
                        let mut fullpath = self.path_builder.get_full_path(parent)?;
                        fullpath = fullpath.join(entry.name);
                        entry.name = fullpath.to_string_lossy().to_string();
                    }
                    self.entries_remaining = Some(remaining - 1);

                    // return unique paths, since a file may be split across
                    // more than one content, we will see its entry again
                    let hash = calculate_hash(&entry.name);
                    if !self.visited.contains(&hash) {
                        self.visited.insert(hash);
                        return Ok(Some(entry));
                    }
                }
                None => {
                    // try to read the next manifest
                    if let Some(manifest) = self.reader.read_next_manifest()? {
                        self.entries_remaining = Some(manifest.num_entries);
                    } else {
                        // reached the end of the file
                        return Ok(None);
                    }
                }
            }
        }
    }
}

impl Iterator for Entries {
    type Item = Result<Entry, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.get_next_entry() {
            Ok(None) => None,
            Ok(some) => some.map(Ok),
            Err(err) => Some(Err(err)),
        }
    }
}

///
/// Create a `Reader` from the given file.
///
/// ```no_run
/// # let passwd: Option<&str> = None;
/// let mut reader = exaf_rs::reader::from_file("archive.exa").expect("from file");
/// if reader.is_encrypted() && passwd.is_none() {
///     println!("Archive is encrypted, please provide a password.");
/// } else {
///     if let Some(password) = passwd {
///         reader.enable_encryption(password).expect("enable crypto");
///     }
///     let path = std::env::current_dir().expect("no env?");
///     reader.extract_all(&path).expect("extract all");
/// }
/// ```
///
pub fn from_file<P: AsRef<Path>>(infile: P) -> Result<Reader, Error> {
    let mut input = File::open(infile.as_ref()).with_path(infile.as_ref())?;
    let mut archive_start = [0; 6];
    input.read_exact(&mut archive_start)?;
    if archive_start[0..4] != *b"EXAF" {
        return Err(Error::MissingMagic);
    }
    // major version 1 is the base format; version 2 additionally allows an
    // ECC block ahead of each manifest/content pair, and version 3 binds each
    // encrypted pair to the archive header, its index, and a final-pair flag
    // via the AEAD associated data (see FORMAT.md). All are read the same way
    // from here since the presence of an ECC block is determined per-archive
    // by the `EC` archive header row, not by the major version number itself
    // -- the version bumps exist solely so that an older reader, which has no
    // notion of these changes, rejects such an archive outright here rather
    // than misparsing it. A build without the `ecc` feature has no code path
    // that understands the ECC block either, so it must reject version 2 for
    // the same reason (and version 3 archives that have an `EC` row).
    let major = archive_start[4];
    let supported =
        matches!(major, 1 | VERSION_AUTHENTICATED) || (major == 2 && cfg!(feature = "ecc"));
    if !supported {
        return Err(Error::UnsupportedVersion);
    }
    // read the archive header rows, then capture the exact header bytes as
    // they appear in the file, for use as AEAD associated data
    let rows = read_header(&mut input)?;
    let header_len = input.stream_position()?;
    let mut header_bytes = vec![0; header_len as usize];
    input.seek(SeekFrom::Start(0))?;
    input.read_exact(&mut header_bytes)?;
    Reader::new(Box::new(ReaderV1::new(input)), rows, major, header_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_header_u16() -> Result<(), Error> {
        let input: Vec<u8> = vec![0, 1, 0x12, 0x34, 0, 2, 255, 255];
        let rows = read_header(input.as_slice())?;
        assert_eq!(rows.len(), 1);
        let maybe_value = get_header_u16(&rows, &0x1234)?;
        let value = maybe_value.unwrap();
        assert_eq!(value, 65_535);
        Ok(())
    }

    #[test]
    fn test_get_header_u32_up() -> Result<(), Error> {
        let input: Vec<u8> = vec![0, 1, 0x12, 0x34, 0, 2, 255, 255];
        let rows = read_header(input.as_slice())?;
        assert_eq!(rows.len(), 1);
        let maybe_value = get_header_u32(&rows, &0x1234)?;
        let value = maybe_value.unwrap();
        assert_eq!(value, 65_535);
        Ok(())
    }

    #[test]
    fn test_get_header_u64_up() -> Result<(), Error> {
        let input: Vec<u8> = vec![0, 1, 0x12, 0x34, 0, 4, 255, 255, 255, 255];
        let rows = read_header(input.as_slice())?;
        assert_eq!(rows.len(), 1);
        let maybe_value = get_header_u64(&rows, &0x1234)?;
        let value = maybe_value.unwrap();
        assert_eq!(value, 4_294_967_295);
        Ok(())
    }

    #[test]
    fn test_get_header_time_i32() -> Result<(), Error> {
        let input: Vec<u8> = vec![0, 1, 0x12, 0x34, 0, 4, 0x66, 0x38, 0x17, 0x80];
        let rows = read_header(input.as_slice())?;
        assert_eq!(rows.len(), 1);
        let maybe_value = get_header_time(&rows, &0x1234)?;
        let value = maybe_value.unwrap();
        assert_eq!(value.year(), 2024);
        assert_eq!(value.month(), 5);
        assert_eq!(value.day(), 5);
        Ok(())
    }

    #[test]
    fn test_get_header_time_i64() -> Result<(), Error> {
        // the value may fit in 4 bytes but its signed value is outside of the
        // range supported by an i32 so we must use i64
        let input: Vec<u8> = vec![0, 1, 0x12, 0x34, 0, 8, 0, 0, 0, 0, 0x93, 0xf7, 0x14, 0x00];
        let rows = read_header(input.as_slice())?;
        assert_eq!(rows.len(), 1);
        let maybe_value = get_header_time(&rows, &0x1234)?;
        let value = maybe_value.unwrap();
        assert_eq!(value.year(), 2048);
        assert_eq!(value.month(), 8);
        assert_eq!(value.day(), 30);
        Ok(())
    }

    #[test]
    fn test_get_header_str() -> Result<(), Error> {
        let input: Vec<u8> = vec![0, 1, 0x12, 0x34, 0, 6, b'f', b'o', b'o', b'b', b'a', b'r'];
        let rows = read_header(input.as_slice())?;
        assert_eq!(rows.len(), 1);
        let maybe_value = get_header_str(&rows, &0x1234)?;
        let value = maybe_value.unwrap();
        assert_eq!(value, "foobar");
        Ok(())
    }

    #[test]
    fn test_get_header_bytes() -> Result<(), Error> {
        let input: Vec<u8> = vec![0, 1, 0x12, 0x34, 0, 6, b'f', b'o', b'o', b'b', b'a', b'r'];
        let rows = read_header(input.as_slice())?;
        assert_eq!(rows.len(), 1);
        let maybe_value = get_header_bytes(&rows, &0x1234)?;
        let value = maybe_value.unwrap();
        assert_eq!(value, "foobar".as_bytes());
        Ok(())
    }

    #[test]
    fn test_pad_be_tolerates_any_length() {
        // empty and short rows must not panic and right-align with zero padding
        assert_eq!(pad_to_u32(&[]), [0, 0, 0, 0]);
        assert_eq!(pad_to_u32(&[0xab]), [0, 0, 0, 0xab]);
        assert_eq!(pad_to_u32(&[1, 2, 3]), [0, 1, 2, 3]);
        assert_eq!(pad_to_u32(&[1, 2, 3, 4]), [1, 2, 3, 4]);
        // rows longer than the target keep the leading bytes
        assert_eq!(pad_to_u32(&[1, 2, 3, 4, 5]), [1, 2, 3, 4]);
        assert_eq!(pad_to_u64(&[]), [0; 8]);
        assert_eq!(pad_to_u64(&[9]), [0, 0, 0, 0, 0, 0, 0, 9]);
    }

    #[test]
    fn test_get_header_u8_empty_row() -> Result<(), Error> {
        // a tag present with a zero-length value must not panic
        let mut rows: HeaderMap = HashMap::new();
        rows.insert(0x1234, vec![]);
        assert_eq!(get_header_u8(&rows, &0x1234)?, None);
        Ok(())
    }

    #[test]
    fn test_get_header_time_odd_length() -> Result<(), Error> {
        // a five-byte (malformed) timestamp must decode without panicking
        let mut rows: HeaderMap = HashMap::new();
        rows.insert(0x1234, vec![0, 0, 0, 0, 1]);
        assert!(get_header_time(&rows, &0x1234)?.is_some());
        rows.insert(0x1234, vec![]);
        assert!(get_header_time(&rows, &0x1234)?.is_some());
        Ok(())
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn test_safe_create_dir_refuses_symlink() -> Result<(), Error> {
        use std::os::unix::fs::symlink;
        use tempfile::tempdir;
        // base is the destination directory; "escape" is a sibling that an
        // attacker would attempt to reach by planting a symlink
        let outdir = tempdir()?;
        let base = outdir.path().join("base");
        fs::create_dir(&base)?;
        let escape = outdir.path().join("escape");
        fs::create_dir(&escape)?;
        // simulate a symlink entry having been extracted earlier
        symlink(&escape, base.join("link"))?;
        // a later directory entry tries to traverse the planted symlink
        let result = safe_create_dir(&base, Path::new("link/sub"));
        assert!(matches!(result, Err(Error::UnsafePath(_))));
        // nothing should have been created inside the escape target
        assert!(!escape.join("sub").exists());
        Ok(())
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn test_safe_output_path_refuses_symlink_traversal() -> Result<(), Error> {
        use std::os::unix::fs::symlink;
        use tempfile::tempdir;
        let outdir = tempdir()?;
        let base = outdir.path().join("base");
        fs::create_dir(&base)?;
        let escape = outdir.path().join("escape");
        fs::create_dir(&escape)?;
        // a symlink directory planted by an earlier entry
        symlink(&escape, base.join("link"))?;
        // a file entry attempting to be written through the symlink
        let result = safe_output_path(&base, Path::new("link/passwd"));
        assert!(matches!(result, Err(Error::UnsafePath(_))));
        // and a file entry whose final name is itself an existing symlink
        symlink(escape.join("target"), base.join("evil"))?;
        let result = safe_output_path(&base, Path::new("evil"));
        assert!(matches!(result, Err(Error::UnsafePath(_))));
        Ok(())
    }

    #[test]
    fn test_safe_output_path_creates_parents() -> Result<(), Error> {
        use tempfile::tempdir;
        let outdir = tempdir()?;
        let base = outdir.path().join("base");
        fs::create_dir(&base)?;
        let resolved = safe_output_path(&base, Path::new("a/b/file.txt"))?;
        let full = resolved.expect("should have a file name");
        assert_eq!(full, base.join("a").join("b").join("file.txt"));
        assert!(base.join("a").join("b").is_dir());
        Ok(())
    }

    #[test]
    fn test_version1_reader_one_tiny_file() -> Result<(), Error> {
        let input_path = "test/fixtures/version1/one_tiny_file.exa";
        let mut reader = from_file(input_path)?;
        let maybe_manifest = reader.read_next_manifest()?;
        let manifest = maybe_manifest.unwrap();
        assert_eq!(manifest.num_entries, 1);
        assert_eq!(manifest.comp_algo, Compression::ZStandard);
        assert_eq!(manifest.block_size, 32);
        Ok(())
    }

    #[test]
    fn test_read_header() -> Result<(), Error> {
        let raw_bytes: Vec<u8> = vec![
            0x00, 0x0a, 0x49, 0x44, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x4e, 0x4d, 0x00, 0x03,
            0x74, 0x6d, 0x70, 0x4d, 0x4f, 0x00, 0x04, 0x00, 0x00, 0x41, 0xed, 0x4d, 0x54, 0x00,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x66, 0x26, 0xef, 0xd3, 0x43, 0x54, 0x00, 0x08, 0x00,
            0x00, 0x00, 0x00, 0x66, 0x11, 0xb6, 0xb8, 0x41, 0x54, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x66, 0x26, 0xef, 0xd4, 0x55, 0x4e, 0x00, 0x08, 0x6e, 0x66, 0x69, 0x65, 0x64,
            0x6c, 0x65, 0x72, 0x47, 0x4e, 0x00, 0x05, 0x73, 0x74, 0x61, 0x66, 0x66, 0x55, 0x49,
            0x00, 0x04, 0x00, 0x00, 0x01, 0xf5, 0x47, 0x49, 0x00, 0x04, 0x00, 0x00, 0x00, 0x14,
            0x00, 0x0b,
        ];
        let rows = read_header(raw_bytes.as_slice())?;
        assert_eq!(rows.len(), 10);
        // no use trying to check all of the values as some of them are timestamps
        assert_eq!(rows.get(&TAG_DIRECTORY_ID), Some(vec![0, 0, 0, 1].as_ref()));
        assert_eq!(rows.get(&TAG_NAME), Some(vec![b't', b'm', b'p'].as_ref()));
        Ok(())
    }
}
