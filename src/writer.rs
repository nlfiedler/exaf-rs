//
// Copyright (c) 2024 Nathan Fiedler
//

//!
//! Create compressed archives to contain files, directories, and symbolic
//! links.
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
//! To create an encrypted archive, you will need to have a password and specify
//! the key derivation function and encryption algorithm.
//!
//! ```no_run
//! # use std::fs::File;
//! use exaf_rs::writer::Writer;
//!
//! let output = File::create("archive.exa").expect("create file");
//! let mut writer = Writer::new(output).expect("new writer");
//! writer.enable_encryption(
//!     exaf_rs::KeyDerivation::Argon2id,
//!     exaf_rs::Encryption::AES256GCM,
//!     "correct horse battery staple",
//! ).expect("enable crypto");
//!
//! // add files and directories...
//! writer.add_dir_all("important-docs").expect("add dir all");
//!
//! // You must call finish() in order to flush everything to the output.
//! writer.finish().expect("finish");
//! ```
//!

use super::*;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

//
// Represents the content of a file (item) and its position within a content
// bundle when building an archive. It is possible that a portion of the file is
// being added and thus the itempos might be non-zero; similarly the size may be
// less than the actual file length.
//
struct IncomingContent {
    // path of the file being packed
    path: PathBuf,
    // kind of item: file or symlink
    kind: Kind,
    // corresponding file entry identifier
    file_id: u32,
    // offset within the file from which to start, usually zero
    itempos: u64,
    // offset within the content bundle where the data will go
    contentpos: u64,
    // size of the item content
    size: u64,
}

///
/// Set of options to be passed to the `Writer` as needed.
///
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Save the file size to the archive as `LN` row (default `false`).
    file_size: bool,
    /// Save file metadata for files, links, and directories (default `false`).
    metadata: bool,
    /// Compression algorithm to apply to content blocks (default Zstandard).
    compression: Compression,
}

impl Options {
    /// Construct a new default options.
    pub fn new() -> Self {
        Default::default()
    }

    /// Set the file size option to the given value (`true` to save file size).
    pub fn file_size(mut self, value: bool) -> Self {
        self.file_size = value;
        self
    }

    /// Set the metadata option to the given value (`true` to save metadata).
    pub fn metadata(mut self, value: bool) -> Self {
        self.metadata = value;
        self
    }

    /// Set the compression algorithm used for content blocks.
    pub fn compression(mut self, value: Compression) -> Self {
        self.compression = value;
        self
    }
}

///
/// Creates an archive.
///
pub struct Writer<W: Write + Seek> {
    // output to which archive will be written
    output: W,
    // options when building the archive
    options: Options,
    // identifier of the most recent directory entry
    prev_dir_id: u32,
    // directories to be written in the pending manifest
    directories: Vec<Entry>,
    // identifier of the most recent file entry
    prev_file_id: u32,
    // files to be written, at least partially, in the pending manifest; the key is
    // a numeric identifier that is unique to this archive
    files: HashMap<u32, Entry>,
    // byte offset within a bundle to which new content is added
    current_pos: u64,
    // item content that will reside in the bundle under construction
    contents: Vec<IncomingContent>,
    // buffer for compressing content bundle in memory (to get final size)
    buffer: Option<Vec<u8>>,
    // buffer for building up the manifest + content in memory
    manifest: Option<Vec<u8>>,
    // chosen encryption algorithm, possibly none
    encryption: Encryption,
    // chosen key derivation function, possibly none (kept so the archive
    // header can be rewritten if enable_ecc() is called afterward)
    key_derivation: KeyDerivation,
    // salt used to derive the secret key, if encryption is enabled
    salt: Vec<u8>,
    // secret key for encrypting files, if encryption is enabled
    secret_key: Option<Vec<u8>>,
    // chosen ECC (self-healing) algorithm, possibly none
    #[cfg(feature = "ecc")]
    ecc: Ecc,
    // number of data shards used for ECC, if enabled
    #[cfg(feature = "ecc")]
    data_shards: u8,
    // number of parity shards used for ECC, if enabled
    #[cfg(feature = "ecc")]
    parity_shards: u8,
    // number of bytes committed to the output so far
    bytes_written: u64,
    // exact bytes of the archive header as last written to the output, which
    // are bound to every encrypted pair via the AEAD associated data
    archive_header: Vec<u8>,
    // zero-based index of the next encrypted manifest/content pair
    pair_index: u64,
    // set once finish() has written the final pair; nothing more may follow
    finished: bool,
}

impl<W: Write + Seek> Writer<W> {
    ///
    /// Construct a `Writer` with default options.
    ///
    pub fn new(output: W) -> Result<Self, Error> {
        Writer::with_options(output, Default::default())
    }

    ///
    /// Construct a new `Writer` with the specified options.
    ///
    pub fn with_options(mut output: W, options: Options) -> Result<Self, Error> {
        let archive_header = build_archive_header(1, None)?;
        output.write_all(&archive_header)?;
        Ok(Self {
            output,
            options,
            prev_dir_id: 0,
            directories: vec![],
            prev_file_id: 0,
            files: HashMap::new(),
            current_pos: 0,
            contents: vec![],
            buffer: None,
            manifest: None,
            encryption: Encryption::None,
            key_derivation: KeyDerivation::None,
            salt: vec![],
            secret_key: None,
            #[cfg(feature = "ecc")]
            ecc: Ecc::None,
            #[cfg(feature = "ecc")]
            data_shards: 0,
            #[cfg(feature = "ecc")]
            parity_shards: 0,
            bytes_written: 0,
            archive_header,
            pair_index: 0,
            finished: false,
        })
    }

    ///
    /// Enable encryption when building this archive, using the given passphrase.
    ///
    pub fn enable_encryption(
        &mut self,
        kd: KeyDerivation,
        ea: Encryption,
        password: &str,
    ) -> Result<(), Error> {
        if self.prev_dir_id > 0 || self.prev_file_id > 0 {
            return Err(Error::InternalError("pack must be empty".into()));
        }
        self.encryption = ea;
        self.key_derivation = kd;
        let salt = generate_salt(&kd)?;
        let params = KeyDerivationParams::for_algorithm(&kd);
        self.secret_key = Some(derive_key(&kd, password, &salt, &params)?);
        self.salt = salt;
        self.rewrite_archive_header()
    }

    ///
    /// Enable Reed-Solomon erasure coding (self-healing) for this archive,
    /// splitting each manifest/content pair into `data_shards` data shards
    /// and `parity_shards` parity shards. Requires the `ecc` crate feature.
    ///
    /// More parity shards tolerate more corruption per pair at the cost of a
    /// larger archive: a pair can be fully repaired as long as no more than
    /// `parity_shards` of its shards are damaged. `data_shards` and
    /// `parity_shards` must each be non-zero, and their sum must not exceed
    /// 255 (the limit of the underlying `GF(2^8)` field).
    ///
    /// Protection is computed over the final bytes of each manifest/content
    /// pair as they are written to the archive, which includes any encryption
    /// applied via `enable_encryption()` -- so self-healing works whether or
    /// not the archive is encrypted. This can be called before or after
    /// `enable_encryption()`, but both must be called before any content is
    /// added to the archive.
    ///
    #[cfg(feature = "ecc")]
    pub fn enable_ecc(&mut self, data_shards: u8, parity_shards: u8) -> Result<(), Error> {
        if self.prev_dir_id > 0 || self.prev_file_id > 0 {
            return Err(Error::InternalError("pack must be empty".into()));
        }
        // validate eagerly so a bad shard configuration is reported here
        // rather than at the first flushed content bundle
        reed_solomon_erasure::galois_8::ReedSolomon::new(
            data_shards as usize,
            parity_shards as usize,
        )
        .map_err(|e| Error::InvalidEccParams(e.to_string()))?;
        self.ecc = Ecc::ReedSolomon;
        self.data_shards = data_shards;
        self.parity_shards = parity_shards;
        self.rewrite_archive_header()
    }

    //
    // Rebuild and rewrite the archive header from the currently configured
    // encryption and ECC settings. Safe to call multiple times, and in either
    // order relative to enable_encryption()/enable_ecc(), since it always
    // writes the full set of rows from scratch.
    //
    fn rewrite_archive_header(&mut self) -> Result<(), Error> {
        self.output.seek(SeekFrom::Start(0))?;
        let mut header = HeaderBuilder::new();
        let mut any_rows = false;
        if self.encryption != Encryption::None {
            header.add_u8(TAG_ENC_ALGO, self.encryption.into())?;
            header.add_u8(TAG_KEY_DERIV, self.key_derivation.into())?;
            header.add_bytes(TAG_SALT, &self.salt)?;
            any_rows = true;
        }
        #[cfg(feature = "ecc")]
        if self.ecc != Ecc::None {
            header.add_u8(TAG_ECC_ALGO, self.ecc.into())?;
            header.add_u8(TAG_ECC_DATA_SHARDS, self.data_shards)?;
            header.add_u8(TAG_ECC_PARITY_SHARDS, self.parity_shards)?;
            any_rows = true;
        }
        // Encrypted archives bind each pair to the archive header, its index,
        // and a final-pair flag via the AEAD associated data, which an older
        // reader would not supply, so they are written as major version 3.
        // Otherwise, ECC inserts a new block ahead of each manifest/content
        // pair, which an older reader has no way to skip over; bump the major
        // version so such a reader rejects the archive outright at this check
        // rather than misinterpreting the ECC block as a manifest header.
        // Archives using neither feature keep reporting version 1.
        #[cfg(feature = "ecc")]
        let uses_ecc = self.ecc != Ecc::None;
        #[cfg(not(feature = "ecc"))]
        let uses_ecc = false;
        let major: u8 = if self.encryption != Encryption::None {
            VERSION_AUTHENTICATED
        } else if uses_ecc {
            2
        } else {
            1
        };
        self.archive_header =
            build_archive_header(major, if any_rows { Some(header) } else { None })?;
        self.output.write_all(&self.archive_header)?;
        Ok(())
    }

    ///
    /// Visit all of the files and directories within the specified path, adding
    /// them to the archive.
    ///
    /// **Note:** Remember to call `finish()` when done adding content.
    ///
    pub fn add_dir_all<P: AsRef<Path>>(&mut self, basepath: P) -> Result<u64, Error> {
        let mut file_count: u64 = 0;
        let mut subdirs: Vec<(u32, PathBuf)> = Vec::new();
        subdirs.push((0, basepath.as_ref().to_path_buf()));
        while let Some((parent, currdir)) = subdirs.pop() {
            let dir_id = self.add_directory(&currdir, parent)?;
            let readdir = fs::read_dir(&currdir).with_path(&currdir)?;
            for entry_result in readdir {
                let entry = entry_result.with_path(&currdir)?;
                let path = entry.path();
                // DirEntry.metadata() does not follow symlinks and that is good
                let metadata = entry.metadata().with_path(&path)?;
                if metadata.is_dir() {
                    subdirs.push((dir_id, path));
                } else if metadata.is_file() {
                    self.add_file(&path, Some(dir_id))?;
                    file_count += 1;
                } else if metadata.is_symlink() {
                    self.add_symlink(&path, Some(dir_id))?;
                }
            }
        }
        Ok(file_count)
    }

    ///
    /// Return the number of bytes written to the output so far.
    ///
    /// This value is updated whenever a content block is written to the output,
    /// and thus serves only as an approximation of the size of the data that
    /// will eventually be flushed to the output. Thus, it may be off by as much
    /// as the size of a content block depending on when this is called.
    ///
    /// A reasonable strategy would be to call this after each file or file
    /// slice that is added, and when the value increases then that is likely
    /// the most accurate value.
    ///
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    ///
    /// Call `finish()` when all file content has been added to the builder.
    ///
    /// For an encrypted archive, this always writes a final manifest/content
    /// pair (which may be empty), marking the end of the archive so that a
    /// reader can detect if the archive has been truncated. Consequently no
    /// further content may be added once this has been called.
    ///
    pub fn finish(&mut self) -> Result<(), Error> {
        if self.finished {
            if self.contents.is_empty() {
                return Ok(());
            }
            return Err(Error::Usage(
                "cannot add content after finish() has been called".into(),
            ));
        }
        if self.secret_key.is_some() {
            self.process_contents(true)?;
            self.finished = true;
        } else if !self.contents.is_empty() {
            self.process_contents(false)?;
        }
        Ok(())
    }

    ///
    /// Process the current bundle of item content, clearing the collection and
    /// resetting the current content position.
    ///
    fn process_contents(&mut self, final_pair: bool) -> Result<(), Error> {
        self.insert_content(final_pair)?;
        self.contents.clear();
        self.directories.clear();
        self.current_pos = 0;
        Ok(())
    }

    ///
    /// Add directory entry to the manifest, returning the new directory identifier.
    ///
    pub fn add_directory<P: AsRef<Path>>(&mut self, path: P, parent: u32) -> Result<u32, Error> {
        self.prev_dir_id += 1;
        let mut dir_entry = Entry::new(path);
        dir_entry.dir_id = Some(self.prev_dir_id);
        // parent might be zero when building
        if parent > 0 {
            dir_entry.parent = Some(parent);
        }
        self.directories.push(dir_entry);
        Ok(self.prev_dir_id)
    }

    ///
    /// Adds a single file to the archive.
    ///
    /// Depending on the size of the file and the content bundle so far, this
    /// may result in writing one or more manifest/content pairs to the output.
    ///
    /// **Note:** Remember to call `finish()` when done adding content.
    ///
    pub fn add_file<P: AsRef<Path>>(&mut self, path: P, parent: Option<u32>) -> Result<(), Error> {
        // fail early (and without altering any state) if the file is missing
        let file_len = fs::metadata(path.as_ref()).with_path(path.as_ref())?.len();
        self.prev_file_id += 1;
        let mut file_entry = Entry::new(path.as_ref());
        file_entry.parent = parent;
        file_entry.size = Some(file_len);
        self.files.insert(self.prev_file_id, file_entry);
        // empty files will result in a manifest entry whose size is zero,
        // allowing for the extraction process to know to create an empty file
        // (otherwise it is difficult to tell from the available data)
        let mut itempos: u64 = 0;
        let mut size: u64 = file_len;
        loop {
            if self.current_pos + size > BUNDLE_SIZE {
                let remainder = BUNDLE_SIZE - self.current_pos;
                // add a portion of the file to fill the bundle
                let content = IncomingContent {
                    path: path.as_ref().to_path_buf(),
                    kind: Kind::File,
                    file_id: self.prev_file_id,
                    itempos,
                    contentpos: self.current_pos,
                    size: remainder,
                };
                self.contents.push(content);
                // insert the content and itemcontent rows and start a new
                // bundle, then continue with the current file
                self.process_contents(false)?;
                size -= remainder;
                itempos += remainder;
            } else {
                // the remainder of the file fits within this content bundle
                let content = IncomingContent {
                    path: path.as_ref().to_path_buf(),
                    kind: Kind::File,
                    file_id: self.prev_file_id,
                    itempos,
                    contentpos: self.current_pos,
                    size,
                };
                self.contents.push(content);
                self.current_pos += size;
                break;
            }
        }
        Ok(())
    }

    ///
    /// Adds a symbolic link to the archive.
    ///
    /// **Note:** Remember to call `finish()` when done adding content.
    ///
    pub fn add_symlink<P: AsRef<Path>>(
        &mut self,
        path: P,
        parent: Option<u32>,
    ) -> Result<(), Error> {
        // fail early (and without altering any state) if the link is missing;
        // use the length of the link value itself as that is what will be
        // written to the content bundle
        let link_len = read_link(path.as_ref())?.len() as u64;
        self.prev_file_id += 1;
        let mut file_entry = Entry::new(path.as_ref());
        file_entry.parent = parent;
        file_entry.size = Some(link_len);
        self.files.insert(self.prev_file_id, file_entry);
        // assume that the link value is relatively small and simply add it into
        // the current content bundle in whole
        let content = IncomingContent {
            path: path.as_ref().to_path_buf(),
            kind: Kind::Link,
            file_id: self.prev_file_id,
            itempos: 0,
            contentpos: self.current_pos,
            size: link_len,
        };
        self.contents.push(content);
        self.current_pos += link_len;
        Ok(())
    }

    ///
    /// Adds a slice of a file to the archive, using the given name.
    ///
    /// Depending on the size of the slice and the content bundle so far, this
    /// may result in writing one or more manifest/content pairs to the output.
    ///
    /// Upon extraction, the file will have the name given and will have a
    /// length of `length` bytes. That is, only the slice is restored upon
    /// extraction.
    ///
    /// **Note:** Remember to call `finish()` when done adding content.
    ///
    pub fn add_file_slice<P: AsRef<Path>, S: Into<String>>(
        &mut self,
        path: P,
        name: S,
        parent: Option<u32>,
        offset: u64,
        length: u32,
    ) -> Result<(), Error> {
        self.prev_file_id += 1;
        let mut file_entry = Entry::with_name(name);
        file_entry.parent = parent;
        file_entry.size = Some(length as u64);
        self.files.insert(self.prev_file_id, file_entry);

        let mut itempos: u64 = offset;
        let mut size: u64 = length as u64;
        loop {
            if self.current_pos + size > BUNDLE_SIZE {
                let remainder = BUNDLE_SIZE - self.current_pos;
                // add a portion of the file to fill the bundle
                let content = IncomingContent {
                    path: path.as_ref().to_path_buf(),
                    kind: Kind::Slice(offset),
                    file_id: self.prev_file_id,
                    itempos,
                    contentpos: self.current_pos,
                    size: remainder,
                };
                self.contents.push(content);
                // insert the content and itemcontent rows and start a new
                // bundle, then continue with the current file
                self.process_contents(false)?;
                size -= remainder;
                itempos += remainder;
            } else {
                // the remainder of the file fits within this content bundle
                let content = IncomingContent {
                    path: path.as_ref().to_path_buf(),
                    kind: Kind::Slice(offset),
                    file_id: self.prev_file_id,
                    itempos,
                    contentpos: self.current_pos,
                    size,
                };
                self.contents.push(content);
                self.current_pos += size;
                break;
            }
        }
        Ok(())
    }

    //
    // Creates a content bundle based on the data collected so far, then
    // compresses it, produces a manifest to describe the entries in this
    // bundle, optionally encrypts everything, and finally writes to the output.
    //
    fn insert_content(&mut self, final_pair: bool) -> Result<(), Error> {
        if self.finished {
            return Err(Error::Usage(
                "cannot add content after finish() has been called".into(),
            ));
        }
        // Allocate a buffer for the compressed data, reusing it each time. For
        // small data sets this makes no observable difference, but for large
        // data sets (e.g. Linux kernel), it makes a huge difference.
        let mut content: Vec<u8> = if let Some(mut buf) = self.buffer.take() {
            buf.clear();
            buf
        } else {
            Vec::with_capacity(BUNDLE_SIZE as usize)
        };

        // iterate through the file contents, compressing to the buffer; each
        // encoder consumes and returns the underlying buffer so it can be reused
        content = match self.options.compression {
            Compression::ZStandard => {
                let mut encoder = zstd::stream::write::Encoder::new(content, 0)?;
                write_contents(&mut encoder, &self.contents)?;
                encoder.finish()?
            }
            #[cfg(feature = "xz")]
            Compression::Xz => {
                // level 6 is the liblzma default (good ratio/speed balance)
                let mut encoder = xz2::write::XzEncoder::new(content, 6);
                write_contents(&mut encoder, &self.contents)?;
                encoder.finish()?
            }
            Compression::None => {
                write_contents(&mut content, &self.contents)?;
                content
            }
        };

        // serialize everything to an in-memory buffer to allow for easier
        // encryption, in which we need to know the block size before writing
        // the encryption header to the file _before_ the encrypted block
        // (reader must know how many bytes to read)
        let mut output: Vec<u8> = if let Some(mut buf) = self.manifest.take() {
            buf.clear();
            buf
        } else {
            // add some capacity for the manifest entries
            Vec::with_capacity(content.len() / 2 * 3)
        };

        // create the manifest header
        let num_entries = (self.directories.len() + self.contents.len()) as u32;
        let header = make_manifest_header(num_entries, content.len(), self.options.compression)?;
        header.write_header(&mut output)?;

        // write all of the directory entries to the output
        for dir_entry in self.directories.iter() {
            let mut header = HeaderBuilder::new();
            add_directory_rows(dir_entry, &mut header)?;
            if self.options.metadata {
                add_metadata_rows(dir_entry, &mut header)?;
            }
            header.write_header(&mut output)?;
        }

        // serialize item contents, and their corresponding file entries, as a
        // single unit (files and symbolic links are handled the same)
        for content in self.contents.iter() {
            let file_entry = self
                .files
                .get(&content.file_id)
                .expect("internal error, missing file entry for item content");
            let mut header = HeaderBuilder::new();
            add_file_rows(file_entry, &mut header)?;
            if content.itempos == 0 {
                // optionally write the file size and metadata to the header,
                // but only if this is the first time this entry is being
                // written to a manifest (i.e. do not repeat later)
                if self.options.file_size {
                    add_size_row(file_entry, &mut header)?;
                }
                if self.options.metadata {
                    add_metadata_rows(file_entry, &mut header)?;
                }
            } else if content.kind.is_slice() {
                // slices may have a non-zero item position but we always need
                // to have the slice length written to the header
                add_size_row(file_entry, &mut header)?;
            }
            add_content_rows(content, &mut header)?;
            header.write_header(&mut output)?;
        }

        // write the compressed buffer to the output
        output.write_all(&content)?;

        // if encryption is enabled, replace the working buffer with the
        // encryption header (IV + cipher text size) followed by the encrypted
        // block of manifest + content; keeping the header as part of the
        // buffer, rather than writing it straight to the output, means it is
        // included in the ECC protection below when that is also enabled
        if let Some(ref secret) = self.secret_key {
            // bind this pair to the archive header, its position in the
            // archive, and whether it is the last pair (see FORMAT.md)
            let aad = pair_aad(&self.archive_header, self.pair_index, final_pair);
            let (cipher, nonce) = encrypt_data(&self.encryption, secret, output.as_slice(), &aad)?;
            self.pair_index += 1;
            let mut header = HeaderBuilder::new();
            header.add_bytes(TAG_INIT_VECTOR, &nonce)?;
            header.add_u32(TAG_ENCRYPTED_SIZE, cipher.len() as u32)?;
            let mut enc_output = Vec::with_capacity(cipher.len() + 32);
            header.write_header(&mut enc_output)?;
            enc_output.extend_from_slice(&cipher);
            output = enc_output;
        }

        // if ECC is enabled, write the parity data (and its small, duplicated
        // header) ahead of the pair bytes; this protects whatever was just
        // produced above, whether that is plain manifest+content or, when
        // encryption is enabled, the encryption header plus ciphertext
        #[cfg(feature = "ecc")]
        if self.ecc != Ecc::None {
            let ecc_bytes = write_ecc_block(
                &mut self.output,
                self.data_shards,
                self.parity_shards,
                &output,
            )?;
            self.bytes_written += ecc_bytes;
        }

        let mut cursor = std::io::Cursor::new(&output);
        io::copy(&mut cursor, &mut self.output)?;

        self.bytes_written += output.len() as u64;
        self.buffer = Some(content);
        self.manifest = Some(output);
        Ok(())
    }
}

// Serialize the archive header (magic, version, and header rows) to bytes.
fn build_archive_header(major: u8, rows: Option<HeaderBuilder>) -> Result<Vec<u8>, Error> {
    let mut output: Vec<u8> = vec![b'E', b'X', b'A', b'F', major, 1];
    if let Some(header) = rows {
        header.write_header(&mut output)?;
    } else {
        // an empty header is a header with zero entries
        output.write_all(&[0, 0])?;
    }
    Ok(output)
}

//
// Compute Reed-Solomon parity for `payload` and write the ECC block that
// precedes it in the archive: a small header (protected length and per-shard
// checksums), written twice back-to-back for resilience against localized
// corruption of that header, followed by the raw parity shard bytes. The
// caller is still responsible for writing `payload` itself immediately after.
//
// Returns the number of bytes written.
//
#[cfg(feature = "ecc")]
fn write_ecc_block<W: Write>(
    output: &mut W,
    data_shards: u8,
    parity_shards: u8,
    payload: &[u8],
) -> Result<u64, Error> {
    use reed_solomon_erasure::galois_8::ReedSolomon;

    let data_shards = data_shards as usize;
    let parity_shards = parity_shards as usize;
    let protected_len = payload.len();
    // ceil(protected_len / data_shards), never zero even for an empty payload
    let shard_size = protected_len.div_ceil(data_shards).max(1);

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(data_shards + parity_shards);
    for i in 0..data_shards {
        let start = i * shard_size;
        let mut shard = vec![0u8; shard_size];
        if start < protected_len {
            let end = (start + shard_size).min(protected_len);
            shard[..end - start].copy_from_slice(&payload[start..end]);
        }
        shards.push(shard);
    }
    for _ in 0..parity_shards {
        shards.push(vec![0u8; shard_size]);
    }

    let rs: ReedSolomon =
        ReedSolomon::new(data_shards, parity_shards).map_err(|e| Error::EccError(e.to_string()))?;
    rs.encode(&mut shards)
        .map_err(|e| Error::EccError(e.to_string()))?;

    // one CRC32 (4 bytes, big-endian) per shard, in shard order
    let mut checksums = Vec::with_capacity(shards.len() * 4);
    for shard in &shards {
        checksums.extend_from_slice(&crc32fast::hash(shard).to_be_bytes());
    }

    let mut header = HeaderBuilder::new();
    header.add_u32(TAG_ECC_PROTECTED_LEN, protected_len as u32)?;
    header.add_bytes(TAG_ECC_SHARD_CHECKSUMS, &checksums)?;
    let mut header_bytes = Vec::new();
    header.write_header(&mut header_bytes)?;

    let mut written: u64 = 0;
    // write the header twice, each copy prefixed with its own length so a
    // reader can locate the second copy even if the first fails to parse
    for _ in 0..2 {
        let len = header_bytes.len() as u16;
        output.write_all(&len.to_be_bytes())?;
        output.write_all(&header_bytes)?;
        written += 2 + header_bytes.len() as u64;
    }
    for shard in shards.iter().skip(data_shards) {
        output.write_all(shard)?;
        written += shard.len() as u64;
    }
    Ok(written)
}

///
/// Builds a header consisting of 3-tuples, one value at a time.
///
struct HeaderBuilder {
    buffer: Vec<u8>,
    row_count: u16,
}

impl HeaderBuilder {
    /// Create an empty header builder.
    fn new() -> Self {
        Self {
            buffer: vec![],
            row_count: 0,
        }
    }

    /// Add a single u8 value to the header.
    fn add_u8(&mut self, tag: u16, value: u8) -> Result<(), Error> {
        let tag_bytes = u16::to_be_bytes(tag);
        self.buffer.write_all(&tag_bytes)?;
        self.buffer.write_all(&[0, 1, value])?;
        self.row_count += 1;
        Ok(())
    }

    /// Add a single u16 value to the header.
    fn add_u16(&mut self, tag: u16, value: u16) -> Result<(), Error> {
        if value < 256 {
            self.add_u8(tag, value as u8)
        } else {
            let tag_bytes = u16::to_be_bytes(tag);
            self.buffer.write_all(&tag_bytes)?;
            self.buffer.write_all(&[0, 2])?;
            let value_bytes = u16::to_be_bytes(value);
            self.buffer.write_all(&value_bytes)?;
            self.row_count += 1;
            Ok(())
        }
    }

    /// Add a single u32 value to the header.
    fn add_u32(&mut self, tag: u16, value: u32) -> Result<(), Error> {
        if value < 65_536 {
            self.add_u16(tag, value as u16)
        } else {
            let tag_bytes = u16::to_be_bytes(tag);
            self.buffer.write_all(&tag_bytes)?;
            self.buffer.write_all(&[0, 4])?;
            let value_bytes = u32::to_be_bytes(value);
            self.buffer.write_all(&value_bytes)?;
            self.row_count += 1;
            Ok(())
        }
    }

    /// Add a single u64 value to the header.
    fn add_u64(&mut self, tag: u16, value: u64) -> Result<(), Error> {
        if value < 4_294_967_296 {
            self.add_u32(tag, value as u32)
        } else {
            let tag_bytes = u16::to_be_bytes(tag);
            self.buffer.write_all(&tag_bytes)?;
            self.buffer.write_all(&[0, 8])?;
            let value_bytes = u64::to_be_bytes(value);
            self.buffer.write_all(&value_bytes)?;
            self.row_count += 1;
            Ok(())
        }
    }

    /// Add a single i32 value to the header.
    fn add_i32(&mut self, tag: u16, value: i32) -> Result<(), Error> {
        let tag_bytes = u16::to_be_bytes(tag);
        self.buffer.write_all(&tag_bytes)?;
        self.buffer.write_all(&[0, 4])?;
        let value_bytes = i32::to_be_bytes(value);
        self.buffer.write_all(&value_bytes)?;
        self.row_count += 1;
        Ok(())
    }

    /// Add a single i64 value to the header.
    fn add_i64(&mut self, tag: u16, value: i64) -> Result<(), Error> {
        if (-2_147_483_648..=2_147_483_647).contains(&value) {
            self.add_i32(tag, value as i32)
        } else {
            let tag_bytes = u16::to_be_bytes(tag);
            self.buffer.write_all(&tag_bytes)?;
            self.buffer.write_all(&[0, 8])?;
            let value_bytes = i64::to_be_bytes(value);
            self.buffer.write_all(&value_bytes)?;
            self.row_count += 1;
            Ok(())
        }
    }

    /// Add a variable length string to the header.
    fn add_str(&mut self, tag: u16, value: &str) -> Result<(), Error> {
        // the value is almost certainly not going to be this long
        if value.len() > 65535 {
            return Err(Error::InternalError("add_str value too long".into()));
        }
        let tag_bytes = u16::to_be_bytes(tag);
        self.buffer.write_all(&tag_bytes)?;
        let value_bytes = value.as_bytes();
        let value_len = u16::to_be_bytes(value_bytes.len() as u16);
        self.buffer.write_all(&value_len)?;
        self.buffer.write_all(value_bytes)?;
        self.row_count += 1;
        Ok(())
    }

    /// Add a variable length slice of bytes to the header.
    fn add_bytes(&mut self, tag: u16, value: &[u8]) -> Result<(), Error> {
        // the value is almost certainly not going to be this long
        if value.len() > 65535 {
            return Err(Error::InternalError("add_bytes value too long".into()));
        }
        let tag_bytes = u16::to_be_bytes(tag);
        self.buffer.write_all(&tag_bytes)?;
        let value_len = u16::to_be_bytes(value.len() as u16);
        self.buffer.write_all(&value_len)?;
        self.buffer.write_all(value)?;
        self.row_count += 1;
        Ok(())
    }

    /// Write the header to the given output.
    fn write_header<W: Write>(&self, mut output: W) -> Result<(), Error> {
        let row_count = u16::to_be_bytes(self.row_count);
        output.write_all(&row_count)?;
        output.write_all(&self.buffer)?;
        Ok(())
    }
}

// Build the manifest header and write the bytes to the output.
// Write the raw (uncompressed) bytes of every incoming content item into the
// given writer, which is typically a compression encoder wrapping the content
// buffer. Files and symbolic links are handled the same way.
//
// The number of bytes written for each item must match the size recorded when
// the item was added, otherwise the content positions of every subsequent item
// in the bundle would be wrong; a file that has shrunk (or a link that has
// changed) since being added results in an `Error::ShortRead`.
fn write_contents<W: Write>(writer: &mut W, contents: &[IncomingContent]) -> Result<(), Error> {
    for item in contents.iter() {
        let actual = match item.kind {
            Kind::Link => {
                let value = read_link(&item.path)?;
                if value.len() as u64 == item.size {
                    writer.write_all(&value)?;
                }
                value.len() as u64
            }
            _ => {
                // files and slices of files are handled the same
                let mut input = fs::File::open(&item.path).with_path(&item.path)?;
                input
                    .seek(SeekFrom::Start(item.itempos))
                    .with_path(&item.path)?;
                let mut chunk = input.take(item.size);
                // errors here may come from either reading the input or
                // writing to the encoder, but the former is far more likely
                io::copy(&mut chunk, writer).with_path(&item.path)?
            }
        };
        if actual != item.size {
            return Err(Error::ShortRead {
                path: item.path.clone(),
                expected: item.size,
                actual,
            });
        }
    }
    Ok(())
}

fn make_manifest_header(
    num_entries: u32,
    block_size: usize,
    compression: Compression,
) -> Result<HeaderBuilder, Error> {
    let mut header = HeaderBuilder::new();
    header.add_u32(TAG_NUM_ENTRIES, num_entries)?;
    // a value of "none" is the default and is elided from the header
    if compression != Compression::None {
        header.add_u8(TAG_COMP_ALGO, compression.into())?;
    }
    // block size will never larger than 2^32 bytes
    header.add_u32(TAG_BLOCK_SIZE, block_size as u32)?;
    Ok(header)
}

// Inject the metadata rows into the header.
fn add_metadata_rows(entry: &Entry, header: &mut HeaderBuilder) -> Result<(), Error> {
    if let Some(mode) = entry.mode {
        header.add_u32(TAG_UNIX_MODE, mode)?;
    }
    if let Some(attrs) = entry.attrs {
        header.add_u32(TAG_FILE_ATTRS, attrs)?;
    }
    if let Some(mt) = entry.mtime {
        header.add_i64(TAG_MODIFY_TIME, mt.timestamp())?;
    }
    if let Some(ct) = entry.ctime {
        header.add_i64(TAG_CREATE_TIME, ct.timestamp())?;
    }
    if let Some(at) = entry.atime {
        header.add_i64(TAG_ACCESS_TIME, at.timestamp())?;
    }
    if let Some(ref username) = entry.user {
        header.add_str(TAG_USER_NAME, username)?;
    }
    if let Some(ref groupname) = entry.group {
        header.add_str(TAG_GROUP_NAME, groupname)?;
    }
    if let Some(uid) = entry.uid {
        header.add_u32(TAG_USER_ID, uid)?;
    }
    if let Some(gid) = entry.gid {
        header.add_u32(TAG_GROUP_ID, gid)?;
    }
    Ok(())
}

// Build the directory entry header and write the bytes to the output.
fn add_directory_rows(entry: &Entry, header: &mut HeaderBuilder) -> Result<(), Error> {
    if let Some(dir_id) = entry.dir_id {
        header.add_u32(TAG_DIRECTORY_ID, dir_id)?;
    } else {
        return Err(Error::InternalError("dir_id was missing".into()));
    }
    header.add_str(TAG_NAME, &entry.name)?;
    if let Some(parent) = entry.parent {
        header.add_u32(TAG_PARENT, parent)?;
    }
    Ok(())
}

// Add the header rows for the file/link entry to the header builder.
fn add_file_rows(entry: &Entry, header: &mut HeaderBuilder) -> Result<(), Error> {
    if entry.is_link {
        // symbolic links have the SL tag instead of the NM tag
        header.add_str(TAG_SYM_LINK, &entry.name)?;
    } else {
        header.add_str(TAG_NAME, &entry.name)?;
    }
    if let Some(parent) = entry.parent {
        header.add_u32(TAG_PARENT, parent)?;
    }
    Ok(())
}

// Add the header row for the file/link size, if set, to the header builder.
fn add_size_row(entry: &Entry, header: &mut HeaderBuilder) -> Result<(), Error> {
    if let Some(size) = entry.size {
        header.add_u64(TAG_FILE_SIZE, size)?;
    }
    Ok(())
}

// Add the header rows for the item content to the header builder.
fn add_content_rows(
    item_content: &IncomingContent,
    header: &mut HeaderBuilder,
) -> Result<(), Error> {
    match item_content.kind {
        Kind::Slice(offset) => {
            // slices will be extracted as their own file, so the recorded item
            // position must be adjusted based on the starting offset
            header.add_u64(TAG_ITEM_POS, item_content.itempos - offset)?;
        }
        _ => {
            header.add_u64(TAG_ITEM_POS, item_content.itempos)?;
        }
    }
    // content position will never more than 2^32 bytes
    header.add_u32(TAG_CONTENT_POS, item_content.contentpos as u32)?;
    // size of content will never more than 2^32 bytes
    header.add_u32(TAG_ITEM_SIZE, item_content.size as u32)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_header_builder_empty() -> Result<(), Error> {
        let builder = HeaderBuilder::new();
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 2);
        assert_eq!(output[..], [0, 0]);
        Ok(())
    }

    #[test]
    fn test_header_builder_down_i64() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_i64(0x1234, 101)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 10);
        assert_eq!(output[..], [0, 1, 0x12, 0x34, 0, 4, 0, 0, 0, 101]);
        Ok(())
    }

    #[test]
    fn test_header_builder_i64_full() -> Result<(), Error> {
        // the values used here are all too large to be squashed down
        let mut builder = HeaderBuilder::new();
        builder.add_i64(0x1234, i64::MAX)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 14);
        assert_eq!(
            output[..],
            [
                0, 1, 0x12, 0x34, 0, 8, 127, 255, 255, 255, 255, 255, 255, 255
            ]
        );

        let mut builder = HeaderBuilder::new();
        builder.add_i64(0x1234, i64::MIN)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 14);
        assert_eq!(
            output[..],
            [0, 1, 0x12, 0x34, 0, 8, 128, 0, 0, 0, 0, 0, 0, 0]
        );
        Ok(())
    }

    #[test]
    fn test_header_builder_down_u64() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_u64(0x1234, 101)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 7);
        assert_eq!(output[..], [0, 1, 0x12, 0x34, 0, 1, 101]);
        Ok(())
    }

    #[test]
    fn test_header_builder_down_i32() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_i32(0x1234, 101)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 10);
        assert_eq!(output[..], [0, 1, 0x12, 0x34, 0, 4, 0, 0, 0, 101]);
        Ok(())
    }

    #[test]
    fn test_header_builder_u8() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_u8(0x1234, 255)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 7);
        assert_eq!(output[..], [0, 1, 0x12, 0x34, 0, 1, 255]);
        Ok(())
    }

    #[test]
    fn test_header_builder_u16() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_u16(0x1234, 65_535)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 8);
        assert_eq!(output[..], [0, 1, 0x12, 0x34, 0, 2, 255, 255]);
        Ok(())
    }

    #[test]
    fn test_header_builder_u32() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_u32(0x1234, 4_294_967_295)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 10);
        assert_eq!(output[..], [0, 1, 0x12, 0x34, 0, 4, 255, 255, 255, 255]);
        Ok(())
    }

    #[test]
    fn test_header_builder_u64() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_u64(0x1234, 4_294_967_297)?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 14);
        assert_eq!(output[..], [0, 1, 0x12, 0x34, 0, 8, 0, 0, 0, 1, 0, 0, 0, 1]);
        Ok(())
    }

    #[test]
    fn test_header_builder_str() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_str(0x1234, "foobar")?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 12);
        assert_eq!(
            output[..],
            [0, 1, 0x12, 0x34, 0, 6, b'f', b'o', b'o', b'b', b'a', b'r']
        );
        Ok(())
    }

    #[test]
    fn test_header_builder_bytes() -> Result<(), Error> {
        let mut builder = HeaderBuilder::new();
        builder.add_bytes(0x1234, "foobar".as_bytes())?;
        let mut output: Vec<u8> = vec![];
        builder.write_header(&mut output)?;
        assert_eq!(output.len(), 12);
        assert_eq!(
            output[..],
            [0, 1, 0x12, 0x34, 0, 6, b'f', b'o', b'o', b'b', b'a', b'r']
        );
        Ok(())
    }

    pub fn blake3_from_file(infile: &Path) -> io::Result<String> {
        let mut file = fs::File::open(infile)?;
        let mut hasher = blake3::Hasher::new();
        io::copy(&mut file, &mut hasher)?;
        let digest = hasher.finalize();
        Ok(format!("{}", digest).to_lowercase())
    }

    #[test]
    fn test_create_archive_big_content() -> Result<(), Error> {
        // add a file that is larger than the BUNDLE_SIZE when configured for
        // testing (2048 bytes), forcing a different code path for add_file()
        //
        // create the archive
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.add_file("test/fixtures/IMG_0385.JPG", None)?;
        assert_eq!(builder.bytes_written(), 19541);
        builder.finish()?;

        // extract the archive and verify everything
        let mut reader = super::reader::from_file(&archive)?;
        reader.extract_all(outdir.path())?;
        let actual = blake3_from_file(outdir.path().join("IMG_0385.JPG").as_path())?;
        assert_eq!(
            actual,
            "eb32e7014330a92a93dd81e3214605816b6a96533fca9f302f5fb1ca453130cd"
        );

        Ok(())
    }

    #[test]
    fn test_create_archive_no_compression() -> Result<(), Error> {
        // exercise the Compression::None path, including the elided CA tag in
        // the manifest header and the reader defaulting to "none"
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let options = Options::new().compression(Compression::None);
        let mut builder = super::writer::Writer::with_options(output, options)?;
        builder.add_file("test/fixtures/IMG_0385.JPG", None)?;
        builder.finish()?;

        let mut reader = super::reader::from_file(&archive)?;
        reader.extract_all(outdir.path())?;
        let actual = blake3_from_file(outdir.path().join("IMG_0385.JPG").as_path())?;
        assert_eq!(
            actual,
            "eb32e7014330a92a93dd81e3214605816b6a96533fca9f302f5fb1ca453130cd"
        );

        Ok(())
    }

    #[cfg(feature = "xz")]
    #[test]
    fn test_create_archive_xz() -> Result<(), Error> {
        // round-trip a file larger than the test BUNDLE_SIZE using XZ, which
        // forces content to be split across multiple bundles
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let options = Options::new().compression(Compression::Xz);
        let mut builder = super::writer::Writer::with_options(output, options)?;
        builder.add_file("test/fixtures/IMG_0385.JPG", None)?;
        builder.finish()?;

        let mut reader = super::reader::from_file(&archive)?;
        reader.extract_all(outdir.path())?;
        let actual = blake3_from_file(outdir.path().join("IMG_0385.JPG").as_path())?;
        assert_eq!(
            actual,
            "eb32e7014330a92a93dd81e3214605816b6a96533fca9f302f5fb1ca453130cd"
        );

        Ok(())
    }

    #[test]
    fn test_create_archive_file_slice() -> Result<(), Error> {
        // create the archive
        let outdir = tempdir()?;
        let archive = outdir.path().join("archive.exa");
        let output = std::fs::File::create(&archive)?;
        let options = Options::new().file_size(true);
        let mut builder = super::writer::Writer::with_options(output, options)?;
        builder.add_file_slice(
            "test/fixtures/IMG_0385.JPG",
            "5ba33678260abc495b6c77003ddab5cc613b9ba7",
            None,
            4096,
            8192,
        )?;
        assert_eq!(builder.bytes_written(), 6431);
        builder.finish()?;

        // verify the entry has the file (slice) size
        let reader = super::reader::Entries::new(&archive)?;
        let entries: Vec<u64> = reader
            .filter_map(|e| e.ok())
            .map(|e| e.size().unwrap_or(0))
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], 8192);

        // extract the archive and verify everything
        let mut reader = super::reader::from_file(&archive)?;
        reader.extract_all(outdir.path())?;
        let actual = blake3_from_file(
            outdir
                .path()
                .join("5ba33678260abc495b6c77003ddab5cc613b9ba7")
                .as_path(),
        )?;
        assert_eq!(
            actual,
            "2a3ac65bbc905b1419430b8df173e8e68beda5be541f6c1de5797b29428d2d24"
        );

        Ok(())
    }
    #[test]
    fn test_add_file_missing_names_path() -> Result<(), Error> {
        let outdir = tempdir()?;
        let missing = outdir.path().join("no_such_file.txt");
        let output = std::fs::File::create(outdir.path().join("archive.exa"))?;
        let mut builder = super::writer::Writer::new(output)?;
        match builder.add_file(&missing, None) {
            Err(Error::PathIOError { path, source }) => {
                assert_eq!(path, missing);
                assert_eq!(source.kind(), io::ErrorKind::NotFound);
            }
            other => panic!("expected PathIOError, got {:?}", other),
        }
        // the failed call should leave no trace in the archive
        assert!(builder.files.is_empty());
        assert!(builder.contents.is_empty());
        builder.finish()?;
        Ok(())
    }

    #[test]
    fn test_add_symlink_missing_names_path() -> Result<(), Error> {
        let outdir = tempdir()?;
        let missing = outdir.path().join("no_such_link");
        let output = std::fs::File::create(outdir.path().join("archive.exa"))?;
        let mut builder = super::writer::Writer::new(output)?;
        match builder.add_symlink(&missing, None) {
            Err(Error::PathIOError { path, .. }) => assert_eq!(path, missing),
            other => panic!("expected PathIOError, got {:?}", other),
        }
        Ok(())
    }

    #[test]
    fn test_file_removed_before_finish_names_path() -> Result<(), Error> {
        // file content is not read until the bundle is written, so a file that
        // disappears in the meantime must be reported by name
        let outdir = tempdir()?;
        let victim = outdir.path().join("vanishing.txt");
        std::fs::write(&victim, b"here today, gone tomorrow")?;
        let output = std::fs::File::create(outdir.path().join("archive.exa"))?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.add_file(&victim, None)?;
        std::fs::remove_file(&victim)?;
        match builder.finish() {
            Err(Error::PathIOError { path, source }) => {
                assert_eq!(path, victim);
                assert_eq!(source.kind(), io::ErrorKind::NotFound);
            }
            other => panic!("expected PathIOError, got {:?}", other),
        }
        Ok(())
    }

    #[test]
    fn test_file_truncated_before_finish_short_read() -> Result<(), Error> {
        // a file that shrinks after being added would otherwise silently
        // misalign the content of every subsequent entry in the bundle
        let outdir = tempdir()?;
        let victim = outdir.path().join("shrinking.txt");
        std::fs::write(&victim, vec![b'a'; 1000])?;
        let output = std::fs::File::create(outdir.path().join("archive.exa"))?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.add_file(&victim, None)?;
        std::fs::write(&victim, vec![b'a'; 100])?;
        match builder.finish() {
            Err(Error::ShortRead {
                path,
                expected,
                actual,
            }) => {
                assert_eq!(path, victim);
                assert_eq!(expected, 1000);
                assert_eq!(actual, 100);
            }
            other => panic!("expected ShortRead, got {:?}", other),
        }
        Ok(())
    }

    #[test]
    fn test_file_slice_beyond_eof_short_read() -> Result<(), Error> {
        let outdir = tempdir()?;
        let source = outdir.path().join("small.bin");
        std::fs::write(&source, vec![b'a'; 100])?;
        let output = std::fs::File::create(outdir.path().join("archive.exa"))?;
        let mut builder = super::writer::Writer::new(output)?;
        builder.add_file_slice(&source, "slice", None, 50, 100)?;
        match builder.finish() {
            Err(Error::ShortRead {
                path,
                expected,
                actual,
            }) => {
                assert_eq!(path, source);
                assert_eq!(expected, 100);
                assert_eq!(actual, 50);
            }
            other => panic!("expected ShortRead, got {:?}", other),
        }
        Ok(())
    }

    #[test]
    fn test_error_display_includes_path() {
        let err = Error::PathIOError {
            path: PathBuf::from("/some/where/file.txt"),
            source: io::Error::from(io::ErrorKind::NotFound),
        };
        assert!(err.to_string().contains("/some/where/file.txt"));
        let err = Error::ShortRead {
            path: PathBuf::from("/some/where/file.txt"),
            expected: 10,
            actual: 5,
        };
        assert!(err.to_string().contains("/some/where/file.txt"));
    }
}
