# Change Log

All notable changes to this project will be documented in this file.
This project adheres to [Semantic Versioning](http://semver.org/).
This file follows the convention described at
[Keep a Changelog](http://keepachangelog.com/en/1.0.0/).

## [4.1.0] - 2026-12-13
### Added
- `Error::PathIOError` carries the path of the file, directory, or symbolic
  link involved in a failed I/O operation, both when creating and when
  extracting an archive. Previously such failures were reported as a bare
  `Error::IOError` with no indication of which file was at fault.
- `Error::ShortRead` reports a file (or symbolic link) that yielded fewer
  bytes than expected, such as a file that was truncated after being added.

### Changed
- I/O errors involving a file system path are now reported as
  `Error::PathIOError` rather than `Error::IOError`; callers that inspect
  the `std::io::Error` (e.g. checking for `ErrorKind::NotFound`) should
  match on the new variant's `source` field as well.

### Fixed
- A file that shrank between being added to the `Writer` and its content
  being written to the archive silently corrupted the contents of every
  subsequent entry in the same bundle; this is now reported as
  `Error::ShortRead`. The same applies to a file slice that extends beyond
  the end of the file.
- `Writer::add_file()` and `Writer::add_symlink()` now return an error naming
  the path when the file or link cannot be read, rather than recording it as
  empty and failing later without context.

## [4.0.0] - 2026-12-08
This release writes encrypted archives in EXAF format version 3 (the crate
and format versions are numbered independently). Archives written by earlier
releases remain readable, but encrypted archives written by this release
cannot be read by earlier releases.

### Changed
- **Breaking format change for encrypted archives**: every encrypted
  manifest/content pair is now bound, via the AEAD associated data, to the
  exact archive header bytes, its zero-based index within the archive, and a
  flag marking the final pair. This detects truncation, reordering, removal,
  duplication, or splicing of encrypted pairs, and any modification of the
  archive header, none of which were detected before. Encrypted archives are
  now written as major format version 3, which older releases cannot read;
  encrypted archives written by older releases (versions 1 and 2) remain
  readable, without these protections.
- `Writer::finish()` on an encrypted archive always writes a final pair (which
  may be empty), so it must be called exactly once, after all content has been
  added; adding content afterward is an error.
- In a version 3 encrypted archive, the reader rejects any pair that is not
  encrypted, rather than accepting a possibly injected plain-text pair.
- The reader rejects a key derivation output length (`TL` row) other than 32
  before performing key derivation.
- Decryption failures now report `Error::AuthenticationFailed` rather than
  `Error::InternalError`.
- Upgraded dependencies: `aes-gcm` 0.11, `chacha20poly1305` 0.11, `argon2`
  0.6, `scrypt` 0.12, and `zstd` 0.14; removed the unused `rand_core`.

### Added
- New `Error` variants `AuthenticationFailed`, `TruncatedArchive`, and
  `UnencryptedBlock`.
- Documented the format's post-quantum security posture in `FORMAT.md` and
  `README.md`.

## [3.2.0] - 2026-09-19
### Added
- Optional **Reed-Solomon erasure coding** ("self-healing"), allowing an
  archive to repair itself if some of its bytes are later corrupted (e.g. bit
  rot on long-term storage media). Gated behind the new `ecc` crate feature
  (off by default), which pulls in the `reed-solomon-erasure` and `crc32fast`
  crates. Enabled via the new `Writer::enable_ecc(data_shards, parity_shards)`
  method or the `create` CLI subcommand's new `--ecc-data-shards`/
  `--ecc-parity-shards` options (both required together); there are no
  predefined "levels" -- any non-zero shard counts are accepted, so long as
  their sum fits within the underlying `GF(2^8)` field (at most 256).
- Protection is applied per manifest/content pair, over whatever bytes are
  actually written to the archive -- so it works the same whether or not the
  pair is also encrypted, repairing corrupted ciphertext without needing a
  passphrase. Self-healing is transparent to callers: `Reader`/`Entries`
  verify and, if necessary, reconstruct corrupted shards automatically before
  parsing a manifest.
- New `Reader::is_ecc_enabled()` and `Entries::is_ecc_enabled()` to check
  whether an archive was written with ECC.
- New public `Ecc` enum and `Error` variants (`UnsupportedEccAlgo`,
  `InvalidEccParams`, `EccError`, `EccUnrecoverable`).
- New archive header rows `EC` (ECC algorithm), `ED` (data shard count), and
  `EP` (parity shard count), plus a new per-pair ECC block (rows `PL`, `SC`)
  preceding each manifest/content pair when enabled. See `FORMAT.md`, now at
  format version **2.0**, for details.
### Changed
- An archive written with ECC enabled now reports archive format major
  version `2` instead of `1`. This is intentional: unlike earlier additions,
  the ECC block changes the archive's byte layout rather than adding a row to
  an existing header, so an older reader (or one built without the `ecc`
  feature) could otherwise misparse it instead of failing cleanly. Such a
  reader now rejects the archive outright with `Error::UnsupportedVersion`.
  Archives that do not use ECC are written exactly as before, as version `1`.

## [3.1.0] - 2026-06-21
### Added
- Optional **XZ** (LZMA2) content compression as an alternative to Zstandard,
  selectable via `Options::compression`. Gated behind the `xz` crate feature
  (off by default) so the liblzma dependency is only pulled in when needed. The
  archive format records this as compression algorithm (`CA`) value `2`.
- The `Compression` enum is now part of the public API, and `Compression::None`
  is selectable to store content uncompressed (the `CA` row is elided, and the
  reader defaults an absent `CA` row to _none_).
- Optional **scrypt** key derivation as an alternative to Argon2id, selectable
  via `KeyDerivation::Scrypt` in `Writer::enable_encryption`. Gated behind the
  `scrypt` crate feature (off by default). The archive format records this as
  key derivation algorithm (`KD`) value `2`. For scrypt the shared cost rows are
  reinterpreted as `log2(N)`, block size `r`, and parallelism `p`, with their
  own bounds enforced to guard against resource-exhaustion when reading an
  untrusted archive.

## [3.0.0] - 2026-06-19
### Added
- Support for the **ChaCha20-Poly1305** AEAD cipher as an alternative to
  AES256-GCM, selectable via `Writer::enable_encryption` or the new
  `--cipher` option of the `create` CLI subcommand. The archive format records
  this as encryption algorithm (`EA`) value `2`.
### Security
- Prevent symlink-based path traversal during extraction. A malicious archive
  could plant a symbolic link entry and then write files "through" it to
  locations outside the destination directory; extraction now refuses to
  traverse or overwrite symbolic links.
- Bound Zstandard decompression by the size declared in the manifest to guard
  against decompression bombs.
- Reject a declared content/block size larger than the bytes remaining in the
  archive before allocating, so a tiny crafted file cannot force a
  multi-gigabyte allocation.
- Clamp the Argon2 key-derivation parameters (memory, time, parallelism, and
  tag length) read from the archive header before deriving the key, preventing
  a memory/CPU exhaustion denial-of-service when opening an encrypted archive.
- Validate the AES-256-GCM key and nonce lengths, returning an error instead of
  panicking on a malformed encryption header.
- Avoid panics when parsing malformed archive headers containing empty, short,
  or odd-length values.
### Changed
- **BREAKING:** The public `Error`, `Encryption`, and `KeyDerivation` enums are
  now annotated `#[non_exhaustive]`, so downstream `match` expressions must
  include a wildcard arm. This is a breaking change under Rust semver and
  requires a major version bump, but it allows future error variants, ciphers,
  and key-derivation functions to be added without further breakage.
- Added the `Error::UnsafePath`, `Error::DecompressionBomb`, and
  `Error::InvalidKdfParams` variants, and the `Encryption::ChaCha20Poly1305`
  variant.

## [2.0.0] - 2026-04-10
### Changed
- **BREAKING:** `Entry` methods `user()` and `group()` return values changed
  from `Option<&String>` to `Option<&str>` to be more idiomatic.
- Updated `rand_core` dependency to latest release.

## [1.2.0] - 2025-05-01
### Changed
- Updated `rand_core` and `thiserror` dependencies to latest release.

## [1.1.1] - 2024-05-11
### Fixed
- File slices were missing the `LN` header row if the file offset was non-zero.
  In the case of file slices, they are treated as regular files.
- Added `Clone` and `Debug` to public enums and structs.

## [1.1.0] - 2024-05-11
### Added
- `content_size()` to return content block size limit.
- `bytes_written()` on `Writer` that is updated for each content block as it is written.
- `LN` header for for files and links whose value is their length in bytes.
### Changed
- Format is now version **1.1** with the addition of `LN` header row.

## [1.0.0] - 2024-05-09
### Changed
- Initial release
