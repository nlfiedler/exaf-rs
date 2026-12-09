# Exaf File Format

## Overview

The basic file structure starts with a header that describes the file, followed by a table-of-contents (hereafter called _manifest_), followed by the, usually compressed, file data (_content_). The manifest describes the directories, files, and symbolic links that are recorded in the content. The file and link entries have additional fields that indicate where their content is stored within the content block. At a minimum there will be a header followed by one manifest and content block, but it is possible to have multiple manifest/content pairs, one following immediately after the other.

| Section | Description |
| ------- | ----------- |
| Archive header | Magic number, version, optional attributes |
| ECC block | Optional Reed-Solomon parity data protecting the following manifest/content pair |
| Manifest | Information on directories, files, and symbolic links in the following block of content |
| Content | A large compressed blob of file data |
| ... | ECC block, Manifest, and Content may repeat as many times as needed |

The details of each portion of the archive are described in the sections below.

### Prior Art

There is nothing at all novel about the format described here, as it borrows heavily from other file formats and simply tries to make an appropriate set of tradeoffs. The primary sources of influence for this format are named below (in alphabetical order).

* [Pack](https://pack.ac): the manner in which it packs files into a content blob.
* [tar](https://en.wikipedia.org/wiki/Tar_(computing)): how it can easily append new content at the end of an existing file.
* [tardigrade](https://github.com/gnathoi/tardigrade): self-healing archives by means of Reed-Solomon erasure coding.
* [XAR](https://en.wikipedia.org/wiki/Xar_(archiver)): the basic overall structure and flexible metadata format.
* [ZIP](https://en.wikipedia.org/wiki/ZIP_(file_format)): the tag/size/data _extra fields_ which are described herein as _header rows_. This structure is more commonly known as [Type-length-value](https://en.wikipedia.org/wiki/Type–length–value).

### Objectives

The high-level objectives are as follows:

* It should be flexible, extensible, and support fields of various lengths.
* It should be easy to add content by simply appending to the end of the file.
* It should support recording metadata for files, directories, and symbolic links.
* It should support the best available compression algorithms.
* It should support encryption of all data using the best available standards-based algorithms.
* It should have as few limits as is reasonable (see [Limitations](#limitations) below).

### Considerations

At a high level, the overall container format found in Pack is very interesting. It places a hard dependency on a specific third party library (SQLite), and involves some very complex SQL queries, but it is fast and produces a small archive. However, relying on SQLite means you **must** have access to a good library in your preferred programming language that exposes every feature you need from SQLite to achieve good performance, and that can be a challenge.

When considering how to record metadata _without_ a container such as SQLite, there are a few data formats that are in wide use already. For instance, [XAR](https://en.wikipedia.org/wiki/Xar_(archiver)) uses XML which is flexible, humanly readable, and supports complex data types. An obvious alternative to XML is JSON, which is more compact and almost as expressive. In contrast, a binary format like EXIF uses _tag_, _type_, and _count_ to record all sorts of values very compactly, albeit sacrificing human readability. Another compact binary format is [CBOR](https://cbor.io), which is an Internet Standard and has wide language support. However, as observed with SQLite, finding a library for CBOR that is compliant with the standard can be difficult (_byte string_ support, for instance, is lacking in the one easy-to-use Rust crate that is still maintained).

In looking at both the overall file structure and the format of the metadata, the same problem was encountered: relying on a third party library is risky. Either the library does not support the necessary features, or the libraries available in your programming language are no longer maintained. For this reason, the overall file structure will be as described in the [Overview](#overview), and the metadata format will be [Type-length-value](https://en.wikipedia.org/wiki/Type–length–value), which is easy to implement, flexible, extensible, and adequately compact.

## Terminology

Rather than using the terms _type_, _length_, and _value_ to label the fields within the rows of the metadata, this document will instead use the terms **tag**, **size**, and **value**. Both EXIF and Zip use the term _tag_ instead of _type_ for the field in the data row that describes what the value represents, and _tag_ is a less overloaded term than _type_. As for the term _size_, it was encountered early in the research phase (both Zip and Pack use this term) and has become ingrained into this document.

A **header** is a collection of data rows represented as _tag_/_size_/_value_ tuples. A header is like a table of rows of data, except that each row can have different types of values, and therefore different lengths, so using the term _table_ would be misleading.

A **manifest** is a collection of **headers** that describe the files, directories, and symbolic links stored within the archive.

## Headers

Nearly all metadata is represented with a _header_ that consists of rows of **tag**, **size**, and **value**. A header starts with 2 bytes that indicate the number of rows. Each row has a 2-byte tag, a 2-byte size, and an N-byte value, where N may any integer from 0 to 65,535. An empty header is represented as two zero bytes, meaning there are zero rows in the header. A textual value **must** be UTF-8 encoded. An integer value _should_ be serialized to the smallest number of bytes. Tags and sizes will **always** be two bytes each, so the shortest possible row will be 4 bytes in length (2 + 2 + 0). Likewise, the longest possible row will be 2 + 2 + 65,535 bytes. Tags, sizes, and numeric values are stored in network byte order (Big Endian).

The order of rows in the header is **not** significant. A header should be treated as a dictionary of keys and values.

The purpose of _every_ row having a 2-byte tag and 2-byte size is to allow different implementations to be free to write out tags that are understood by that implementation, but not necessarily other implementations. As such, a reader might be given a file that contains unrecognized tags, and as such _should_ ignore anything it does not understand. With this basic structure in place, any reader can parse the bytes into a simple map of **tags** to **values** (in which the values are simply raw bytes), processing those tags the reader knows about and ignoring the rest.

A simple example follows, which contains 2 rows, one textual value and one numeric value. Offsets 0 and 1 indicate the number of rows, while row 1 starts at offset 2 and ends at offset 14, and row 2 starts at offset 15 and ends at offset 19. This header describes a file whose name is `README.md` and it belongs in a directory whose unique identifier is `101`.

| Offset | Value  | Description |
| ------ | ------ | ----------- |
|      0 | `0x00` | High byte of 16-bit **number of rows** in header |
|      1 | `0x02` | Low byte of 16-bit **number of rows** in header |
|      2 | `N`    | High byte of 16-bit **tag** (letter _N_) |
|      3 | `M`    | Low byte of 16-bit **tag** (letter _M_) |
|      4 | `0x00` | High byte of 16-bit **size** of value in bytes |
|      5 | `0x09` | Low byte of 16-bit **size** of value in bytes |
|      6 | `R`    | First byte of the value |
|      7 | `E`    | Second byte of the value |
|      8 | `A`    | ... |
|      9 | `D`    | ... |
|     10 | `M`    | ... |
|     11 | `E`    | ... |
|     12 | `.`    | ... |
|     13 | `m`    | ... |
|     14 | `d`    | Last byte for the value of row 1 |
|     15 | `P`    | High byte of 16-bit tag (letter _P_) |
|     16 | `A`    | Low byte of 16-bit tag (letter _A_) |
|     17 | `0x00` | High byte of 16-bit size of value in bytes |
|     18 | `0x01` | Low byte of 16-bit size of value in bytes |
|     19 | `0x65` | The value, decimal number _101_ |

Throughout this document, any _value_ that is shown as text can be assumed to be UTF-8 encoded. In the example above, the `N` and `M` tags are the hexadecimal values `0x4e` and `0x4d`, respectively.

In the tables that detail the format in subsequent sections, the **Max Size** values indicate the maximum size of the row value. The purpose of this is to indicate the numeric precision for values that may be squashed to their smallest possible size. That is, what might normally be a 4-byte value can be written as a single byte if its value is less than 256. As such, the **size** of the value would be `0x0001` in the file but when parsed into memory it _should_ be a 32-bit number. The `PA` row in the example above is an example of this squashing: the directory identifier would normally be a 32-bit number, but since this value was `101` it was serialized as a single byte.

In the tables in subsequent sections, the **Type** labels are basically Rust types. A `u8` is an unsigned 8-bit integer and a `u32` is an unsigned 32-bit integer, while a `[u8]` is an array of unsigned 8-bit integers. A `str` is a UTF-8 encoded string.

## Archive header

Every Exaf archive starts with a magic number, version, and number of optional header rows.

| Offset | Value |
| ------ | ----- |
|      0 |  `E`  |
|      1 |  `X`  |
|      2 |  `A`  |
|      3 |  `F`  |
|      4 | `0x01`, `0x02`, or `0x03` |
|      5 | `0x01` |
|      6 | vary  |
|      7 | vary  |

* The first four bytes are the UTF-8 encoded characters `EXAF` which act as the _magic number_ value.
* Offsets 4 and 5 represent the **major** and **minor** version of the file format. The minor version is currently always `1`. The major version is `3` if the archive is [encrypted](#encryption) (whether or not ECC is enabled), `2` if the archive is not encrypted but was written with [ECC](#self-healing-ecc) enabled, and `1` otherwise. A reader that does not understand ECC blocks, or the associated data that binds encrypted pairs together, can then reject such an archive outright at this check, rather than misinterpreting the ECC block as a manifest header, or failing to decrypt with a confusing error. An archive that uses neither feature is unaffected and reports major version `1` as always. Readers should continue to accept encrypted archives with major version `1` or `2`, which were written before version `3` was introduced, and which are decrypted without any associated data (see [Associated Data](#associated-data)).
* Offsets 6 and 7 indicate the number of rows of tag/size/value tuples that follow.
    - If the archive header is empty, the bytes at offsets 6 and 7 will be `0`.

### Optional archive header rows

If the bytes at offsets 6 and 7 in the archive header are non-zero, then the rows after that may be as described in the table below.

| Tag  | Description                              | Max Size | Type   |
| ---- | ---------------------------------------- | -------- | ------ |
| `EA` | encryption algorithm (e.g. AES256-GCM)   |        1 | `u8`   |
| `KD` | key derivation algorithm (e.g. Argon2id) |        1 | `u8`   |
| `SA` | random salt used to derive the key       |     vary | `[u8]` |
| `TC` | optional number of iterations for KDF (_time cost_) | 4 | `u32` |
| `MC` | optional number of 1kb memory blocks for KDF (_memory cost_) | 4 | `u32` |
| `PC` | optional degree of parallelism for KDF (_parallelism cost_) | 4 | `u32` |
| `TL` | optional number of bytes of output for KDF (_tag length_) | 4 | `u32` |
| `EC` | ECC (error correction) algorithm (e.g. Reed-Solomon) | 1 | `u8` |
| `ED` | number of data shards used for ECC | 1 | `u8` |
| `EP` | number of parity shards used for ECC | 1 | `u8` |

The encryption related rows are described in detail in the [Encryption](#encryption) section. The ECC related rows are described in detail in the [Self-Healing (ECC)](#self-healing-ecc) section.

## Manifest and Content

The manifest and content start immediately after the archive header, or after the ECC block described in [Self-Healing (ECC)](#self-healing-ecc) when that feature is enabled. The manifest describes the directories, files, and symbolic links that are contained in whole or in part in the content block that follows. The main objective of having a content block is to combine as much file content as it takes to fill a large buffer and then compress it. Compression is typically more effective with larger blocks of data. As such, the implementation contained in this repository combines files until it fills an in-memory buffer that is **16 megabytes** in size. Larger sizes can also work, but the results are often less than 1 percent smaller.

Files that cannot fit within the remainder of a content block will be split into the next manifest/content pair. This is also true for very large files that exceed the size of the content block. The manifest entries will indicate what portion of a file is contained in the paired content block.

| Section | Description |
| ------- | ----------- |
| Manifest header | Small header of about 3 rows that describes the rest of the manifest |
| Directory entry | Optional directory entries that serve to contain other entries |
| File/link entry | Entry that describes a file or symbolic link, probably belonging to a directory above |
| Content | After possibly many directory/file/link entries, the content follows |

The number of directory, file, and symlink entries in the manifest is indicated by a value in the manifest header, as described below. The manifest header also indicates what compression algorithm was used to compress the content, as well as the size in bytes of the content block.

There may be more than one of these manifest/content pairs existing in the archive. The only indication is when the reader reaches the end of the file. This allows for easy appending of new manifest/content pairs without modifying the existing archive data.

When creating multiple manifest/content pairs, only the file entries that appear in that content need to be listed in the associated manifest. Similarly, parent directories that have already been recorded in a previous manifest do not need to be repeated in subsequent manifests. If a file is split across two or more content blocks, then its entry will appear in each associated manifest, since each entry will indicate which part of the file is stored in the associated content, and where within the content (as described below). It is sufficient to store the metadata only in the first manifest, rather than repeat that lengthy set of rows each time. The metadata only needs to be applied when the file is first created, and that will happen when the first content block containing a piece of that file is processed.

### Header

Each manifest starts with a small header that describes the rest of the manifest and the content. Following that short header will be one or more directory, file, or symlink entries, then finally the content.

| Tag  | Description                        | Max Size | Type  |
| ---- | ---------------------------------- | -------- | ----- |
| `NE` | number of entries in this manifest |        4 | `u32` |
| `CA` | compression algorithm              |        1 | `u8`  |
| `BS` | size of content in bytes           |        4 | `u32` |

The values for `CA` at this time are `0` for _none_, `1` for [Zstandard](http://facebook.github.io/zstd/), and `2` for [XZ](https://tukaani.org/xz/) (LZMA2). Zstandard makes for a good default since it is both fast and produces fairly small compressed content, while XZ trades speed for a higher compression ratio and is well suited to archival use. When creating an archive, rather than have a `CA` row whose value is `0` it is better to simply elide that row entirely as _none_ will be the default.

### Entries

Following the short manifest header are one or more _entry_ headers. The number of entries is specified in the `NE` row of the manifest header and will never exceed 4,294,967,295, which should be enough for most use cases. Keep in mind that the `NE` limit is **per manifest**, not the archive overall. In theory, the archive could be extremely large, with as many manifest/content pairs as necessary. The only limiting factor to the archive size is that unique identifiers for directories are limited to 32 bits, so at most an archive could have 4,294,967,295 directories (`0` is not a valid identifier).

* Directory entries are optional, but should appear before any entries that refer to them.
* Each directory entry is assigned a numeric identifier that is unique within the archive.
* All textual values are UTF-8 encoded, including directory, file, and symlink names.
* Full file paths are _not_ recorded to avoid the slash/backslash translation problem.
* References to parent directories are made using a unique identifier.
* If an entry has any date/time fields (e.g. _modified time_) then it is encoded using either a signed 32-bit integer or a signed 64-bit integer as seconds since the epoch, also known as [Unix time](https://en.wikipedia.org/wiki/Unix_time).
* Directory entries have a row with the tag `ID` that is their unique identifier.
* Symbolic links have a row with the tag `SL` that is the name of the link.
* Any entry that does not have an `ID` or an `SL` row is a normal file.

#### Directories

For the sake of compactness, and to avoid the slash/backslash path separator issue, directories in the archive are given unique numeric identifiers. That is, every full path appearing in the archive will have a unique identifier. Each entry _may_ have a `PA` header row that refers to the parent directory to which that the entry belongs. As such, it is helpful, if not practically required, that parent directories appear before those entries that refer to them. As such, a breadth-first traversal is the best approach when creating an archive from a directory tree.

However, parents are not required: an entry can simply exist at the top of the archive, which may be useful for collecting parts of files into an archive, without regard to any existing directory structure. In this case, the entry would _not_ have a `PA` row.

| Tag  | Max Size | Description                         | Required? | Type  |
| ---- | -------- | ----------------------------------- | --------- | ----- |
| `ID` |        4 | Unique identifier                   | yes       | `u32` |
| `NM` |   65,535 | name of directory                   | yes       | `str` |
| `PA` |        4 | identifier of parent directory      |           | `u32` |
| `MO` |        4 | Unix mode                           |           | `u32` |
| `FA` |        4 | Windows file attributes             |           | `u32` |
| `MT` |        8 | modification date/time as Unix time |           | `i64` |
| `CT` |        8 | creation date/time as Unix time     |           | `i64` |
| `AT` |        8 | access date/time as Unix time       |           | `i64` |
| `UN` |   65,535 | name of FS owner                    |           | `str` |
| `UI` |        4 | user identifier                     |           | `u32` |
| `GN` |   65,535 | name of FS group                    |           | `str` |
| `GI` |        4 | group identifier                    |           | `u32` |

Note that it is extremely unlikely that the `NM`, `UN`, and `GN` rows will have a length that is anywhere near the maximum of `65,535` -- this is merely the result of the row **size** being a 16-bit number.

#### Files

File entries will have this format:

| Tag  | Max Size | Description                         | Required? | Type  |
| ---- | -------- | ----------------------------------- | --------- | ----- |
| `NM` |   65,535 | name of file                        | yes       | `str` |
| `PA` |        4 | identifier of parent directory      |           | `u32` |
| `LN` |        8 | total length of file in bytes       |           | `u64` |
| `MO` |        4 | Unix mode                           |           | `u32` |
| `FA` |        4 | Windows file attributes             |           | `u32` |
| `MT` |        8 | modification date/time as Unix time |           | `i64` |
| `CT` |        8 | creation date/time as Unix time     |           | `i64` |
| `AT` |        8 | access date/time as Unix time       |           | `i64` |
| `UN` |   65,535 | name of FS owner                    |           | `str` |
| `UI` |        4 | user identifier                     |           | `u32` |
| `GN` |   65,535 | name of FS group                    |           | `str` |
| `GI` |        4 | group identifier                    |           | `u32` |

As with directories, the `NM`, `UN`, and `GN` rows will almost certainly be much shorter than 64kb.

As mentioned above, the `LN` and other metadata rows will likely only be present the first time the file appears in the archive, and should not be repeated in subsequent manifests if the file content spills over into another block.

#### Symbolic Links

Typically symbolic links do not have any metadata as it depends on the operating system, with FreeBSD being one such exception. If a link does have its own metadata, those values will be represented in the header in an identical manner to other directory and file entries.

| Tag  | Max Size | Description                    | Required? | Type  |
| ---- | -------- | ------------------------------ | --------- | ----- |
| `SL` |   65,535 | name of symbolic link          | yes       | `str` |
| `PA` |        4 | identifier of parent directory |           | `u32` |
| `LN` |        8 | length of link content         |           | `u64` |

Similar to files and directories, the `SL` row will almost certainly be much shorter than 64kb.

### Content

The entry headers above are enough to describe a file on disk but not where the content of the file can be found within the content block. As such, additional header rows are added to each symbolic link and file entry in the manifest that describe where the file content can be found in the content block that follows the manifest header.

| Tag  | Description                                   | Max Size | Type  |
| ---- | --------------------------------------------- | -------- | ----- |
| `IP` | item position: offset within file             |        8 | `u64` |
| `CP` | content position: offset within content block |        4 | `u32` |
| `SZ` | size in bytes of this piece of the file       |        4 | `u32` |

Typically an entire file will fit within a block, in which case its `IP` value will be `0` and its `SZ` value will equal the length of the file. The `CP` is the offset within the **uncompressed** content block where the file content can be found.

With these three values, files of any size can be recorded in the archive. Additionally, the content blocks can be filled to their maximum size by splitting files across blocks, ensuring the best results for compression of the content (hence, no need for bin packing files into content blocks).

There are no data encoders involved in this archive format. As such, file data is simply copied in to and out of the content block, without any translation. When the block is full, then it is compressed.

Symbolic link content is simply stored in the content block like any other file, however it should not be split across content blocks (the implementation in this repository assumes this to be the case). Storing the entire link content in a single block may result in a content block being slightly larger than its ideal _maximum_ but that is not in any way a limitation: the content block size can be very large if that is helpful. The 16 megabyte target size is just a target, not a rule.

Zero-length files will have a `SZ` of `0` and thus no data within the block.

A simple example of a file entry in the manifest that describes where the content is stored in the content block follows, which contains 5 rows of values. First is the name (`NM`), then its parent directory (`PA`), then the offset within the file where the content came from (`IP`), followed by the position within the (uncompressed) content block where the data resides (`CP`), and finally the size in bytes of the file part (`SZ`).

| Offset | Value  | Description |
| ------ | ------ | ----------- |
|      0 | `0x00` | Number of rows (high byte) |
|      1 | `0x05` | Number of rows (low byte) |
|      2 | `N`    | Tag (high byte) |
|      3 | `M`    | Tag (low byte) |
|      4 | `0x00` | Size (high byte) |
|      5 | `0x09` | Size (low byte) |
|      6 | `R`    | Value |
|      7 | `E`    | . |
|      8 | `A`    | . |
|      9 | `D`    | . |
|     10 | `M`    | . |
|     11 | `E`    | . |
|     12 | `.`    | . |
|     13 | `m`    | . |
|     14 | `d`    | . |
|     15 | `P`    | Tag (high byte) |
|     16 | `A`    | Tag (low byte) |
|     17 | `0x00` | Size (high byte) |
|     18 | `0x01` | Size (low byte) |
|     19 | `0x65` | value |
|     20 | `I`    | Tag (high byte) |
|     21 | `P`    | Tag (low byte) |
|     22 | `0x00` | Size (high byte) |
|     23 | `0x01` | Size (low byte) |
|     24 | `0x00` | value |
|     25 | `C`    | Tag (high byte) |
|     26 | `P`    | Tag (low byte) |
|     27 | `0x00` | Size (high byte) |
|     28 | `0x02` | Size (low byte) |
|     29 | `0x01` | Value |
|     30 | `0x0f` | . |
|     31 | `S`    | Tag (high byte) |
|     32 | `Z`    | Tag (low byte) |
|     33 | `0x00` | Size (high byte) |
|     34 | `0x02` | Size (low byte) |
|     35 | `0x10` | Value |
|     36 | `0xab` | . |

Note that an `IP` row _could_ have a 64-bit value, but here it's recorded as a single zero, saving several bytes. Same for the `CP` and `SZ` row values. The number squashing may look confusing but it helps in the long run.

## Encryption

Encryption in the archive is applied on a per manifest/content pair basis. That is, the initial archive header remains the same, with the addition of header rows that describe the encryption. After the archive header, the encrypted content will follow, preceded by a short header. In an encrypted archive with major version `3`, **every** manifest/content pair must be encrypted, and a reader must reject any pair that is not, since such a pair could have been inserted by anyone. (Older versions of this format permitted mixing encrypted and unencrypted pairs.)

An encrypted manifest is distinguished by the presence of a header row with the tag `ES` (_encrypted size_). Otherwise, it is safe to assume that the manifest and content are not encrypted.

As a reminder, the archive header rows related to encryption are as follows:

| Tag  | Description                              | Max Size | Type   |
| ---- | ---------------------------------------- | -------- | ------ |
| `EA` | encryption algorithm (e.g. AES256-GCM)   |        1 | `u8`   |
| `KD` | key derivation algorithm (e.g. Argon2id) |        1 | `u8`   |
| `SA` | random salt used to derive the key       |     vary | `[u8]` |
| `TC` | optional number of iterations for KDF (_time cost_) | 4 | `u32` |
| `MC` | optional number of 1kb memory blocks for KDF (_memory cost_) | 4 | `u32` |
| `PC` | optional degree of parallelism for KDF (_parallelism cost_) | 4 | `u32` |
| `TL` | optional number of bytes of output for KDF (_tag length_) | 4 | `u32` |

The values for `EA` at this time are `0` for _none_, `1` for the **AES256-GCM AEAD** cipher, and `2` for the **ChaCha20-Poly1305 AEAD** cipher. Similarly, the `KD` can be `0` for _none_, `1` for the **Argon2id** key derivation function (KDF), and `2` for the **scrypt** KDF. When creating an archive, rather than have `EA` or `KD` rows whose values are `0` it is better to simply elide the rows entirely as _none_ will be the default.

Both AES256-GCM and ChaCha20-Poly1305 use a 32-byte key and a 12-byte nonce, so the surrounding format (the `SA`, `TL`, and `IV` rows) is identical regardless of which cipher is chosen.

The `SA` value length may vary but it will likely be around 16 bytes. The salt is stored as raw bytes, so if your library generates an encoded form (such as base64), you must decode it before storing in the `SA` header row.

The three optional _cost_ rows are given as parameters to the key-derivation function. For **Argon2id**, the `TC` value indicates the number of iterations, the `MC` value indicates the number of 1 kilobyte memory blocks to be used, and the `PC` value indicates the degree of parallelism. The **default** value for `TC` is `2`, the **default** for `MC` is `19,456`, and the **default** for `PC` is `1`. These defaults are recommended in OWASP's [password storage cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) and are the defaults in the [argon2](https://docs.rs/argon2/latest/argon2/) Rust crate.

Because the cost rows are simply raw `u32` values, each KDF is free to interpret them as needed. For **scrypt**, the `TC` value is reinterpreted as `log2(N)` (the base-2 logarithm of the CPU/memory cost parameter `N`), the `MC` value as the block size `r`, and the `PC` value as the parallelism `p`. The **defaults** for scrypt are `TC` = `15` (so `N` = 32,768), `MC` = `8`, and `PC` = `1`. A reader must reject parameters that would require an unreasonable amount of memory; scrypt's working memory is approximately `128 * r * N` bytes.

The `TL` row is a value that may be referred to as either the _output length_ or _tag length_, which indicates the number of bytes of desired output from the key derivation function. The **default** in the Argon2 Rust crate is `32` and as such is the default for this format. For both of the currently defined ciphers (`EA` values `1` and `2`) the `TL` value **must** be `32`, as each requires a 256-bit key; a reader should reject any other value rather than attempt decryption. Any cipher added to this format in the future should likewise use a key of at least 256 bits, for the reasons given in [Post-Quantum Considerations](#post-quantum-considerations).

The basic flow of encryption works like so:

1. A password is used to derive a secret key using a KDF, typically with a random salt.
1. The derived key is used to perform symmetric-key encryption on the entire manifest/content pair.
1. Each manifest/content pair will be encrypted with the secret key and a unique nonce, along with the [associated data](#associated-data) for that pair.
1. The nonce and size of the cipher text (encrypted data) is stored in a small header that precedes the encrypted data.
1. The final pair of the archive is marked as such in its associated data. A writer always emits a final pair when finishing an encrypted archive, even if it has no entries (zero entries and an empty content block).

Similarly, decryption works in this manner:

1. Use the provided password and the salt read from the archive header to derive the secret key.
1. Read the nonce from the encryption header (the `IV` row in the header described below).
1. Read the encrypted data (the number of bytes is indicated in the `ES` header row).
1. Construct the associated data for the pair, which depends upon whether the end of the archive has been reached.
1. Use the secret key, nonce, and associated data to decrypt and authenticate the cipher text.
1. The decrypted data is the original manifest and content pair.
1. If the end of the archive is reached without having decrypted the final pair, the archive has been truncated and the reader must report an error.

All of this can easily be done in memory since the content block is typically less than 16mb and the manifest _should_ be much smaller than the content. Even a 64mb block is still very small compared to the memory found in modern computers. Note that it will help _significantly_ to allocate a large memory buffer and reuse it during the entire process.

### Header

As alluded to above, an encrypted archive will have both the manifest and its content encrypted as a single _message_, typically **much** smaller than the limits imposed by the encryption algorithm. The cipher text will be preceded by a header that provides the nonce described above and the number of bytes to read after the header to get the entire encrypted block of data.

| Tag  | Description                   | Max Size | Type   |
| ---- | ----------------------------- | -------- | ------ |
| `IV` | initialization vector (nonce) |     vary | `[u8]` |
| `ES` | byte size of the cipher text  |        4 | `u32`  |

The `IV` data will typically be 12 to 16 bytes in length.

As alluded to above, the `ES` value will typically be smaller than 16mb due to compression.

### Associated Data

The authenticated encryption algorithms supported by this format accept _associated data_ that is authenticated, along with the cipher text, but is not itself encrypted or stored with the cipher text. Decryption fails unless the reader supplies exactly the same associated data that the writer used. In archives with major version `3`, every encrypted manifest/content pair uses the following associated data, concatenated in this order:

| Field             | Size   | Description |
| ----------------- | ------ | ----------- |
| archive header    | vary   | The exact bytes of the archive header as they appear in the file: the magic number, version, row count, and every header row |
| pair index        | 8      | Zero-based index of this encrypted pair within the archive, as a big-endian `u64` |
| final flag        | 1      | `1` if this is the last pair in the archive, otherwise `0` |

This binds each pair to its archive and position, so that without knowing the passphrase it is not possible to undetectably:

* alter any row of the archive header, such as the key derivation parameters or ECC settings;
* reorder, remove, or duplicate pairs, or splice in pairs from another archive;
* truncate the archive by removing pairs from the end, or append data after the final pair.

A reader determines the value of the final flag by checking whether the end of the archive immediately follows the cipher text of the pair (or, when ECC is enabled, the protected bytes of the pair). If an attacker removes trailing pairs, the new last pair was encrypted with a final flag of `0` and so fails to decrypt; if the archive ends cleanly without any pair having decrypted with a final flag of `1` (for example, when only the archive header remains), the reader must report the archive as truncated.

Archives with major version `1` or `2` were encrypted without associated data, and offer none of these protections; each pair is decrypted independently with empty associated data.

### Post-Quantum Considerations

The concern over large-scale quantum computers is chiefly about **public-key** cryptography (RSA, Diffie-Hellman, elliptic curves), which Shor's algorithm breaks outright. Encrypted data whose keys were exchanged using those algorithms can be recorded today and decrypted later ("harvest now, decrypt later"), which is what motivates the migration to post-quantum algorithms such as ML-KEM.

Exaf does not use public-key cryptography at all. Encryption is entirely symmetric, using a key derived from a passphrase, and as such the format is not affected by Shor's algorithm. The best known quantum attack on symmetric primitives is Grover's algorithm, which at most halves the effective security level of a key:

* **AES256-GCM** and **ChaCha20-Poly1305** both use 256-bit keys, retaining roughly 128 bits of security against a quantum adversary. This is the level recommended for post-quantum use, and is why 256-bit keys are required by this format (see the `TL` row above). Ciphers with 128-bit keys, which would drop to roughly 64 bits of quantum security, should not be added.
* The **GCM** and **Poly1305** authentication tags can only be attacked by submitting forgeries to a party holding the key, an online attack that Grover's algorithm does not meaningfully accelerate.
* **Argon2id** and **scrypt** are memory-hard functions. A quantum speedup of password guessing would at best be quadratic, and in practice is constrained by the very large amount of quantum memory these functions would demand.
* The random salt (`SA`) and nonce (`IV`) values are unaffected.

In short, the security of an encrypted archive against both classical and quantum attackers rests on the strength of the **passphrase**: a low-entropy passphrase is the weakest link regardless of the attacker. No changes to the format are needed to address quantum computing.

## Self-Healing (ECC)

Exaf optionally supports [Reed-Solomon erasure coding](https://en.wikipedia.org/wiki/Reed%E2%80%93Solomon_error_correction) so that an archive can repair itself when some of its bytes are corrupted, for instance by bit rot on long-term storage media. This is applied on a per manifest/content pair basis, in the same way as encryption: the initial archive header indicates whether ECC is enabled and, if so, at what strength, while each individual manifest/content pair is preceded by the parity data that protects it. It is allowable to have more than one manifest/content pair with some of them protected by ECC and some not, though in practice a single archive will consistently enable or disable this feature for all pairs.

As a reminder, the archive header rows related to ECC are as follows:

| Tag  | Description                              | Max Size | Type   |
| ---- | ----------------------------------------- | -------- | ------ |
| `EC` | ECC (error correction) algorithm          |        1 | `u8`   |
| `ED` | number of data shards used for ECC        |        1 | `u8`   |
| `EP` | number of parity shards used for ECC      |        1 | `u8`   |

The value for `EC` at this time is `0` for _none_ and `1` for **Reed-Solomon** erasure coding over `GF(2^8)`. When creating an archive without ECC, rather than have an `EC` row whose value is `0` it is better to simply elide the row entirely, as with the compression and encryption algorithm rows.

Reed-Solomon requires knowing not just that a shard is corrupt but also its checksum ahead of time in order to reconstruct it, since the algorithm itself only handles _erasures_ (known-bad or missing shards), not _error detection_. The `ED` and `EP` rows give the total number of shards (`ED + EP`) that every manifest/content pair is split into, and the per-pair block described below carries a checksum for each shard so a reader can identify which ones, if any, are corrupt.

Because parity is computed over the final bytes of a manifest/content pair as they are written to the archive, it applies equally whether or not that pair is also encrypted: when encryption is enabled, the protected span is the encryption header (`IV`/`ES`) followed by the cipher text, exactly as it appears on disk, and self-healing is thus performed on ciphertext before any attempt at decryption. Reconstructing corrupted ciphertext this way relies only on the shard checksums, never on the plaintext or a passphrase.

The format does not define any predefined "levels" -- `ED` and `EP` may be any values a caller chooses (each non-zero, and `ED + EP` at most 256, the size of the `GF(2^8)` field), and the choice is entirely up to whatever created the archive. A larger `EP` relative to `ED` tolerates more damaged shards per pair at the cost of a larger archive; for example, `ED = 10, EP = 2` adds roughly 20% overhead and survives 2 damaged shards per pair, while `ED = 10, EP = 6` adds roughly 60% overhead and survives 6. The overhead is `EP / ED` applied per manifest/content pair, so it is roughly proportional to the size of the archive's content, not a fixed cost -- enabling ECC on a large backup archive can meaningfully increase its size on disk, which is the fundamental tradeoff between self-healing capacity and storage cost.

### Block

Each manifest/content pair that is protected by ECC is preceded by an ECC block, laid out as follows.

| Section                | Description |
| ----------------------- | ----------- |
| Header (copy A)         | Length-prefixed header giving the protected length and shard checksums |
| Header (copy B)         | An identical duplicate of copy A |
| Parity shards           | The raw bytes of each parity shard, in order |
| Protected pair bytes    | The manifest/content pair (or, if encrypted, the `IV`/`ES` header and cipher text) that this block protects |

Each header copy is prefixed with its own 2-byte big-endian length so that a reader can always locate the second copy, and the pair bytes that follow it, even if the first copy fails to parse. The header itself uses the same tag/size/value row format as the rest of the archive:

| Tag  | Description                                   | Max Size | Type   |
| ---- | ---------------------------------------------- | -------- | ------ |
| `PL` | protected length: size in bytes of the pair    |        4 | `u32`  |
| `SC` | shard checksums: one CRC-32 per shard, in order |    vary | `[u8]` |

The header is written twice, back-to-back, purely as cheap insurance against localized corruption landing on this small but critical piece of control data; the bulk of an archive's data, and hence the overwhelming majority of realistic corruption, is in the (much larger) parity and pair sections that follow, which the Reed-Solomon coding itself is designed to repair.

Given `PL` and the `ED` data shard count from the archive header, the size of each shard (data or parity) is `ceil(PL / ED)`, with the final data shard zero-padded if `PL` is not evenly divisible by `ED`; parity shards are always exactly this size. To verify and, if necessary, repair a pair, a reader recomputes the CRC-32 of each of the `ED + EP` shards (the data shards being read directly from the following pair bytes, not stored separately) and compares it against the corresponding value from `SC`. Any shard whose checksum does not match is treated as an erasure. If the number of erasures does not exceed `EP`, the missing shards can be reconstructed; if it exceeds `EP`, the corruption is beyond what this feature can repair.

Note that corruption of the `PL`/`SC` header itself (as opposed to the shards it describes) is a narrower failure mode not covered by the Reed-Solomon reconstruction above; the duplicated header is the only protection for that small span of bytes.

## Limitations

From the details above, several limits on the archive format can be inferred:

* The number of rows in a header is encoded as 16-bits, so a header can have at most 65,535 rows.
* Header row sizes are encoded as 16-bits, so a row value can have at most 65,535 bytes.
* Algorithms are all encoded as 8-bits, limiting us to 255 compression algorithms, 255 encryption algorithms, 255 key derivation functions, and 255 ECC algorithms.
* ECC data and parity shard counts are each encoded as 8-bits, limiting an archive to 255 data shards and 255 parity shards (and, since the underlying `GF(2^8)` field has only 256 elements, at most 255 total shards) per manifest/content pair.
* File _item position_ (`IP`) values are encoded using 64-bits, limiting file sizes to around 18,446,744,073,709,551,615 bytes.
* The number of iterations for the KDF is encoded using 32-bits, limiting us to 4,294,967,295 iterations.
* Directory identifiers are encoded using 32-bits, so at most 4,294,967,295 directories can appear in a single archive.
* With a maxium number of directories of 4,294,967,295 and a maximum file/directory/link name length of 65,535, the full path of a file will be 281,470,681,677,825 bytes.

The content blocks have a size limit, but that is not relevant since the archive may have an unlimited number of content blocks, and as such the blocks can be sized to any reasonable length.

## Revision History

### Version 3.0

* Encrypted manifest/content pairs are now bound to the archive header, their position in the archive, and whether they are the final pair, by way of the AEAD associated data; see [Associated Data](#associated-data). This detects truncation, reordering, removal, duplication, or splicing of pairs, as well as modification of the archive header.
* Every pair of an encrypted archive must now be encrypted, and an encrypted archive always ends with a pair marked as final, which may be empty.
* The `TL` row must be `32` for the currently defined ciphers.
* This is a **major** version bump since an older reader would decrypt without the associated data and fail. Encrypted archives are always written as major version `3`; unencrypted archives are written exactly as before, as major version `1` or `2`.

### Version 2.0

* Added optional Reed-Solomon erasure coding for self-healing archives; see [Self-Healing (ECC)](#self-healing-ecc). New archive header rows `EC`, `ED`, `EP`, and new per-pair ECC block rows `PL`, `SC`.
* This is a **major** version bump, not a minor one like the earlier additions below: unlike a new algorithm value in an existing row, the ECC block changes the byte layout of the archive itself (it precedes the manifest/encryption header rather than adding a row to it). An archive is only written as major version `2` when ECC is actually enabled; an archive that does not use ECC is written exactly as before, as major version `1`.

### Version 1.2

* Added support for ChaCha20-Poly1305 encryption, `EA` value is `02`.
* Added support for Xz/LZMA2 compression, `CA` value is `02`.
* Added support for the scrypt key derivation function, `KD` value is `02`.

### Version 1.1

* Added `LN` header row for files and links, the value is the total length in bytes of the file or symbolic link contents.

### Version 1.0

Initial release with directories, files, and symbolic links, basic metadata, compression using Zstandard, Argon2id KDF, AES256-GCM AEAD.
