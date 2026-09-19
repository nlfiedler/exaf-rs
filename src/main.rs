//
// Copyright (c) 2024 Nathan Fiedler
//
use clap::{Command, arg};
use exaf_rs::{writer::*, *};
use std::fs::File;
use std::path::{Path, PathBuf};

///
/// Create a pack file at the given location and add all of the named inputs.
///
/// Returns the total number of files added to the archive.
///
fn create_archive<P: AsRef<Path>>(
    archive: P,
    inputs: Vec<&PathBuf>,
    passwd: Option<&str>,
    cipher: exaf_rs::Encryption,
    ecc_shards: Option<(u8, u8)>,
) -> Result<u64, Error> {
    let path_ref = archive.as_ref();
    let path = match path_ref.extension() {
        Some(_) => path_ref.to_path_buf(),
        None => path_ref.with_extension("exa"),
    };
    let output = File::create(path)?;
    let mut builder = Writer::new(output)?;
    if let Some((data_shards, parity_shards)) = ecc_shards {
        #[cfg(feature = "ecc")]
        builder.enable_ecc(data_shards, parity_shards)?;
        #[cfg(not(feature = "ecc"))]
        {
            let _ = (data_shards, parity_shards);
            return Err(Error::Usage(
                "This build does not support --ecc-data-shards/--ecc-parity-shards (rebuild with the `ecc` feature).".into(),
            ));
        }
    }
    if let Some(password) = passwd {
        builder.enable_encryption(exaf_rs::KeyDerivation::Argon2id, cipher, password)?;
    }
    let mut file_count: u64 = 0;
    for input in inputs {
        let metadata = input.metadata()?;
        if metadata.is_dir() {
            file_count += builder.add_dir_all(input)?;
        } else if metadata.is_file() {
            builder.add_file(input, None)?;
            file_count += 1;
        } else if metadata.is_symlink() {
            builder.add_symlink(input, None)?;
        }
    }
    builder.finish()?;
    Ok(file_count)
}

///
/// List all file entries in the archive.
///
fn list_contents<P: AsRef<Path>>(archive: P, passwd: Option<&str>) -> Result<(), Error> {
    let mut reader = exaf_rs::reader::Entries::new(archive)?;
    if reader.is_encrypted() && passwd.is_none() {
        Err(Error::Usage(
            "Archive is encrypted, use --password to provide one.".into(),
        ))
    } else {
        if let Some(password) = passwd {
            reader.enable_encryption(password)?;
        }
        for result in reader {
            match result {
                Ok(entry) => println!("{}", entry.name()),
                Err(err) => println!("error: {}", err),
            }
        }
        Ok(())
    }
}

///
/// Extract all of the files from the archive.
///
fn extract_contents<P: AsRef<Path>>(archive: P, passwd: Option<&str>) -> Result<u64, Error> {
    let mut reader = exaf_rs::reader::from_file(archive)?;
    if reader.is_encrypted() && passwd.is_none() {
        Err(Error::Usage(
            "Archive is encrypted, use --password to provide one.".into(),
        ))
    } else {
        if let Some(password) = passwd {
            reader.enable_encryption(password)?;
        }
        let path = std::env::current_dir()?;
        reader.extract_all(&path)
    }
}

fn cli() -> Command {
    Command::new("exaf-rs")
        .about("Archiver/compressor")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("create")
                .about("Creates an archive from a set of files.")
                .short_flag('c')
                .arg(arg!(archive: <ARCHIVE> "File path to which the archive will be written."))
                .arg(
                    arg!(<INPUTS> ... "Files to add to archive")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg_required_else_help(true)
                .arg(arg!(--password <PASSWD> "Password for encrypting the archive."))
                .arg(
                    arg!(--cipher <CIPHER> "Encryption cipher to use with --password.")
                        .value_parser(["aes256-gcm", "chacha20-poly1305"])
                        .default_value("aes256-gcm"),
                )
                .arg(
                    arg!(--"ecc-data-shards" <N> "Number of ECC data shards; enables self-healing, must be given with --ecc-parity-shards.")
                        .value_parser(clap::value_parser!(u8)),
                )
                .arg(
                    arg!(--"ecc-parity-shards" <N> "Number of ECC parity shards; a pair survives up to this many damaged shards.")
                        .value_parser(clap::value_parser!(u8)),
                ),
        )
        .subcommand(
            Command::new("list")
                .about("Lists the contents of an archive.")
                .short_flag('l')
                .arg(
                    arg!(archive: <ARCHIVE> "File path specifying the archive to read from.")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg_required_else_help(true)
                .arg(arg!(--password <PASSWD> "Password for decrypting the archive.")),
        )
        .subcommand(
            Command::new("extract")
                .about("Extracts one or more files from an archive.")
                .short_flag('x')
                .arg(
                    arg!(archive: <ARCHIVE> "File path specifying the archive to read from.")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg_required_else_help(true)
                .arg(arg!(--password <PASSWD> "Password for decrypting the archive.")),
        )
}

fn main() -> Result<(), Error> {
    let default_archive_path = PathBuf::from("archive.exa");
    let matches = cli().get_matches();
    match matches.subcommand() {
        Some(("create", sub_matches)) => {
            let archive = sub_matches
                .get_one::<String>("archive")
                .map(|s| s.as_str())
                .unwrap_or("archive.exa");
            let inputs = sub_matches
                .get_many::<PathBuf>("INPUTS")
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            let passwd = sub_matches
                .get_one::<String>("password")
                .map(|s| s.as_str());
            let cipher = match sub_matches.get_one::<String>("cipher").map(|s| s.as_str()) {
                Some("chacha20-poly1305") => exaf_rs::Encryption::ChaCha20Poly1305,
                _ => exaf_rs::Encryption::AES256GCM,
            };
            let ecc_data_shards = sub_matches.get_one::<u8>("ecc-data-shards").copied();
            let ecc_parity_shards = sub_matches.get_one::<u8>("ecc-parity-shards").copied();
            let ecc_shards = match (ecc_data_shards, ecc_parity_shards) {
                (Some(d), Some(p)) => Some((d, p)),
                (None, None) => None,
                _ => {
                    return Err(Error::Usage(
                        "--ecc-data-shards and --ecc-parity-shards must be given together.".into(),
                    ));
                }
            };
            let file_count = create_archive(archive, inputs, passwd, cipher, ecc_shards)?;
            println!("Added {} files to {}", file_count, archive);
        }
        Some(("list", sub_matches)) => {
            let archive = sub_matches
                .get_one::<PathBuf>("archive")
                .unwrap_or(&default_archive_path);
            let passwd = sub_matches
                .get_one::<String>("password")
                .map(|s| s.as_str());
            list_contents(archive, passwd)?;
        }
        Some(("extract", sub_matches)) => {
            let archive = sub_matches
                .get_one::<PathBuf>("archive")
                .unwrap_or(&default_archive_path);
            let passwd = sub_matches
                .get_one::<String>("password")
                .map(|s| s.as_str());
            let file_count = extract_contents(archive, passwd)?;
            println!("Extracted {} files", file_count)
        }
        _ => unreachable!(),
    }
    Ok(())
}
