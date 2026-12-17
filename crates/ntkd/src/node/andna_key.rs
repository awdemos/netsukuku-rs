// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Persistence for the daemon's signing keys (ANDNA registrant identity per
//! RFC 0014, and the RPC-identity key — both [`ntk_proto::hybrid::HybridSigningKey`]).
//!
//! ANDNA has TTL/renewal semantics, so a registered hostname must survive a daemon restart —
//! the key therefore lives on disk at a caller-chosen path, not generated fresh per process.
//! [`load_or_generate`] never accepts a world-readable key file, and this module never logs the
//! seed or the resulting key.
//!
//! **File formats** (see [`ntk_proto::hybrid`] for the scheme itself):
//!
//! - 32 raw bytes — a legacy ed25519 seed. Every key file that predates the
//!   post-quantum scheme; always loads as [`HybridSigningKey::Legacy`].
//! - [`ntk_proto::hybrid::HYBRID_SEED_LEN`] bytes starting with
//!   [`ntk_proto::hybrid::HYBRID_SEED_MAGIC`] — hybrid: ed25519 seed ‖ ML-DSA-65 seed.
//!
//! The format is self-describing, so *loading* never needs a scheme setting;
//! [`SigningScheme`] (a [`crate::kernel::config::NtkdConfig`] field) governs
//! only what a *missing* file generates and whether an existing 32-byte file
//! is upgraded in place. Upgrading preserves the ed25519 seed, so hostname
//! ownership and identity continuity survive the switch — only the signature
//! shape changes.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ntk_proto::hybrid::{HYBRID_SEED_LEN, HybridSigningKey, LEGACY_SEED_LEN, seed_blob_to_key};
use rand::RngExt;

pub use crate::kernel::config::SigningScheme;

/// Permission bits [`load_or_generate`] refuses to exceed: owner read/write only.
const MAX_MODE: u32 = 0o600;

/// Everything that can go wrong loading or generating a signing key.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The key file exists but its permissions are wider than `MAX_MODE`.
    #[error("key file {path} has permissions {mode:o}, wider than the required 0600")]
    TooPermissive { path: PathBuf, mode: u32 },
    /// The key file's contents match neither the legacy nor the hybrid seed
    /// format.
    #[error(
        "key file {path} holds {len} bytes, expected {LEGACY_SEED_LEN} (legacy ed25519) or {HYBRID_SEED_LEN} (hybrid)"
    )]
    WrongLength { path: PathBuf, len: usize },
    /// Reading the existing key file, or its metadata, failed.
    #[error("failed to read key file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    /// Writing a freshly generated (or upgraded) key file failed.
    #[error("failed to write key file {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Loads the signing key at `path`, generating and persisting (mode `0600`)
/// a fresh **legacy ed25519** key if `path` doesn't exist yet. Idempotent:
/// a second call against the same `path` returns the identical key. Refuses,
/// without touching the file, a key file whose current on-disk permissions
/// are wider than `0600`.
///
/// Format-driven: a 71-byte hybrid file loads hybrid regardless of any
/// config — the scheme setting ([`load_or_generate_with`]) only decides what
/// gets *generated* or *upgraded*, never what an existing file is allowed
/// to be.
///
/// # Errors
/// See [`KeyError`]'s variants.
pub fn load_or_generate(path: &Path) -> Result<HybridSigningKey, KeyError> {
    load_or_generate_with(path, SigningScheme::default())
}

/// [`load_or_generate`] with an explicit scheme for missing/existing-legacy
/// files:
///
/// - missing file + [`SigningScheme::Ed25519`] → fresh 32-byte seed (the
///   historical behaviour, bit-for-bit);
/// - missing file + [`SigningScheme::HybridMlDsa65`] → fresh hybrid file
///   (ed25519 seed ‖ ML-DSA-65 seed);
/// - existing 32-byte file + hybrid → **upgraded in place**: the ed25519
///   seed is preserved (identity and hostname ownership continuity) and a
///   fresh ML-DSA seed is appended. The write goes through a temp file +
///   rename so a crash never leaves a half-written key;
/// - existing 32-byte file + ed25519 → loaded as legacy, untouched;
/// - existing hybrid file → loaded as hybrid under either scheme.
///
/// # Errors
/// See [`KeyError`]'s variants.
pub fn load_or_generate_with(
    path: &Path,
    scheme: SigningScheme,
) -> Result<HybridSigningKey, KeyError> {
    match std::fs::metadata(path) {
        Ok(meta) => {
            let key = read_existing(path, meta.permissions().mode())?;
            if scheme == SigningScheme::HybridMlDsa65 && !key.is_hybrid() {
                upgrade_in_place(path, &key)
            } else {
                Ok(key)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => generate_new(path, scheme),
        Err(source) => Err(KeyError::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn check_mode(path: &Path, mode: u32) -> Result<(), KeyError> {
    let mode = mode & 0o777;
    if mode & !MAX_MODE != 0 {
        return Err(KeyError::TooPermissive {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

fn read_existing(path: &Path, mode: u32) -> Result<HybridSigningKey, KeyError> {
    check_mode(path, mode)?;
    let bytes = std::fs::read(path).map_err(|source| KeyError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if bytes.len() != LEGACY_SEED_LEN && bytes.len() != HYBRID_SEED_LEN {
        return Err(KeyError::WrongLength {
            path: path.to_path_buf(),
            len: bytes.len(),
        });
    }
    seed_blob_to_key(&bytes).map_err(|_| KeyError::WrongLength {
        path: path.to_path_buf(),
        len: bytes.len(),
    })
}

fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    rand::rng().fill(&mut seed);
    seed
}

fn generate_new(path: &Path, scheme: SigningScheme) -> Result<HybridSigningKey, KeyError> {
    let key = match scheme {
        SigningScheme::Ed25519 => HybridSigningKey::from_seeds(random_seed(), None),
        SigningScheme::HybridMlDsa65 => {
            HybridSigningKey::from_seeds(random_seed(), Some(random_seed()))
        }
    };
    write_blob(path, &key.seed_blob())?;
    Ok(key)
}

/// Preserves `old`'s ed25519 seed, appends a fresh ML-DSA seed, and swaps
/// the file in atomically (temp + rename). Never leaves the original path
/// half-written.
fn upgrade_in_place(path: &Path, old: &HybridSigningKey) -> Result<HybridSigningKey, KeyError> {
    let key = HybridSigningKey::from_seeds(old.ed25519().to_bytes(), Some(random_seed()));
    let tmp = path.with_extension("key.tmp");
    write_blob(&tmp, &key.seed_blob())?;
    std::fs::rename(&tmp, path).map_err(|source| KeyError::Write {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(key)
}

fn write_blob(path: &Path, blob: &[u8]) -> Result<(), KeyError> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(MAX_MODE)
        .open(path)
        .map_err(|source| KeyError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    // `mode()` above is subject to the process umask; set it explicitly so the on-disk
    // permissions are exactly `0600` regardless.
    file.set_permissions(std::fs::Permissions::from_mode(MAX_MODE))
        .and_then(|()| file.write_all(blob))
        .map_err(|source| KeyError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_then_loads_the_identical_seed() {
        let dir = tempfile();
        let path = dir.join("andna.key");
        let first = load_or_generate(&path).expect("generates a fresh key");
        let second = load_or_generate(&path).expect("loads the same key back");
        assert_eq!(first.ed25519().to_bytes(), second.ed25519().to_bytes());
        cleanup(&dir);
    }

    #[test]
    fn created_file_is_mode_0600() {
        let dir = tempfile();
        let path = dir.join("andna.key");
        load_or_generate(&path).expect("generates a fresh key");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        cleanup(&dir);
    }

    #[test]
    fn refuses_a_world_readable_key_file() {
        let dir = tempfile();
        let path = dir.join("andna.key");
        std::fs::write(&path, [1u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_or_generate(&path).expect_err("wide permissions must be refused");
        assert!(matches!(err, KeyError::TooPermissive { mode: 0o644, .. }));
        cleanup(&dir);
    }

    #[test]
    fn accepts_an_owner_only_readonly_key_file() {
        let dir = tempfile();
        let path = dir.join("andna.key");
        std::fs::write(&path, [2u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        load_or_generate(&path).expect("0400 is within the 0600 ceiling");
        cleanup(&dir);
    }

    #[test]
    fn the_default_scheme_generates_a_32_byte_legacy_file() {
        let dir = tempfile();
        let path = dir.join("andna.key");
        let key = load_or_generate(&path).expect("generates");
        assert!(!key.is_hybrid());
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            LEGACY_SEED_LEN
        );
        cleanup(&dir);
    }

    #[test]
    fn the_hybrid_scheme_generates_a_71_byte_file_that_reloads_hybrid() {
        let dir = tempfile();
        let path = dir.join("andna.key");
        let key = load_or_generate_with(&path, SigningScheme::HybridMlDsa65).expect("generates");
        assert!(key.is_hybrid());
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            HYBRID_SEED_LEN
        );
        let back = load_or_generate(&path).expect("format-driven reload");
        assert!(back.is_hybrid());
        assert_eq!(back.ed25519().to_bytes(), key.ed25519().to_bytes());
        cleanup(&dir);
    }

    #[test]
    fn upgrading_a_legacy_file_preserves_the_ed25519_identity() {
        let dir = tempfile();
        let path = dir.join("andna.key");
        let legacy = load_or_generate(&path).expect("legacy key");
        let upgraded = load_or_generate_with(&path, SigningScheme::HybridMlDsa65).expect("upgrade");
        assert!(upgraded.is_hybrid());
        assert_eq!(
            upgraded.ed25519().to_bytes(),
            legacy.ed25519().to_bytes(),
            "the ed25519 seed — and with it hostname ownership — must survive the upgrade"
        );
        // Idempotent: a second upgrade request loads the hybrid file as-is.
        let again = load_or_generate_with(&path, SigningScheme::HybridMlDsa65).expect("reload");
        assert_eq!(again.ed25519().to_bytes(), legacy.ed25519().to_bytes());
        assert!(again.ml_dsa().is_some());
        cleanup(&dir);
    }

    #[test]
    fn a_corrupt_length_file_is_an_error_not_a_panic() {
        let dir = tempfile();
        let path = dir.join("andna.key");
        std::fs::write(&path, [3u8; 33]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = load_or_generate(&path).expect_err("33 bytes is neither format");
        assert!(matches!(err, KeyError::WrongLength { len: 33, .. }));
        cleanup(&dir);
    }

    fn tempfile() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ntkd-andna-key-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cleanup(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
    }
}
