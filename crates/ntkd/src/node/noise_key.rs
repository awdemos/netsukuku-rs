//! The node's Noise transport-encryption static key, persisted beside the
//! ed25519 identity keys.
//!
//! On-disk format: the raw 32-byte X25519 seed, mode `0600`. Deliberately a
//! separate file from [`super::andna_key`]: the ed25519 keys prove node
//! identity and hostname ownership, while this one only establishes the
//! transport — rotating transport encryption (or dropping it again) must
//! never touch either of those, and a leaked noise key costs an eavesdropper
//! no identity.
//!
//! Loaded only when `encryption = "noise-ik"` is configured; with the default
//! (`off`) this module is never touched and the daemon stays plaintext.

use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use ntk_rpc::{NoiseError, NoiseIdentity, STATIC_KEY_LEN};

/// Widest permission a key file may have — stricter than `andna_key`'s
/// historical `0600` check tolerance, because a noise seed has no upgrade
/// path to justify loosening it.
const MAX_MODE: u32 = 0o600;

#[derive(thiserror::Error, Debug)]
pub enum NoiseKeyError {
    #[error("io {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: noise seed must be exactly {expected} bytes, found {found}")]
    BadLength {
        path: PathBuf,
        expected: usize,
        found: usize,
    },
    #[error("{path}: key file permissions {mode:#o} exceed {max:#o}")]
    TooPermissive { path: PathBuf, mode: u32, max: u32 },
    #[error("noise identity: {0}")]
    Identity(#[from] NoiseError),
}

/// Loads the seed at `path`, generating and persisting a fresh identity when
/// the file does not exist. The generation write goes through a temp file +
/// rename so a crash never leaves a half-written seed.
pub fn load_or_generate(path: &Path) -> Result<NoiseIdentity, NoiseKeyError> {
    match std::fs::metadata(path) {
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if mode & !MAX_MODE != 0 {
                return Err(NoiseKeyError::TooPermissive {
                    path: path.to_path_buf(),
                    mode,
                    max: MAX_MODE,
                });
            }
            let bytes = std::fs::read(path).map_err(|source| NoiseKeyError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            if bytes.len() != STATIC_KEY_LEN {
                return Err(NoiseKeyError::BadLength {
                    path: path.to_path_buf(),
                    expected: STATIC_KEY_LEN,
                    found: bytes.len(),
                });
            }
            let mut seed = [0u8; STATIC_KEY_LEN];
            seed.copy_from_slice(&bytes);
            Ok(NoiseIdentity::from_seed(&seed))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let identity = NoiseIdentity::generate()?;
            let tmp = path.with_extension("key.tmp");
            std::fs::write(&tmp, identity.seed()).map_err(|source| NoiseKeyError::Io {
                path: tmp.clone(),
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(MAX_MODE)).map_err(
                    |source| NoiseKeyError::Io {
                        path: tmp.clone(),
                        source,
                    },
                )?;
            }
            std::fs::rename(&tmp, path).map_err(|source| NoiseKeyError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            Ok(identity)
        }
        Err(source) => Err(NoiseKeyError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// The noise seed file for the node whose RPC-identity key lives at
/// `node_key_path`: `<stem>-noise.key` beside it. Per-node *by construction* —
/// two daemons sharing a state dir must never derive the same seed path, or
/// they would load (or race-generate) one shared X25519 static.
#[must_use]
pub fn seed_path_for(node_key_path: &std::path::Path) -> std::path::PathBuf {
    let stem = node_key_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("node");
    node_key_path.with_file_name(format!("{stem}-noise.key"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_nodes_in_one_state_dir_get_distinct_seed_paths() {
        let dir = std::path::Path::new("/state");
        let n0 = seed_path_for(&dir.join("node0-node.key"));
        let n1 = seed_path_for(&dir.join("node1-node.key"));
        assert_ne!(n0, n1);
        assert_eq!(n0, dir.join("node0-node-noise.key"));
        assert_eq!(n1.parent(), Some(dir));
    }

    #[test]
    fn missing_file_generates_a_persisted_seed_and_reload_is_stable() {
        let dir = std::env::temp_dir().join(format!("ntkd-noise-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("noise.key");

        let first = load_or_generate(&path).expect("generated");
        let meta = std::fs::metadata(&path).unwrap();
        #[cfg(unix)]
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap().len(), STATIC_KEY_LEN);

        let second = load_or_generate(&path).expect("reloaded");
        assert_eq!(first.public(), second.public());
        assert_eq!(first.seed(), second.seed());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wrong_length_seed_is_refused_not_silently_padded() {
        let dir = std::env::temp_dir().join(format!("ntkd-noise-key-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("noise.key");
        std::fs::write(&path, vec![0u8; 16]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            load_or_generate(&path),
            Err(NoiseKeyError::BadLength { .. })
        ));
        std::fs::remove_dir_all(&dir).ok();
    }
}
