//! Release manifest fetching and validation.

use crate::installer::{
    HTTP_TIMEOUT, copy_limited, error::InstallerError, file_url_to_path, http_client,
};

use serde::Deserialize;
use std::{collections::HashMap, fs, path::Path};

/// Maximum size of a release manifest.
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Deserialized release manifest describing available binaries for an extension.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct ReleaseManifest {
    /// Semver version string (e.g. `"1.0.0"` or `"v1.0.0"`).
    pub(super) version: String,
    /// Optional short description of the extension.
    pub(super) description: Option<String>,
    /// Per-platform binary entries, keyed by platform name (e.g. `"tempo-wallet-darwin-arm64"`).
    pub(super) binaries: HashMap<String, ReleaseBinary>,
    /// Optional URL for the extension's agent skill file.
    pub(super) skill: Option<String>,
    /// Expected SHA-256 hex digest of the skill file.
    pub(super) skill_sha256: Option<String>,
    /// Base64-encoded minisign signature of the skill file.
    pub(super) skill_signature: Option<String>,
}

/// A single platform binary entry within a release manifest.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct ReleaseBinary {
    /// Download URL (`https://`, or `file://` when the manifest is local).
    pub(super) url: String,
    /// Expected SHA-256 hex digest of the binary.
    pub(super) sha256: String,
    /// Base64-encoded minisign signature of the binary.
    pub(super) signature: Option<String>,
}

/// Fetches and deserializes a release manifest from a URL or local path.
pub(super) fn load_manifest(location: &str) -> Result<ReleaseManifest, InstallerError> {
    let mut body = Vec::new();
    if location.starts_with("https://") {
        // A per-request timeout bounds the whole exchange, body included; the
        // client-level timeout only bounds each individual read.
        let response = http_client()?
            .get(location)
            .timeout(HTTP_TIMEOUT)
            .send()?
            .error_for_status()?;
        copy_limited(response, &mut body, MAX_MANIFEST_BYTES, "release manifest")?;
    } else {
        let path = file_url_to_path(location).unwrap_or_else(|| Path::new(location).to_path_buf());
        let file = fs::File::open(path)
            .map_err(|_| InstallerError::ReleaseManifestNotFound(location.to_string()))?;
        copy_limited(file, &mut body, MAX_MANIFEST_BYTES, "release manifest")?;
    }

    Ok(serde_json::from_slice(&body)?)
}

/// Returns `true` if `location` is an HTTPS URL, a `file://` URL, or a local
/// filesystem path (i.e. not a URL with some other scheme).
pub(crate) fn is_allowed_manifest_url(location: &str) -> bool {
    match url::Url::parse(location) {
        Ok(url) => matches!(url.scheme(), "https" | "file"),
        // Not a URL at all (e.g. `./manifest.json`) — treat as local path.
        Err(url::ParseError::RelativeUrlWithoutBase) => true,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn deserialize_minimal_manifest() {
        let json = r#"{
            "version": "1.0.0",
            "binaries": {
                "wallet": {
                    "url": "https://example.com/wallet",
                    "sha256": "abc123"
                }
            }
        }"#;
        let manifest: ReleaseManifest = serde_json::from_str(json).unwrap();
        assert_eq!(manifest.version, "1.0.0");
        assert_eq!(
            manifest.binaries["wallet"].url,
            "https://example.com/wallet"
        );
        assert!(manifest.binaries["wallet"].signature.is_none());
        assert!(manifest.description.is_none());
        assert!(manifest.skill.is_none());
        assert!(manifest.skill_sha256.is_none());
        assert!(manifest.skill_signature.is_none());
    }

    #[test]
    fn deserialize_full_manifest() {
        let json = r#"{
            "version": "2.0.0",
            "description": "Tempo wallet extension",
            "binaries": {
                "wallet": {
                    "url": "https://example.com/wallet",
                    "sha256": "abc123",
                    "signature": "sig456"
                }
            },
            "skill": "https://example.com/skill.wasm",
            "skill_sha256": "skillhash",
            "skill_signature": "skillsig"
        }"#;
        let manifest: ReleaseManifest = serde_json::from_str(json).unwrap();
        assert_eq!(manifest.version, "2.0.0");
        assert_eq!(
            manifest.description.as_deref(),
            Some("Tempo wallet extension")
        );
        assert_eq!(manifest.binaries["wallet"].sha256, "abc123");
        assert_eq!(
            manifest.binaries["wallet"].signature.as_deref(),
            Some("sig456")
        );
        assert_eq!(
            manifest.skill.as_deref(),
            Some("https://example.com/skill.wasm")
        );
        assert_eq!(manifest.skill_sha256.as_deref(), Some("skillhash"));
        assert_eq!(manifest.skill_signature.as_deref(), Some("skillsig"));
    }

    #[test]
    fn deserialize_missing_version_fails() {
        let json = r#"{
            "binaries": {
                "wallet": {
                    "url": "https://example.com/wallet",
                    "sha256": "abc123"
                }
            }
        }"#;
        assert!(serde_json::from_str::<ReleaseManifest>(json).is_err());
    }

    #[test]
    fn deserialize_missing_binary_sha256_fails() {
        let json = r#"{
            "version": "1.0.0",
            "binaries": {
                "wallet": {
                    "url": "https://example.com/wallet"
                }
            }
        }"#;
        assert!(serde_json::from_str::<ReleaseManifest>(json).is_err());
    }

    #[test]
    fn load_manifest_from_file() {
        let json = r#"{
            "version": "3.0.0",
            "binaries": {
                "wallet": {
                    "url": "https://example.com/wallet",
                    "sha256": "abc123"
                }
            }
        }"#;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(json.as_bytes()).unwrap();
        tmp.flush().unwrap();

        let path = tmp.path().to_str().unwrap();
        let manifest = load_manifest(path).unwrap();
        assert_eq!(manifest.version, "3.0.0");
    }

    #[test]
    fn load_manifest_missing_file() {
        let result = load_manifest("./nonexistent-test-manifest-12345.json");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, InstallerError::ReleaseManifestNotFound(_)),
            "expected ReleaseManifestNotFound, got: {err:?}"
        );
    }

    #[test]
    fn load_manifest_from_file_url() {
        let json = r#"{
            "version": "4.0.0",
            "binaries": {}
        }"#;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(json.as_bytes()).unwrap();
        tmp.flush().unwrap();

        let url = format!("file://{}", tmp.path().display());
        let manifest = load_manifest(&url).unwrap();
        assert_eq!(manifest.version, "4.0.0");
    }

    #[test]
    fn load_manifest_rejects_oversized_file() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.as_file().set_len(MAX_MANIFEST_BYTES + 1).unwrap();

        let result = load_manifest(tmp.path().to_str().unwrap());
        assert!(
            matches!(
                result,
                Err(InstallerError::TooLarge {
                    what: "release manifest",
                    limit: MAX_MANIFEST_BYTES
                })
            ),
            "expected TooLarge, got: {result:?}"
        );
    }

    #[test]
    fn load_manifest_invalid_json() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(b"not json").unwrap();
        tmp.flush().unwrap();

        let result = load_manifest(tmp.path().to_str().unwrap());
        assert!(matches!(result, Err(InstallerError::Json(_))));
    }

    #[test]
    fn is_allowed_rejects_http() {
        assert!(!is_allowed_manifest_url(
            "http://insecure.example.com/manifest.json"
        ));
    }

    #[test]
    fn is_allowed_rejects_ftp() {
        assert!(!is_allowed_manifest_url("ftp://example.com/manifest.json"));
    }

    #[test]
    fn is_allowed_rejects_data_url() {
        assert!(!is_allowed_manifest_url("data:text/plain,hello"));
    }

    #[test]
    fn is_allowed_rejects_javascript_url() {
        assert!(!is_allowed_manifest_url("javascript:alert(1)"));
    }

    #[test]
    fn is_allowed_accepts_absolute_path() {
        assert!(is_allowed_manifest_url("/tmp/manifest.json"));
    }

    #[test]
    fn is_allowed_accepts_relative_path() {
        assert!(is_allowed_manifest_url("./manifest.json"));
        assert!(is_allowed_manifest_url("../manifest.json"));
    }
}
