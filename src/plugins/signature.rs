//! Plugin signature verification using Ed25519.
//!
//! Provides optional cryptographic verification of WASM plugin binaries.
//! Publishers sign WASM bytes with Ed25519, and the signature + public key
//! are stored in the plugins manifest. On load, the signature is verified
//! before the module is instantiated.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::loader::LoaderError;

fn default_true() -> bool {
    true
}

pub(crate) const SIGNATURE_CONFIG_FIELDS: &[&str] =
    &["enabled", "requireSignature", "trustedPublishers"];

/// Signature verification configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureConfig {
    /// Master switch — when `false`, signature checks are skipped.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// When `true`, unsigned plugins are rejected (otherwise just warned).
    #[serde(default = "default_true", rename = "requireSignature")]
    pub require_signature: bool,
    /// Hex-encoded Ed25519 public keys of trusted publishers.
    /// If non-empty, the plugin's publisher key must be in this list.
    #[serde(default, rename = "trustedPublishers")]
    pub trusted_publishers: Vec<String>,
}

impl Default for SignatureConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            require_signature: true,
            trusted_publishers: Vec::new(),
        }
    }
}

/// Sign WASM bytes with an Ed25519 signing key.
///
/// Returns the signature as a 64-byte array.
pub fn sign_wasm_bytes(wasm_bytes: &[u8], signing_key: &SigningKey) -> Signature {
    signing_key.sign(wasm_bytes)
}

/// Parse a hex-encoded Ed25519 verifying key.
pub fn parse_verifying_key(hex_key: &str) -> Result<VerifyingKey, String> {
    let bytes = hex::decode(hex_key).map_err(|e| format!("invalid hex public key: {e}"))?;

    if bytes.len() != 32 {
        return Err(format!("public key must be 32 bytes, got {}", bytes.len()));
    }

    let key_bytes: [u8; 32] = bytes.try_into().unwrap();
    VerifyingKey::from_bytes(&key_bytes).map_err(|e| format!("invalid Ed25519 public key: {e}"))
}

/// Parse a hex-encoded Ed25519 signature.
fn parse_signature(hex_sig: &str) -> Result<Signature, String> {
    let bytes = hex::decode(hex_sig).map_err(|e| format!("invalid hex signature: {e}"))?;

    if bytes.len() != 64 {
        return Err(format!("signature must be 64 bytes, got {}", bytes.len()));
    }

    let sig_bytes: [u8; 64] = bytes.try_into().unwrap();
    Ok(Signature::from_bytes(&sig_bytes))
}

/// Verify the Ed25519 signature of a plugin's WASM bytes.
///
/// Reads `publisher_key` and `signature` from the plugins manifest and verifies
/// them against the raw WASM bytes.
///
/// # Behavior
///
/// - Missing manifest or missing signature fields with `require_signature: false`
///   → logs a warning and returns Ok.
/// - Missing signature with `require_signature: true` → returns error.
/// - Invalid signature → returns error.
/// - If `trusted_publishers` is non-empty, the publisher key must be in the list.
pub fn verify_plugin_signature(
    plugin_name: &str,
    wasm_bytes: &[u8],
    manifest: &serde_json::Value,
    config: &SignatureConfig,
) -> Result<(), LoaderError> {
    if !config.enabled {
        return Ok(());
    }

    let entry = match manifest.get(plugin_name) {
        Some(e) => e,
        None => {
            if config.require_signature {
                return Err(LoaderError::SignatureVerificationFailed {
                    plugin_name: plugin_name.to_string(),
                    reason: "no manifest entry and signatures are required".to_string(),
                });
            }
            tracing::warn!(
                plugin = %plugin_name,
                "no manifest entry for plugin, skipping signature verification"
            );
            return Ok(());
        }
    };

    let publisher_key_hex = match entry.get("publisher_key").and_then(|v| v.as_str()) {
        Some(k) => k,
        None => {
            if config.require_signature {
                return Err(LoaderError::SignatureVerificationFailed {
                    plugin_name: plugin_name.to_string(),
                    reason: "no publisher_key in manifest and signatures are required".to_string(),
                });
            }
            tracing::warn!(
                plugin = %plugin_name,
                "no publisher_key in manifest, skipping signature verification"
            );
            return Ok(());
        }
    };

    let signature_hex = match entry.get("signature").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => {
            if config.require_signature {
                return Err(LoaderError::SignatureVerificationFailed {
                    plugin_name: plugin_name.to_string(),
                    reason: "no signature in manifest and signatures are required".to_string(),
                });
            }
            tracing::warn!(
                plugin = %plugin_name,
                "no signature in manifest, skipping signature verification"
            );
            return Ok(());
        }
    };

    // Parse key and signature
    let verifying_key = parse_verifying_key(publisher_key_hex).map_err(|reason| {
        LoaderError::SignatureVerificationFailed {
            plugin_name: plugin_name.to_string(),
            reason: format!("publisher key parse error: {reason}"),
        }
    })?;

    let signature = parse_signature(signature_hex).map_err(|reason| {
        LoaderError::SignatureVerificationFailed {
            plugin_name: plugin_name.to_string(),
            reason: format!("signature parse error: {reason}"),
        }
    })?;

    // Check trusted publishers (case-insensitive hex comparison)
    let publisher_lower = publisher_key_hex.to_ascii_lowercase();
    if !config.trusted_publishers.is_empty()
        && !config
            .trusted_publishers
            .iter()
            .any(|tp| tp.to_ascii_lowercase() == publisher_lower)
    {
        return Err(LoaderError::SignatureVerificationFailed {
            plugin_name: plugin_name.to_string(),
            reason: format!(
                "publisher key {} is not in the trusted publishers list",
                publisher_key_hex
            ),
        });
    }

    // `verify_strict` also rejects small-order publisher keys and R points. With
    // an identity key, plain `verify` accepts forged signatures for any bytes.
    verifying_key
        .verify_strict(wasm_bytes, &signature)
        .map_err(|e| LoaderError::SignatureVerificationFailed {
            plugin_name: plugin_name.to_string(),
            reason: format!("Ed25519 signature verification failed: {e}"),
        })?;

    tracing::debug!(
        plugin = %plugin_name,
        publisher = %publisher_key_hex,
        "plugin signature verification passed"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, Verifier};
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    fn generate_keypair() -> (SigningKey, VerifyingKey) {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).expect("failed to generate random bytes");
        let signing_key = SigningKey::from_bytes(&secret);
        let verifying_key = signing_key.verifying_key();
        (signing_key, verifying_key)
    }

    fn write_manifest(dir: &Path, plugin_name: &str, pub_key_hex: &str, sig_hex: &str) {
        let manifest = serde_json::json!({
            plugin_name: {
                "sha256": "dummy",
                "publisher_key": pub_key_hex,
                "signature": sig_hex
            }
        });
        fs::write(
            dir.join("plugins-manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
    }

    // ==================== Sign/Verify Roundtrip ====================

    #[test]
    fn test_sign_verify_roundtrip() {
        let (signing_key, verifying_key) = generate_keypair();
        let wasm_bytes = b"fake wasm module bytes";

        let signature = sign_wasm_bytes(wasm_bytes, &signing_key);
        assert!(verifying_key.verify_strict(wasm_bytes, &signature).is_ok());
    }

    #[test]
    fn test_verify_wrong_bytes_fails() {
        let (signing_key, verifying_key) = generate_keypair();
        let wasm_bytes = b"original wasm bytes";
        let tampered_bytes = b"tampered wasm bytes";

        let signature = sign_wasm_bytes(wasm_bytes, &signing_key);
        assert!(verifying_key
            .verify_strict(tampered_bytes, &signature)
            .is_err());
    }

    #[test]
    fn test_verify_wrong_key_fails() {
        let (signing_key, _) = generate_keypair();
        let (_, wrong_verifying_key) = generate_keypair();
        let wasm_bytes = b"wasm bytes";

        let signature = sign_wasm_bytes(wasm_bytes, &signing_key);
        assert!(wrong_verifying_key
            .verify_strict(wasm_bytes, &signature)
            .is_err());
    }

    // ==================== Key Parsing ====================

    #[test]
    fn test_parse_verifying_key_valid() {
        let (_, verifying_key) = generate_keypair();
        let hex_key = hex::encode(verifying_key.as_bytes());
        let parsed = parse_verifying_key(&hex_key).unwrap();
        assert_eq!(parsed.as_bytes(), verifying_key.as_bytes());
    }

    #[test]
    fn test_parse_verifying_key_invalid_hex() {
        let result = parse_verifying_key("not-hex-data!");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_verifying_key_wrong_length() {
        let result = parse_verifying_key(&hex::encode([0u8; 16]));
        assert!(result.is_err());
    }

    // ==================== Full Verification Flow ====================

    #[test]
    fn test_verify_plugin_signature_success() {
        let dir = TempDir::new().unwrap();
        let (signing_key, verifying_key) = generate_keypair();
        let wasm_bytes = b"test wasm content for signing";

        let signature = sign_wasm_bytes(wasm_bytes, &signing_key);
        let pub_hex = hex::encode(verifying_key.as_bytes());
        let sig_hex = hex::encode(signature.to_bytes());

        write_manifest(dir.path(), "test-plugin", &pub_hex, &sig_hex);
        let manifest_content =
            fs::read_to_string(dir.path().join("plugins-manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&manifest_content).unwrap();

        let config = SignatureConfig {
            enabled: true,
            require_signature: true,
            trusted_publishers: Vec::new(),
        };

        let result = verify_plugin_signature("test-plugin", wasm_bytes, &manifest, &config);
        assert!(
            result.is_ok(),
            "signature verification failed: {:?}",
            result
        );
    }

    #[test]
    fn test_verify_plugin_signature_tampered() {
        let dir = TempDir::new().unwrap();
        let (signing_key, verifying_key) = generate_keypair();
        let wasm_bytes = b"original content";
        let tampered = b"tampered content";

        let signature = sign_wasm_bytes(wasm_bytes, &signing_key);
        let pub_hex = hex::encode(verifying_key.as_bytes());
        let sig_hex = hex::encode(signature.to_bytes());

        write_manifest(dir.path(), "test-plugin", &pub_hex, &sig_hex);
        let manifest_content =
            fs::read_to_string(dir.path().join("plugins-manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&manifest_content).unwrap();

        let config = SignatureConfig {
            enabled: true,
            require_signature: true,
            trusted_publishers: Vec::new(),
        };

        let result = verify_plugin_signature("test-plugin", tampered, &manifest, &config);
        assert!(result.is_err());
    }

    /// Compressed identity point.
    const IDENTITY: [u8; 32] = {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        bytes
    };

    /// Compressed Ed25519 basepoint B.
    const BASEPOINT: [u8; 32] = {
        let mut bytes = [0x66u8; 32];
        bytes[0] = 0x58;
        bytes
    };

    /// Asserts plain `verify` accepts the forgery and the plugin check rejects it.
    fn assert_forgery_rejected(publisher_key: [u8; 32], r: [u8; 32], s: [u8; 32]) {
        let mut forged = [0u8; 64];
        forged[..32].copy_from_slice(&r);
        forged[32..].copy_from_slice(&s);
        let wasm_bytes = b"attacker-chosen wasm";

        let key = VerifyingKey::from_bytes(&publisher_key).unwrap();
        assert!(key
            .verify(wasm_bytes, &Signature::from_bytes(&forged))
            .is_ok());

        let manifest = serde_json::json!({
            "my-plugin": {
                "publisher_key": hex::encode(publisher_key),
                "signature": hex::encode(forged)
            }
        });
        let result = verify_plugin_signature(
            "my-plugin",
            wasm_bytes,
            &manifest,
            &SignatureConfig::default(),
        );
        assert!(result.is_err(), "forged signature was accepted");
    }

    #[test]
    fn test_verify_plugin_signature_rejects_small_order_key_and_r() {
        // A = identity, R = identity, s = 0 satisfies [s]B = R + [k]A.
        assert_forgery_rejected(IDENTITY, IDENTITY, [0u8; 32]);
    }

    #[test]
    fn test_verify_plugin_signature_rejects_small_order_key() {
        // A = identity, R = B, s = 1 satisfies [s]B = R + [k]A with R of prime
        // order, so only the weak-key check rejects it.
        let mut s = [0u8; 32];
        s[0] = 1;
        assert_forgery_rejected(IDENTITY, BASEPOINT, s);
    }

    // ==================== Trusted Publishers ====================

    #[test]
    fn test_trusted_publisher_accepted() {
        let dir = TempDir::new().unwrap();
        let (signing_key, verifying_key) = generate_keypair();
        let wasm_bytes = b"wasm bytes for trusted test";

        let signature = sign_wasm_bytes(wasm_bytes, &signing_key);
        let pub_hex = hex::encode(verifying_key.as_bytes());
        let sig_hex = hex::encode(signature.to_bytes());

        write_manifest(dir.path(), "my-plugin", &pub_hex, &sig_hex);
        let manifest_content =
            fs::read_to_string(dir.path().join("plugins-manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&manifest_content).unwrap();

        let config = SignatureConfig {
            enabled: true,
            require_signature: true,
            trusted_publishers: vec![pub_hex.clone()],
        };

        let result = verify_plugin_signature("my-plugin", wasm_bytes, &manifest, &config);
        assert!(result.is_ok());
    }

    #[test]
    fn test_untrusted_publisher_rejected() {
        let dir = TempDir::new().unwrap();
        let (signing_key, verifying_key) = generate_keypair();
        let (_, other_key) = generate_keypair();
        let wasm_bytes = b"wasm bytes";

        let signature = sign_wasm_bytes(wasm_bytes, &signing_key);
        let pub_hex = hex::encode(verifying_key.as_bytes());
        let sig_hex = hex::encode(signature.to_bytes());
        let other_hex = hex::encode(other_key.as_bytes());

        write_manifest(dir.path(), "my-plugin", &pub_hex, &sig_hex);
        let manifest_content =
            fs::read_to_string(dir.path().join("plugins-manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&manifest_content).unwrap();

        let config = SignatureConfig {
            enabled: true,
            require_signature: true,
            trusted_publishers: vec![other_hex],
        };

        let result = verify_plugin_signature("my-plugin", wasm_bytes, &manifest, &config);
        assert!(result.is_err());
    }

    #[test]
    fn test_trusted_publisher_case_insensitive() {
        let dir = TempDir::new().unwrap();
        let (signing_key, verifying_key) = generate_keypair();
        let wasm_bytes = b"wasm bytes for case test";

        let signature = sign_wasm_bytes(wasm_bytes, &signing_key);
        let pub_hex = hex::encode(verifying_key.as_bytes());
        let sig_hex = hex::encode(signature.to_bytes());

        write_manifest(dir.path(), "my-plugin", &pub_hex, &sig_hex);
        let manifest_content =
            fs::read_to_string(dir.path().join("plugins-manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&manifest_content).unwrap();

        // Use UPPERCASE in trusted_publishers, lowercase in manifest
        let config = SignatureConfig {
            enabled: true,
            require_signature: true,
            trusted_publishers: vec![pub_hex.to_ascii_uppercase()],
        };

        let result = verify_plugin_signature("my-plugin", wasm_bytes, &manifest, &config);
        assert!(
            result.is_ok(),
            "case-insensitive comparison should pass: {:?}",
            result
        );
    }

    // ==================== Missing Signature Handling ====================

    #[test]
    fn test_missing_signature_require_false_ok() {
        // No manifest at all (Null value)
        let config = SignatureConfig {
            enabled: true,
            require_signature: false,
            trusted_publishers: Vec::new(),
        };

        let result =
            verify_plugin_signature("some-plugin", b"wasm", &serde_json::Value::Null, &config);
        assert!(result.is_ok());
    }

    #[test]
    fn test_missing_signature_require_true_fails() {
        // No manifest at all (Null value)
        let config = SignatureConfig {
            enabled: true,
            require_signature: true,
            trusted_publishers: Vec::new(),
        };

        let result =
            verify_plugin_signature("some-plugin", b"wasm", &serde_json::Value::Null, &config);
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_entry_require_false_ok() {
        let manifest: serde_json::Value = serde_json::from_str(r#"{"other-plugin": {}}"#).unwrap();

        let config = SignatureConfig {
            enabled: true,
            require_signature: false,
            trusted_publishers: Vec::new(),
        };

        let result = verify_plugin_signature("missing-plugin", b"wasm", &manifest, &config);
        assert!(result.is_ok());
    }

    #[test]
    fn test_missing_publisher_key_require_true_fails() {
        let manifest = serde_json::json!({
            "my-plugin": { "sha256": "dummy" }
        });

        let config = SignatureConfig {
            enabled: true,
            require_signature: true,
            trusted_publishers: Vec::new(),
        };

        let result = verify_plugin_signature("my-plugin", b"wasm", &manifest, &config);
        assert!(result.is_err());
    }

    // ==================== Disabled Config ====================

    #[test]
    fn test_disabled_config_skips_verification() {
        let config = SignatureConfig {
            enabled: false,
            require_signature: true,
            trusted_publishers: Vec::new(),
        };

        // No manifest, but disabled — should pass
        let result =
            verify_plugin_signature("any-plugin", b"wasm", &serde_json::Value::Null, &config);
        assert!(result.is_ok());
    }

    // ==================== Config Serialization ====================

    #[test]
    fn test_config_default() {
        let config = SignatureConfig::default();
        assert!(config.enabled);
        assert!(config.require_signature);
        assert!(config.trusted_publishers.is_empty());
    }

    #[test]
    fn test_config_serde_roundtrip() {
        let config = SignatureConfig {
            enabled: true,
            require_signature: true,
            trusted_publishers: vec!["abc123".to_string()],
        };
        let json = serde_json::to_string(&config).unwrap();
        let parsed: SignatureConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.enabled, config.enabled);
        assert_eq!(parsed.require_signature, config.require_signature);
        assert_eq!(parsed.trusted_publishers, config.trusted_publishers);
    }

    #[test]
    fn test_signature_config_field_list_matches_serialized_keys() {
        let value = serde_json::to_value(SignatureConfig::default()).unwrap();
        let object = value.as_object().unwrap();

        for key in object.keys() {
            assert!(
                SIGNATURE_CONFIG_FIELDS.contains(&key.as_str()),
                "SignatureConfig field list is missing serialized key {key}"
            );
        }
        for key in SIGNATURE_CONFIG_FIELDS {
            assert!(
                object.contains_key(*key),
                "SignatureConfig field list contains stale key {key}"
            );
        }
    }

    #[test]
    fn test_config_serde_partial_uses_secure_defaults() {
        let json = r#"{"trustedPublishers":["abc123"]}"#;
        let parsed: SignatureConfig = serde_json::from_str(json).unwrap();
        assert!(parsed.enabled);
        assert!(parsed.require_signature);
        assert_eq!(parsed.trusted_publishers, vec!["abc123".to_string()]);
    }

    #[test]
    fn test_config_serde_rejects_removed_snake_case_aliases() {
        let result: Result<SignatureConfig, _> =
            serde_json::from_str(r#"{"trusted_publishers":["abc123"],"require_signature":false}"#);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unknown field"));
    }

    // ==================== Signature Parsing ====================

    #[test]
    fn test_parse_signature_invalid_hex() {
        let result = parse_signature("not-valid-hex!");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_signature_wrong_length() {
        let result = parse_signature(&hex::encode([0u8; 32]));
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_signature_valid() {
        let (signing_key, _) = generate_keypair();
        let sig = sign_wasm_bytes(b"data", &signing_key);
        let hex_sig = hex::encode(sig.to_bytes());
        let parsed = parse_signature(&hex_sig).unwrap();
        assert_eq!(parsed.to_bytes(), sig.to_bytes());
    }
}
