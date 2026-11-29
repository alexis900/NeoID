//! RSA signing keys, their rotation and encryption at rest.

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{DecodingKey, EncodingKey};
use neoid_core::crypto::{
    CURRENT_CRYPTO_VERSION, MasterKeyRing, hkdf_sha256, supports_crypto_version,
};
use rand::RngCore as _;
use rand::rngs::OsRng;
use rsa::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
use rsa::traits::PublicKeyParts as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::ServerError;

const KEY_TTL: &str = "1 day";

#[derive(Clone)]
pub(crate) struct SigningKey {
    pub(super) kid: String,
    pub(super) encoding: EncodingKey,
    pub(super) decoding: DecodingKey,
    pub(super) public_jwk: serde_json::Value,
}

/// Current signing key, verification keys and the public JWKS.
#[derive(Clone)]
pub(super) struct KeySet {
    pub(super) current: SigningKey,
    pub(super) verify: Vec<SigningKey>,
    pub(super) public: Vec<serde_json::Value>,
}

impl KeySet {
    pub(super) fn verification_key(&self, kid: Option<&str>) -> Option<&SigningKey> {
        match kid {
            Some(kid) => self.verify.iter().find(|key| key.kid == kid),
            None if self.verify.len() == 1 => self.verify.first(),
            None => None,
        }
    }
}

/// Loads the current key and every key still inside the verification window.
pub(super) async fn load_keys(pool: &PgPool, ring: &MasterKeyRing) -> Result<KeySet, ServerError> {
    let mut transaction = pool.begin().await?;
    lock_keys(&mut transaction).await?;
    let rows = sqlx::query(&format!(
        "SELECT kid, status, public_jwk, private_key_ciphertext, private_key_nonce,
                key_version, crypto_version
           FROM signing_keys
          WHERE status IN ('current', 'next')
             OR (status = 'retired' AND retired_at > now() - interval '{KEY_TTL}')
          ORDER BY created_at"
    ))
    .fetch_all(&mut *transaction)
    .await?;
    if rows.is_empty() {
        let current = create_key(&mut transaction, ring, "current").await?;
        transaction.commit().await?;
        return Ok(KeySet {
            public: vec![current.public_jwk.clone()],
            verify: vec![current.clone()],
            current,
        });
    }
    let mut current = None;
    let mut verify = Vec::with_capacity(rows.len());
    let mut public = Vec::with_capacity(rows.len());
    for row in &rows {
        let status: String = row.try_get("status")?;
        let key = decrypt_row(row, ring)?;
        if status == "current" {
            current = Some(key.clone());
        }
        public.push(key.public_jwk.clone());
        verify.push(key);
    }
    transaction.commit().await?;
    let current = current.ok_or(ServerError::Key)?;
    public.retain(|value| value["kid"] != current.kid);
    public.insert(0, current.public_jwk.clone());
    verify.retain(|key| key.kid != current.kid);
    verify.insert(0, current.clone());
    Ok(KeySet {
        current,
        verify,
        public,
    })
}

/// Creates a new next key, retires the current one and promotes or creates the
/// new current. Old keys remain published for the verification window.
pub(super) async fn rotate_keys(pool: &PgPool, ring: &MasterKeyRing) -> Result<(), ServerError> {
    let mut transaction = pool.begin().await?;
    lock_keys(&mut transaction).await?;
    let statuses: Vec<String> =
        sqlx::query_scalar("SELECT status FROM signing_keys WHERE status IN ('current', 'next')")
            .fetch_all(&mut *transaction)
            .await?;
    let has_current = statuses.iter().any(|status| status == "current");
    let has_next = statuses.iter().any(|status| status == "next");

    if !has_current && !has_next {
        create_key(&mut transaction, ring, "current").await?;
        create_key(&mut transaction, ring, "next").await?;
        transaction.commit().await?;
        return Ok(());
    }
    if !has_current {
        sqlx::query(
            "UPDATE signing_keys
                SET status = 'current', activated_at = now()
              WHERE status = 'next'",
        )
        .execute(&mut *transaction)
        .await?;
        create_key(&mut transaction, ring, "next").await?;
        transaction.commit().await?;
        return Ok(());
    }

    sqlx::query(
        "UPDATE signing_keys
            SET status = 'retired', retired_at = now()
          WHERE status = 'current'",
    )
    .execute(&mut *transaction)
    .await?;
    if has_next {
        sqlx::query(
            "UPDATE signing_keys
                SET status = 'current', activated_at = now()
              WHERE status = 'next'",
        )
        .execute(&mut *transaction)
        .await?;
    } else {
        create_key(&mut transaction, ring, "current").await?;
    }
    create_key(&mut transaction, ring, "next").await?;
    transaction.commit().await?;
    Ok(())
}

/// Re-encrypts every stored private key with the target master key.
///
/// `target_version` defaults to the active version. Passing the previous
/// version reverses a rotation. Rows already at the target version are skipped,
/// so repeated runs are no-ops and an interrupted run can resume.
pub(super) async fn reencrypt_keys(
    pool: &PgPool,
    ring: &MasterKeyRing,
    target_version: Option<i16>,
) -> Result<u64, ServerError> {
    let target = target_version.unwrap_or_else(|| ring.active_version());
    let target_crypto = CURRENT_CRYPTO_VERSION;
    let target_key = ring_key(ring, target)?;
    let mut transaction = pool.begin().await?;
    lock_keys(&mut transaction).await?;
    let rows = sqlx::query(
        "SELECT kid, private_key_ciphertext, private_key_nonce, key_version, crypto_version
           FROM signing_keys ORDER BY kid",
    )
    .fetch_all(&mut *transaction)
    .await?;
    let mut updates = Vec::with_capacity(rows.len());
    for row in &rows {
        let kid: Uuid = row.try_get("kid")?;
        let key_version: i16 = row.try_get("key_version")?;
        let crypto_version: i16 = row.try_get("crypto_version")?;
        if key_version == target && crypto_version == target_crypto {
            continue;
        }
        if !supports_crypto_version(crypto_version) {
            return Err(neoid_core::crypto::CryptoError::UnsupportedVersion(crypto_version).into());
        }
        let ciphertext: Vec<u8> = row.try_get("private_key_ciphertext")?;
        let nonce: Vec<u8> = row.try_get("private_key_nonce")?;
        let old_key = ring_key(ring, key_version)?;
        let private = Zeroizing::new(decrypt(old_key, crypto_version, &kid, &ciphertext, &nonce)?);
        let (ciphertext, nonce) = encrypt(target_key, target_crypto, &kid, &private)?;
        updates.push((kid, ciphertext, nonce, target, target_crypto));
    }
    for (kid, ciphertext, nonce, key_version, crypto_version) in &updates {
        sqlx::query(
            "UPDATE signing_keys
                SET private_key_ciphertext = $2, private_key_nonce = $3,
                    key_version = $4, crypto_version = $5
              WHERE kid = $1",
        )
        .bind(kid)
        .bind(ciphertext)
        .bind(nonce)
        .bind(key_version)
        .bind(crypto_version)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(u64::try_from(updates.len()).unwrap_or(u64::MAX))
}

/// Checks that every stored private key decrypts, uses the active generation
/// and matches its published JWK.
pub(super) async fn verify_keys(pool: &PgPool, ring: &MasterKeyRing) -> Result<u64, ServerError> {
    let rows = sqlx::query(
        "SELECT kid, public_jwk, private_key_ciphertext, private_key_nonce,
                key_version, crypto_version
           FROM signing_keys ORDER BY kid",
    )
    .fetch_all(pool)
    .await?;
    let mut total = 0_u64;
    for row in &rows {
        let kid: Uuid = row.try_get("kid")?;
        let key_version: i16 = row.try_get("key_version")?;
        let crypto_version: i16 = row.try_get("crypto_version")?;
        if key_version != ring.active_version() {
            return Err(neoid_core::crypto::CryptoError::PendingRotation(key_version).into());
        }
        if crypto_version != CURRENT_CRYPTO_VERSION {
            return Err(neoid_core::crypto::CryptoError::PendingRotation(crypto_version).into());
        }
        let key = ring_key(ring, key_version)?;
        let ciphertext: Vec<u8> = row.try_get("private_key_ciphertext")?;
        let nonce: Vec<u8> = row.try_get("private_key_nonce")?;
        let private = Zeroizing::new(decrypt(key, crypto_version, &kid, &ciphertext, &nonce)?);
        let private = RsaPrivateKey::from_pkcs8_pem(
            std::str::from_utf8(&private).map_err(|_| ServerError::Key)?,
        )
        .map_err(|_| ServerError::Key)?;
        let public = RsaPublicKey::from(&private);
        let public_jwk: serde_json::Value = row.try_get("public_jwk")?;
        let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
        if public_jwk["n"].as_str() != Some(n.as_str())
            || public_jwk["e"].as_str() != Some(e.as_str())
        {
            return Err(ServerError::Key);
        }
        total += 1;
    }
    Ok(total)
}

async fn lock_keys(transaction: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('neoid.oidc.keys', 0))")
        .execute(&mut *transaction)
        .await?;
    Ok(())
}

fn ring_key(ring: &MasterKeyRing, version: i16) -> Result<&str, ServerError> {
    Ok(ring.key_for(version)?)
}

async fn create_key(
    transaction: &mut PgConnection,
    ring: &MasterKeyRing,
    status: &str,
) -> Result<SigningKey, ServerError> {
    create_key_with_crypto_version(transaction, ring, status, CURRENT_CRYPTO_VERSION).await
}

async fn create_key_with_crypto_version(
    transaction: &mut PgConnection,
    ring: &MasterKeyRing,
    status: &str,
    crypto_version: i16,
) -> Result<SigningKey, ServerError> {
    let private = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|_| ServerError::Key)?;
    let public = RsaPublicKey::from(&private);
    let private_pem = private
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| ServerError::Key)?;
    let kid = Uuid::now_v7();
    let public_jwk = serde_json::json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid.to_string(),
        "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be())
    });
    let (ciphertext, nonce) = encrypt(
        ring.active_key(),
        crypto_version,
        &kid,
        private_pem.as_bytes(),
    )?;
    sqlx::query(
        "INSERT INTO signing_keys
            (kid, public_jwk, private_key_ciphertext, private_key_nonce, status,
             activated_at, key_version, crypto_version)
         VALUES ($1, $2, $3, $4, $5,
                 CASE WHEN $5 = 'current' THEN now() ELSE NULL END, $6, $7)",
    )
    .bind(kid)
    .bind(&public_jwk)
    .bind(&ciphertext)
    .bind(&nonce)
    .bind(status)
    .bind(ring.active_version())
    .bind(crypto_version)
    .execute(&mut *transaction)
    .await?;
    Ok(SigningKey {
        kid: kid.to_string(),
        encoding: EncodingKey::from_rsa_pem(private_pem.as_bytes())
            .map_err(|_| ServerError::Key)?,
        decoding: DecodingKey::from_rsa_pem(
            public
                .to_public_key_pem(LineEnding::LF)
                .map_err(|_| ServerError::Key)?
                .as_bytes(),
        )
        .map_err(|_| ServerError::Key)?,
        public_jwk,
    })
}

fn decrypt_row(
    row: &sqlx::postgres::PgRow,
    ring: &MasterKeyRing,
) -> Result<SigningKey, ServerError> {
    let kid: Uuid = row.try_get("kid")?;
    let public_jwk: serde_json::Value = row.try_get("public_jwk")?;
    let ciphertext: Vec<u8> = row.try_get("private_key_ciphertext")?;
    let nonce: Vec<u8> = row.try_get("private_key_nonce")?;
    let key_version: i16 = row.try_get("key_version")?;
    let crypto_version: i16 = row.try_get("crypto_version")?;
    if !supports_crypto_version(crypto_version) {
        return Err(neoid_core::crypto::CryptoError::UnsupportedVersion(crypto_version).into());
    }
    let key = ring_key(ring, key_version)?;
    let private_pem = Zeroizing::new(decrypt(key, crypto_version, &kid, &ciphertext, &nonce)?);
    let private = RsaPrivateKey::from_pkcs8_pem(
        std::str::from_utf8(&private_pem).map_err(|_| ServerError::Key)?,
    )
    .map_err(|_| ServerError::Key)?;
    let public = RsaPublicKey::from(&private);
    let public_pem = public
        .to_public_key_pem(LineEnding::LF)
        .map_err(|_| ServerError::Key)?;
    Ok(SigningKey {
        kid: kid.to_string(),
        encoding: EncodingKey::from_rsa_pem(&private_pem).map_err(|_| ServerError::Key)?,
        decoding: DecodingKey::from_rsa_pem(public_pem.as_bytes()).map_err(|_| ServerError::Key)?,
        public_jwk,
    })
}

fn encryption_key(master_key: &str, crypto_version: i16) -> Result<[u8; 32], ServerError> {
    if !supports_crypto_version(crypto_version) {
        return Err(neoid_core::crypto::CryptoError::UnsupportedVersion(crypto_version).into());
    }
    if crypto_version >= 2 {
        return Ok(hkdf_sha256(master_key, b"neoid/oidc/signing/v2")?);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"neoid.oidc.signing.v1");
    hasher.update(master_key.as_bytes());
    Ok(hasher.finalize().into())
}

fn aad(crypto_version: i16, kid: &Uuid) -> Vec<u8> {
    if crypto_version >= 2 {
        kid.as_bytes().to_vec()
    } else {
        b"neoid.oidc.key.v1".to_vec()
    }
}

fn encrypt(
    master_key: &str,
    crypto_version: i16,
    kid: &Uuid,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), ServerError> {
    let key = Zeroizing::new(encryption_key(master_key, crypto_version)?);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| ServerError::Crypto)?;
    let mut nonce_bytes = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = aad(crypto_version, kid);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| ServerError::Crypto)?;
    Ok((ciphertext, nonce_bytes.to_vec()))
}

fn decrypt(
    master_key: &str,
    crypto_version: i16,
    kid: &Uuid,
    ciphertext: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, ServerError> {
    if !supports_crypto_version(crypto_version) {
        return Err(neoid_core::crypto::CryptoError::UnsupportedVersion(crypto_version).into());
    }
    let nonce: &[u8; 12] = nonce.try_into().map_err(|_| ServerError::Crypto)?;
    let key = Zeroizing::new(encryption_key(master_key, crypto_version)?);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| ServerError::Crypto)?;
    let aad = aad(crypto_version, kid);
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| ServerError::Crypto)
}

#[cfg(test)]
mod tests {
    use super::{
        CURRENT_CRYPTO_VERSION, create_key_with_crypto_version, decrypt, encrypt, reencrypt_keys,
        verify_keys,
    };
    use neoid_core::MasterKeyRing;
    use uuid::Uuid;

    #[test]
    fn private_keys_bind_the_kid_and_reject_invalid_nonces() {
        let kid = Uuid::now_v7();
        let (ciphertext, nonce) =
            encrypt("master-key", CURRENT_CRYPTO_VERSION, &kid, b"private-pem").expect("encrypt");
        assert_eq!(
            decrypt(
                "master-key",
                CURRENT_CRYPTO_VERSION,
                &kid,
                &ciphertext,
                &nonce
            )
            .expect("decrypt"),
            b"private-pem"
        );
        assert!(
            decrypt(
                "master-key",
                CURRENT_CRYPTO_VERSION,
                &Uuid::now_v7(),
                &ciphertext,
                &nonce
            )
            .is_err()
        );
        assert!(
            decrypt(
                "other-key",
                CURRENT_CRYPTO_VERSION,
                &kid,
                &ciphertext,
                &nonce
            )
            .is_err()
        );
        assert!(
            decrypt(
                "master-key",
                CURRENT_CRYPTO_VERSION,
                &kid,
                &ciphertext,
                &[0_u8; 11]
            )
            .is_err()
        );
    }

    #[test]
    fn legacy_v1_signing_keys_still_decrypt() {
        let kid = Uuid::now_v7();
        let (ciphertext, nonce) = encrypt("master-key", 1, &kid, b"private-pem").expect("encrypt");
        assert_eq!(
            decrypt("master-key", 1, &kid, &ciphertext, &nonce).expect("decrypt"),
            b"private-pem"
        );
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn reencrypt_upgrades_legacy_rows_to_the_current_format() {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query("DELETE FROM signing_keys")
            .execute(&pool)
            .await
            .expect("reset keys");
        let ring = MasterKeyRing::single(1, "legacy-upgrade-key");
        let mut transaction = pool.begin().await.expect("transaction");
        let key = create_key_with_crypto_version(&mut transaction, &ring, "current", 1)
            .await
            .expect("legacy key");
        transaction.commit().await.expect("commit");
        let kid = Uuid::parse_str(&key.kid).expect("kid");

        assert_eq!(
            reencrypt_keys(&pool, &ring, Some(1))
                .await
                .expect("upgrade"),
            1
        );
        let (key_version, crypto_version): (i16, i16) =
            sqlx::query_as("SELECT key_version, crypto_version FROM signing_keys WHERE kid = $1")
                .bind(kid)
                .fetch_one(&pool)
                .await
                .expect("row");
        assert_eq!(key_version, 1);
        assert_eq!(crypto_version, CURRENT_CRYPTO_VERSION);
        assert_eq!(verify_keys(&pool, &ring).await.expect("verify"), 1);
        sqlx::query("DELETE FROM signing_keys")
            .execute(&pool)
            .await
            .expect("cleanup");
    }
}
