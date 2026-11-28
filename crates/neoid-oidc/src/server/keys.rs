//! RSA signing keys, their rotation and encryption at rest.

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{DecodingKey, EncodingKey};
use rand::RngCore as _;
use rand::rngs::OsRng;
use rsa::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
use rsa::traits::PublicKeyParts as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;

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
pub(super) async fn load_keys(pool: &PgPool, master_key: &str) -> Result<KeySet, ServerError> {
    let mut transaction = pool.begin().await?;
    lock_keys(&mut transaction).await?;
    let rows = sqlx::query(&format!(
        "SELECT kid, status, public_jwk, private_key_ciphertext, private_key_nonce
           FROM signing_keys
          WHERE status IN ('current', 'next')
             OR (status = 'retired' AND retired_at > now() - interval '{KEY_TTL}')
          ORDER BY created_at"
    ))
    .fetch_all(&mut *transaction)
    .await?;
    if rows.is_empty() {
        let current = create_key(&mut transaction, master_key, "current").await?;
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
        let key = decrypt_row(row, master_key)?;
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
pub(super) async fn rotate_keys(pool: &PgPool, master_key: &str) -> Result<(), ServerError> {
    let mut transaction = pool.begin().await?;
    lock_keys(&mut transaction).await?;
    let statuses: Vec<String> =
        sqlx::query_scalar("SELECT status FROM signing_keys WHERE status IN ('current', 'next')")
            .fetch_all(&mut *transaction)
            .await?;
    let has_current = statuses.iter().any(|status| status == "current");
    let has_next = statuses.iter().any(|status| status == "next");
    if !has_current {
        create_key(&mut transaction, master_key, "current").await?;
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
        create_key(&mut transaction, master_key, "current").await?;
    }
    create_key(&mut transaction, master_key, "next").await?;
    transaction.commit().await?;
    Ok(())
}

/// Re-encrypts every stored private key with a new master key.
pub(super) async fn reencrypt_keys(
    pool: &PgPool,
    old_master_key: &str,
    new_master_key: &str,
) -> Result<u64, ServerError> {
    let mut transaction = pool.begin().await?;
    lock_keys(&mut transaction).await?;
    let rows = sqlx::query(
        "SELECT kid, private_key_ciphertext, private_key_nonce FROM signing_keys ORDER BY kid",
    )
    .fetch_all(&mut *transaction)
    .await?;
    let mut updates = Vec::with_capacity(rows.len());
    for row in &rows {
        let kid: Uuid = row.try_get("kid")?;
        let ciphertext: Vec<u8> = row.try_get("private_key_ciphertext")?;
        let nonce: Vec<u8> = row.try_get("private_key_nonce")?;
        let private = decrypt(old_master_key, &ciphertext, &nonce)?;
        let (ciphertext, nonce) = encrypt(new_master_key, &private)?;
        updates.push((kid, ciphertext, nonce));
    }
    for (kid, ciphertext, nonce) in &updates {
        sqlx::query(
            "UPDATE signing_keys
                SET private_key_ciphertext = $2, private_key_nonce = $3
              WHERE kid = $1",
        )
        .bind(kid)
        .bind(ciphertext)
        .bind(nonce)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(u64::try_from(updates.len()).unwrap_or(u64::MAX))
}

async fn lock_keys(transaction: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('neoid.oidc.keys', 0))")
        .execute(&mut *transaction)
        .await?;
    Ok(())
}

async fn create_key(
    transaction: &mut PgConnection,
    master_key: &str,
    status: &str,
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
    let (ciphertext, nonce) = encrypt(master_key, private_pem.as_bytes())?;
    sqlx::query(
        "INSERT INTO signing_keys
            (kid, public_jwk, private_key_ciphertext, private_key_nonce, status, activated_at)
         VALUES ($1, $2, $3, $4, $5, CASE WHEN $5 = 'current' THEN now() ELSE NULL END)",
    )
    .bind(kid)
    .bind(&public_jwk)
    .bind(&ciphertext)
    .bind(&nonce)
    .bind(status)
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

fn decrypt_row(row: &sqlx::postgres::PgRow, master_key: &str) -> Result<SigningKey, ServerError> {
    let kid: Uuid = row.try_get("kid")?;
    let public_jwk: serde_json::Value = row.try_get("public_jwk")?;
    let ciphertext: Vec<u8> = row.try_get("private_key_ciphertext")?;
    let nonce: Vec<u8> = row.try_get("private_key_nonce")?;
    let private_pem = decrypt(master_key, &ciphertext, &nonce)?;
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

fn encryption_key(master_key: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"neoid.oidc.signing.v1");
    hasher.update(master_key.as_bytes());
    hasher.finalize().into()
}

fn encrypt(master_key: &str, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ServerError> {
    let cipher =
        Aes256Gcm::new_from_slice(&encryption_key(master_key)).map_err(|_| ServerError::Crypto)?;
    let mut nonce_bytes = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: b"neoid.oidc.key.v1",
            },
        )
        .map_err(|_| ServerError::Crypto)?;
    Ok((ciphertext, nonce_bytes.to_vec()))
}

fn decrypt(master_key: &str, ciphertext: &[u8], nonce: &[u8]) -> Result<Vec<u8>, ServerError> {
    let cipher =
        Aes256Gcm::new_from_slice(&encryption_key(master_key)).map_err(|_| ServerError::Crypto)?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: b"neoid.oidc.key.v1",
            },
        )
        .map_err(|_| ServerError::Crypto)
}
