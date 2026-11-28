//! RSA signing keys and their encryption at rest.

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
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use super::ServerError;

#[derive(Clone)]
pub(super) struct SigningKey {
    pub(super) kid: String,
    pub(super) encoding: EncodingKey,
    pub(super) decoding: DecodingKey,
    pub(super) public_jwk: serde_json::Value,
}

pub(super) async fn load_or_create_key(
    pool: &PgPool,
    master_key: &str,
) -> Result<SigningKey, ServerError> {
    if let Some(key) = load_key(pool, master_key).await? {
        return Ok(key);
    }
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
    let inserted = sqlx::query(
        "INSERT INTO signing_keys
            (kid, public_jwk, private_key_ciphertext, private_key_nonce, status, activated_at)
         VALUES ($1, $2, $3, $4, 'current', now())
         ON CONFLICT DO NOTHING",
    )
    .bind(kid)
    .bind(&public_jwk)
    .bind(&ciphertext)
    .bind(&nonce)
    .execute(pool)
    .await?;
    if inserted.rows_affected() == 0 {
        return load_key(pool, master_key).await?.ok_or(ServerError::Key);
    }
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

async fn load_key(pool: &PgPool, master_key: &str) -> Result<Option<SigningKey>, ServerError> {
    let row = sqlx::query(
        "SELECT kid, public_jwk, private_key_ciphertext, private_key_nonce
           FROM signing_keys
          WHERE status = 'current'",
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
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
    Ok(Some(SigningKey {
        kid: kid.to_string(),
        encoding: EncodingKey::from_rsa_pem(&private_pem).map_err(|_| ServerError::Key)?,
        decoding: DecodingKey::from_rsa_pem(public_pem.as_bytes()).map_err(|_| ServerError::Key)?,
        public_jwk,
    }))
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
