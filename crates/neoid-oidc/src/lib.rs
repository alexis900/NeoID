//! OIDC and OAuth 2.0 provider endpoints, tokens and protocol state.

pub mod server;

pub use server::{
    AuthorizeInput, AuthorizeOutcome, ConsentInfo, OidcService, OrganizationChoice, ServerError,
    TokenRequest, TokenResponse, UserInfo, reencrypt_signing_keys, rotate_signing_keys,
    verify_signing_keys,
};

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::rngs::OsRng;
use rsa::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
use rsa::traits::PublicKeyParts as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

const CODE_TTL: Duration = Duration::from_secs(60);
const ACCESS_TTL: Duration = Duration::from_secs(600);

/// Protocol failures.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// The client is unknown.
    #[error("unknown client")]
    UnknownClient,
    /// The redirect URI is not registered exactly.
    #[error("invalid redirect uri")]
    RedirectUri,
    /// PKCE is required and the challenge is missing or unsupported.
    #[error("invalid code challenge")]
    CodeChallenge,
    /// The authorization code is unknown, expired or already used.
    #[error("invalid authorization code")]
    Code,
    /// The code verifier does not match the challenge.
    #[error("invalid code verifier")]
    Verifier,
    /// The nonce is missing or does not match.
    #[error("invalid nonce")]
    Nonce,
    /// The token cannot be signed or verified.
    #[error("token error")]
    Token,
    /// The RSA key could not be generated or encoded.
    #[error("key error")]
    Key,
}

/// Client registration for the PoC.
#[derive(Debug, Clone)]
pub struct Client {
    /// OAuth client identifier.
    pub client_id: String,
    /// Redirect URI, exactly matched.
    pub redirect_uri: String,
}

/// Authorization request.
#[derive(Debug, Clone)]
pub struct AuthorizationRequest {
    /// Client identifier.
    pub client_id: String,
    /// Registered redirect URI.
    pub redirect_uri: String,
    /// Requested scope string.
    pub scope: String,
    /// Opaque state echoed to the client.
    pub state: String,
    /// Nonce bound into the ID token.
    pub nonce: String,
    /// `S256` challenge.
    pub code_challenge: String,
}

/// Authorization response.
#[derive(Debug, Clone)]
pub struct AuthorizationResponse {
    /// Single-use code.
    pub code: String,
    /// Echoed state.
    pub state: String,
}

/// Token response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenSet {
    /// Bearer access token.
    pub access_token: String,
    /// OIDC ID token.
    pub id_token: String,
    /// Always `Bearer`.
    pub token_type: String,
    /// Access token lifetime in seconds.
    pub expires_in: u64,
    /// Granted scope.
    pub scope: String,
}

/// Access token claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    /// Issuer.
    pub iss: String,
    /// Global identity.
    pub sub: String,
    /// Resource audience.
    pub aud: String,
    /// Expiration.
    pub exp: usize,
    /// Issued at.
    pub iat: usize,
    /// Unique token id for the denylist.
    pub jti: String,
    /// Client that received the token.
    pub client_id: String,
    /// Granted scope.
    pub scope: String,
    /// Application permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Authentication methods.
    pub amr: Vec<String>,
    /// Authentication context class.
    pub acr: String,
    /// Session id.
    pub sid: String,
}

/// ID token claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Issuer.
    pub iss: String,
    /// Global identity.
    pub sub: String,
    /// Client audience.
    pub aud: String,
    /// Expiration.
    pub exp: usize,
    /// Issued at.
    pub iat: usize,
    /// Authentication time.
    pub auth_time: usize,
    /// Nonce from the request.
    pub nonce: String,
    /// Authentication methods.
    pub amr: Vec<String>,
    /// Authentication context class.
    pub acr: String,
    /// Session id.
    pub sid: String,
}

#[derive(Debug, Clone)]
struct CodeRecord {
    subject: String,
    scope: String,
    nonce: String,
    code_challenge: String,
    permissions: Vec<String>,
    expires_at: SystemTime,
}

/// In-process authorization server used by the PoC.
pub struct PocServer {
    issuer: String,
    client: Client,
    kid: String,
    encoding: EncodingKey,
    decoding: DecodingKey,
    public: RsaPublicKey,
    codes: Mutex<HashMap<String, CodeRecord>>,
}

impl std::fmt::Debug for PocServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PocServer")
            .field("issuer", &self.issuer)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl PocServer {
    /// Creates the PoC server with a fresh RSA 2048-bit key.
    pub fn new(issuer: impl Into<String>, client: Client) -> Result<Self, OidcError> {
        let private = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|_| OidcError::Key)?;
        let public = RsaPublicKey::from(&private);
        let private_pem = private
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|_| OidcError::Key)?;
        let public_pem = public
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| OidcError::Key)?;
        Ok(Self {
            issuer: issuer.into(),
            client,
            kid: "poc-1".to_owned(),
            encoding: EncodingKey::from_rsa_pem(private_pem.as_bytes())
                .map_err(|_| OidcError::Key)?,
            decoding: DecodingKey::from_rsa_pem(public_pem.as_bytes())
                .map_err(|_| OidcError::Key)?,
            public,
            codes: Mutex::new(HashMap::new()),
        })
    }

    /// Validates an authorization request and returns a single-use code.
    pub fn authorize(
        &self,
        request: &AuthorizationRequest,
        subject: &str,
        permissions: &[String],
    ) -> Result<AuthorizationResponse, OidcError> {
        if request.client_id != self.client.client_id {
            return Err(OidcError::UnknownClient);
        }
        if request.redirect_uri != self.client.redirect_uri {
            return Err(OidcError::RedirectUri);
        }
        if request.code_challenge.len() != 43 {
            return Err(OidcError::CodeChallenge);
        }
        if request.nonce.is_empty() {
            return Err(OidcError::Nonce);
        }
        let code = Uuid::now_v7().simple().to_string();
        self.codes.lock().expect("codes lock").insert(
            code.clone(),
            CodeRecord {
                subject: subject.to_owned(),
                scope: request.scope.clone(),
                nonce: request.nonce.clone(),
                code_challenge: request.code_challenge.clone(),
                permissions: permissions.to_vec(),
                expires_at: SystemTime::now() + CODE_TTL,
            },
        );
        Ok(AuthorizationResponse {
            code,
            state: request.state.clone(),
        })
    }

    /// Exchanges a code for tokens, consuming it atomically.
    pub fn exchange(&self, code: &str, verifier: &str) -> Result<TokenSet, OidcError> {
        let record = self
            .codes
            .lock()
            .expect("codes lock")
            .remove(code)
            .ok_or(OidcError::Code)?;
        if record.expires_at < SystemTime::now() {
            return Err(OidcError::Code);
        }
        if code_challenge(verifier) != record.code_challenge {
            return Err(OidcError::Verifier);
        }
        let now = unix_now();
        let ttl = usize::try_from(ACCESS_TTL.as_secs()).unwrap_or(usize::MAX);
        let access = AccessTokenClaims {
            iss: self.issuer.clone(),
            sub: record.subject.clone(),
            aud: "neodns".to_owned(),
            exp: now.saturating_add(ttl),
            iat: now,
            jti: Uuid::now_v7().to_string(),
            client_id: self.client.client_id.clone(),
            scope: record.scope.clone(),
            permissions: record.permissions,
            amr: vec!["pwd".to_owned()],
            acr: "urn:neoid:aal2".to_owned(),
            sid: Uuid::now_v7().to_string(),
        };
        let id = IdTokenClaims {
            iss: self.issuer.clone(),
            sub: record.subject,
            aud: self.client.client_id.clone(),
            exp: now.saturating_add(ttl),
            iat: now,
            auth_time: now,
            nonce: record.nonce,
            amr: access.amr.clone(),
            acr: access.acr.clone(),
            sid: access.sid.clone(),
        };
        Ok(TokenSet {
            access_token: self.sign(&access, "at+jwt")?,
            id_token: self.sign(&id, "JWT")?,
            token_type: "Bearer".to_owned(),
            expires_in: ACCESS_TTL.as_secs(),
            scope: access.scope,
        })
    }

    fn sign<T: Serialize>(&self, claims: &T, typ: &str) -> Result<String, OidcError> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        header.typ = Some(typ.to_owned());
        jsonwebtoken::encode(&header, claims, &self.encoding).map_err(|_| OidcError::Token)
    }

    /// Verifies an access token and returns its claims.
    pub fn verify_access_token(&self, token: &str) -> Result<AccessTokenClaims, OidcError> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&["neodns"]);
        jsonwebtoken::decode::<AccessTokenClaims>(token, &self.decoding, &validation)
            .map(|data| data.claims)
            .map_err(|_| OidcError::Token)
    }

    /// Verifies an ID token, including its nonce.
    pub fn verify_id_token(&self, token: &str, nonce: &str) -> Result<IdTokenClaims, OidcError> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&[self.client.client_id.as_str()]);
        let claims = jsonwebtoken::decode::<IdTokenClaims>(token, &self.decoding, &validation)
            .map(|data| data.claims)
            .map_err(|_| OidcError::Token)?;
        if claims.nonce != nonce {
            return Err(OidcError::Nonce);
        }
        Ok(claims)
    }

    /// Discovery document.
    #[must_use]
    pub fn discovery(&self) -> serde_json::Value {
        serde_json::json!({
            "issuer": self.issuer,
            "authorization_endpoint": format!("{}/authorize", self.issuer),
            "token_endpoint": format!("{}/token", self.issuer),
            "jwks_uri": format!("{}/jwks", self.issuer),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid", "profile", "email", "offline_access", "neoid.permissions"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "none"]
        })
    }

    /// Public JWKS document.
    #[must_use]
    pub fn jwks(&self) -> serde_json::Value {
        serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": self.kid,
                "n": URL_SAFE_NO_PAD.encode(self.public.n().to_bytes_be()),
                "e": URL_SAFE_NO_PAD.encode(self.public.e().to_bytes_be())
            }]
        })
    }
}

/// PKCE S256 challenge for a verifier.
#[must_use]
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Generates a valid PKCE verifier (43 characters).
#[must_use]
pub fn verifier() -> String {
    let mut bytes = [0_u8; 32];
    rand::RngCore::fill_bytes(&mut OsRng, &mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unix_now() -> usize {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            usize::try_from(duration.as_secs()).unwrap_or(usize::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::{Client, OidcError, PocServer, code_challenge, verifier};

    fn server() -> PocServer {
        PocServer::new(
            "https://id.example.test",
            Client {
                client_id: "neodns".to_owned(),
                redirect_uri: "https://dns.example.test/callback".to_owned(),
            },
        )
        .expect("server")
    }

    fn request(challenge: &str, nonce: &str) -> super::AuthorizationRequest {
        super::AuthorizationRequest {
            client_id: "neodns".to_owned(),
            redirect_uri: "https://dns.example.test/callback".to_owned(),
            scope: "openid neoid.permissions neodns.zone.read".to_owned(),
            state: "state-123".to_owned(),
            nonce: nonce.to_owned(),
            code_challenge: challenge.to_owned(),
        }
    }

    #[test]
    fn completes_the_code_flow_and_binds_nonce() {
        let server = server();
        let verifier = verifier();
        let challenge = code_challenge(&verifier);
        let response = server
            .authorize(
                &request(&challenge, "nonce-abc"),
                "identity-1",
                &["neodns.zone.read".to_owned()],
            )
            .expect("authorize");
        assert_eq!(response.state, "state-123");

        let tokens = server
            .exchange(&response.code, &verifier)
            .expect("exchange");
        let access = server
            .verify_access_token(&tokens.access_token)
            .expect("access");
        assert_eq!(access.sub, "identity-1");
        assert_eq!(access.aud, "neodns");
        assert_eq!(access.permissions, vec!["neodns.zone.read".to_owned()]);
        assert!(!access.jti.is_empty());

        let id = server
            .verify_id_token(&tokens.id_token, "nonce-abc")
            .expect("id");
        assert_eq!(id.sub, "identity-1");
        assert_eq!(id.aud, "neodns");
        assert!(matches!(
            server.verify_id_token(&tokens.id_token, "other"),
            Err(OidcError::Nonce)
        ));
    }

    #[test]
    fn rejects_wrong_verifier_and_code_reuse() {
        let server = server();
        let verifier = verifier();
        let response = server
            .authorize(&request(&code_challenge(&verifier), "n"), "id", &[])
            .expect("authorize");
        assert!(matches!(
            server.exchange(&response.code, "wrong-verifier"),
            Err(OidcError::Verifier)
        ));
        // The code is consumed even on verifier failure: no retry oracle.
        assert!(matches!(
            server.exchange(&response.code, &verifier),
            Err(OidcError::Code)
        ));

        let second = server
            .authorize(&request(&code_challenge(&verifier), "n"), "id", &[])
            .expect("authorize");
        server.exchange(&second.code, &verifier).expect("first use");
        assert!(matches!(
            server.exchange(&second.code, &verifier),
            Err(OidcError::Code)
        ));
    }

    #[test]
    fn rejects_bad_redirect_and_challenge() {
        let server = server();
        let mut bad = request(&code_challenge(&verifier()), "n");
        bad.redirect_uri = "https://evil.test/callback".to_owned();
        assert!(matches!(
            server.authorize(&bad, "id", &[]),
            Err(OidcError::RedirectUri)
        ));
        let mut short = request("too-short", "n");
        short.redirect_uri = "https://dns.example.test/callback".to_owned();
        assert!(matches!(
            server.authorize(&short, "id", &[]),
            Err(OidcError::CodeChallenge)
        ));
    }

    #[test]
    fn discovery_and_jwks_are_publishable() {
        let server = server();
        let discovery = server.discovery();
        assert_eq!(discovery["issuer"], "https://id.example.test");
        assert_eq!(discovery["code_challenge_methods_supported"][0], "S256");
        let jwks = server.jwks();
        assert_eq!(jwks["keys"][0]["kid"], "poc-1");
        assert_eq!(jwks["keys"][0]["alg"], "RS256");
    }

    #[test]
    fn rejects_tampered_tokens() {
        let server = server();
        let verifier = verifier();
        let response = server
            .authorize(&request(&code_challenge(&verifier), "n"), "id", &[])
            .expect("authorize");
        let tokens = server.exchange(&response.code, &verifier).expect("tokens");
        let tampered = format!("{}x", tokens.access_token);
        assert!(matches!(
            server.verify_access_token(&tampered),
            Err(OidcError::Token)
        ));
    }
}
