//! Profile image validation and on-disk storage.
//!
//! Only raster images are accepted (PNG, JPEG, WebP), verified by their magic
//! bytes. SVG is rejected on purpose: it is an active document that could run
//! script when served from the issuer origin.
//!
//! Files are named after a random 128-bit token encoded as 22 URL-safe base64
//! characters. The token is validated before it is joined to the directory, so
//! a crafted URL cannot escape the storage root.

use std::io;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Hard upper bound for an avatar upload.
pub const MAX_AVATAR_BYTES: usize = 2 * 1024 * 1024;

/// Largest accepted width or height for an avatar.
const MAX_DIMENSION: u32 = 8192;
/// Largest accepted pixel count, to bound decompression work.
const MAX_PIXELS: u64 = 40_000_000;

/// Reads the image dimensions from the format header, when parseable.
fn image_dimensions(bytes: &[u8], kind: AvatarKind) -> Option<(u32, u32)> {
    match kind {
        AvatarKind::Png => {
            if bytes.len() < 24 || &bytes[12..16] != b"IHDR" {
                return None;
            }
            let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
            let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
            Some((width, height))
        }
        AvatarKind::Jpeg => {
            let mut index = 2;
            while index + 9 < bytes.len() {
                if bytes[index] != 0xff {
                    index += 1;
                    continue;
                }
                let marker = bytes[index + 1];
                if matches!(marker, 0xd8 | 0xd9) || (0xd0..=0xd7).contains(&marker) {
                    index += 2;
                    continue;
                }
                let length = usize::from(u16::from_be_bytes([bytes[index + 2], bytes[index + 3]]));
                if length < 2 {
                    return None;
                }
                let is_start_of_frame = matches!(
                    marker,
                    0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf
                );
                if is_start_of_frame {
                    if index + 9 > bytes.len() {
                        return None;
                    }
                    let height =
                        u32::from(u16::from_be_bytes([bytes[index + 5], bytes[index + 6]]));
                    let width = u32::from(u16::from_be_bytes([bytes[index + 7], bytes[index + 8]]));
                    return Some((width, height));
                }
                index += 2 + length;
            }
            None
        }
        AvatarKind::Webp => {
            if bytes.len() < 30 {
                return None;
            }
            match &bytes[12..16] {
                b"VP8X" => {
                    let width = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
                    let height = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
                    Some((width, height))
                }
                b"VP8L" => {
                    if bytes[20] != 0x2f {
                        return None;
                    }
                    let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
                    Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1))
                }
                b"VP8 " => {
                    let width = u32::from(u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3fff);
                    let height = u32::from(u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3fff);
                    Some((width, height))
                }
                _ => None,
            }
        }
    }
}

const TOKEN_BYTES: usize = 16;
const TOKEN_LENGTH: usize = 22;
const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/// Accepted image formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvatarKind {
    /// Portable Network Graphics.
    Png,
    /// JPEG.
    Jpeg,
    /// WebP.
    Webp,
}

impl AvatarKind {
    /// Media type stored in the database and returned to clients.
    #[must_use]
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
        }
    }
}

/// Avatar validation or storage failure.
#[derive(Debug, thiserror::Error)]
pub enum AvatarError {
    /// The upload exceeds the configured limit.
    #[error("avatar is too large")]
    TooLarge,
    /// The bytes are not one of the accepted formats, or the declared type
    /// does not match them.
    #[error("unsupported image type")]
    UnsupportedType,
    /// The token is not a well-formed avatar identifier.
    #[error("invalid avatar token")]
    InvalidToken,
    /// The image does not exist on disk.
    #[error("avatar not found")]
    NotFound,
    /// The file could not be created, read or removed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Filesystem-backed avatar store.
#[derive(Debug, Clone)]
pub struct AvatarStore {
    root: PathBuf,
    max_bytes: usize,
}

impl AvatarStore {
    /// Creates the store and the directory if it does not exist.
    pub fn new(root: impl Into<PathBuf>, max_bytes: usize) -> io::Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            max_bytes: max_bytes.clamp(1, MAX_AVATAR_BYTES),
        })
    }

    /// Upper bound accepted by this store.
    #[must_use]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Detects the image format from its first bytes.
    #[must_use]
    pub fn detect(bytes: &[u8]) -> Option<AvatarKind> {
        if bytes.starts_with(&PNG_SIGNATURE) {
            Some(AvatarKind::Png)
        } else if bytes.len() >= 3 && bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff {
            Some(AvatarKind::Jpeg)
        } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            Some(AvatarKind::Webp)
        } else {
            None
        }
    }

    /// Creates a fresh random token.
    pub fn new_token() -> Result<String, AvatarError> {
        let mut raw = [0_u8; TOKEN_BYTES];
        getrandom::fill(&mut raw)
            .map_err(|error| AvatarError::Io(io::Error::other(error.to_string())))?;
        Ok(URL_SAFE_NO_PAD.encode(raw))
    }

    /// Validates the declared media type and the bytes against the limits.
    ///
    /// # Errors
    ///
    /// Returns [`AvatarError::TooLarge`] when the upload exceeds the limit and
    /// [`AvatarError::UnsupportedType`] when the bytes are not PNG, JPEG or
    /// WebP, or when the declared type does not match them.
    pub fn validate(&self, declared: &str, bytes: &[u8]) -> Result<AvatarKind, AvatarError> {
        if bytes.is_empty() {
            return Err(AvatarError::UnsupportedType);
        }
        if bytes.len() > self.max_bytes {
            return Err(AvatarError::TooLarge);
        }
        let kind = Self::detect(bytes).ok_or(AvatarError::UnsupportedType)?;
        if !declared.eq_ignore_ascii_case(kind.content_type()) {
            return Err(AvatarError::UnsupportedType);
        }
        if let Some((width, height)) = image_dimensions(bytes, kind)
            && (width == 0
                || height == 0
                || width > MAX_DIMENSION
                || height > MAX_DIMENSION
                || u64::from(width) * u64::from(height) > MAX_PIXELS)
        {
            return Err(AvatarError::TooLarge);
        }
        Ok(kind)
    }

    /// Writes the bytes under `token`, replacing any previous file atomically.
    ///
    /// # Errors
    ///
    /// Returns [`AvatarError::InvalidToken`] for a malformed token and
    /// [`AvatarError::Io`] when the file cannot be written.
    pub async fn save(&self, token: &str, bytes: &[u8]) -> Result<(), AvatarError> {
        let target = self.path(token)?;
        let temporary = target.with_extension("part");
        tokio::fs::write(&temporary, bytes).await?;
        if let Err(error) = tokio::fs::rename(&temporary, &target).await {
            let _ = tokio::fs::remove_file(&temporary).await;
            return Err(AvatarError::Io(error));
        }
        Ok(())
    }

    /// Reads the image stored under `token`.
    ///
    /// # Errors
    ///
    /// Returns [`AvatarError::InvalidToken`] for a malformed token and
    /// [`AvatarError::NotFound`] when there is no file.
    pub async fn load(&self, token: &str) -> Result<Vec<u8>, AvatarError> {
        let target = self.path(token)?;
        match tokio::fs::read(&target).await {
            Ok(bytes) => Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(AvatarError::NotFound),
            Err(error) => Err(AvatarError::Io(error)),
        }
    }

    /// Removes the image stored under `token`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`AvatarError::InvalidToken`] for a malformed token. A missing
    /// file is not an error.
    pub async fn delete(&self, token: &str) -> Result<(), AvatarError> {
        let target = self.path(token)?;
        match tokio::fs::remove_file(&target).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(AvatarError::Io(error)),
        }
    }

    fn path(&self, token: &str) -> Result<PathBuf, AvatarError> {
        if !is_valid_token(token) {
            return Err(AvatarError::InvalidToken);
        }
        Ok(self.root.join(token))
    }
}

/// Whether a value is a well-formed avatar token.
#[must_use]
pub fn is_valid_token(token: &str) -> bool {
    token.len() == TOKEN_LENGTH
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Default directory, relative to the working directory.
#[must_use]
pub fn default_directory() -> PathBuf {
    Path::new("var").join("avatars")
}

#[cfg(test)]
mod tests {
    use super::{AvatarError, AvatarKind, AvatarStore, MAX_AVATAR_BYTES, is_valid_token};

    fn store() -> AvatarStore {
        AvatarStore::new(
            std::env::temp_dir().join("neoid-avatar-tests"),
            MAX_AVATAR_BYTES,
        )
        .unwrap()
    }

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";

    fn png_with_dimensions(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = PNG.to_vec();
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 6, 0, 0, 0]);
        bytes
    }

    #[test]
    fn rejects_oversized_dimensions() {
        let store = store();
        let error = store
            .validate("image/png", &png_with_dimensions(20_000, 20_000))
            .expect_err("too large");
        assert!(matches!(error, AvatarError::TooLarge));
        store
            .validate("image/png", &png_with_dimensions(512, 512))
            .expect("valid");
    }

    #[test]
    fn detects_supported_formats() {
        assert_eq!(AvatarStore::detect(PNG), Some(AvatarKind::Png));
        assert_eq!(
            AvatarStore::detect(b"\xff\xd8\xff\xe0\x00\x10JFIF"),
            Some(AvatarKind::Jpeg)
        );
        assert_eq!(
            AvatarStore::detect(b"RIFF\x24\x00\x00\x00WEBPVP8 "),
            Some(AvatarKind::Webp)
        );
    }

    #[test]
    fn rejects_other_payloads() {
        assert_eq!(
            AvatarStore::detect(b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"),
            None
        );
        assert_eq!(AvatarStore::detect(b""), None);
        assert_eq!(AvatarStore::detect(b"GIF89a"), None);
    }

    #[test]
    fn validate_requires_matching_declared_type() {
        let store = store();
        assert_eq!(store.validate("image/png", PNG).ok(), Some(AvatarKind::Png));
        assert!(matches!(
            store.validate("image/jpeg", PNG),
            Err(AvatarError::UnsupportedType)
        ));
        assert!(matches!(
            store.validate("image/svg+xml", b"<svg/>"),
            Err(AvatarError::UnsupportedType)
        ));
    }

    #[test]
    fn validate_rejects_oversized_bodies() {
        let small =
            AvatarStore::new(std::env::temp_dir().join("neoid-avatar-tests-small"), 16).unwrap();
        let mut body = PNG.to_vec();
        body.resize(17, 0);
        assert!(matches!(
            small.validate("image/png", &body),
            Err(AvatarError::TooLarge)
        ));
        assert_eq!(small.validate("image/png", PNG).ok(), Some(AvatarKind::Png));
    }

    #[test]
    fn tokens_are_22_url_safe_characters() {
        let token = AvatarStore::new_token().unwrap();
        assert!(is_valid_token(&token));
        assert_ne!(token, AvatarStore::new_token().unwrap());
    }

    #[test]
    fn rejects_path_traversal_tokens() {
        assert!(!is_valid_token("../../etc/passwd"));
        // 21 characters: wrong length.
        assert!(!is_valid_token("aaaaaaaaaaaaaaaaaaaaa"));
        // 22 characters with a separator: forbidden alphabet.
        assert!(!is_valid_token("aaaaaaaaaaaaaaaaaaaaa/"));
    }

    #[tokio::test]
    async fn stores_reads_and_deletes() {
        let store = store();
        let token = AvatarStore::new_token().unwrap();
        store.save(&token, PNG).await.unwrap();
        assert_eq!(store.load(&token).await.unwrap(), PNG);
        store.delete(&token).await.unwrap();
        assert!(matches!(
            store.load(&token).await,
            Err(AvatarError::NotFound)
        ));
    }
}
