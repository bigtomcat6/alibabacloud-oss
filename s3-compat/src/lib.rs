//! Explicit S3 configuration on top of the official AWS Rust SDK.
//!
//! This crate is deliberately small. It does not wrap or re-implement S3
//! operations: it validates an explicit endpoint, region, credentials, and
//! addressing style, then returns a normal [`aws_sdk_s3::Client`]. All
//! operations, builders, response types, errors, and streaming types are the
//! upstream SDK's own types.
//!
//! Two configurations are provided:
//!
//! - [`config`] / [`client`]: generic S3 with an explicit endpoint and either
//!   path-style or virtual-hosted-style addressing.
//! - [`alibaba`]: the Alibaba Cloud OSS S3-compatible preset. It uses the
//!   documented `s3.oss-{region}.aliyuncs.com` (or `-internal`) endpoint,
//!   enforces virtual-hosted addressing, uses the caller's actual OSS region
//!   as the SigV4 region, preserves upstream payload signing, and disables
//!   optional flexible checksums.
//!
//! There is no credential chain, no endpoint discovery, no region discovery,
//! no endpoint failover, and no request retry. Plain HTTP is rejected unless
//! the caller explicitly enables it for a generic endpoint. The Alibaba preset
//! always uses HTTPS.
//!
//! # Example
//!
//! ```no_run
//! use oss_s3_compat::{alibaba, ByteStream, Client, Credentials};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let client: Client = alibaba::client(&alibaba::Options::new(
//!     "cn-hangzhou",
//!     Credentials::new("access-key-id", "access-key-secret", None, None, "my-app"),
//! ))?;
//!
//! client
//!     .put_object()
//!     .bucket("examplebucket")
//!     .key("path/object.bin")
//!     .body(ByteStream::from_static(b"hello"))
//!     .send()
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! See `README.md` for the supported-operation matrix, the known streaming
//! limitations, and the exact compatibility measures this preset does and does
//! not take.

#![forbid(unsafe_code)]

use std::fmt;

use aws_sdk_s3::config::endpoint::Params as S3EndpointParams;
use aws_sdk_s3::config::interceptors::{
    BeforeTransmitInterceptorContextMut, BeforeTransmitInterceptorContextRef,
};
use aws_sdk_s3::config::{Builder, ConfigBag, Intercept, RuntimeComponents};
use aws_sdk_s3::error::BoxError;
use aws_smithy_runtime_api::client::endpoint::EndpointResolverParams;
use url::Url;

pub use aws_sdk_s3;
pub use aws_sdk_s3::config::retry::RetryConfig;
pub use aws_sdk_s3::config::{
    BehaviorVersion, Credentials, Region, RequestChecksumCalculation, ResponseChecksumValidation,
    SharedCredentialsProvider,
};
pub use aws_sdk_s3::primitives::ByteStream;
pub use aws_sdk_s3::{Client, Config};

/// How bucket names are placed in the request URL.
///
/// Generic endpoints must choose explicitly; the Alibaba preset is always
/// [`AddressingStyle::VirtualHost`] and enforces the resolved OSS host. For a
/// generic endpoint, virtual hosting is an SDK preference: the SDK can still
/// fall back to path style for an IP endpoint, a dotted bucket name, or another
/// name that is not virtual-hostable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressingStyle {
    /// `https://endpoint/{bucket}/{key}`.
    Path,
    /// `https://{bucket}.endpoint/{key}`.
    VirtualHost,
}

/// A generic S3 endpoint configuration.
///
/// Construct with [`Options::new`]. The defaults are intentionally strict:
/// HTTPS is required unless [`Options::allow_insecure_http`] is set, and no
/// retries or automatic credential lookup are performed.
#[derive(Clone)]
pub struct Options {
    /// Base endpoint, for example `https://s3.example.com` or
    /// `http://127.0.0.1:9000` with `allow_insecure_http`.
    ///
    /// The endpoint must be absolute and must not contain user information,
    /// a query, a fragment, or a path prefix.
    pub endpoint: String,
    /// SigV4 signing region, for example `us-east-1`.
    pub region: String,
    /// Explicit credentials. No environment or profile fallback is used.
    pub credentials: Credentials,
    /// Path-style or virtual-hosted-style addressing.
    pub addressing: AddressingStyle,
    /// Permit an `http` endpoint. This sends credentials in plaintext and is
    /// intended only for a local or otherwise trusted network.
    pub allow_insecure_http: bool,
}

impl Options {
    /// Creates a strict HTTPS configuration for a generic S3 endpoint.
    pub fn new(
        endpoint: impl Into<String>,
        region: impl Into<String>,
        credentials: Credentials,
        addressing: AddressingStyle,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            region: region.into(),
            credentials,
            addressing,
            allow_insecure_http: false,
        }
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The endpoint is redacted as well: a mistakenly constructed endpoint
        // can contain user information, and Debug must not become an accidental
        // credential dump.
        f.debug_struct("Options")
            .field("endpoint", &"<redacted>")
            .field("region", &self.region)
            .field("credentials", &"<redacted>")
            .field("addressing", &self.addressing)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

/// Local validation failures. No variant carries endpoint or credential input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    /// The endpoint was empty.
    EmptyEndpoint,
    /// The endpoint was not an absolute URL with a supported scheme and host.
    InvalidEndpoint,
    /// An `http` endpoint was supplied without `allow_insecure_http`.
    InsecureEndpoint,
    /// The endpoint URL contained a username or password.
    EndpointUserInfo,
    /// The endpoint URL contained a query or fragment.
    EndpointQueryOrFragment,
    /// The endpoint URL contained a path prefix.
    EndpointPath,
    /// The region was empty.
    EmptyRegion,
    /// The region was not a supported signing-region string.
    InvalidRegion,
    /// The access key id was empty.
    EmptyAccessKeyId,
    /// The secret access key was empty.
    EmptySecretAccessKey,
    /// A credential value had leading or trailing whitespace.
    InvalidCredentialWhitespace,
    /// A credential value contained a control character.
    InvalidCredentialCharacter,
    /// A session token was present but empty or malformed.
    InvalidSessionToken,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyEndpoint => "the S3 endpoint is empty",
            Self::InvalidEndpoint => "the S3 endpoint is not an absolute http(s) URL with a host",
            Self::InsecureEndpoint => "plain HTTP S3 endpoints require allow_insecure_http",
            Self::EndpointUserInfo => "the S3 endpoint must not contain user information",
            Self::EndpointQueryOrFragment => "the S3 endpoint must not contain a query or fragment",
            Self::EndpointPath => "the S3 endpoint must not contain a path prefix",
            Self::EmptyRegion => "the S3 signing region is empty",
            Self::InvalidRegion => "the S3 signing region is invalid",
            Self::EmptyAccessKeyId => "the access key id is empty",
            Self::EmptySecretAccessKey => "the secret access key is empty",
            Self::InvalidCredentialWhitespace => {
                "credential values must not have leading or trailing whitespace"
            }
            Self::InvalidCredentialCharacter => {
                "credential values must not contain control characters"
            }
            Self::InvalidSessionToken => "the session token is malformed",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ConfigError {}

/// Builds an AWS SDK config for a generic S3 endpoint.
///
/// The returned builder is the upstream SDK's builder, so an application can
/// still set transport, timeout, or test options before calling `build()`.
/// The safety defaults installed here are:
///
/// - explicit credentials only;
/// - no request retries;
/// - flexible request checksums only when an operation requires one;
/// - response checksum validation only when the protocol requires it;
/// - path or virtual-host addressing exactly as requested;
/// - HTTPS unless explicitly relaxed.
///
/// The caller can override these through the returned builder. This crate does
/// not silently apply any other endpoint or credential source.
pub fn config(options: &Options) -> Result<Builder, ConfigError> {
    validate_credentials(&options.credentials)?;
    validate_region(&options.region, false)?;
    let endpoint = validate_endpoint(&options.endpoint, options.allow_insecure_http)?;
    Ok(base_builder(
        &endpoint,
        &options.region,
        &options.credentials,
        options.addressing,
    ))
}

/// Builds a generic S3 [`Client`].
///
/// No network request is made by this function.
pub fn client(options: &Options) -> Result<Client, ConfigError> {
    Ok(Client::from_conf(config(options)?.build()))
}

/// Alibaba Cloud OSS S3-compatible endpoint configuration.
pub mod alibaba {
    use super::*;

    /// The official OSS S3-compatible endpoint family.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Network {
        /// `https://s3.oss-{region}.aliyuncs.com`
        Public,
        /// `https://s3.oss-{region}-internal.aliyuncs.com`
        Internal,
    }

    /// Configuration for the Alibaba OSS S3-compatible preset.
    #[derive(Clone)]
    pub struct Options {
        /// Actual OSS region ID, for example `cn-hangzhou` (not
        /// `oss-cn-hangzhou`).
        pub region: String,
        /// Explicit OSS AccessKey credentials.
        pub credentials: Credentials,
        /// Public or internal Alibaba endpoint.
        pub network: Network,
    }

    impl Options {
        /// Creates a public-endpoint configuration.
        pub fn new(region: impl Into<String>, credentials: Credentials) -> Self {
            Self {
                region: region.into(),
                credentials,
                network: Network::Public,
            }
        }

        /// Creates an internal-endpoint configuration.
        pub fn internal(region: impl Into<String>, credentials: Credentials) -> Self {
            Self {
                region: region.into(),
                credentials,
                network: Network::Internal,
            }
        }
    }

    impl fmt::Debug for Options {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Options")
                .field("region", &self.region)
                .field("credentials", &"<redacted>")
                .field("network", &self.network)
                .finish()
        }
    }

    /// Returns the documented OSS endpoint for a region and network.
    ///
    /// The region is validated as an OSS region ID before it is interpolated
    /// into the hostname.
    pub fn endpoint(region: &str, network: Network) -> Result<String, ConfigError> {
        validate_region(region, true)?;
        let suffix = match network {
            Network::Public => "",
            Network::Internal => "-internal",
        };
        let raw = format!("https://s3.oss-{region}{suffix}.aliyuncs.com");
        validate_endpoint(&raw, false)
    }

    /// Builds the AWS SDK config for OSS.
    ///
    /// In addition to the strict defaults in [`super::config`], this preset:
    ///
    /// - uses virtual-hosted addressing and verifies, before signing, that the
    ///   resolved request has the form `{bucket}.s3.oss-{region}[-internal].aliyuncs.com`
    ///   with a syntactically valid OSS bucket name. Otherwise the SDK's
    ///   path-style fallback (for example for IP or dotted names) is rejected
    ///   instead of being sent to OSS;
    /// - rejects unsupported bucket names, including S3 Express `--x-s3` and
    ///   `--xa-s3`, before identity resolution for both send and presign;
    /// - disables S3 Express session auth;
    /// - disables optional flexible checksums;
    /// - keeps the upstream SDK's payload signing. For a buffered body the
    ///   SDK signs the exact SHA-256 of the body; for an unknown-length
    ///   streaming body upstream falls back to `UNSIGNED-PAYLOAD`. Required
    ///   operation checksums (for example `DeleteObjects`) remain.
    ///
    /// The OSS guide's `x-oss-content-sha256` spelling is not added by this
    /// preset; see the crate README for the documented boundary and the
    /// official AWS SDK examples this follows.
    ///
    /// These are request-signing and checksum choices, not a global disabling
    /// of HTTP streaming or `Transfer-Encoding` for bodies whose length is not
    /// known. See the README for the tested boundary.
    pub fn config(options: &Options) -> Result<Builder, ConfigError> {
        validate_credentials(&options.credentials)?;
        let endpoint = endpoint(&options.region, options.network)?;
        Ok(base_builder(
            &endpoint,
            &options.region,
            &options.credentials,
            AddressingStyle::VirtualHost,
        )
        .disable_s3_express_session_auth(true)
        .interceptor(AlibabaVirtualHostGuard::new(&endpoint)))
    }

    /// Builds the OSS S3-compatible [`Client`]. No network request is made.
    pub fn client(options: &Options) -> Result<Client, ConfigError> {
        Ok(Client::from_conf(config(options)?.build()))
    }
}

fn base_builder(
    endpoint: &str,
    region: &str,
    credentials: &Credentials,
    addressing: AddressingStyle,
) -> Builder {
    Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new(region.to_owned()))
        .credentials_provider(SharedCredentialsProvider::new(credentials.clone()))
        .endpoint_url(endpoint)
        .force_path_style(addressing == AddressingStyle::Path)
        .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
        .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
        .retry_config(RetryConfig::disabled())
}

/// Validates the bucket before identity resolution and the resolved host before signing.
#[derive(Clone, Debug)]
struct AlibabaVirtualHostGuard {
    host_suffix: String,
}

impl AlibabaVirtualHostGuard {
    fn new(endpoint: &str) -> Self {
        let host = Url::parse(endpoint)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_default();
        Self {
            host_suffix: format!(".{host}"),
        }
    }

    fn check(&self, uri: &str) -> Result<(), BoxError> {
        let url = Url::parse(uri).map_err(|_| Box::new(AlibabaAddressingError))?;
        let host = url
            .host_str()
            .ok_or_else(|| Box::new(AlibabaAddressingError))?;
        if url.scheme() != "https" {
            return Err(Box::new(AlibabaAddressingError));
        }
        let bucket = host
            .strip_suffix(&self.host_suffix)
            .ok_or_else(|| Box::new(AlibabaAddressingError))?;
        if !is_oss_bucket_name(bucket) {
            return Err(Box::new(AlibabaAddressingError));
        }
        Ok(())
    }
}

impl Intercept for AlibabaVirtualHostGuard {
    fn name(&self) -> &'static str {
        "oss-s3-compat.alibaba-virtual-host-guard"
    }

    fn read_before_attempt(
        &self,
        _context: &BeforeTransmitInterceptorContextRef<'_>,
        _runtime_components: &RuntimeComponents,
        config: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        // S3 has built its endpoint params, but identity resolution (which can
        // call CreateSession before signing, even for presign) has not started.
        let params = config
            .load::<EndpointResolverParams>()
            .and_then(|params| params.get::<S3EndpointParams>())
            .ok_or(AlibabaAddressingError)?;
        if params
            .bucket()
            .is_some_and(|name| !is_oss_bucket_name(name))
        {
            return Err(Box::new(AlibabaAddressingError));
        }
        Ok(())
    }

    fn modify_before_signing(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _runtime_components: &RuntimeComponents,
        _config: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        self.check(context.request().uri())
    }
}

/// Alibaba Cloud OSS bucket naming rules: 3-63 bytes, lowercase ASCII letters,
/// digits, and hyphens, beginning and ending with a letter or digit. The
/// preset also rejects the SDK's S3 Express bucket and access-point suffixes.
fn is_oss_bucket_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !name.ends_with("--x-s3")
        && !name.ends_with("--xa-s3")
}

#[derive(Debug)]
struct AlibabaAddressingError;

impl fmt::Display for AlibabaAddressingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "the Alibaba OSS preset requires a valid OSS bucket name in virtual-hosted form",
        )
    }
}

impl std::error::Error for AlibabaAddressingError {}

fn validate_credentials(credentials: &Credentials) -> Result<(), ConfigError> {
    let access_key_id = credentials.access_key_id();
    if access_key_id.is_empty() {
        return Err(ConfigError::EmptyAccessKeyId);
    }
    validate_credential_text(access_key_id)?;

    let secret_access_key = credentials.secret_access_key();
    if secret_access_key.is_empty() {
        return Err(ConfigError::EmptySecretAccessKey);
    }
    validate_credential_text(secret_access_key)?;

    if let Some(token) = credentials.session_token() {
        if token.is_empty() || token.trim() != token || token.chars().any(char::is_control) {
            return Err(ConfigError::InvalidSessionToken);
        }
    }
    Ok(())
}

fn validate_credential_text(value: &str) -> Result<(), ConfigError> {
    if value.trim() != value {
        return Err(ConfigError::InvalidCredentialWhitespace);
    }
    if value.chars().any(char::is_control) {
        return Err(ConfigError::InvalidCredentialCharacter);
    }
    Ok(())
}

fn validate_region(region: &str, alibaba: bool) -> Result<(), ConfigError> {
    if region.is_empty() {
        return Err(ConfigError::EmptyRegion);
    }
    if region.trim() != region || region.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ConfigError::InvalidRegion);
    }
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    if region.bytes().any(|b| !allowed(b)) || region.starts_with('-') || region.ends_with('-') {
        return Err(ConfigError::InvalidRegion);
    }
    if alibaba
        && (region
            .bytes()
            .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
            || region.starts_with("oss-")
            || region.starts_with("s3.")
            || region.ends_with("-internal"))
    {
        return Err(ConfigError::InvalidRegion);
    }
    Ok(())
}

fn validate_endpoint(endpoint: &str, allow_insecure_http: bool) -> Result<String, ConfigError> {
    if endpoint.is_empty() {
        return Err(ConfigError::EmptyEndpoint);
    }
    if endpoint.trim() != endpoint {
        return Err(ConfigError::InvalidEndpoint);
    }

    let url = Url::parse(endpoint).map_err(|_| ConfigError::InvalidEndpoint)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::EndpointUserInfo);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ConfigError::EndpointQueryOrFragment);
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(ConfigError::InvalidEndpoint);
    }
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => return Err(ConfigError::InsecureEndpoint),
        _ => return Err(ConfigError::InvalidEndpoint),
    }
    if !(url.path().is_empty() || url.path() == "/") {
        return Err(ConfigError::EndpointPath);
    }

    let mut normalized = url.to_string();
    while normalized.ends_with('/') {
        normalized.pop();
    }
    if normalized.is_empty() {
        return Err(ConfigError::InvalidEndpoint);
    }
    Ok(normalized)
}
