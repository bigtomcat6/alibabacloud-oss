use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_core::stream::Stream;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, StatusCode, Url};
use time::OffsetDateTime;

use crate::encoding::{percent_encode, query_string};
use crate::error::{Diagnostics, Error, Operation, OutcomeUnknown, ServiceError, UnknownPhase};
use crate::signer::{self, Header, SigningInput};
use crate::xml;

pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const MAX_SUCCESS_BODY: usize = 4 * 1024 * 1024;
pub(crate) const MAX_ERROR_BODY: usize = 64 * 1024;

/// Static credentials. `Debug` redacts all credential values.
#[derive(Clone)]
pub struct Credentials {
    access_key_id: String,
    access_key_secret: String,
    security_token: Option<String>,
}

impl Credentials {
    /// Create credentials from an AccessKey ID and AccessKey secret.
    pub fn new(access_key_id: impl Into<String>, access_key_secret: impl Into<String>) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            access_key_secret: access_key_secret.into(),
            security_token: None,
        }
    }

    /// Attach a temporary STS security token (sent as `x-oss-security-token`).
    /// Client construction rejects tokens with leading or trailing whitespace.
    pub fn with_security_token(mut self, token: impl Into<String>) -> Self {
        self.security_token = Some(token.into());
        self
    }

    fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    fn access_key_secret(&self) -> &str {
        &self.access_key_secret
    }

    fn security_token(&self) -> Option<&str> {
        self.security_token.as_deref()
    }

    fn validate(&self) -> Result<(), String> {
        if self.access_key_id.is_empty() {
            return Err("access key id must not be empty".into());
        }
        if self.access_key_secret.is_empty() {
            return Err("access key secret must not be empty".into());
        }
        if !self
            .access_key_id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b',' && byte != b'/')
        {
            return Err(
                "access key id contains characters unsafe for an Authorization header".into(),
            );
        }
        if self.access_key_secret.contains(['\r', '\n']) {
            return Err("access key secret contains CR or LF".into());
        }
        if let Some(token) = &self.security_token {
            if token.is_empty() {
                return Err("security token must not be empty".into());
            }
            if !token
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            {
                return Err("security token contains characters unsafe for an HTTP header".into());
            }
            if token.trim() != token {
                return Err("security token must not have leading or trailing whitespace".into());
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &"<redacted>")
            .field("access_key_secret", &"<redacted>")
            .field(
                "security_token",
                &self.security_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// An object upload payload with a known length.
///
/// OSS V4 PUT requests carry a decoded body length; streaming bodies therefore
/// must declare their exact byte length up front. The SDK sets and signs
/// `Content-Length`.
pub struct UploadBody {
    kind: UploadBodyKind,
    len: u64,
}

enum UploadBodyKind {
    Bytes(Bytes),
    Stream(Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static>>),
}

impl UploadBody {
    /// An in-memory body.
    pub fn bytes(bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        Self {
            len: bytes.len() as u64,
            kind: UploadBodyKind::Bytes(bytes),
        }
    }

    /// A streaming body whose exact length is known.
    pub fn stream<S>(len: u64, stream: S) -> Self
    where
        S: Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static,
    {
        Self {
            len,
            kind: UploadBodyKind::Stream(Box::pin(stream)),
        }
    }

    /// The declared byte length.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the declared length is zero.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn into_reqwest(self) -> reqwest::Body {
        match self.kind {
            UploadBodyKind::Bytes(bytes) => reqwest::Body::from(bytes),
            UploadBodyKind::Stream(stream) => reqwest::Body::wrap_stream(stream),
        }
    }
}

impl fmt::Debug for UploadBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadBody")
            .field("len", &self.len)
            .field(
                "kind",
                &match self.kind {
                    UploadBodyKind::Bytes(_) => "bytes",
                    UploadBodyKind::Stream(_) => "stream",
                },
            )
            .finish()
    }
}

impl From<Bytes> for UploadBody {
    fn from(value: Bytes) -> Self {
        Self::bytes(value)
    }
}

impl From<Vec<u8>> for UploadBody {
    fn from(value: Vec<u8>) -> Self {
        Self::bytes(Bytes::from(value))
    }
}

impl From<&'static [u8]> for UploadBody {
    fn from(value: &'static [u8]) -> Self {
        Self::bytes(Bytes::from_static(value))
    }
}

impl From<String> for UploadBody {
    fn from(value: String) -> Self {
        Self::bytes(Bytes::from(value))
    }
}

#[derive(Clone)]
struct Endpoint {
    scheme: String,
    host: String,
    port: Option<u16>,
    path_style: bool,
}

impl Endpoint {
    fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if input.is_empty() {
            return Err("endpoint must not be empty".into());
        }
        let candidate = if input.contains("://") {
            input.to_owned()
        } else {
            format!("https://{input}")
        };
        let url = Url::parse(&candidate).map_err(|_| "endpoint is not a valid URL".to_string())?;
        if url.scheme() != "https" && url.scheme() != "http" {
            return Err("endpoint scheme must be http or https".into());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("endpoint must not contain user info".into());
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err("endpoint must not contain a query or fragment".into());
        }
        if url.path() != "/" && !url.path().is_empty() {
            return Err("endpoint must not contain a path".into());
        }
        let host = url
            .host_str()
            .ok_or_else(|| "endpoint must contain a host".to_string())?;
        if host.is_empty() {
            return Err("endpoint host must not be empty".into());
        }
        if host.contains(':') {
            return Err("IPv6 endpoints are not supported by this version".into());
        }
        let loopback = host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .map(|address| address.is_loopback())
                .unwrap_or(false);
        if url.scheme() == "http" && !loopback {
            return Err("plain HTTP is only allowed for loopback endpoints".into());
        }
        Ok(Self {
            scheme: url.scheme().to_owned(),
            host: host.to_owned(),
            port: url.port(),
            // Loopback endpoints are used for local mocks; path-style keeps the
            // test independent of wildcard DNS while still signing the
            // authoritative `/bucket/key` OSS canonical URI.
            path_style: loopback,
        })
    }

    fn is_loopback(&self) -> bool {
        self.path_style
    }

    fn authority(&self, bucket: Option<&str>) -> String {
        let mut authority = match bucket {
            Some(bucket) if !self.path_style => format!("{bucket}.{}", self.host),
            _ => self.host.clone(),
        };
        if let Some(port) = self.port {
            authority.push(':');
            authority.push_str(&port.to_string());
        }
        authority
    }

    fn url(
        &self,
        bucket: Option<&str>,
        key: Option<&str>,
        query: &[(String, Option<String>)],
    ) -> Result<Url, String> {
        let mut path = String::new();
        if let Some(bucket) = bucket {
            if self.path_style {
                path.push('/');
                path.push_str(bucket);
            }
        }
        match key {
            Some(key) => {
                path.push('/');
                path.push_str(&percent_encode(key, true));
            }
            None => path.push('/'),
        }

        let mut url = format!("{}://{}{}", self.scheme, self.authority(bucket), path);
        let query = query_string(query);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query);
        }
        Url::parse(&url).map_err(|_| "could not construct the request URL".to_string())
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path_style", &self.path_style)
            .finish()
    }
}

struct Inner {
    http: reqwest::Client,
    endpoint: Endpoint,
    region: String,
    credentials: Credentials,
}

/// A reusable async OSS client.
///
/// The underlying `reqwest` client uses rustls, does not follow redirects, and
/// performs no application-level retries. The SDK itself also never retries.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.inner.endpoint)
            .field("region", &self.inner.region)
            .finish_non_exhaustive()
    }
}

/// Builder for [`Client`]. All validation happens in [`ClientBuilder::build`];
/// no network I/O occurs until an operation is sent.
#[derive(Clone, Debug)]
pub struct ClientBuilder {
    endpoint: Option<String>,
    region: Option<String>,
    credentials: Option<Credentials>,
    connect_timeout: Duration,
    read_timeout: Duration,
    request_timeout: Option<Duration>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientBuilder {
    pub(crate) fn new() -> Self {
        Self {
            endpoint: None,
            region: None,
            credentials: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            request_timeout: None,
        }
    }

    /// Virtual-host OSS endpoint, for example `oss-cn-hangzhou.aliyuncs.com`.
    ///
    /// A scheme is optional and defaults to `https`. Loopback endpoints are
    /// addressed path-style and are intended for local mocks.
    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// OSS region used in the V4 credential scope, for example `cn-hangzhou`.
    pub fn region(mut self, region: impl Into<String>) -> Self {
        self.region = Some(region.into());
        self
    }

    /// Static AccessKey or STS credentials.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// TCP connect timeout. Defaults to 10 seconds.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Per-read timeout. Defaults to 60 seconds.
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Overall request timeout. Unset by default so large uploads are not
    /// aborted while their bodies are still streaming.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }

    /// Validate configuration and build the client. No network request is made.
    pub fn build(self) -> Result<Client, Error> {
        let endpoint = Endpoint::parse(
            &self
                .endpoint
                .ok_or_else(|| Error::invalid(None, "endpoint is required"))?,
        )
        .map_err(|message| Error::invalid(None, message))?;
        let region = self
            .region
            .ok_or_else(|| Error::invalid(None, "region is required"))?;
        validate_region(&region)?;
        let credentials = self
            .credentials
            .ok_or_else(|| Error::invalid(None, "credentials are required"))?;
        credentials
            .validate()
            .map_err(|message| Error::invalid(None, message))?;

        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            // reqwest retries some protocol NACKs by default. Mutating OSS
            // requests must be attempted at most once, so disable it.
            .retry(reqwest::retry::never())
            .connect_timeout(self.connect_timeout)
            .read_timeout(self.read_timeout)
            .user_agent(concat!("oss-native-sdk/", env!("CARGO_PKG_VERSION")));
        if let Some(timeout) = self.request_timeout {
            builder = builder.timeout(timeout);
        }
        // Never let environment proxies see loopback test traffic.
        if endpoint.is_loopback() {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|_| Error::invalid(None, "could not build the HTTP client"))?;

        Ok(Client {
            inner: Arc::new(Inner {
                http,
                endpoint,
                region,
                credentials,
            }),
        })
    }
}

fn validate_region(region: &str) -> Result<(), Error> {
    if region.is_empty() {
        return Err(Error::invalid(None, "region must not be empty"));
    }
    if !region
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(Error::invalid(
            None,
            "region may only contain ASCII letters, digits and '-'",
        ));
    }
    Ok(())
}

impl Client {
    /// Start a client builder.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Smallest constructor: endpoint, region and credentials.
    pub fn new(
        endpoint: impl Into<String>,
        region: impl Into<String>,
        credentials: Credentials,
    ) -> Result<Self, Error> {
        Self::builder()
            .endpoint(endpoint)
            .region(region)
            .credentials(credentials)
            .build()
    }
}

pub(crate) struct PreparedRequest<'a> {
    pub operation: Operation,
    pub method: Method,
    /// `None` for service-level operations such as `ListBuckets`, which sign
    /// the root path `/`.
    pub bucket: Option<&'a str>,
    pub key: Option<&'a str>,
    pub query: Vec<(String, Option<String>)>,
    pub headers: Vec<Header>,
    pub body: Option<UploadBody>,
    /// Extra headers to sign beyond the OSS default set (for example `range`).
    pub additional_headers: Vec<String>,
    /// Whether a non-empty, non-Error success body is unexpected.
    pub empty_success_body: bool,
}

impl<'a> PreparedRequest<'a> {
    pub(crate) fn new(
        operation: Operation,
        method: Method,
        bucket: &'a str,
        key: Option<&'a str>,
    ) -> Self {
        Self {
            operation,
            method,
            bucket: Some(bucket),
            key,
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
            additional_headers: Vec::new(),
            empty_success_body: false,
        }
    }

    /// A service-level request (`GET /`) that is not scoped to a bucket.
    pub(crate) fn new_service(operation: Operation, method: Method) -> Self {
        Self {
            operation,
            method,
            bucket: None,
            key: None,
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
            additional_headers: Vec::new(),
            empty_success_body: false,
        }
    }

    pub(crate) fn query(&mut self, name: &str, value: Option<String>) {
        self.query.push((name.to_owned(), value));
    }

    pub(crate) fn header(&mut self, name: &str, value: impl Into<String>) {
        self.headers.push(Header {
            name: name.to_ascii_lowercase(),
            value: value.into(),
        });
    }

    pub(crate) fn body(&mut self, body: UploadBody) {
        self.body = Some(body);
    }
}

pub(crate) struct RawSuccess<'a> {
    pub status: StatusCode,
    pub diagnostics: Diagnostics,
    pub headers: HeaderMap,
    pub body: Bytes,
    redactor: Redactor<'a>,
}

impl RawSuccess<'_> {
    /// Scrub a service-controlled diagnostic value with this request's
    /// redactor (AccessKey id/secret, STS token, signed Authorization).
    pub(crate) fn scrub(&self, value: &str) -> Option<String> {
        self.redactor.clean(value, 1024)
    }

    pub(crate) fn scrub_opt(&self, value: Option<String>) -> Option<String> {
        self.redactor.clean_opt(value)
    }
}

/// Success response whose body has not been consumed.
pub(crate) struct RawStreamSuccess {
    pub status: StatusCode,
    pub diagnostics: Diagnostics,
    pub headers: HeaderMap,
    pub body: reqwest::Response,
}

/// Streaming body of a successful [`crate::Client::get_object`].
///
/// Bytes are yielded as they arrive; the response is never parsed or buffered
/// as XML. If the connection ends before the declared `Content-Length` is
/// reached, or sends more than declared, the stream yields one
/// [`Error::OutcomeUnknown`] with phase `Body`. A read has no server-side
/// mutation, so such an error is never ambiguous.
pub struct ObjectStream {
    inner: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static>>,
    diagnostics: Diagnostics,
    status: u16,
    expected_length: Option<u64>,
    received: u64,
    ended: bool,
    failed: bool,
}

impl ObjectStream {
    pub(crate) fn new(
        response: reqwest::Response,
        diagnostics: Diagnostics,
        expected_length: Option<u64>,
    ) -> Self {
        Self {
            status: response.status().as_u16(),
            inner: Box::pin(response.bytes_stream()),
            diagnostics,
            expected_length,
            received: 0,
            ended: false,
            failed: false,
        }
    }

    /// The response HTTP status (`200` or `206` for a ranged read).
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Response diagnostics captured when the headers arrived.
    pub fn diagnostics(&self) -> &Diagnostics {
        &self.diagnostics
    }
}

impl fmt::Debug for ObjectStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectStream")
            .field("status", &self.status)
            .field("diagnostics", &self.diagnostics)
            .field("expected_length", &self.expected_length)
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

impl Stream for ObjectStream {
    type Item = Result<Bytes, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended || this.failed {
            return Poll::Ready(None);
        }
        loop {
            match this.inner.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    this.received = this.received.saturating_add(chunk.len() as u64);
                    if let Some(expected) = this.expected_length {
                        if this.received > expected {
                            this.failed = true;
                            return Poll::Ready(Some(Err(object_body_error(
                                this.status,
                                this.diagnostics.clone(),
                                "response body exceeded the declared Content-Length",
                                None,
                            ))));
                        }
                    }
                    return Poll::Ready(Some(Ok(chunk)));
                }
                Poll::Ready(Some(Err(source))) => {
                    this.failed = true;
                    return Poll::Ready(Some(Err(object_body_error(
                        this.status,
                        this.diagnostics.clone(),
                        "response body could not be read completely",
                        Some(Box::new(source)),
                    ))));
                }
                Poll::Ready(None) => {
                    this.ended = true;
                    if let Some(expected) = this.expected_length {
                        if this.received != expected {
                            return Poll::Ready(Some(Err(object_body_error(
                                this.status,
                                this.diagnostics.clone(),
                                "response body ended before the declared Content-Length was reached",
                                None,
                            ))));
                        }
                    }
                    return Poll::Ready(None);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn object_body_error(
    status: u16,
    diagnostics: Diagnostics,
    detail: &'static str,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
) -> Error {
    // GetObject cannot mutate; OutcomeUnknown::new therefore leaves
    // `may_have_applied` false.
    Error::OutcomeUnknown(Box::new(OutcomeUnknown::new(
        Operation::GetObject,
        UnknownPhase::Body,
        Some(status),
        diagnostics,
        detail,
        source,
    )))
}

struct ResponseHead<'a> {
    operation: Operation,
    method: Method,
    status: StatusCode,
    diagnostics: Diagnostics,
    empty_success_body: bool,
    redactor: Redactor<'a>,
    response: reqwest::Response,
}

pub(crate) enum BodyReadError {
    TooLarge,
    Transport(reqwest::Error),
}

impl Client {
    pub(crate) async fn execute<'a>(
        &'a self,
        request: PreparedRequest<'_>,
    ) -> Result<RawSuccess<'a>, Error> {
        let head = self.send_signed(request).await?;
        let ResponseHead {
            operation,
            method,
            status,
            diagnostics,
            empty_success_body,
            redactor,
            mut response,
        } = head;

        // HEAD responses never carry a body.
        if method == Method::HEAD {
            return Ok(RawSuccess {
                status,
                diagnostics,
                headers: response.headers().clone(),
                body: Bytes::new(),
                redactor,
            });
        }

        if response
            .content_length()
            .is_some_and(|length| length > MAX_SUCCESS_BODY as u64)
        {
            return Err(success_body_too_large(operation, status, diagnostics));
        }

        let body = match read_bounded(&mut response, MAX_SUCCESS_BODY, false).await {
            Ok(body) => body,
            Err(BodyReadError::TooLarge) => {
                // The bytes were read but not retained. For a read this is a
                // local size rejection; for a mutation the request was already
                // processed, so the outcome must stay ambiguous instead of
                // claiming that nothing was sent.
                return Err(success_body_too_large(operation, status, diagnostics));
            }
            Err(BodyReadError::Transport(source)) => {
                let mut unknown = OutcomeUnknown::new(
                    operation,
                    UnknownPhase::Body,
                    Some(status.as_u16()),
                    diagnostics,
                    "response body could not be read completely",
                    Some(Box::new(source)),
                );
                unknown.may_have_applied = operation.may_mutate();
                return Err(Error::OutcomeUnknown(Box::new(unknown)));
            }
        };

        if !body.is_empty() {
            if let Some(error_doc) = xml::parse_error_tolerant(&body) {
                return Err(Error::Service(Box::new(service_error_from_document(
                    operation,
                    status,
                    &diagnostics,
                    error_doc,
                    &redactor,
                ))));
            }
            if empty_success_body {
                return Err(decode_unknown(
                    operation,
                    Some(status),
                    diagnostics,
                    "unexpected non-empty success response body",
                ));
            }
        }

        Ok(RawSuccess {
            status,
            diagnostics,
            headers: response.headers().clone(),
            body,
            redactor,
        })
    }

    /// Send a request whose success body must be streamed to the caller.
    ///
    /// Error responses are read and classified exactly like [`Self::execute`];
    /// a success response is returned without buffering or parsing its body.
    /// This is for `GetObject`, where object bytes are not XML and must not be
    /// retained in memory.
    pub(crate) async fn execute_stream(
        &self,
        request: PreparedRequest<'_>,
    ) -> Result<RawStreamSuccess, Error> {
        let head = self.send_signed(request).await?;
        Ok(RawStreamSuccess {
            status: head.status,
            diagnostics: head.diagnostics,
            headers: head.response.headers().clone(),
            body: head.response,
        })
    }

    async fn send_signed<'a>(
        &'a self,
        mut request: PreparedRequest<'_>,
    ) -> Result<ResponseHead<'a>, Error> {
        let now = OffsetDateTime::now_utc();
        // Diagnostic values from the service are scrubbed of the exact
        // credential material this request used before they are retained or
        // rendered. The full Authorization value is added once it is signed.
        let mut redactor = Redactor::new(&self.inner.credentials);
        request.headers.push(Header {
            name: "x-oss-content-sha256".into(),
            value: "UNSIGNED-PAYLOAD".into(),
        });
        request.headers.push(Header {
            name: "x-oss-date".into(),
            value: signer::format_oss_date(now),
        });
        request.headers.push(Header {
            name: "date".into(),
            value: signer::format_http_date(now),
        });
        if let Some(token) = self.inner.credentials.security_token() {
            request.headers.push(Header {
                name: "x-oss-security-token".into(),
                value: token.to_owned(),
            });
        }
        let mut additional = Vec::new();
        // Mutating requests that carry no body still send an explicit
        // `content-length: 0`; OSS documents it as an additional signed header
        // for CopyObject and CompleteMultipartUpload.
        let content_length = match &request.body {
            Some(body) => Some(body.len()),
            None if matches!(request.method, Method::PUT | Method::POST) => Some(0),
            None => None,
        };
        if let Some(length) = content_length {
            request.header("content-length", length.to_string());
            additional.push("content-length".to_owned());
        }
        additional.extend(request.additional_headers.iter().cloned());

        validate_headers(&request.headers, request.operation)?;

        let signed = signer::sign(
            SigningInput {
                method: request.method.as_str(),
                region: &self.inner.region,
                bucket: request.bucket,
                key: request.key,
                query: &request.query,
                headers: &request.headers,
                additional_headers: &additional,
                datetime: now,
            },
            self.inner.credentials.access_key_id(),
            self.inner.credentials.access_key_secret(),
        );
        // Capture the signed value before it moves into the request header so
        // a reflected Authorization header can be scrubbed later.
        redactor.add_authorization(&signed.authorization);
        request.headers.push(Header {
            name: "authorization".into(),
            value: signed.authorization,
        });

        let url = self
            .inner
            .endpoint
            .url(request.bucket, request.key, &request.query)
            .map_err(|message| Error::invalid(Some(request.operation), message))?;
        let mut headers = HeaderMap::new();
        for header in &request.headers {
            let name = HeaderName::from_bytes(header.name.as_bytes())
                .map_err(|_| Error::invalid(Some(request.operation), "invalid HTTP header name"))?;
            let value = HeaderValue::from_str(&header.value).map_err(|_| {
                Error::invalid(Some(request.operation), "invalid HTTP header value")
            })?;
            headers.append(name, value);
        }

        let mut builder = self
            .inner
            .http
            .request(request.method.clone(), url)
            .headers(headers);
        if let Some(body) = request.body {
            builder = builder.body(body.into_reqwest());
        }

        let mut response = builder.send().await.map_err(|source| {
            // A connect error means no request bytes reached the server, so we
            // know the mutation was not applied. Anything else may have been
            // partially or fully processed.
            let no_exchange = source.is_connect() || source.is_builder();
            let mut unknown = OutcomeUnknown::new(
                request.operation,
                UnknownPhase::Transport,
                None,
                Diagnostics::default(),
                transport_detail(&source),
                Some(Box::new(source)),
            );
            unknown.may_have_applied = request.operation.may_mutate() && !no_exchange;
            Error::OutcomeUnknown(Box::new(unknown))
        })?;

        let status = response.status();
        let diagnostics = diagnostics_from_headers(response.headers(), &redactor);

        if !status.is_success() {
            let body = if request.method == Method::HEAD {
                Bytes::new()
            } else {
                match read_bounded(&mut response, MAX_ERROR_BODY, true).await {
                    Ok(body) => body,
                    Err(_) => Bytes::new(),
                }
            };
            return Err(Error::Service(Box::new(service_error(
                request.operation,
                status,
                &diagnostics,
                response.headers(),
                &body,
                &redactor,
            ))));
        }

        Ok(ResponseHead {
            operation: request.operation,
            method: request.method,
            status,
            diagnostics,
            empty_success_body: request.empty_success_body,
            redactor,
            response,
        })
    }
}

fn validate_headers(headers: &[Header], operation: Operation) -> Result<(), Error> {
    for header in headers {
        if HeaderName::from_bytes(header.name.as_bytes()).is_err() {
            return Err(Error::invalid(Some(operation), "invalid HTTP header name"));
        }
        if HeaderValue::from_str(&header.value).is_err() {
            return Err(Error::invalid(Some(operation), "invalid HTTP header value"));
        }
    }
    Ok(())
}

fn transport_detail(source: &reqwest::Error) -> &'static str {
    if source.is_connect() {
        "connection could not be established"
    } else if source.is_timeout() {
        "request timed out"
    } else if source.is_body() {
        "request body could not be transmitted completely"
    } else {
        "no complete response was received"
    }
}

pub(crate) fn decode_unknown(
    operation: Operation,
    status: Option<StatusCode>,
    diagnostics: Diagnostics,
    detail: &'static str,
) -> Error {
    Error::OutcomeUnknown(Box::new(OutcomeUnknown::new(
        operation,
        UnknownPhase::Decode,
        status.map(|status| status.as_u16()),
        diagnostics,
        detail,
        None,
    )))
}

/// The success body was larger than the SDK is willing to retain.
///
/// For a read there is no server-side mutation to reconcile, so this stays a
/// local size rejection. For a mutation the service may already have applied
/// the write (it returned a success status), so the outcome must remain
/// ambiguous and must never be retried blindly.
fn success_body_too_large(
    operation: Operation,
    status: StatusCode,
    diagnostics: Diagnostics,
) -> Error {
    if operation.may_mutate() {
        let mut unknown = OutcomeUnknown::new(
            operation,
            UnknownPhase::Decode,
            Some(status.as_u16()),
            diagnostics,
            "success response body exceeded the size limit",
            None,
        );
        unknown.may_have_applied = true;
        Error::OutcomeUnknown(Box::new(unknown))
    } else {
        Error::invalid(
            Some(operation),
            "success response body exceeded the size limit",
        )
    }
}

/// Replaces known credential material in service-supplied diagnostic strings.
///
/// OSS, a proxy, or a misconfigured intermediary can reflect request headers or
/// bodies back in an error document. Diagnostic values are scrubbed before they
/// are retained or rendered; the SDK never logs them.
struct Redactor<'a> {
    values: Vec<String>,
    access_key_id: &'a str,
}

impl<'a> Redactor<'a> {
    fn new(credentials: &'a Credentials) -> Self {
        let mut redactor = Self {
            values: Vec::new(),
            access_key_id: credentials.access_key_id(),
        };
        redactor.add(credentials.access_key_secret());
        if let Some(token) = credentials.security_token() {
            redactor.add(token);
        }
        redactor
    }

    fn add(&mut self, value: &str) {
        // Diagnostics strip controls and XML trims leading and trailing whitespace.
        let normalized: String = value
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        for value in [normalized.as_str(), normalized.trim()] {
            if !value.is_empty() && !self.values.iter().any(|known| known == value) {
                self.values.push(value.to_owned());
            }
        }
    }

    /// Add the exact signed `Authorization` value plus its signature, so an
    /// intermediary that reflects only `Signature=<hex>` is scrubbed too.
    fn add_authorization(&mut self, authorization: &str) {
        if let Some((_, signature)) = authorization.rsplit_once("Signature=") {
            self.add(signature);
        }
        self.add(authorization);
    }

    fn redact(&self, value: &str) -> String {
        // Replace the longest known value first: the Authorization header
        // contains the AccessKey ID, so replacing the shorter identifier first
        // would leave a partially redacted header behind.
        let mut values: Vec<&str> = self.values.iter().map(String::as_str).collect();
        let standalone_id = !self.access_key_id.is_empty() && !values.contains(&self.access_key_id);
        if standalone_id {
            values.push(self.access_key_id);
        }
        values.sort_unstable_by_key(|value| std::cmp::Reverse(value.len()));
        let mut redacted = value.to_owned();
        for known in values {
            if standalone_id && known == self.access_key_id {
                redacted = redact_standalone_id(&redacted, known);
            } else if redacted.contains(known) {
                redacted = redacted.replace(known, "<redacted>");
            }
        }
        redacted
    }

    /// Redact a value that has been ASCII-lowercased by normalization.
    ///
    /// The endpoint hint is the only normalized diagnostic: a reflected
    /// credential must still be recognized after the hostname is lowercased,
    /// without making all other diagnostic matching case-insensitive.
    fn clean_normalized(&self, value: &str, max_chars: usize) -> Option<String> {
        let filtered: String = value
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        let mut known: Vec<String> = self
            .values
            .iter()
            .map(|value| value.to_ascii_lowercase())
            .collect();
        known.sort_unstable_by_key(|value| std::cmp::Reverse(value.len()));
        known.dedup();
        let mut redacted = filtered.to_ascii_lowercase();
        for value in known {
            if redacted.contains(&value) {
                redacted = redacted.replace(&value, "<redacted>");
            }
        }
        let lowercase_id = self.access_key_id.to_ascii_lowercase();
        if !lowercase_id.is_empty() {
            redacted = redact_standalone_id(&redacted, &lowercase_id);
        }
        clean_value(&redacted, max_chars)
    }

    fn clean(&self, value: &str, max_chars: usize) -> Option<String> {
        // Strip control characters first so a secret split by an embedded CR/LF
        // cannot reassemble into an unrecognized value, then redact, then
        // bound. Redacting before bounding also prevents truncation from
        // cutting a secret in half and leaving a partial value behind.
        let filtered: String = value
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        clean_value(&self.redact(&filtered), max_chars)
    }

    fn clean_opt(&self, value: Option<String>) -> Option<String> {
        value.and_then(|value| self.clean(&value, 1024))
    }
}

fn redact_standalone_id(value: &str, id: &str) -> String {
    let mut redacted = String::new();
    let mut cursor = 0;
    // An ID that happens to be a substring of an OSS error code must not
    // change that code's classification.
    let is_word = |character: char| character.is_ascii_alphanumeric();
    for (start, matched) in value.match_indices(id) {
        let end = start + matched.len();
        if value[..start].ends_with(is_word) || value[end..].starts_with(is_word) {
            continue;
        }
        redacted.push_str(&value[cursor..start]);
        redacted.push_str("<redacted>");
        cursor = end;
    }
    redacted.push_str(&value[cursor..]);
    redacted
}

pub(crate) fn header_string(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .and_then(|value| clean_value(&value, 1024))
}

fn clean_value(value: &str, max_chars: usize) -> Option<String> {
    let filtered: String = value
        .chars()
        .filter(|character| !character.is_control())
        .take(max_chars)
        .collect();
    let trimmed = filtered.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn diagnostics_from_headers(headers: &HeaderMap, redactor: &Redactor) -> Diagnostics {
    Diagnostics {
        request_id: redacted_header_string(headers, "x-oss-request-id", redactor),
        id_2: redacted_header_string(headers, "x-oss-id-2", redactor),
        host_id: redacted_header_string(headers, "x-oss-host-id", redactor),
        ec: redacted_header_string(headers, "x-oss-ec", redactor),
        server_time_ms: headers
            .get("x-oss-server-time")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok()),
    }
}

fn redacted_header_string(headers: &HeaderMap, name: &str, redactor: &Redactor) -> Option<String> {
    headers
        .get(name)
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .and_then(|value| redactor.clean(&value, 1024))
}

/// Decode the documented `x-oss-err` header, a base64 `<Error>` document that
/// OSS sets when the body cannot carry it (for example on `HEAD`).
fn error_document_from_header(headers: &HeaderMap) -> Option<xml::ErrorDocument> {
    let encoded = headers.get("x-oss-err")?.to_str().ok()?;
    let bytes = base64_decode(encoded)?;
    xml::parse_error_tolerant(&bytes)
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' || byte.is_ascii_whitespace() {
            continue;
        }
        let digit = value(byte)?;
        accumulator = (accumulator << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Sanitize an endpoint reported inside an OSS error document.
///
/// The value is only diagnostic. Only a bare ASCII hostname is accepted: no
/// scheme, userinfo, port, path, query, fragment, percent escape, or other
/// URL syntax. The host is ASCII-lowercased first and only then passed to the
/// request redactor, so a credential can never re-enter diagnostics through
/// URL case normalization. If redaction changes the hostname, the hint is
/// dropped instead of returning a redacted non-host. The SDK never follows or
/// routes to this value.
fn sanitize_service_endpoint(redactor: &Redactor, value: String) -> Option<String> {
    let candidate = value.trim();
    if candidate.is_empty()
        || candidate.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(
                    byte,
                    b'%' | b'/' | b'\\' | b'?' | b'#' | b'@' | b':' | b'[' | b']'
                )
        })
    {
        return None;
    }
    let host = candidate.to_ascii_lowercase();
    if !valid_service_hostname(&host) {
        return None;
    }
    // Normalize before redaction: the redactor knows the exact request
    // credentials (including STS), so any reflected value makes the hint
    // untrustworthy and it is dropped. Matching is case-insensitive because
    // the host itself was just lowercased.
    let cleaned = redactor.clean_normalized(&host, 253)?;
    if cleaned != host || !valid_service_hostname(&cleaned) {
        return None;
    }
    Some(cleaned)
}

fn valid_service_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn service_error(
    operation: Operation,
    status: StatusCode,
    diagnostics: &Diagnostics,
    headers: &HeaderMap,
    body: &[u8],
    redactor: &Redactor,
) -> ServiceError {
    let document = xml::parse_error_tolerant(body)
        .or_else(|| error_document_from_header(headers))
        .unwrap_or_default();
    let mut service = ServiceError {
        http_status: status.as_u16(),
        code: redactor.clean_opt(document.code),
        message: redactor.clean_opt(document.message),
        request_id: redactor
            .clean_opt(document.request_id)
            .or_else(|| diagnostics.request_id.clone()),
        host_id: redactor
            .clean_opt(document.host_id)
            .or_else(|| diagnostics.host_id.clone()),
        ec: redactor
            .clean_opt(document.ec)
            .or_else(|| diagnostics.ec.clone()),
        endpoint: document
            .endpoint
            .and_then(|value| sanitize_service_endpoint(redactor, value)),
        recommend_doc: redactor.clean_opt(document.recommend_doc),
        server_time_ms: diagnostics.server_time_ms,
        may_have_applied: operation.may_mutate()
            && (status == StatusCode::REQUEST_TIMEOUT || status.is_server_error()),
    };
    if service.message.is_none() {
        service.message = if status.is_redirection() {
            Some("redirect response was not followed".into())
        } else {
            status.canonical_reason().map(ToOwned::to_owned)
        };
    }
    service
}

fn service_error_from_document(
    operation: Operation,
    status: StatusCode,
    diagnostics: &Diagnostics,
    document: xml::ErrorDocument,
    redactor: &Redactor,
) -> ServiceError {
    ServiceError {
        http_status: status.as_u16(),
        code: redactor.clean_opt(document.code),
        message: redactor.clean_opt(document.message).or_else(|| {
            if status.is_success() {
                Some("OSS returned an Error document with a success HTTP status".into())
            } else {
                status.canonical_reason().map(ToOwned::to_owned)
            }
        }),
        request_id: redactor
            .clean_opt(document.request_id)
            .or_else(|| diagnostics.request_id.clone()),
        host_id: redactor
            .clean_opt(document.host_id)
            .or_else(|| diagnostics.host_id.clone()),
        ec: redactor
            .clean_opt(document.ec)
            .or_else(|| diagnostics.ec.clone()),
        endpoint: document
            .endpoint
            .and_then(|value| sanitize_service_endpoint(redactor, value)),
        recommend_doc: redactor.clean_opt(document.recommend_doc),
        server_time_ms: diagnostics.server_time_ms,
        // A success-status Error body on a mutation is conservatively
        // ambiguous: OSS may have applied part or all of the request.
        may_have_applied: operation.may_mutate(),
    }
}

pub(crate) async fn read_bounded(
    response: &mut reqwest::Response,
    limit: usize,
    truncate: bool,
) -> Result<Bytes, BodyReadError> {
    let mut out = BytesMut::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if out.len().saturating_add(chunk.len()) > limit {
                    if truncate {
                        let remaining = limit.saturating_sub(out.len());
                        out.extend_from_slice(&chunk[..remaining]);
                        return Ok(out.freeze());
                    }
                    return Err(BodyReadError::TooLarge);
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(out.freeze()),
            Err(error) => return Err(BodyReadError::Transport(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{check_bucket, check_key};

    #[test]
    fn credentials_debug_is_redacted() {
        let credentials = Credentials::new("AKIDEXAMPLE", "super-secret-value")
            .with_security_token("temporary-token");
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("AKIDEXAMPLE"));
        assert!(!debug.contains("super-secret-value"));
        assert!(!debug.contains("temporary-token"));
    }

    #[test]
    fn credential_validation_rejects_padded_sts_tokens() {
        for token in [" synthetic-sts-token", "synthetic-sts-token ", " "] {
            let result = Client::new(
                "http://127.0.0.1:9999",
                "cn-hangzhou",
                Credentials::new("synthetic-id", "synthetic-secret").with_security_token(token),
            );
            assert!(matches!(result, Err(Error::InvalidInput(_))));
        }
    }

    #[test]
    fn credential_redactor_scrubs_secret_normalized_by_xml() {
        let credentials = Credentials::new("synthetic-id", "\u{2003}synthetic-secret ");
        let redactor = Redactor::new(&credentials);
        let service = service_error(
            Operation::HeadObject,
            StatusCode::FORBIDDEN,
            &Diagnostics::default(),
            &HeaderMap::new(),
            "<Error><Message>\u{2003}synthetic-secret </Message></Error>".as_bytes(),
            &redactor,
        );
        assert_eq!(service.message.as_deref(), Some("<redacted>"));
    }

    #[test]
    fn credential_redactor_preserves_codes_containing_only_an_id_fragment_match() {
        let credentials = Credentials::new("Already", "synthetic-secret");
        let redactor = Redactor::new(&credentials);
        let service = service_error(
            Operation::PutObject,
            StatusCode::CONFLICT,
            &Diagnostics::default(),
            &HeaderMap::new(),
            b"<Error><Code>FileAlreadyExists</Code><Message>ID=Already</Message></Error>",
            &redactor,
        );
        assert!(service.is_already_exists());
        assert_eq!(service.message.as_deref(), Some("ID=<redacted>"));
    }

    #[test]
    fn redactor_scrubs_known_values_and_signature_fragments() {
        const SECRET: &str = "synthetic-access-key-secret";
        const TOKEN: &str = "synthetic-sts-token";
        let credentials = Credentials::new("AKIDEXAMPLE", SECRET).with_security_token(TOKEN);
        let mut redactor = Redactor::new(&credentials);
        let authorization = "OSS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260101/cn-hangzhou/oss/oss4_request,Signature=abc123def456";
        redactor.add_authorization(authorization);

        let text = format!(
            "{authorization}; secret={SECRET}; token={TOKEN}; signature fragment=abc123def456"
        );
        let cleaned = redactor.clean(&text, 4096).unwrap();
        assert!(!cleaned.contains(SECRET));
        assert!(!cleaned.contains(TOKEN));
        assert!(!cleaned.contains("Signature="));
        assert!(!cleaned.contains("abc123def456"));
        assert!(cleaned.contains("<redacted>"));
    }

    #[test]
    fn endpoint_hint_requires_a_bare_normalized_hostname() {
        let credentials = Credentials::new("SyntheticAKID", "synthetic-secret")
            .with_security_token("synthetic-token");
        let redactor = Redactor::new(&credentials);

        let hint = |value: &str| sanitize_service_endpoint(&redactor, value.to_owned());
        assert_eq!(
            hint("OSS-CN-SHANGHAI.ALIYUNCS.COM").as_deref(),
            Some("oss-cn-shanghai.aliyuncs.com")
        );
        for invalid in [
            "",
            "https://oss-cn-shanghai.aliyuncs.com",
            "oss-cn-shanghai.aliyuncs.com:443",
            "oss-cn-shanghai.aliyuncs.com/path",
            "oss-cn-shanghai.aliyuncs.com?query",
            "oss-cn-shanghai.aliyuncs.com#fragment",
            "user@oss-cn-shanghai.aliyuncs.com",
            "%6Fss-cn-shanghai.aliyuncs.com",
            "oss cn shanghai.aliyuncs.com",
            "localhost",
            "oss-cn-shanghai.aliyuncs.com.",
            "-bad.aliyuncs.com",
            "bad-.aliyuncs.com",
        ] {
            assert_eq!(hint(invalid), None, "accepted {invalid:?}");
        }

        // Normalization happens before redaction: a reflected credential is
        // dropped, including when only case differs.
        assert_eq!(hint("SyntheticAKID.oss-cn-shanghai.aliyuncs.com"), None);
        assert_eq!(hint("syntheticakid.oss-cn-shanghai.aliyuncs.com"), None);
        assert_eq!(hint("synthetic-token.oss-cn-shanghai.aliyuncs.com"), None);
    }

    #[test]
    fn redactor_matches_standalone_ids_case_insensitively_after_normalization() {
        let credentials = Credentials::new("SyntheticAKID", "SyntheticSecret")
            .with_security_token("SyntheticToken");
        let redactor = Redactor::new(&credentials);
        assert_eq!(
            redactor
                .clean_normalized("host syntheticakid.aliyuncs.com", 1024)
                .as_deref(),
            Some("host <redacted>.aliyuncs.com")
        );
        assert_eq!(
            redactor
                .clean_normalized("host syntheticsecret.aliyuncs.com", 1024)
                .as_deref(),
            Some("host <redacted>.aliyuncs.com")
        );
        assert_eq!(
            redactor
                .clean_normalized("host synthetictoken.aliyuncs.com", 1024)
                .as_deref(),
            Some("host <redacted>.aliyuncs.com")
        );
        // An ID embedded inside a larger word is not an access key.
        assert_eq!(
            redactor.clean("Already fine", 1024).as_deref(),
            Some("Already fine")
        );
        // Ordinary diagnostics keep exact-case matching: an STS-shaped label
        // is not redacted unless it is the actual token.
        assert_eq!(
            redactor.clean("label: SYNTHETICTOKEN", 1024).as_deref(),
            Some("label: SYNTHETICTOKEN")
        );
    }

    #[test]
    fn loopback_endpoint_uses_path_style_and_plain_http() {
        let endpoint = Endpoint::parse("http://127.0.0.1:9999").unwrap();
        assert!(endpoint.path_style);
        let url = endpoint.url(Some("bucket-name"), Some("a b"), &[]).unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:9999/bucket-name/a%20b");
    }

    #[test]
    fn real_endpoint_uses_virtual_host_without_bucket_in_request_path() {
        let endpoint = Endpoint::parse("oss-cn-hangzhou.aliyuncs.com").unwrap();
        assert!(!endpoint.path_style);
        let url = endpoint
            .url(Some("bucket-name"), Some("dir/a b+c"), &[])
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://bucket-name.oss-cn-hangzhou.aliyuncs.com/dir/a%20b%2Bc"
        );
    }

    #[test]
    fn consecutive_slashes_are_preserved() {
        let endpoint = Endpoint::parse("http://localhost:1234").unwrap();
        let url = endpoint
            .url(Some("bucket-name"), Some("a//b/"), &[])
            .unwrap();
        assert_eq!(url.as_str(), "http://localhost:1234/bucket-name/a//b/");
    }

    #[test]
    fn bucket_operation_paths_are_stable() {
        let virtual_host = Endpoint::parse("https://oss-cn-hangzhou.aliyuncs.com").unwrap();
        assert_eq!(
            virtual_host
                .url(Some("bucket-name"), None, &[("versioning".into(), None)])
                .unwrap()
                .as_str(),
            "https://bucket-name.oss-cn-hangzhou.aliyuncs.com/?versioning"
        );
        let path = Endpoint::parse("http://localhost:1234").unwrap();
        assert_eq!(
            path.url(Some("bucket-name"), None, &[("versioning".into(), None)])
                .unwrap()
                .as_str(),
            "http://localhost:1234/bucket-name/?versioning"
        );
    }

    #[test]
    fn query_encoding_never_replaces_plus_with_space() {
        let endpoint = Endpoint::parse("http://localhost:1234").unwrap();
        let url = endpoint
            .url(
                Some("bucket-name"),
                Some("key"),
                &[("uploadId".into(), Some("id +/=x".into()))],
            )
            .unwrap();
        assert_eq!(
            url.as_str(),
            "http://localhost:1234/bucket-name/key?uploadId=id%20%2B%2F%3Dx"
        );
    }

    #[test]
    fn rejects_http_for_non_loopback_endpoint() {
        assert!(Endpoint::parse("http://oss-cn-hangzhou.aliyuncs.com").is_err());
    }

    #[test]
    fn bucket_and_key_validators_are_used_by_inputs() {
        assert!(check_bucket("valid-bucket").is_ok());
        assert!(check_bucket("Invalid_Bucket").is_err());
        assert!(check_key("a/../b").is_err());
    }
}
