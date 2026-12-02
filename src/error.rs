use std::fmt;

/// The OSS operation an error or result belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    PutObject,
    HeadObject,
    CopyObject,
    InitiateMultipartUpload,
    UploadPart,
    ListParts,
    CompleteMultipartUpload,
    AbortMultipartUpload,
    GetBucketVersioning,
}

impl Operation {
    /// The wire-level operation name used in diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PutObject => "PutObject",
            Self::HeadObject => "HeadObject",
            Self::CopyObject => "CopyObject",
            Self::InitiateMultipartUpload => "InitiateMultipartUpload",
            Self::UploadPart => "UploadPart",
            Self::ListParts => "ListParts",
            Self::CompleteMultipartUpload => "CompleteMultipartUpload",
            Self::AbortMultipartUpload => "AbortMultipartUpload",
            Self::GetBucketVersioning => "GetBucketVersioning",
        }
    }

    /// Whether the operation mutates server-side state.
    pub fn may_mutate(self) -> bool {
        !matches!(
            self,
            Self::HeadObject | Self::ListParts | Self::GetBucketVersioning
        )
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Request diagnostic headers returned by OSS.
///
/// These are deliberately extracted, bounded strings: raw headers (and in
/// particular the request signature) are never retained or logged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diagnostics {
    pub request_id: Option<String>,
    pub id_2: Option<String>,
    pub host_id: Option<String>,
    pub ec: Option<String>,
    pub server_time_ms: Option<u64>,
}

/// A structured error document returned by the OSS service.
///
/// `http_status` is retained even when the server returned a success status
/// together with an `<Error>` XML body (OSS is known to do this for some
/// operations, notably multipart completion).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceError {
    pub http_status: u16,
    pub code: Option<String>,
    pub message: Option<String>,
    pub request_id: Option<String>,
    pub host_id: Option<String>,
    pub ec: Option<String>,
    pub recommend_doc: Option<String>,
    pub server_time_ms: Option<u64>,
    /// Conservative SDK assessment: the mutation may still have been applied.
    ///
    /// True for a success-status `<Error>` body on a mutating operation and for
    /// 5xx responses on mutating operations. Reconcile with HEAD / ListParts
    /// instead of retrying blindly.
    pub may_have_applied: bool,
}

impl ServiceError {
    /// Whether the error code equals `code` (case-sensitive, as OSS returns it).
    pub fn is_code(&self, code: &str) -> bool {
        self.code.as_deref() == Some(code)
    }

    /// HTTP 404; for HEAD responses OSS supplies no body, so the code may be
    /// available only from `x-oss-ec` or not at all.
    pub fn is_not_found(&self) -> bool {
        self.http_status == 404
    }

    /// The documented `x-oss-forbid-overwrite` conflict.
    pub fn is_already_exists(&self) -> bool {
        self.http_status == 409 && self.is_code("FileAlreadyExists")
    }

    /// A 3xx response. Redirects are never followed by this SDK.
    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.http_status)
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OSS service error (HTTP {}", self.http_status)?;
        if let Some(code) = &self.code {
            write!(f, ", code {code}")?;
        }
        if let Some(request_id) = &self.request_id {
            write!(f, ", request id {request_id}")?;
        }
        if let Some(ec) = &self.ec {
            write!(f, ", EC {ec}")?;
        }
        if let Some(message) = &self.message {
            write!(f, ": {message}")?;
        } else {
            f.write_str(": no error body")?;
        }
        Ok(())
    }
}

/// Where a mutation/read stopped when its outcome could not be established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownPhase {
    /// Sending the request or waiting for response headers failed.
    Transport,
    /// Response headers arrived but the body could not be read completely.
    Body,
    /// A success response body could not be decoded or was unexpected.
    Decode,
}

impl fmt::Display for UnknownPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Transport => "transport",
            Self::Body => "response body",
            Self::Decode => "response decode",
        })
    }
}

/// A request whose server-side outcome is unknown.
///
/// The SDK never retries automatically. Callers should reconcile (HEAD for
/// object writes/copies, ListParts for multipart uploads) before retrying.
pub struct OutcomeUnknown {
    pub operation: Operation,
    pub phase: UnknownPhase,
    pub http_status: Option<u16>,
    pub diagnostics: Diagnostics,
    /// Conservative: a mutating request may have been applied even if it was
    /// rejected locally by a proxy or the connection failed mid-flight.
    pub may_have_applied: bool,
    pub detail: String,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl OutcomeUnknown {
    pub(crate) fn new(
        operation: Operation,
        phase: UnknownPhase,
        http_status: Option<u16>,
        diagnostics: Diagnostics,
        detail: impl Into<String>,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self {
            operation,
            phase,
            http_status,
            diagnostics,
            may_have_applied: operation.may_mutate(),
            detail: detail.into(),
            source,
        }
    }
}

impl fmt::Debug for OutcomeUnknown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutcomeUnknown")
            .field("operation", &self.operation)
            .field("phase", &self.phase)
            .field("http_status", &self.http_status)
            .field("diagnostics", &self.diagnostics)
            .field("may_have_applied", &self.may_have_applied)
            .field("detail", &self.detail)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for OutcomeUnknown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown outcome for {} during {}: {}",
            self.operation, self.phase, self.detail
        )?;
        if let Some(status) = self.http_status {
            write!(f, " (HTTP {status})")?;
        }
        if let Some(request_id) = &self.diagnostics.request_id {
            write!(f, " (request id {request_id})")?;
        }
        if self.may_have_applied {
            f.write_str("; the mutation may have been applied, reconcile before retrying")
        } else {
            f.write_str("; no server-side mutation is expected")
        }
    }
}

/// Locally rejected input. Nothing was sent to OSS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidInput {
    pub operation: Option<Operation>,
    pub message: String,
}

impl InvalidInput {
    pub(crate) fn new(operation: Option<Operation>, message: impl Into<String>) -> Self {
        Self {
            operation,
            message: message.into(),
        }
    }
}

impl fmt::Display for InvalidInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(operation) = self.operation {
            write!(f, "invalid {} input: {}", operation, self.message)
        } else {
            write!(f, "invalid input: {}", self.message)
        }
    }
}

/// Errors returned by this SDK.
#[derive(Debug)]
pub enum Error {
    /// The request was rejected before any network I/O.
    InvalidInput(InvalidInput),
    /// The service returned a structured (or status-level) rejection.
    Service(Box<ServiceError>),
    /// The request may have been sent, but its outcome could not be established.
    OutcomeUnknown(Box<OutcomeUnknown>),
}

impl Error {
    pub(crate) fn invalid(operation: Option<Operation>, message: impl Into<String>) -> Self {
        Self::InvalidInput(InvalidInput::new(operation, message))
    }

    /// The structured service error, if this is a service rejection.
    pub fn service(&self) -> Option<&ServiceError> {
        match self {
            Self::Service(error) => Some(error.as_ref()),
            _ => None,
        }
    }

    /// The unknown-outcome detail, if the outcome could not be established.
    pub fn unknown(&self) -> Option<&OutcomeUnknown> {
        match self {
            Self::OutcomeUnknown(error) => Some(error.as_ref()),
            _ => None,
        }
    }

    /// The local input rejection, if nothing was sent.
    pub fn invalid_input(&self) -> Option<&InvalidInput> {
        match self {
            Self::InvalidInput(error) => Some(error),
            _ => None,
        }
    }

    /// The OSS error code, when one was available.
    pub fn code(&self) -> Option<&str> {
        self.service().and_then(|error| error.code.as_deref())
    }

    /// Whether the error carries the given OSS code.
    pub fn is_code(&self, code: &str) -> bool {
        self.service().is_some_and(|error| error.is_code(code))
    }

    /// Whether a mutating request may have been applied server-side.
    ///
    /// When true, reconcile with HEAD or ListParts instead of retrying blindly.
    pub fn is_ambiguous_mutation(&self) -> bool {
        match self {
            Self::OutcomeUnknown(error) => error.may_have_applied,
            Self::Service(error) => error.may_have_applied,
            Self::InvalidInput(_) => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(error) => error.fmt(f),
            Self::Service(error) => error.fmt(f),
            Self::OutcomeUnknown(error) => error.fmt(f),
        }
    }
}

impl From<InvalidInput> for Error {
    fn from(value: InvalidInput) -> Self {
        Self::InvalidInput(value)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::OutcomeUnknown(error) => error
                .source
                .as_deref()
                .map(|source| source as &(dyn std::error::Error + 'static)),
            _ => None,
        }
    }
}
