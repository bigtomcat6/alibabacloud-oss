use std::fmt;

/// The OSS operation an error or result belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    PutObject,
    HeadObject,
    GetObjectMeta,
    CopyObject,
    InitiateMultipartUpload,
    UploadPart,
    UploadPartCopy,
    ListParts,
    CompleteMultipartUpload,
    AbortMultipartUpload,
    GetBucketVersioning,
    PutBucketVersioning,
    DescribeRegions,
    GetBucketInfo,
    GetBucketLocation,
    GetBucketStat,
    PutBucket,
    DeleteBucket,
    GetBucketAcl,
    PutBucketAcl,
    GetBucketLifecycle,
    PutBucketLifecycle,
    DeleteBucketLifecycle,
    GetBucketCors,
    PutBucketCors,
    DeleteBucketCors,
    GetBucketLogging,
    PutBucketLogging,
    DeleteBucketLogging,
    GetBucketEncryption,
    PutBucketEncryption,
    DeleteBucketEncryption,
    GetBucketTags,
    PutBucketTags,
    DeleteBucketTags,
    GetBucketPolicy,
    PutBucketPolicy,
    DeleteBucketPolicy,
    GetBucketPublicAccessBlock,
    PutBucketPublicAccessBlock,
    DeleteBucketPublicAccessBlock,
    GetObjectAcl,
    PutObjectAcl,
    GetObjectTagging,
    PutObjectTagging,
    DeleteObjectTagging,
    GetSymlink,
    PutSymlink,
    ListBuckets,
    ListObjects,
    ListObjectsV2,
    ListObjectVersions,
    GetObject,
    DeleteObject,
    DeleteMultipleObjects,
    RestoreObject,
    CleanRestoredObject,
    ListMultipartUploads,
}

impl Operation {
    /// The wire-level operation name used in diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PutObject => "PutObject",
            Self::HeadObject => "HeadObject",
            Self::GetObjectMeta => "GetObjectMeta",
            Self::CopyObject => "CopyObject",
            Self::InitiateMultipartUpload => "InitiateMultipartUpload",
            Self::UploadPart => "UploadPart",
            Self::UploadPartCopy => "UploadPartCopy",
            Self::ListParts => "ListParts",
            Self::CompleteMultipartUpload => "CompleteMultipartUpload",
            Self::AbortMultipartUpload => "AbortMultipartUpload",
            Self::GetBucketVersioning => "GetBucketVersioning",
            Self::PutBucketVersioning => "PutBucketVersioning",
            Self::DescribeRegions => "DescribeRegions",
            Self::GetBucketInfo => "GetBucketInfo",
            Self::GetBucketLocation => "GetBucketLocation",
            Self::GetBucketStat => "GetBucketStat",
            Self::PutBucket => "PutBucket",
            Self::DeleteBucket => "DeleteBucket",
            Self::GetBucketAcl => "GetBucketAcl",
            Self::PutBucketAcl => "PutBucketAcl",
            Self::GetBucketLifecycle => "GetBucketLifecycle",
            Self::PutBucketLifecycle => "PutBucketLifecycle",
            Self::DeleteBucketLifecycle => "DeleteBucketLifecycle",
            Self::GetBucketCors => "GetBucketCors",
            Self::PutBucketCors => "PutBucketCors",
            Self::DeleteBucketCors => "DeleteBucketCors",
            Self::GetBucketLogging => "GetBucketLogging",
            Self::PutBucketLogging => "PutBucketLogging",
            Self::DeleteBucketLogging => "DeleteBucketLogging",
            Self::GetBucketEncryption => "GetBucketEncryption",
            Self::PutBucketEncryption => "PutBucketEncryption",
            Self::DeleteBucketEncryption => "DeleteBucketEncryption",
            Self::GetBucketTags => "GetBucketTags",
            Self::PutBucketTags => "PutBucketTags",
            Self::DeleteBucketTags => "DeleteBucketTags",
            Self::GetBucketPolicy => "GetBucketPolicy",
            Self::PutBucketPolicy => "PutBucketPolicy",
            Self::DeleteBucketPolicy => "DeleteBucketPolicy",
            Self::GetBucketPublicAccessBlock => "GetBucketPublicAccessBlock",
            Self::PutBucketPublicAccessBlock => "PutBucketPublicAccessBlock",
            Self::DeleteBucketPublicAccessBlock => "DeleteBucketPublicAccessBlock",
            Self::GetObjectAcl => "GetObjectAcl",
            Self::PutObjectAcl => "PutObjectAcl",
            Self::GetObjectTagging => "GetObjectTagging",
            Self::PutObjectTagging => "PutObjectTagging",
            Self::DeleteObjectTagging => "DeleteObjectTagging",
            Self::GetSymlink => "GetSymlink",
            Self::PutSymlink => "PutSymlink",
            Self::ListBuckets => "ListBuckets",
            Self::ListObjects => "ListObjects",
            Self::ListObjectsV2 => "ListObjectsV2",
            Self::ListObjectVersions => "ListObjectVersions",
            Self::GetObject => "GetObject",
            Self::DeleteObject => "DeleteObject",
            Self::DeleteMultipleObjects => "DeleteMultipleObjects",
            Self::RestoreObject => "RestoreObject",
            Self::CleanRestoredObject => "CleanRestoredObject",
            Self::ListMultipartUploads => "ListMultipartUploads",
        }
    }

    /// Whether the operation mutates server-side state.
    pub fn may_mutate(self) -> bool {
        matches!(
            self,
            Self::PutObject
                | Self::CopyObject
                | Self::InitiateMultipartUpload
                | Self::UploadPart
                | Self::UploadPartCopy
                | Self::CompleteMultipartUpload
                | Self::AbortMultipartUpload
                | Self::DeleteObject
                | Self::DeleteMultipleObjects
                | Self::RestoreObject
                | Self::CleanRestoredObject
                | Self::PutObjectAcl
                | Self::PutObjectTagging
                | Self::DeleteObjectTagging
                | Self::PutSymlink
                | Self::PutBucketVersioning
                | Self::PutBucket
                | Self::DeleteBucket
                | Self::PutBucketAcl
                | Self::PutBucketLifecycle
                | Self::DeleteBucketLifecycle
                | Self::PutBucketCors
                | Self::DeleteBucketCors
                | Self::PutBucketLogging
                | Self::DeleteBucketLogging
                | Self::PutBucketEncryption
                | Self::DeleteBucketEncryption
                | Self::PutBucketTags
                | Self::DeleteBucketTags
                | Self::PutBucketPolicy
                | Self::DeleteBucketPolicy
                | Self::PutBucketPublicAccessBlock
                | Self::DeleteBucketPublicAccessBlock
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
    /// The endpoint OSS says the bucket belongs to, parsed from a wrong-region
    /// or redirect error document. Only a normalized bare hostname (lowercase,
    /// no scheme/userinfo/port/path/query/fragment/percent escape) is retained;
    /// any reflected credential drops the hint. It is reported only; the SDK
    /// never follows or routes to it.
    pub endpoint: Option<String>,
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

    /// The service answered with HTTP 408 or 504.
    ///
    /// A transport-level timeout (no HTTP response headers) is reported as
    /// [`crate::Error::OutcomeUnknown`] with phase `Transport` instead.
    pub fn is_timeout(&self) -> bool {
        self.http_status == 408 || self.http_status == 504
    }

    /// The request was rejected for authentication or authorization.
    ///
    /// A 401 is always an auth failure. A 403 is only classified as auth when
    /// it carries a known auth code: a bare 403 (for example a `HEAD` response
    /// with no body) is left unclassified rather than guessed, because it can
    /// also mean an object-state problem such as `InvalidObjectState`.
    /// `RequestId` and `EC` stay in `ServiceError` for diagnostics.
    pub fn is_auth_failure(&self) -> bool {
        if self.http_status == 401 {
            return true;
        }
        matches!(
            self.code.as_deref(),
            Some(
                "AccessDenied"
                    | "SignatureDoesNotMatch"
                    | "InvalidAccessKeyId"
                    | "SecurityTokenExpired"
                    | "InvalidSecurityToken"
                    | "NoPermission"
                    | "UserDisable"
            )
        )
    }

    /// `403 AccessDenied`: the identity or bucket policy denied the request.
    pub fn is_access_denied(&self) -> bool {
        self.is_code("AccessDenied")
    }

    /// `403 SignatureDoesNotMatch`: the V4 signature did not verify.
    pub fn is_signature_mismatch(&self) -> bool {
        self.is_code("SignatureDoesNotMatch")
    }

    /// `InvalidAccessKeyId` or an expired/invalid STS token.
    pub fn is_invalid_access_key(&self) -> bool {
        self.is_code("InvalidAccessKeyId")
            || self.is_code("SecurityTokenExpired")
            || self.is_code("InvalidSecurityToken")
    }

    /// A restore job for this object is already in progress.
    ///
    /// Documented `409 RestoreAlreadyInProgress`. Unlike a generic conflict,
    /// this is an expected state produced by repeating a restore request; it
    /// does not mean the restore failed.
    pub fn is_restore_in_progress(&self) -> bool {
        self.http_status == 409 && self.is_code("RestoreAlreadyInProgress")
    }

    /// The endpoint used does not serve the bucket or is the wrong region.
    ///
    /// OSS documents a redirect / `PermanentRedirect` error whose
    /// `Endpoint` element names the endpoint to use. The SDK reports that
    /// sanitized endpoint in [`ServiceError::endpoint`] and **never follows or
    /// routes to it**; the caller must rebuild the client explicitly after
    /// confirming the endpoint is trusted.
    pub fn is_wrong_region(&self) -> bool {
        self.http_status == 301
            || self.http_status == 307
            || self.http_status == 308
            || self.is_code("PermanentRedirect")
            || self.is_code("IllegalLocationConstraintException")
    }

    /// The object exists in an archival class and has not been restored.
    ///
    /// OSS reports this as `403 InvalidObjectState` (the object is in
    /// `Archive`, `ColdArchive`, or `DeepColdArchive`) when a read is attempted
    /// without a completed restore. Call [`crate::Client::restore_object`]
    /// first, then retry the read.
    pub fn is_object_unrestored(&self) -> bool {
        self.http_status == 403 && self.is_code("InvalidObjectState")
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
        if let Some(endpoint) = &self.endpoint {
            write!(f, ", endpoint {endpoint}")?;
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

    /// Whether this is an HTTP 404 service rejection (object or bucket).
    pub fn is_not_found(&self) -> bool {
        self.service().is_some_and(ServiceError::is_not_found)
    }

    /// Whether this is a service-level timeout (HTTP 408 or 504).
    ///
    /// A transport timeout is reported as [`Error::OutcomeUnknown`] with phase
    /// `Transport` instead; check `unknown().phase` for that case.
    pub fn is_timeout(&self) -> bool {
        self.service().is_some_and(ServiceError::is_timeout)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn service(http_status: u16, code: Option<&str>) -> ServiceError {
        ServiceError {
            http_status,
            code: code.map(ToOwned::to_owned),
            message: None,
            request_id: Some("req-1".into()),
            host_id: None,
            ec: Some("0000-00000001".into()),
            endpoint: None,
            recommend_doc: None,
            server_time_ms: None,
            may_have_applied: false,
        }
    }

    #[test]
    fn service_error_classifies_the_required_conditions() {
        assert!(service(404, Some("NoSuchKey")).is_not_found());
        assert!(service(409, Some("FileAlreadyExists")).is_already_exists());
        assert!(service(403, Some("InvalidObjectState")).is_object_unrestored());
        assert!(service(409, Some("RestoreAlreadyInProgress")).is_restore_in_progress());
        assert!(service(301, None).is_wrong_region());
        assert!(service(308, Some("PermanentRedirect")).is_wrong_region());
        assert!(service(408, None).is_timeout());
        assert!(service(504, Some("RequestTimeout")).is_timeout());
        assert!(!service(404, Some("NoSuchKey")).is_timeout());
    }

    #[test]
    fn auth_classification_requires_a_known_code_on_403() {
        assert!(service(401, None).is_auth_failure());
        assert!(service(403, Some("AccessDenied")).is_auth_failure());
        assert!(service(403, Some("SignatureDoesNotMatch")).is_auth_failure());
        assert!(service(403, Some("InvalidAccessKeyId")).is_auth_failure());
        assert!(service(403, Some("SecurityTokenExpired")).is_auth_failure());
        // A bare 403 or an object-state 403 is not guessed as auth.
        assert!(!service(403, None).is_auth_failure());
        assert!(!service(403, Some("InvalidObjectState")).is_auth_failure());
        assert!(!service(404, Some("NoSuchKey")).is_auth_failure());
    }

    #[test]
    fn error_conveniences_delegate_to_service_classification() {
        let error = Error::Service(Box::new(service(404, Some("NoSuchKey"))));
        assert!(error.is_not_found());
        assert!(!error.is_timeout());
        let error = Error::Service(Box::new(service(409, None)));
        assert!(!error.is_not_found());
        assert!(!error.is_ambiguous_mutation());
    }
}
