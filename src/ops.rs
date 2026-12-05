use std::collections::{BTreeMap, BTreeSet};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;

use crate::client::{
    decode_unknown, header_string, Client, ObjectStream, PreparedRequest, UploadBody,
};
use crate::encoding::{
    base64_encode, check_bucket_marker, check_delete_keys, check_encoded_prefix, check_key_marker,
    check_max_keys, check_max_parts, check_part_number, check_prefix, check_restore_days,
    check_upload_id, check_version_id, md5, percent_decode, percent_encode, validate_bucket,
    validate_key, ETag,
};
use crate::error::{Diagnostics, Error, Operation};
use crate::xml;

/// Object storage class, including the OSS-only cold tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageClass {
    Standard,
    Ia,
    Archive,
    ColdArchive,
    DeepColdArchive,
    /// A class this version does not model. Treat as not-Standard.
    Unknown,
}

impl StorageClass {
    /// The wire value used in `x-oss-storage-class`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Ia => "IA",
            Self::Archive => "Archive",
            Self::ColdArchive => "ColdArchive",
            Self::DeepColdArchive => "DeepColdArchive",
            Self::Unknown => "Unknown",
        }
    }

    /// Parse a wire value; unrecognized values become [`StorageClass::Unknown`].
    pub fn parse(value: &str) -> Self {
        match value.trim() {
            "Standard" => Self::Standard,
            "IA" => Self::Ia,
            "Archive" => Self::Archive,
            "ColdArchive" => Self::ColdArchive,
            "DeepColdArchive" => Self::DeepColdArchive,
            _ => Self::Unknown,
        }
    }
}

impl std::fmt::Display for StorageClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Object ACL reported by `GetObjectAcl`.
///
/// `Default` is the documented wire value meaning the object inherits its
/// bucket ACL. It is deliberately distinct from `Private`; an unrecognized
/// `Grant` is [`ObjectAcl::Unknown`] and is never coerced to `Default`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectAcl {
    /// `default`: the object inherits the bucket ACL.
    Default,
    Private,
    PublicRead,
    PublicReadWrite,
    /// A `Grant` value this version does not model. The exact wire text is
    /// retained in [`GetObjectAclResponse::raw_acl`].
    Unknown,
}

impl ObjectAcl {
    /// The wire value for a documented ACL, or `"unknown"` for an unmodeled
    /// value.
    ///
    /// `CopyObject::object_acl` sends the documented values as
    /// `x-oss-object-acl` and rejects [`ObjectAcl::Unknown`] before any
    /// request, so `"unknown"` is never transmitted.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Private => "private",
            Self::PublicRead => "public-read",
            Self::PublicReadWrite => "public-read-write",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a `Grant` value. Only the exact documented values map to a known
    /// ACL; every other value, including malformed or differently-cased text,
    /// becomes [`ObjectAcl::Unknown`].
    pub fn parse(value: &str) -> Self {
        match value.trim() {
            "default" => Self::Default,
            "private" => Self::Private,
            "public-read" => Self::PublicRead,
            "public-read-write" => Self::PublicReadWrite,
            _ => Self::Unknown,
        }
    }
}

impl std::fmt::Display for ObjectAcl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Server-side encryption algorithm used for a request and reported back by
/// OSS. Values not modeled by this version are surfaced as `Other` rather than
/// being silently coerced.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ServerSideEncryption {
    Aes256,
    Kms { key_id: Option<String> },
    Sm4,
    Other(String),
}

impl ServerSideEncryption {
    /// The algorithm value sent in `x-oss-server-side-encryption`.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Aes256 => "AES256",
            Self::Kms { .. } => "KMS",
            Self::Sm4 => "SM4",
            Self::Other(value) => value,
        }
    }

    /// The KMS key id, when this is a KMS algorithm with one.
    pub fn key_id(&self) -> Option<&str> {
        match self {
            Self::Kms { key_id } => key_id.as_deref(),
            _ => None,
        }
    }

    /// Parse an algorithm string from a header. When `key_id` is present it is
    /// only retained for KMS.
    pub fn parse(algorithm: &str, key_id: Option<String>) -> Self {
        match algorithm.trim() {
            "AES256" => Self::Aes256,
            "KMS" => Self::Kms { key_id },
            "SM4" => Self::Sm4,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl std::fmt::Display for ServerSideEncryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bucket versioning state from `GetBucketVersioning`.
///
/// OSS omits `Status` for a bucket that has never enabled versioning; that
/// blank state is modeled explicitly and is the only state in which
/// `x-oss-forbid-overwrite` is honored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersioningStatus {
    /// No `Status` element: versioning was never enabled.
    NeverEnabled,
    Enabled,
    Suspended,
    /// Status was missing in an unexpected shape or had an unrecognized value.
    /// Treat conservatively: do not assume `x-oss-forbid-overwrite` works.
    Unknown,
}

/// Parsed restore state of an archival object.
///
/// The wire form is the `x-oss-restore` header on `HeadObject` and the
/// `Contents.RestoreInfo` element on `ListObjectsV2`. Both use the same
/// `ongoing-request="true"` / `ongoing-request="false", expiry-date="..."`
/// shape documented by OSS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreState {
    /// A restore job is still running; the object is not readable yet.
    InProgress,
    /// The restore completed and the object is readable until `expiry`.
    Restored,
    /// The value did not match the documented shape.
    Unknown,
}

/// Parsed restore information, with the exact wire text retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreInfo {
    pub state: RestoreState,
    /// `expiry-date` from the wire value when it is a well-formed HTTP date.
    /// Missing or malformed values leave `state` as [`RestoreState::Unknown`].
    pub expiry: Option<String>,
    /// The exact header or XML text this was parsed from.
    pub raw: String,
}

/// One bucket returned by `ListBuckets`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketSummary {
    pub name: String,
    /// Alibaba Cloud region ID from `Region`, for example `cn-hangzhou`.
    pub region: Option<String>,
    /// OSS location ID from `Location`, for example `oss-cn-hangzhou`.
    pub location: Option<String>,
    pub creation_date: Option<String>,
    pub storage_class: Option<StorageClass>,
    /// The bucket's public extranet endpoint, when OSS reports one.
    pub extranet_endpoint: Option<String>,
}

/// Response of a successful `ListBuckets`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListBucketsResponse {
    pub owner_id: Option<String>,
    pub owner_display_name: Option<String>,
    pub prefix: Option<String>,
    pub marker: Option<String>,
    pub max_keys: u32,
    pub is_truncated: bool,
    pub next_marker: Option<String>,
    pub buckets: Vec<BucketSummary>,
    pub diagnostics: Diagnostics,
}

/// One object entry returned by `ListObjectsV2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSummary {
    pub key: String,
    pub last_modified: Option<String>,
    pub etag: Option<ETag>,
    pub size: Option<u64>,
    pub storage_class: Option<StorageClass>,
    /// `Contents.RestoreInfo`, present for archival objects that have a restore
    /// request.
    pub restore_info: Option<RestoreInfo>,
}

/// Response of a successful `ListObjectsV2`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListObjectsV2Response {
    pub bucket: String,
    pub prefix: Option<String>,
    pub delimiter: Option<String>,
    pub start_after: Option<String>,
    /// The continuation token that was sent, echoed by OSS.
    pub continuation_token: Option<String>,
    /// Cursor for the next page when `is_truncated` is true.
    pub next_continuation_token: Option<String>,
    pub max_keys: u32,
    pub key_count: Option<u32>,
    pub is_truncated: bool,
    /// Objects in the order OSS returned them.
    pub objects: Vec<ObjectSummary>,
    pub common_prefixes: Vec<String>,
    pub diagnostics: Diagnostics,
}

impl ListObjectsV2Response {
    /// Whether another page can be requested with
    /// [`next_continuation_token`](Self::next_continuation_token).
    pub fn has_more(&self) -> bool {
        self.is_truncated
    }
}

/// Lightweight metadata returned by `GetObjectMeta`.
///
/// `GetObjectMeta` never returns object content. These are the documented OSS
/// metadata response headers; any field OSS omits stays `None` and is never
/// defaulted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GetObjectMetaResponse {
    pub content_length: Option<u64>,
    pub etag: Option<ETag>,
    pub last_modified: Option<String>,
    pub transition_time: Option<String>,
    pub last_access_time: Option<String>,
    pub sealed_time: Option<String>,
    pub version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of `ListObjects` (legacy `GetBucket`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListObjectsResponse {
    pub bucket: String,
    pub prefix: Option<String>,
    pub marker: Option<String>,
    /// Cursor for the next page. OSS returns a non-empty cursor whenever
    /// `is_truncated` is true; a truncated page without one is a decode error,
    /// so a caller that checks `is_truncated` always has a usable cursor.
    pub next_marker: Option<String>,
    pub delimiter: Option<String>,
    pub max_keys: u32,
    pub is_truncated: bool,
    pub objects: Vec<ObjectSummary>,
    pub common_prefixes: Vec<String>,
    pub diagnostics: Diagnostics,
}

impl ListObjectsResponse {
    /// Whether another page can be requested with [`next_marker`](Self::next_marker).
    ///
    /// A truncated response is guaranteed to carry a non-empty `next_marker`;
    /// a malformed response without one is returned as a decode error instead
    /// of `is_truncated = true` with no cursor.
    pub fn has_more(&self) -> bool {
        self.is_truncated
    }
}

/// One non-delete-marker object version returned by `ListObjectVersions`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersion {
    pub key: String,
    pub version_id: Option<String>,
    pub is_latest: Option<bool>,
    pub last_modified: Option<String>,
    pub etag: Option<ETag>,
    pub size: Option<u64>,
    pub storage_class: Option<StorageClass>,
    pub restore_info: Option<RestoreInfo>,
}

/// One delete marker returned by `ListObjectVersions`.
///
/// Delete markers are not object versions; they are listed alongside them but
/// carry no ETag, size, or storage class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteMarker {
    pub key: String,
    pub version_id: Option<String>,
    pub is_latest: Option<bool>,
    pub last_modified: Option<String>,
}

/// One entry returned by `ListObjectVersions`, in the exact document order OSS
/// returned it (newest to oldest per key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectVersionEntry {
    Version(ObjectVersion),
    DeleteMarker(DeleteMarker),
}

impl ObjectVersionEntry {
    pub fn key(&self) -> &str {
        match self {
            Self::Version(version) => &version.key,
            Self::DeleteMarker(marker) => &marker.key,
        }
    }

    pub fn version_id(&self) -> Option<&str> {
        match self {
            Self::Version(version) => version.version_id.as_deref(),
            Self::DeleteMarker(marker) => marker.version_id.as_deref(),
        }
    }

    pub fn is_delete_marker(&self) -> bool {
        matches!(self, Self::DeleteMarker(_))
    }
}

/// Response of a successful `ListObjectVersions`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListObjectVersionsResponse {
    pub bucket: String,
    pub prefix: Option<String>,
    /// The key cursor echoed from the request.
    pub key_marker: Option<String>,
    /// The version-id cursor echoed from the request; `None` when it was not
    /// sent or when OSS echoes an empty value (a page ending on a grouped
    /// `CommonPrefixes` entry has no version to resume from).
    pub version_id_marker: Option<String>,
    /// Primary cursor for the next page. Always non-empty when `is_truncated`
    /// is true; a truncated page without one is a decode error.
    pub next_key_marker: Option<String>,
    /// Secondary cursor for the next page. Optional: OSS may omit or echo an
    /// empty value when the page ends with a grouped `CommonPrefixes` entry,
    /// so a key-only resume using `next_key_marker` is correct and valid.
    pub next_version_id_marker: Option<String>,
    pub delimiter: Option<String>,
    pub max_keys: u32,
    pub is_truncated: bool,
    /// Version and delete-marker entries in document order; versions and
    /// delete markers are distinct variants and are never conflated.
    pub entries: Vec<ObjectVersionEntry>,
    pub common_prefixes: Vec<String>,
    pub diagnostics: Diagnostics,
}

impl ListObjectVersionsResponse {
    /// Whether another page can be requested.
    ///
    /// A truncated page always carries a non-empty `next_key_marker`; the
    /// `next_version_id_marker` cursor is optional and may be absent, so a
    /// page can require only the key cursor to resume.
    pub fn has_more(&self) -> bool {
        self.is_truncated
    }
}

/// Response of a successful `GetObject` headers, with a streaming body.
#[derive(Debug)]
pub struct GetObjectResponse {
    /// The response HTTP status: `200` for a full read, `206` for a range.
    pub http_status: u16,
    /// The response body length: the full object size or the selected range
    /// length. The stream verifies the received byte count against this value.
    pub content_length: Option<u64>,
    /// Byte range actually returned, for example `bytes 0-4/1024`.
    pub content_range: Option<String>,
    pub content_type: Option<String>,
    pub etag: Option<ETag>,
    pub last_modified: Option<String>,
    pub storage_class: Option<StorageClass>,
    /// Decimal CRC64 of the **full** object when OSS supplies it. Range
    /// responses may omit it, and the SDK does not recompute or verify CRC64
    /// locally.
    pub crc64: Option<u64>,
    pub version_id: Option<String>,
    pub accept_ranges: Option<String>,
    pub server_side_encryption: Option<ServerSideEncryption>,
    pub diagnostics: Diagnostics,
    /// Object bytes as they arrive. See [`ObjectStream`](crate::ObjectStream).
    pub body: ObjectStream,
}

/// Response of a successful `DeleteObject`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeleteObjectResponse {
    pub bucket: String,
    pub key: String,
    pub version_id: Option<String>,
    /// True when OSS reports that a delete marker was created or removed.
    pub delete_marker: Option<bool>,
    pub diagnostics: Diagnostics,
}

/// One per-key failure reported by `DeleteMultipleObjects`.
///
/// OSS's documented verbose response omits failed keys entirely rather than
/// returning an `Error` element. This model accepts the element when a
/// compatible service supplies it; its absence never proves success.
///
/// `key` is the exact decoded key needed for reconciliation. `code` and
/// `message` are service-controlled diagnostics and are scrubbed of reflected
/// request credentials (including an STS token) before they are retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteObjectError {
    pub key: String,
    pub code: String,
    pub message: Option<String>,
}

/// Response of `DeleteMultipleObjects`.
///
/// This response never infers success for a key that OSS did not explicitly
/// confirm. In verbose mode `deleted` lists only keys OSS says it deleted;
/// compare it with the requested keys to find any omitted key. In quiet mode
/// OSS returns no body, so `deleted` is empty and the successful HTTP request
/// confirms only that the batch was accepted, not per-key success.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeleteMultipleObjectsResponse {
    /// Whether the request asked for quiet mode.
    pub quiet: bool,
    /// Keys OSS explicitly confirmed as deleted.
    pub deleted: Vec<String>,
    /// Per-key failures when a service supplies them. OSS's documented
    /// response omits failed keys instead; omitted keys are not successes.
    pub errors: Vec<DeleteObjectError>,
    pub diagnostics: Diagnostics,
}

/// Restore priority for Cold Archive and Deep Cold Archive objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreTier {
    Expedited,
    Standard,
    Bulk,
}

impl RestoreTier {
    /// The wire value sent in `JobParameters.Tier`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expedited => "Expedited",
            Self::Standard => "Standard",
            Self::Bulk => "Bulk",
        }
    }
}

/// Explicit result of a `RestoreObject` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// HTTP 202: a new restore job was accepted.
    Started,
    /// HTTP 200: the object was already restored (the request may extend it).
    AlreadyRestored,
    /// HTTP 409 `RestoreAlreadyInProgress`: a restore job is already running.
    InProgress,
}

/// Response of `RestoreObject`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreObjectResponse {
    pub bucket: String,
    pub key: String,
    pub outcome: RestoreOutcome,
    /// Tier reported by `x-oss-object-restore-priority`, when present.
    pub priority: Option<RestoreTier>,
    pub version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `CleanRestoredObject`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanRestoredObjectResponse {
    pub bucket: String,
    pub key: String,
    pub diagnostics: Diagnostics,
}

/// One in-progress multipart upload returned by `ListMultipartUploads`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultipartUploadSummary {
    pub key: String,
    pub upload_id: String,
    pub initiated: Option<String>,
    pub storage_class: Option<StorageClass>,
}

/// Response of a successful `ListMultipartUploads`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListMultipartUploadsResponse {
    pub bucket: String,
    pub prefix: Option<String>,
    pub delimiter: Option<String>,
    pub key_marker: Option<String>,
    pub upload_id_marker: Option<String>,
    /// Cursor for the next page when `is_truncated` is true.
    pub next_key_marker: Option<String>,
    /// The second half of the cursor; send both together.
    pub next_upload_id_marker: Option<String>,
    pub max_uploads: u32,
    pub is_truncated: bool,
    pub uploads: Vec<MultipartUploadSummary>,
    pub common_prefixes: Vec<String>,
    pub diagnostics: Diagnostics,
}

impl ListMultipartUploadsResponse {
    /// Whether another page can be requested using both cursor fields.
    pub fn has_more(&self) -> bool {
        self.is_truncated
    }
}

fn parse_restore_info(value: &str) -> RestoreInfo {
    let (state, expiry) = parse_restore_fields(value).unwrap_or((RestoreState::Unknown, None));
    RestoreInfo {
        state,
        expiry: expiry.map(ToOwned::to_owned),
        raw: value.to_owned(),
    }
}

fn parse_restore_fields(mut fields: &str) -> Option<(RestoreState, Option<&str>)> {
    let mut ongoing = None;
    let mut expiry = None;
    loop {
        let (name, rest) = fields.split_once('=')?;
        let name = name.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        let rest = rest.trim_start();
        let (value, next) = if let Some(quoted) = rest.strip_prefix('"') {
            // A quoted HTTP date includes a comma that is not a field separator.
            let (value, next) = quoted.split_once('"')?;
            (value, next.trim_start())
        } else {
            let (unquoted, next) = rest.split_at(rest.find(',').unwrap_or(rest.len()));
            let value = unquoted.trim_end();
            if value.is_empty() || value.contains(['"', '=']) || value.contains(char::is_whitespace)
            {
                return None;
            }
            (value, next)
        };

        if name.eq_ignore_ascii_case("ongoing-request") {
            if ongoing.is_some() {
                return None;
            }
            ongoing = Some(parse_restore_bool(value)?);
        } else if name.eq_ignore_ascii_case("expiry-date") {
            if expiry.is_some() || !valid_restore_expiry(value) {
                return None;
            }
            expiry = Some(value);
        }

        if next.is_empty() {
            break;
        }
        fields = next.strip_prefix(',')?;
    }
    match ongoing? {
        true => Some((RestoreState::InProgress, None)),
        // Callers must not treat an archive as readable without a valid expiry.
        false => Some((RestoreState::Restored, Some(expiry?))),
    }
}

/// OSS documents `expiry-date` as an RFC 1123 HTTP date in GMT.
fn valid_restore_expiry(value: &str) -> bool {
    !value.is_empty() && value.ends_with(" GMT") && httpdate::parse_http_date(value).is_ok()
}

fn parse_restore_bool(value: &str) -> Option<bool> {
    if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_restore_tier(value: &str) -> Option<RestoreTier> {
    match value.trim() {
        "Expedited" => Some(RestoreTier::Expedited),
        "Standard" => Some(RestoreTier::Standard),
        "Bulk" => Some(RestoreTier::Bulk),
        _ => None,
    }
}

/// Exact object metadata observed by `HeadObject` that `CopyObject` can replay
/// when it sends `x-oss-metadata-directive: REPLACE`.
///
/// The values are the raw response header text, not normalized copies: they
/// are preserved exactly so a same-key copy can restore the source object's
/// writable metadata. [`HeadObject::send_with_copy_metadata`] returns `None`
/// instead of a partial value when the observation cannot be replayed exactly
/// (for example duplicate user-metadata headers, `x-oss-persistent-headers`,
/// individual custom persistent headers, a value that is not valid UTF-8, or
/// an ambiguous/unsupported server-side encryption observation).
///
/// Loopback tests verify that the SDK sends and signs `Content-Language` when
/// present. OSS acceptance of this header on `CopyObject` has not been verified.
///
/// This model deliberately excludes:
///
/// - server-side encryption: `CopyObject` never inherits it, and the existing
///   [`CopyObject::server_side_encryption`] option must be set explicitly;
/// - object ACL: `CopyObject` resets it unless [`CopyObject::object_acl`] is
///   set explicitly;
/// - tags: OSS defaults `x-oss-tagging-directive` to `Copy`, so tags copy
///   independently of this metadata directive;
/// - non-`x-oss-meta-*` custom headers: `HeadObject` can surface them as
///   `x-oss-persistent-headers` or as individual response headers (the
///   official example emits `myheader1: myvalue1`); `CopyObject` does not
///   document a request-header form for them.
///
/// See the official CopyObject reference:
/// <https://help.aliyun.com/zh/oss/developer-reference/copyobject>.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyObjectMetadata {
    pub content_type: Option<String>,
    pub content_language: Option<String>,
    pub content_encoding: Option<String>,
    pub content_disposition: Option<String>,
    pub cache_control: Option<String>,
    pub expires: Option<String>,
    /// `x-oss-meta-*` values with the prefix removed. Names are lowercased
    /// because HTTP header names are case-insensitive.
    pub metadata: BTreeMap<String, String>,
}

/// Standard HTTP metadata headers that the SDK sends for a
/// `REPLACE` copy.
///
/// This is the complete allowlist. Other `HeadObject` headers (ETag, request
/// id, storage class, restore state, ...) are observations, not replayed
/// object metadata.
const COPY_METADATA_HEADERS: [&str; 6] = [
    "content-type",
    "content-language",
    "content-encoding",
    "content-disposition",
    "cache-control",
    "expires",
];

/// Response headers documented or expected on a `HeadObject` reply.
///
/// This is a strict fail-closed allowlist: any other response header could be
/// custom persistent metadata returned individually (the official example at
/// <https://developer.aliyun.com/article/499171> emits `myheader1: myvalue1`),
/// so the replay snapshot becomes `None` rather than echoing an unknown header.
/// The `x-oss-meta-*` prefix is handled separately.
const KNOWN_HEAD_RESPONSE_HEADERS: [&str; 47] = [
    // Protocol / standard representation headers.
    "age",
    "cache-control",
    "connection",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-md5",
    "content-range",
    "content-type",
    "date",
    "etag",
    "expires",
    "last-modified",
    "server",
    "transfer-encoding",
    "vary",
    "accept-ranges",
    "keep-alive",
    // Service observation headers documented for HeadObject.
    "x-oss-ec",
    "x-oss-expiration",
    "x-oss-force-download",
    "x-oss-hash-crc64ecma",
    "x-oss-host-id",
    "x-oss-id-2",
    "x-oss-next-append-position",
    "x-oss-object-type",
    "x-oss-process-status",
    "x-oss-request-charged",
    "x-oss-request-id",
    "x-oss-restore",
    "x-oss-sealed-time",
    "x-oss-server-side-data-encryption",
    "x-oss-server-side-encryption",
    "x-oss-server-side-encryption-key-id",
    "x-oss-server-time",
    "x-oss-storage-class",
    "x-oss-tagging-count",
    "x-oss-transition-time",
    "x-oss-version-id",
    "x-oss-versionid",
    // CORS response headers documented for HeadObject.
    "access-control-allow-age",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
];

/// Read one allowlisted response header exactly once.
///
/// `Ok(None)` means the header was absent; `Err(())` means it is duplicated or
/// its bytes cannot be reproduced exactly as an HTTP header value.
fn copy_metadata_header(headers: &HeaderMap, name: &str) -> Result<Option<String>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let text = std::str::from_utf8(value.as_bytes()).map_err(|_| ())?;
    // The value must be sendable unchanged. `HeaderValue::from_str` rejects
    // controls and non-visible bytes, so this is also the exactness check.
    HeaderValue::from_str(text).map_err(|_| ())?;
    Ok(Some(text.to_owned()))
}

/// Read one encryption header that must occur at most once and be valid UTF-8.
///
/// Returns the raw, untrimmed value, or `Err(())` when the header is
/// duplicated or cannot be decoded losslessly. The caller compares this with
/// the ordinary parsed value, so any difference (trim, control filtering,
/// truncation, or lossy decode) fails closed; the ordinary
/// [`HeadObject::send`] observation is intentionally unchanged.
fn exact_encryption_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let text = std::str::from_utf8(value.as_bytes()).map_err(|_| ())?;
    Ok(Some(text))
}

/// Whether the server-side encryption observation is exactly replayable.
///
/// A metadata replay never carries encryption: `CopyObject` drops it unless
/// the caller sets it explicitly. The exact snapshot is therefore withheld
/// when a HEAD observation contains encryption that ordinary HEAD would lose
/// or that this slice does not support:
///
/// - an orphan `x-oss-server-side-encryption-key-id` with no algorithm;
/// - `AES256` with a key id (`AES256` has no key id);
/// - `KMS` without exactly one non-empty key id;
/// - duplicate, empty, or non-UTF-8 encryption headers;
/// - an algorithm outside `AES256`/`KMS`;
/// - any `x-oss-server-side-data-encryption`, which is a separate manual path.
///
/// The gate compares the raw header bytes with the value the ordinary parser
/// and the COPY request would use. A raw/parsed mismatch fails closed even when
/// the trimmed raw text looks supported: an algorithm or key id that only
/// matches after trimming, truncation at the parser cap, or control filtering
/// would otherwise let the snapshot pass while the copy used a different
/// algorithm or key.
///
/// Supported and exact: no encryption header (plaintext), `AES256` without a
/// key id, and `KMS` with one exact key id whose raw bytes equal the parsed id.
fn replayable_encryption(headers: &HeaderMap) -> bool {
    if headers.contains_key("x-oss-server-side-data-encryption") {
        return false;
    }
    let Ok(algorithm_raw) = exact_encryption_header(headers, "x-oss-server-side-encryption") else {
        return false;
    };
    let Ok(key_id_raw) = exact_encryption_header(headers, "x-oss-server-side-encryption-key-id")
    else {
        return false;
    };
    // The raw value must be reproducible unchanged on the COPY request. Reuse
    // the same exactness check the metadata replay uses.
    if algorithm_raw.is_some_and(|value| HeaderValue::from_str(value).is_err())
        || key_id_raw.is_some_and(|value| HeaderValue::from_str(value).is_err())
    {
        return false;
    }
    // Compare against the proven ordinary parser so the gate cannot accept an
    // observation that HEAD would clean, truncate, or decode differently.
    match parse_encryption(headers) {
        None => algorithm_raw.is_none() && key_id_raw.is_none(),
        Some(encryption) => {
            if algorithm_raw != Some(encryption.as_str()) {
                return false;
            }
            match encryption {
                ServerSideEncryption::Aes256 => key_id_raw.is_none(),
                ServerSideEncryption::Kms {
                    key_id: Some(key_id),
                } => !key_id.is_empty() && key_id_raw == Some(key_id.as_str()),
                _ => false,
            }
        }
    }
}

/// Build the exact replayable metadata snapshot from a HEAD response.
///
/// Returns `None` when any writable metadata cannot be reproduced exactly:
/// duplicate standard or `x-oss-meta-*` headers, an empty metadata name,
/// non-UTF-8 or otherwise unsendable header bytes, the documented
/// `x-oss-persistent-headers` custom-header bundle, any response header
/// outside the strict protocol/service allowlist, or an ambiguous/unsupported
/// server-side encryption observation (see [`replayable_encryption`]).
/// Custom persistent metadata can be returned individually rather than only in
/// the bundle (the official example emits `myheader1: myvalue1`), so an unknown
/// header is treated as unreplayable instead of being echoed. `None` must never
/// be replaced by a lossy or partial metadata map.
fn replayable_copy_metadata(headers: &HeaderMap) -> Option<CopyObjectMetadata> {
    // Encryption is never inferred from a snapshot. Fail closed instead of
    // returning a metadata snapshot for an object whose protection ordinary
    // HEAD would lose.
    if !replayable_encryption(headers) {
        return None;
    }
    // Fail closed before reading any replayable value: an unknown response
    // header may be custom persistent metadata. Never echo it.
    for name in headers.keys() {
        let name = name.as_str();
        if name == "x-oss-persistent-headers"
            || (!name.starts_with("x-oss-meta-") && !KNOWN_HEAD_RESPONSE_HEADERS.contains(&name))
        {
            return None;
        }
    }

    let mut copy_metadata = CopyObjectMetadata::default();
    for name in COPY_METADATA_HEADERS {
        let value = copy_metadata_header(headers, name).ok()?;
        match name {
            "content-type" => copy_metadata.content_type = value,
            "content-language" => copy_metadata.content_language = value,
            "content-encoding" => copy_metadata.content_encoding = value,
            "content-disposition" => copy_metadata.content_disposition = value,
            "cache-control" => copy_metadata.cache_control = value,
            "expires" => copy_metadata.expires = value,
            _ => unreachable!("COPY_METADATA_HEADERS is a closed allowlist"),
        }
    }

    for name in headers.keys() {
        let Some(suffix) = name.as_str().strip_prefix("x-oss-meta-") else {
            continue;
        };
        if suffix.is_empty() {
            return None;
        }
        let mut values = headers.get_all(name).iter();
        let Some(value) = values.next() else {
            continue;
        };
        // Duplicate header names are ambiguous: sending one value would drop
        // the other, so the observation is not exact.
        if values.next().is_some() {
            return None;
        }
        let text = std::str::from_utf8(value.as_bytes()).ok()?;
        HeaderValue::from_str(text).ok()?;
        copy_metadata
            .metadata
            .insert(suffix.to_owned(), text.to_owned());
    }

    Some(copy_metadata)
}

/// Response of a successful `PutObject`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PutObjectResponse {
    pub etag: Option<ETag>,
    pub storage_class: Option<StorageClass>,
    pub content_md5: Option<String>,
    pub crc64: Option<u64>,
    pub version_id: Option<String>,
    pub server_side_encryption: Option<ServerSideEncryption>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `HeadObject`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadObjectResponse {
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
    pub etag: Option<ETag>,
    pub last_modified: Option<String>,
    pub storage_class: Option<StorageClass>,
    pub content_md5: Option<String>,
    /// `x-oss-meta-*` values with the prefix removed. Names are lowercased
    /// because HTTP header names are case-insensitive.
    pub metadata: BTreeMap<String, String>,
    pub crc64: Option<u64>,
    pub object_type: Option<String>,
    pub version_id: Option<String>,
    pub server_side_encryption: Option<ServerSideEncryption>,
    pub server_side_data_encryption: Option<String>,
    /// Raw `x-oss-restore` value, retained for compatibility.
    pub restore: Option<String>,
    /// Parsed `x-oss-restore` state, when the value matches the documented
    /// shape. Check this before attempting a read of an archival object.
    pub restore_info: Option<RestoreInfo>,
    pub transition_time: Option<String>,
    pub diagnostics: Diagnostics,
}

impl HeadObjectResponse {
    /// The business SHA-256 recorded in `x-oss-meta-sha256`, if present.
    ///
    /// OSS treats user metadata as opaque; this value is not verified by the
    /// service and must be checked by the caller.
    pub fn sha256(&self) -> Option<&str> {
        self.metadata.get("sha256").map(String::as_str)
    }
}

/// Response of a successful `GetObjectAcl`.
///
/// This reads the current object version by default, or the version selected
/// with [`GetObjectAcl::version_id`]. The response deliberately does not
/// implement `Default`, so a caller must handle `acl` explicitly. It does not
/// repeat the response `x-oss-version-id`; the builder already selects the
/// version to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetObjectAclResponse {
    pub acl: ObjectAcl,
    /// The exact trimmed `Grant` text when `acl` is [`ObjectAcl::Unknown`].
    /// A missing or malformed document is an error, not an empty default.
    pub raw_acl: Option<String>,
    pub owner_id: Option<String>,
    pub owner_display_name: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutObjectAcl`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PutObjectAclResponse {
    /// `x-oss-version-id` when the bucket has versioning enabled.
    pub version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

/// One key-value tag on an object.
///
/// `PutObjectTagging` validates against the documented REST alphabet: ASCII
/// letters, digits, spaces, and `+ - = . _ : /`. Keys and values are at most
/// 128 and 256 characters respectively; there can be at most 10 tags and
/// keys must be unique. Spaces are preserved exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectTag {
    pub key: String,
    pub value: String,
}

impl ObjectTag {
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

/// Response of a successful `GetObjectTagging`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GetObjectTaggingResponse {
    /// Tags in the exact order the service returned them.
    pub tags: Vec<ObjectTag>,
    pub version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutObjectTagging`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PutObjectTaggingResponse {
    pub version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `DeleteObjectTagging`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeleteObjectTaggingResponse {
    pub version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `GetSymlink`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GetSymlinkResponse {
    /// The percent-decoded `x-oss-symlink-target` object key.
    pub target: String,
    pub etag: Option<ETag>,
    pub last_modified: Option<String>,
    pub version_id: Option<String>,
    /// `x-oss-meta-*` values with the prefix removed.
    pub metadata: BTreeMap<String, String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutSymlink`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PutSymlinkResponse {
    pub etag: Option<ETag>,
    pub version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

fn parse_object_acl(
    root: &xml::Node,
    status: reqwest::StatusCode,
    diagnostics: Diagnostics,
) -> Result<GetObjectAclResponse, Error> {
    let fail = |detail: &'static str| {
        decode_unknown(
            Operation::GetObjectAcl,
            Some(status),
            diagnostics.clone(),
            detail,
        )
    };
    if root.name != "AccessControlPolicy" {
        return Err(fail("unexpected GetObjectAcl response document"));
    }
    if !root.text.trim().is_empty() {
        return Err(fail(
            "GetObjectAcl response has text outside AccessControlList",
        ));
    }
    let access_control_lists: Vec<&xml::Node> = root.children_named("AccessControlList").collect();
    if access_control_lists.len() != 1 {
        return Err(fail(
            "GetObjectAcl response must contain exactly one AccessControlList",
        ));
    }
    if !access_control_lists[0].text.trim().is_empty() {
        return Err(fail("GetObjectAcl AccessControlList has unexpected text"));
    }
    let grants: Vec<&xml::Node> = access_control_lists[0].children_named("Grant").collect();
    if grants.len() != 1 {
        return Err(fail("GetObjectAcl response must contain exactly one Grant"));
    }
    let grant = grants[0];
    if !grant.children.is_empty() {
        return Err(fail("GetObjectAcl Grant must be plain text"));
    }
    let value = grant.text.trim();
    if value.is_empty() {
        return Err(fail("GetObjectAcl Grant is empty"));
    }
    let acl = ObjectAcl::parse(value);
    let owner = root.children_named("Owner").next();
    Ok(GetObjectAclResponse {
        acl,
        raw_acl: (acl == ObjectAcl::Unknown).then(|| value.to_owned()),
        owner_id: owner
            .and_then(|owner| owner.child_text("ID"))
            .map(ToOwned::to_owned),
        owner_display_name: owner
            .and_then(|owner| owner.child_text("DisplayName"))
            .map(ToOwned::to_owned),
        diagnostics,
    })
}

/// Parse a native `GetObjectTagging` document.
///
/// The documented shape is exactly `Tagging/TagSet/Tag/{Key,Value}`. A
/// missing TagSet, duplicate Key/Value, unexpected child, or empty Key is a
/// decode error rather than an empty tag list: silently dropping tags would
/// misrepresent the object.
fn parse_object_tagging(
    root: &xml::Node,
    status: reqwest::StatusCode,
    diagnostics: Diagnostics,
) -> Result<Vec<ObjectTag>, Error> {
    let fail = |detail: &'static str| {
        decode_unknown(
            Operation::GetObjectTagging,
            Some(status),
            diagnostics.clone(),
            detail,
        )
    };
    if root.name != "Tagging" {
        return Err(fail("unexpected GetObjectTagging response document"));
    }
    if !root.text.trim().is_empty() {
        return Err(fail("GetObjectTagging response has unexpected text"));
    }
    let tag_sets: Vec<&xml::Node> = root.children_named("TagSet").collect();
    if tag_sets.len() != 1 || root.children.len() != 1 {
        return Err(fail(
            "GetObjectTagging response must contain exactly one TagSet",
        ));
    }
    let tag_set = tag_sets[0];
    if !tag_set.text.trim().is_empty() {
        return Err(fail("GetObjectTagging TagSet has unexpected text"));
    }
    let mut tags = Vec::new();
    for tag in &tag_set.children {
        if tag.name != "Tag" {
            return Err(fail("GetObjectTagging TagSet has an unexpected child"));
        }
        if !tag.text.trim().is_empty() || tag.children.len() > 2 {
            return Err(fail("GetObjectTagging Tag has an unexpected shape"));
        }
        let keys: Vec<&xml::Node> = tag.children_named("Key").collect();
        let values: Vec<&xml::Node> = tag.children_named("Value").collect();
        if keys.len() != 1 || values.len() > 1 {
            return Err(fail(
                "GetObjectTagging Tag must contain one Key and at most one Value",
            ));
        }
        if tag
            .children
            .iter()
            .any(|child| child.name != "Key" && child.name != "Value")
        {
            return Err(fail("GetObjectTagging Tag has an unexpected child"));
        }
        if !keys[0].children.is_empty() {
            return Err(fail("GetObjectTagging Tag Key has children"));
        }
        if keys[0].text.is_empty() {
            return Err(fail("GetObjectTagging Tag Key is empty"));
        }
        let value = values.first().map(|value| value.text.clone());
        if values
            .first()
            .is_some_and(|value| !value.children.is_empty())
        {
            return Err(fail("GetObjectTagging Tag Value has children"));
        }
        tags.push(ObjectTag {
            key: keys[0].text.clone(),
            value: value.unwrap_or_default(),
        });
    }
    Ok(tags)
}

/// Validate a version id that is appended to the `x-oss-copy-source` header.
///
/// The value is not a query parameter here, so characters that could split
/// the source expression (`?`, `#`) or break the header (whitespace) are
/// rejected in addition to the normal opaque-version checks.
fn check_copy_source_version(version_id: &str) -> Result<(), String> {
    check_version_id(version_id)?;
    if version_id
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte == b'?' || byte == b'#')
    {
        return Err("source version id contains characters unsafe for x-oss-copy-source".into());
    }
    Ok(())
}

/// Parse the `Content-Range` echo OSS documents for an `UploadPartCopy` with
/// `x-oss-copy-source-range`: `bytes start-end/total`.
///
/// The range is inclusive and `end` must be inside the source object, so a
/// bounded total is required and checked. `None` means a missing or malformed
/// header, which the caller treats as a decode failure for a mutating request.
fn parse_copy_part_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let (unit, range_and_total) = value.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (range, total) = range_and_total.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    if ![start, end, total]
        .iter()
        .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let start = start.parse::<u64>().ok()?;
    let end = end.parse::<u64>().ok()?;
    let total = total.parse::<u64>().ok()?;
    (total > 0 && start <= end && end < total).then_some((start, end, total))
}

/// The character set OSS documents for object tag keys and values: ASCII
/// letters, digits, spaces, and `+ - = . _ : /`.
///
/// The REST reference lists exactly this alphabet, so controls, `&`, `<`, `>`,
/// and non-ASCII code points (including Chinese) are rejected before dispatch
/// rather than being escaped into a request OSS will refuse.
fn is_object_tag_character(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || character == ' '
        || matches!(character, '+' | '-' | '=' | '.' | '_' | ':' | '/')
}

fn validate_object_tags(tags: &[ObjectTag]) -> Result<(), String> {
    if tags.len() > 10 {
        return Err("at most 10 object tags are allowed".into());
    }
    let mut seen = BTreeSet::new();
    for tag in tags {
        if tag.key.is_empty() {
            return Err("object tag keys must not be empty".into());
        }
        if tag.key.chars().count() > 128 {
            return Err("object tag keys must be at most 128 characters".into());
        }
        if tag.value.chars().count() > 256 {
            return Err("object tag values must be at most 256 characters".into());
        }
        if !tag
            .key
            .chars()
            .chain(tag.value.chars())
            .all(is_object_tag_character)
        {
            return Err(
                "object tag keys and values may contain only letters, digits, spaces, and +-=._:/"
                    .into(),
            );
        }
        if !seen.insert(tag.key.as_str()) {
            return Err("object tag keys must be unique".into());
        }
    }
    Ok(())
}

fn object_tagging_body(tags: &[ObjectTag]) -> Vec<u8> {
    let mut body = String::from("<Tagging><TagSet>");
    for tag in tags {
        body.push_str("<Tag><Key>");
        body.push_str(&escape_xml_text(&tag.key));
        body.push_str("</Key><Value>");
        body.push_str(&escape_xml_text(&tag.value));
        body.push_str("</Value></Tag>");
    }
    body.push_str("</TagSet></Tagging>");
    body.into_bytes()
}

/// Response of a successful `CopyObject`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyObjectResponse {
    pub etag: Option<ETag>,
    pub last_modified: Option<String>,
    pub version_id: Option<String>,
    pub source_version_id: Option<String>,
    pub crc64: Option<u64>,
    pub server_side_encryption: Option<ServerSideEncryption>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `InitiateMultipartUpload`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitiateMultipartUploadResponse {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub server_side_encryption: Option<ServerSideEncryption>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `UploadPartCopy`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadPartCopyResponse {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub part_number: u32,
    pub etag: Option<ETag>,
    pub last_modified: Option<String>,
    /// `x-oss-copy-source-version-id` for a versioned source.
    pub source_version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `UploadPart`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadPartResponse {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub part_number: u32,
    pub etag: Option<ETag>,
    pub crc64: Option<u64>,
    pub server_side_encryption: Option<ServerSideEncryption>,
    pub diagnostics: Diagnostics,
}

/// One uploaded part as reported by `ListParts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartSummary {
    pub part_number: u32,
    pub etag: ETag,
    pub size: u64,
    pub last_modified: Option<String>,
    pub crc64: Option<u64>,
}

/// Response of a successful `ListParts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListPartsResponse {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub part_number_marker: u32,
    /// Marker for the next page when `is_truncated` is true.
    pub next_part_number_marker: Option<u32>,
    pub max_parts: u32,
    pub is_truncated: bool,
    pub storage_class: Option<StorageClass>,
    /// Parts sorted ascending and unique by part number.
    pub parts: Vec<PartSummary>,
    pub diagnostics: Diagnostics,
}

impl ListPartsResponse {
    /// Whether another page can be requested.
    pub fn has_more(&self) -> bool {
        self.is_truncated
    }
}

/// Response of a successful `CompleteMultipartUpload`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompleteMultipartUploadResponse {
    pub location: Option<String>,
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub etag: Option<ETag>,
    pub crc64: Option<u64>,
    pub version_id: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `AbortMultipartUpload`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbortMultipartUploadResponse {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `GetBucketVersioning`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketVersioningResponse {
    pub status: VersioningStatus,
    /// The raw `Status` value when OSS returned one this version does not
    /// recognize.
    pub raw_status: Option<String>,
    pub diagnostics: Diagnostics,
}

/// A part to commit in `CompleteMultipartUpload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: ETag,
}

impl CompletedPart {
    /// A completed part from its number and the ETag `UploadPart` returned.
    pub fn new(part_number: u32, etag: impl Into<String>) -> Self {
        Self {
            part_number,
            etag: ETag::new(etag),
        }
    }
}

fn user_metadata_headers(request: &mut PreparedRequest<'_>, metadata: &BTreeMap<String, String>) {
    for (name, value) in metadata {
        request.header(&format!("x-oss-meta-{name}"), value.clone());
    }
}

fn forbid_overwrite_header(request: &mut PreparedRequest<'_>, forbid: bool) {
    if forbid {
        // Signed header. It is only honored on buckets that never enabled
        // versioning; the caller owns that preflight.
        request.header("x-oss-forbid-overwrite", "true");
    }
}

fn storage_class_header(request: &mut PreparedRequest<'_>, storage_class: Option<StorageClass>) {
    if let Some(storage_class) = storage_class {
        request.header("x-oss-storage-class", storage_class.as_str());
    }
}

fn encryption_header(request: &mut PreparedRequest<'_>, encryption: Option<&ServerSideEncryption>) {
    if let Some(encryption) = encryption {
        request.header("x-oss-server-side-encryption", encryption.as_str());
        if let Some(key_id) = encryption.key_id() {
            request.header("x-oss-server-side-encryption-key-id", key_id);
        }
    }
}

fn content_type_header(request: &mut PreparedRequest<'_>, content_type: Option<&str>) {
    if let Some(content_type) = content_type {
        request.header("content-type", content_type);
    }
}

/// Add the standard writable metadata headers for a metadata REPLACE copy.
///
/// `content-type` is already in the OSS default signer set; every other header
/// is listed as an additional signed header, matching the official OSS
/// canonicalization (for example the PutObject/upload metadata examples).
fn copy_metadata_standard_headers(request: &mut PreparedRequest<'_>, copy: &CopyObject<'_>) {
    fn add(request: &mut PreparedRequest<'_>, name: &'static str, value: Option<&str>) {
        if let Some(value) = value {
            request.header(name, value);
            request.additional_headers.push(name.to_owned());
        }
    }
    add(request, "content-type", copy.content_type.as_deref());
    add(
        request,
        "content-language",
        copy.content_language.as_deref(),
    );
    add(
        request,
        "content-encoding",
        copy.content_encoding.as_deref(),
    );
    add(
        request,
        "content-disposition",
        copy.content_disposition.as_deref(),
    );
    add(request, "cache-control", copy.cache_control.as_deref());
    add(request, "expires", copy.expires.as_deref());
}

impl Client {
    /// Upload an object with a known-length body.
    ///
    /// See [`PutObject::forbid_overwrite`] for the versioning caveat; the SDK
    /// never issues an implicit billable preflight.
    pub fn put_object<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        body: impl Into<UploadBody>,
    ) -> PutObject<'a> {
        PutObject {
            client: self,
            bucket,
            key,
            body: body.into(),
            content_type: None,
            storage_class: None,
            metadata: BTreeMap::new(),
            // Safe default: refuse to clobber an existing key. Only effective on
            // never-versioned buckets; see `forbid_overwrite`/`allow_overwrite`.
            forbid_overwrite: true,
        }
    }

    /// Fetch object metadata without downloading content.
    pub fn head_object<'a>(&'a self, bucket: &'a str, key: &'a str) -> HeadObject<'a> {
        HeadObject {
            client: self,
            bucket,
            key,
            version_id: None,
        }
    }

    /// Read an object ACL, optionally for a historical version.
    ///
    /// Read-only. `default` (inherits the bucket ACL) is kept distinct from
    /// `private`; an unmodeled `Grant` is surfaced as [`ObjectAcl::Unknown`],
    /// never as `default`. The SDK reads the current version unless
    /// [`GetObjectAcl::version_id`] is used.
    pub fn get_object_acl<'a>(&'a self, bucket: &'a str, key: &'a str) -> GetObjectAcl<'a> {
        GetObjectAcl {
            client: self,
            bucket,
            key,
            version_id: None,
        }
    }

    /// Replace the ACL of an object's current version.
    ///
    /// The ACL is required and must be a documented writable value. An
    /// unmodeled [`ObjectAcl::Unknown`] is rejected before any request is
    /// sent, so the literal `"unknown"` is never transmitted.
    pub fn put_object_acl<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        acl: ObjectAcl,
    ) -> PutObjectAcl<'a> {
        PutObjectAcl {
            client: self,
            bucket,
            key,
            acl,
        }
    }

    /// Read the tags of an object's current version.
    pub fn get_object_tagging<'a>(&'a self, bucket: &'a str, key: &'a str) -> GetObjectTagging<'a> {
        GetObjectTagging {
            client: self,
            bucket,
            key,
        }
    }

    /// Replace all tags on an object's current version.
    pub fn put_object_tagging<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        tags: Vec<ObjectTag>,
    ) -> PutObjectTagging<'a> {
        PutObjectTagging {
            client: self,
            bucket,
            key,
            tags,
        }
    }

    /// Delete all tags from an object's current version.
    pub fn delete_object_tagging<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
    ) -> DeleteObjectTagging<'a> {
        DeleteObjectTagging {
            client: self,
            bucket,
            key,
        }
    }

    /// Read the target of a symlink object's current version.
    pub fn get_symlink<'a>(&'a self, bucket: &'a str, key: &'a str) -> GetSymlink<'a> {
        GetSymlink {
            client: self,
            bucket,
            key,
        }
    }

    /// Create or replace a symlink object's current version.
    ///
    /// `target` is a raw object key and is percent-encoded into
    /// `x-oss-symlink-target` as the REST reference requires. Overwrite is
    /// refused by default; use [`PutSymlink::allow_overwrite`] to opt out.
    ///
    /// OSS honors `x-oss-forbid-overwrite` only when the bucket has never
    /// enabled versioning: a bucket whose versioning is `Enabled` or
    /// `Suspended` ignores it and replaces the symlink. Confirm that out of
    /// band, for example with [`Client::get_bucket_versioning`]; this SDK does
    /// not issue an implicit preflight request.
    pub fn put_symlink<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        target: &'a str,
    ) -> PutSymlink<'a> {
        PutSymlink {
            client: self,
            bucket,
            key,
            target,
            forbid_overwrite: true,
            object_acl: None,
            storage_class: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Copy an object within or across buckets in the same region.
    ///
    /// This is never a compare-and-swap on the destination: `source_etag_match`
    /// protects the *source* only.
    pub fn copy_object<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        source_bucket: &'a str,
        source_key: &'a str,
    ) -> CopyObject<'a> {
        CopyObject {
            client: self,
            bucket,
            key,
            source_bucket,
            source_key,
            source_etag_match: None,
            metadata: BTreeMap::new(),
            replace_metadata: false,
            legacy_metadata_requested: false,
            preserve_metadata_requested: false,
            content_type: None,
            content_language: None,
            content_encoding: None,
            content_disposition: None,
            cache_control: None,
            expires: None,
            storage_class: None,
            object_acl: None,
            forbid_overwrite: false,
            server_side_encryption: None,
        }
    }

    /// Start a multipart upload.
    pub fn initiate_multipart_upload<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
    ) -> InitiateMultipartUpload<'a> {
        InitiateMultipartUpload {
            client: self,
            bucket,
            key,
            content_type: None,
            storage_class: None,
            metadata: BTreeMap::new(),
            server_side_encryption: None,
        }
    }

    /// Upload a single part for an upload id.
    ///
    /// Part numbers are the caller's responsibility; re-uploading a number
    /// overwrites that part on the server.
    pub fn upload_part<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        upload_id: &'a str,
        part_number: u32,
        body: impl Into<UploadBody>,
    ) -> UploadPart<'a> {
        UploadPart {
            client: self,
            bucket,
            key,
            upload_id,
            part_number,
            body: body.into(),
        }
    }

    /// Copy an existing object's bytes into one multipart part.
    ///
    /// Source and destination must be in the same region. The SDK sends the
    /// documented `x-oss-copy-source` path and never performs the copy as an
    /// implicit retry.
    pub fn upload_part_copy<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        upload_id: &'a str,
        part_number: u32,
        source_bucket: &'a str,
        source_key: &'a str,
    ) -> UploadPartCopy<'a> {
        UploadPartCopy {
            client: self,
            bucket,
            key,
            upload_id,
            part_number,
            source_bucket,
            source_key,
            source_version_id: None,
            source_range: None,
            source_etag_match: None,
        }
    }

    /// List uploaded parts for an upload id, with marker pagination.
    pub fn list_parts<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        upload_id: &'a str,
    ) -> ListParts<'a> {
        ListParts {
            client: self,
            bucket,
            key,
            upload_id,
            max_parts: 1000,
            part_number_marker: None,
        }
    }

    /// Commit a multipart upload with an explicit ascending, unique part list.
    pub fn complete_multipart_upload<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        upload_id: &'a str,
        parts: Vec<CompletedPart>,
    ) -> CompleteMultipartUpload<'a> {
        CompleteMultipartUpload {
            client: self,
            bucket,
            key,
            upload_id,
            parts,
            // Safe default: the final write must not clobber an existing key.
            forbid_overwrite: true,
        }
    }

    /// Abort a multipart upload, discarding its uploaded parts.
    pub fn abort_multipart_upload<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
        upload_id: &'a str,
    ) -> AbortMultipartUpload<'a> {
        AbortMultipartUpload {
            client: self,
            bucket,
            key,
            upload_id,
        }
    }

    /// Read the bucket versioning state.
    pub async fn get_bucket_versioning(
        &self,
        bucket: &str,
    ) -> Result<GetBucketVersioningResponse, Error> {
        validate_bucket(Operation::GetBucketVersioning, bucket)?;
        let mut request =
            PreparedRequest::new(Operation::GetBucketVersioning, Method::GET, bucket, None);
        request.query("versioning", None);
        let success = self.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::GetBucketVersioning,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "VersioningConfiguration" {
            return Err(decode_unknown(
                Operation::GetBucketVersioning,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected GetBucketVersioning response document",
            ));
        }
        // Documented shape (GetBucketVersioning): `VersioningConfiguration`
        // contains at most one `Status` child and no other children. `Status`
        // is omitted entirely for a bucket that has never enabled versioning;
        // that exact shape is the only safe "never enabled" signal, because
        // `x-oss-forbid-overwrite` depends on it.
        let status_children: Vec<&xml::Node> = root.children_named("Status").collect();
        let unexpected_child = root.children.iter().any(|child| child.name != "Status");
        let documented_shape = root.text.trim().is_empty()
            && status_children.len() <= 1
            && !unexpected_child
            && status_children
                .iter()
                .all(|status| status.children.is_empty());
        if !documented_shape {
            return Ok(GetBucketVersioningResponse {
                status: VersioningStatus::Unknown,
                raw_status: status_children
                    .first()
                    .map(|status| status.text.trim().to_owned())
                    .filter(|status| !status.is_empty()),
                diagnostics,
            });
        }
        let raw_status = status_children
            .first()
            .map(|status| status.text.trim())
            .filter(|status| !status.is_empty());
        let (status, raw_status) = match raw_status {
            None => (VersioningStatus::NeverEnabled, None),
            Some("Enabled") => (VersioningStatus::Enabled, None),
            Some("Suspended") => (VersioningStatus::Suspended, None),
            Some(other) => (VersioningStatus::Unknown, Some(other.to_owned())),
        };
        Ok(GetBucketVersioningResponse {
            status,
            raw_status,
            diagnostics,
        })
    }

    /// List buckets owned by the caller with prefix/marker pagination.
    ///
    /// This is a service-level request signed for the root path `/`; it does
    /// not target a bucket.
    pub fn list_buckets(&self) -> ListBuckets<'_> {
        ListBuckets {
            client: self,
            prefix: None,
            marker: None,
            max_keys: 100,
        }
    }

    /// List objects in a bucket with V2 continuation-token pagination.
    pub fn list_objects_v2<'a>(&'a self, bucket: &'a str) -> ListObjectsV2<'a> {
        ListObjectsV2 {
            client: self,
            bucket,
            prefix: None,
            delimiter: None,
            continuation_token: None,
            start_after: None,
            max_keys: 100,
        }
    }

    /// Read only object metadata (`HEAD ...?objectMeta`) without content.
    pub fn get_object_meta<'a>(&'a self, bucket: &'a str, key: &'a str) -> GetObjectMeta<'a> {
        GetObjectMeta {
            client: self,
            bucket,
            key,
            version_id: None,
        }
    }

    /// List objects in a bucket with legacy `marker`-based pagination.
    pub fn list_objects<'a>(&'a self, bucket: &'a str) -> ListObjects<'a> {
        ListObjects {
            client: self,
            bucket,
            prefix: None,
            marker: None,
            delimiter: None,
            max_keys: 100,
        }
    }

    /// List all object versions (including delete markers) with both pagination
    /// cursors.
    pub fn list_object_versions<'a>(&'a self, bucket: &'a str) -> ListObjectVersions<'a> {
        ListObjectVersions {
            client: self,
            bucket,
            prefix: None,
            key_marker: None,
            version_id_marker: None,
            delimiter: None,
            max_keys: 100,
        }
    }

    /// Download an object as a stream.
    ///
    /// The success body is never buffered or parsed as XML. Error responses
    /// are read and classified normally.
    pub fn get_object<'a>(&'a self, bucket: &'a str, key: &'a str) -> GetObject<'a> {
        GetObject {
            client: self,
            bucket,
            key,
            range: None,
            if_match: None,
            version_id: None,
        }
    }

    /// Delete one object.
    pub fn delete_object<'a>(&'a self, bucket: &'a str, key: &'a str) -> DeleteObject<'a> {
        DeleteObject {
            client: self,
            bucket,
            key,
        }
    }

    /// Delete up to 1000 objects in one request.
    ///
    /// The caller must not treat a key omitted from the response as deleted;
    /// see [`DeleteMultipleObjectsResponse`].
    pub fn delete_multiple_objects<'a>(
        &'a self,
        bucket: &'a str,
        keys: Vec<String>,
    ) -> DeleteMultipleObjects<'a> {
        DeleteMultipleObjects {
            client: self,
            bucket,
            keys,
            quiet: false,
        }
    }

    /// Restore an Archive, Cold Archive, or Deep Cold Archive object.
    ///
    /// [`RestoreObject::days`] is required. Class-specific day limits (Archive
    /// 1-7, Cold/Deep Cold Archive 1-365) and tier validity are application
    /// policy and are deliberately left to the caller; this SDK validates only
    /// the documented 1-365 union.
    pub fn restore_object<'a>(&'a self, bucket: &'a str, key: &'a str) -> RestoreObject<'a> {
        RestoreObject {
            client: self,
            bucket,
            key,
            days: None,
            tier: None,
        }
    }

    /// End the restored state of an Archive or Cold Archive object's current
    /// version, releasing the temporary restored copy.
    ///
    /// This does not delete the object or a version; it only ends the restore.
    /// A 409 `ArchiveRestoreFileStale` / `ArchiveRestoreNotFinished` response
    /// is surfaced as a normal service error.
    pub async fn clean_restored_object(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<CleanRestoredObjectResponse, Error> {
        validate_bucket(Operation::CleanRestoredObject, bucket)?;
        validate_key(Operation::CleanRestoredObject, key)?;
        let mut request = PreparedRequest::new(
            Operation::CleanRestoredObject,
            Method::POST,
            bucket,
            Some(key),
        );
        request.query("cleanRestoredObject", None);
        request.empty_success_body = true;
        let success = self.execute(request).await?;
        Ok(CleanRestoredObjectResponse {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            diagnostics: success.diagnostics,
        })
    }

    /// List in-progress multipart uploads in a bucket.
    pub fn list_multipart_uploads<'a>(&'a self, bucket: &'a str) -> ListMultipartUploads<'a> {
        ListMultipartUploads {
            client: self,
            bucket,
            prefix: None,
            key_marker: None,
            upload_id_marker: None,
            max_uploads: 1000,
        }
    }
}

/// Builder for [`Client::put_object`].
#[must_use = "call .send().await to perform the upload"]
pub struct PutObject<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    body: UploadBody,
    content_type: Option<String>,
    storage_class: Option<StorageClass>,
    metadata: BTreeMap<String, String>,
    forbid_overwrite: bool,
}

impl<'a> PutObject<'a> {
    /// Add a signed `content-type` header.
    pub fn content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Store the new object in `storage_class`.
    pub fn storage_class(mut self, storage_class: StorageClass) -> Self {
        self.storage_class = Some(storage_class);
        self
    }

    /// Set user metadata as `x-oss-meta-*` headers.
    pub fn metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = metadata;
        self
    }

    /// Set the signed `x-oss-forbid-overwrite: true` header (the default).
    ///
    /// OSS honors this only when the bucket has never enabled versioning
    /// (a bucket whose versioning is `Enabled` or `Suspended` ignores it).
    /// Check that out of band, for example with
    /// [`Client::get_bucket_versioning`]; this SDK does not do it implicitly.
    pub fn forbid_overwrite(mut self) -> Self {
        self.forbid_overwrite = true;
        self
    }

    /// Explicitly allow overwriting an existing object.
    ///
    /// This omits `x-oss-forbid-overwrite`; the write follows normal OSS
    /// overwrite semantics.
    pub fn allow_overwrite(mut self) -> Self {
        self.forbid_overwrite = false;
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<PutObjectResponse, Error> {
        validate_bucket(Operation::PutObject, self.bucket)?;
        validate_key(Operation::PutObject, self.key)?;
        let mut request = PreparedRequest::new(
            Operation::PutObject,
            Method::PUT,
            self.bucket,
            Some(self.key),
        );
        content_type_header(&mut request, self.content_type.as_deref());
        storage_class_header(&mut request, self.storage_class);
        user_metadata_headers(&mut request, &self.metadata);
        forbid_overwrite_header(&mut request, self.forbid_overwrite);
        request.empty_success_body = true;
        request.body(self.body);
        let success = self.client.execute(request).await?;
        let headers = &success.headers;
        Ok(PutObjectResponse {
            etag: parse_etag(header_string(headers, "etag").as_deref()),
            storage_class: header_string(headers, "x-oss-storage-class")
                .as_deref()
                .map(StorageClass::parse),
            content_md5: header_string(headers, "content-md5"),
            crc64: header_string(headers, "x-oss-hash-crc64ecma")
                .as_deref()
                .and_then(parse_u64),
            version_id: header_string(headers, "x-oss-version-id"),
            server_side_encryption: parse_encryption(headers),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::head_object`].
#[must_use = "call .send().await to perform the request"]
pub struct HeadObject<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    version_id: Option<String>,
}

impl<'a> HeadObject<'a> {
    /// Read a specific historical version via the optional `versionId` query
    /// parameter. Omitted means the current version.
    pub fn version_id(mut self, version_id: impl Into<String>) -> Self {
        self.version_id = Some(version_id.into());
        self
    }

    fn prepared(&self) -> Result<PreparedRequest<'a>, Error> {
        validate_bucket(Operation::HeadObject, self.bucket)?;
        validate_key(Operation::HeadObject, self.key)?;
        let mut request = PreparedRequest::new(
            Operation::HeadObject,
            Method::HEAD,
            self.bucket,
            Some(self.key),
        );
        if let Some(version_id) = &self.version_id {
            check_version_id(version_id)
                .map_err(|message| Error::invalid(Some(Operation::HeadObject), message))?;
            request.query("versionId", Some(version_id.clone()));
        }
        Ok(request)
    }

    /// Send the request and return the ordinary response. The SDK never retries.
    ///
    /// The public shape of [`HeadObjectResponse`] contains only the documented
    /// observation fields. Use [`Self::send_with_copy_metadata`] when exact
    /// writable metadata replay is needed.
    pub async fn send(self) -> Result<HeadObjectResponse, Error> {
        let request = self.prepared()?;
        let success = self.client.execute(request).await?;
        Ok(head_object_response(&success.headers, success.diagnostics))
    }

    /// Send the same HEAD request and also return an exact metadata snapshot.
    ///
    /// The optional second value is `Some` only when the standard metadata
    /// headers (`Content-Type`, `Content-Language`, `Content-Encoding`,
    /// `Content-Disposition`, `Cache-Control`, `Expires`) and `x-oss-meta-*`
    /// headers can be sent unchanged by the SDK with
    /// [`CopyObject::preserve_metadata`]. It is `None` for duplicate headers,
    /// non-UTF-8 or otherwise unrepresentable values, an empty metadata name,
    /// `x-oss-persistent-headers`, any unknown response header that could be
    /// individual custom persistent metadata, or an ambiguous/unsupported
    /// server-side encryption observation: an orphan
    /// `x-oss-server-side-encryption-key-id`, `AES256` with a key id, `KMS`
    /// without exactly one non-empty key id, duplicate/empty/non-UTF-8
    /// encryption headers, another algorithm, or any
    /// `x-oss-server-side-data-encryption`. Supported and exact are plaintext
    /// (absent), `AES256` without a key id, and `KMS` with one exact key id.
    ///
    /// The snapshot excludes encryption, ACL, and tags; see
    /// [`CopyObjectMetadata`]. This is the same single HEAD request as
    /// [`Self::send`], not a new OSS operation. [`Self::send`] is intentionally
    /// unchanged and still reports what the typed response can represent.
    pub async fn send_with_copy_metadata(
        self,
    ) -> Result<(HeadObjectResponse, Option<CopyObjectMetadata>), Error> {
        let request = self.prepared()?;
        let success = self.client.execute(request).await?;
        let copy_metadata = replayable_copy_metadata(&success.headers);
        let response = head_object_response(&success.headers, success.diagnostics);
        Ok((response, copy_metadata))
    }
}

/// Builder for [`Client::get_object_meta`].
#[must_use = "call .send().await to read the object metadata"]
pub struct GetObjectMeta<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    version_id: Option<String>,
}

impl<'a> GetObjectMeta<'a> {
    /// Ask for a specific historical version's metadata via the optional
    /// `versionId` subresource parameter. Omitted means the current version.
    pub fn version_id(mut self, version_id: impl Into<String>) -> Self {
        self.version_id = Some(version_id.into());
        self
    }

    /// Send the request. The SDK never retries.
    ///
    /// `GetObjectMeta` is a lightweight metadata read (`HEAD ...?objectMeta`).
    /// It never returns object content. Response headers are the documented
    /// metadata headers only; anything OSS omits stays `None`.
    pub async fn send(self) -> Result<GetObjectMetaResponse, Error> {
        validate_bucket(Operation::GetObjectMeta, self.bucket)?;
        validate_key(Operation::GetObjectMeta, self.key)?;
        if let Some(version_id) = &self.version_id {
            check_version_id(version_id)
                .map_err(|message| Error::invalid(Some(Operation::GetObjectMeta), message))?;
        }
        let mut request = PreparedRequest::new(
            Operation::GetObjectMeta,
            Method::HEAD,
            self.bucket,
            Some(self.key),
        );
        // `objectMeta` is a signed subresource sent as a bare parameter name.
        request.query("objectMeta", None);
        if let Some(version_id) = &self.version_id {
            request.query("versionId", Some(version_id.clone()));
        }
        let success = self.client.execute(request).await?;
        let headers = &success.headers;
        Ok(GetObjectMetaResponse {
            content_length: header_string(headers, "content-length")
                .as_deref()
                .and_then(parse_u64),
            etag: parse_etag(header_string(headers, "etag").as_deref()),
            last_modified: header_string(headers, "last-modified"),
            transition_time: header_string(headers, "x-oss-transition-time"),
            last_access_time: header_string(headers, "x-oss-last-access-time"),
            sealed_time: header_string(headers, "x-oss-sealed-time"),
            version_id: header_string(headers, "x-oss-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Parse the documented observation fields from a HEAD success.
///
/// Shared by [`HeadObject::send`] and [`HeadObject::send_with_copy_metadata`]
/// so both use the same response processing and differ only in whether the
/// exact replay snapshot is returned.
fn head_object_response(headers: &HeaderMap, diagnostics: Diagnostics) -> HeadObjectResponse {
    HeadObjectResponse {
        content_length: header_string(headers, "content-length")
            .as_deref()
            .and_then(parse_u64),
        content_type: header_string(headers, "content-type"),
        etag: parse_etag(header_string(headers, "etag").as_deref()),
        last_modified: header_string(headers, "last-modified"),
        storage_class: header_string(headers, "x-oss-storage-class")
            .as_deref()
            .map(StorageClass::parse),
        content_md5: header_string(headers, "content-md5"),
        metadata: collect_metadata(headers),
        crc64: header_string(headers, "x-oss-hash-crc64ecma")
            .as_deref()
            .and_then(parse_u64),
        object_type: header_string(headers, "x-oss-object-type"),
        version_id: header_string(headers, "x-oss-version-id"),
        server_side_encryption: parse_encryption(headers),
        server_side_data_encryption: header_string(headers, "x-oss-server-side-data-encryption"),
        restore: header_string(headers, "x-oss-restore"),
        restore_info: header_string(headers, "x-oss-restore")
            .as_deref()
            .map(parse_restore_info),
        transition_time: header_string(headers, "x-oss-transition-time"),
        diagnostics,
    }
}

/// Builder for [`Client::get_object_acl`].
#[must_use = "call .send().await to read the object ACL"]
pub struct GetObjectAcl<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    version_id: Option<String>,
}

impl<'a> GetObjectAcl<'a> {
    /// Read a specific historical version via the optional `versionId` query
    /// parameter. Omitted means the current version. The response shape stays
    /// unchanged and does not add a response version id.
    pub fn version_id(mut self, version_id: impl Into<String>) -> Self {
        self.version_id = Some(version_id.into());
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<GetObjectAclResponse, Error> {
        validate_bucket(Operation::GetObjectAcl, self.bucket)?;
        validate_key(Operation::GetObjectAcl, self.key)?;
        let mut request = PreparedRequest::new(
            Operation::GetObjectAcl,
            Method::GET,
            self.bucket,
            Some(self.key),
        );
        request.query("acl", None);
        if let Some(version_id) = &self.version_id {
            check_version_id(version_id)
                .map_err(|message| Error::invalid(Some(Operation::GetObjectAcl), message))?;
            request.query("versionId", Some(version_id.clone()));
        }
        let success = self.client.execute(request).await?;
        if success.status != reqwest::StatusCode::OK {
            // OSS documents 200 for GetObjectACL. Any other 2xx status is an
            // unexpected response, not a successful ACL read.
            return Err(decode_unknown(
                Operation::GetObjectAcl,
                Some(success.status),
                success.diagnostics.clone(),
                "unexpected GetObjectAcl HTTP status",
            ));
        }
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::GetObjectAcl,
                Some(success.status),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        parse_object_acl(&root, success.status, diagnostics)
    }
}

/// Builder for [`Client::put_object_acl`].
#[must_use = "call .send().await to replace the object ACL"]
pub struct PutObjectAcl<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    acl: ObjectAcl,
}

impl<'a> PutObjectAcl<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<PutObjectAclResponse, Error> {
        validate_bucket(Operation::PutObjectAcl, self.bucket)?;
        validate_key(Operation::PutObjectAcl, self.key)?;
        if self.acl == ObjectAcl::Unknown {
            return Err(Error::invalid(
                Some(Operation::PutObjectAcl),
                "object ACL must be one of the documented writable values",
            ));
        }
        let mut request = PreparedRequest::new(
            Operation::PutObjectAcl,
            Method::PUT,
            self.bucket,
            Some(self.key),
        );
        request.query("acl", None);
        request.header("x-oss-object-acl", self.acl.as_str());
        request.empty_success_body = true;
        let success = self.client.execute(request).await?;
        Ok(PutObjectAclResponse {
            version_id: header_string(&success.headers, "x-oss-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::get_object_tagging`].
#[must_use = "call .send().await to read object tags"]
pub struct GetObjectTagging<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
}

impl<'a> GetObjectTagging<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<GetObjectTaggingResponse, Error> {
        validate_bucket(Operation::GetObjectTagging, self.bucket)?;
        validate_key(Operation::GetObjectTagging, self.key)?;
        let mut request = PreparedRequest::new(
            Operation::GetObjectTagging,
            Method::GET,
            self.bucket,
            Some(self.key),
        );
        request.query("tagging", None);
        let success = self.client.execute(request).await?;
        if success.status != reqwest::StatusCode::OK {
            return Err(decode_unknown(
                Operation::GetObjectTagging,
                Some(success.status),
                success.diagnostics.clone(),
                "unexpected GetObjectTagging HTTP status",
            ));
        }
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::GetObjectTagging,
                Some(success.status),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        let tags = parse_object_tagging(&root, success.status, diagnostics)?;
        Ok(GetObjectTaggingResponse {
            tags,
            version_id: header_string(&success.headers, "x-oss-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::put_object_tagging`].
#[must_use = "call .send().await to replace object tags"]
pub struct PutObjectTagging<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    tags: Vec<ObjectTag>,
}

impl<'a> PutObjectTagging<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<PutObjectTaggingResponse, Error> {
        validate_bucket(Operation::PutObjectTagging, self.bucket)?;
        validate_key(Operation::PutObjectTagging, self.key)?;
        validate_object_tags(&self.tags)
            .map_err(|message| Error::invalid(Some(Operation::PutObjectTagging), message))?;
        let mut request = PreparedRequest::new(
            Operation::PutObjectTagging,
            Method::PUT,
            self.bucket,
            Some(self.key),
        );
        request.query("tagging", None);
        request.header("content-type", "application/xml");
        request.body(UploadBody::bytes(object_tagging_body(&self.tags)));
        request.empty_success_body = true;
        let success = self.client.execute(request).await?;
        Ok(PutObjectTaggingResponse {
            version_id: header_string(&success.headers, "x-oss-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::delete_object_tagging`].
#[must_use = "call .send().await to delete object tags"]
pub struct DeleteObjectTagging<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
}

impl<'a> DeleteObjectTagging<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<DeleteObjectTaggingResponse, Error> {
        validate_bucket(Operation::DeleteObjectTagging, self.bucket)?;
        validate_key(Operation::DeleteObjectTagging, self.key)?;
        let mut request = PreparedRequest::new(
            Operation::DeleteObjectTagging,
            Method::DELETE,
            self.bucket,
            Some(self.key),
        );
        request.query("tagging", None);
        request.empty_success_body = true;
        let success = self.client.execute(request).await?;
        Ok(DeleteObjectTaggingResponse {
            version_id: header_string(&success.headers, "x-oss-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::get_symlink`].
#[must_use = "call .send().await to read the symlink target"]
pub struct GetSymlink<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
}

impl<'a> GetSymlink<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<GetSymlinkResponse, Error> {
        validate_bucket(Operation::GetSymlink, self.bucket)?;
        validate_key(Operation::GetSymlink, self.key)?;
        let mut request = PreparedRequest::new(
            Operation::GetSymlink,
            Method::GET,
            self.bucket,
            Some(self.key),
        );
        request.query("symlink", None);
        let success = self.client.execute(request).await?;
        if success.status != reqwest::StatusCode::OK {
            return Err(decode_unknown(
                Operation::GetSymlink,
                Some(success.status),
                success.diagnostics.clone(),
                "unexpected GetSymlink HTTP status",
            ));
        }
        let target = success
            .headers
            .get("x-oss-symlink-target")
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                decode_unknown(
                    Operation::GetSymlink,
                    Some(success.status),
                    success.diagnostics.clone(),
                    "GetSymlink response is missing a valid x-oss-symlink-target",
                )
            })?;
        let target = percent_decode(&target).map_err(|_| {
            decode_unknown(
                Operation::GetSymlink,
                Some(success.status),
                success.diagnostics.clone(),
                "GetSymlink target is not valid percent-encoding",
            )
        })?;
        Ok(GetSymlinkResponse {
            target,
            etag: parse_etag(header_string(&success.headers, "etag").as_deref()),
            last_modified: header_string(&success.headers, "last-modified"),
            version_id: header_string(&success.headers, "x-oss-version-id"),
            metadata: collect_metadata(&success.headers),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::put_symlink`].
#[must_use = "call .send().await to create or replace the symlink"]
pub struct PutSymlink<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    target: &'a str,
    forbid_overwrite: bool,
    object_acl: Option<ObjectAcl>,
    storage_class: Option<StorageClass>,
    metadata: BTreeMap<String, String>,
}

impl<'a> PutSymlink<'a> {
    /// Allow replacing an existing object with the same key.
    ///
    /// Overwrite is refused by default. This setter only matters for a bucket
    /// that has never enabled versioning, because OSS ignores
    /// `x-oss-forbid-overwrite` when versioning is `Enabled` or `Suspended`.
    /// The SDK does not check versioning or add any request: the caller must
    /// confirm bucket state, for example with
    /// [`Client::get_bucket_versioning`].
    pub fn allow_overwrite(mut self) -> Self {
        self.forbid_overwrite = false;
        self
    }

    /// Set the symlink object ACL. [`ObjectAcl::Unknown`] is rejected before
    /// any request is sent.
    pub fn object_acl(mut self, acl: ObjectAcl) -> Self {
        self.object_acl = Some(acl);
        self
    }

    /// Set the symlink object's storage class.
    pub fn storage_class(mut self, storage_class: StorageClass) -> Self {
        self.storage_class = Some(storage_class);
        self
    }

    /// Add `x-oss-meta-*` user metadata.
    pub fn metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = metadata;
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<PutSymlinkResponse, Error> {
        validate_bucket(Operation::PutSymlink, self.bucket)?;
        validate_key(Operation::PutSymlink, self.key)?;
        validate_key(Operation::PutSymlink, self.target)?;
        if matches!(self.object_acl, Some(ObjectAcl::Unknown)) {
            return Err(Error::invalid(
                Some(Operation::PutSymlink),
                "object ACL must be one of the documented writable values",
            ));
        }
        let mut request = PreparedRequest::new(
            Operation::PutSymlink,
            Method::PUT,
            self.bucket,
            Some(self.key),
        );
        request.query("symlink", None);
        // The REST reference requires the target name to be URL-encoded; the
        // official Python and Go V1 SDKs do the same (Go V2 currently omits it).
        request.header("x-oss-symlink-target", percent_encode(self.target, false));
        forbid_overwrite_header(&mut request, self.forbid_overwrite);
        if let Some(acl) = self.object_acl {
            request.header("x-oss-object-acl", acl.as_str());
        }
        storage_class_header(&mut request, self.storage_class);
        user_metadata_headers(&mut request, &self.metadata);
        request.empty_success_body = true;
        let success = self.client.execute(request).await?;
        Ok(PutSymlinkResponse {
            etag: parse_etag(header_string(&success.headers, "etag").as_deref()),
            version_id: header_string(&success.headers, "x-oss-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::copy_object`].
#[must_use = "call .send().await to perform the copy"]
pub struct CopyObject<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    source_bucket: &'a str,
    source_key: &'a str,
    source_etag_match: Option<ETag>,
    metadata: BTreeMap<String, String>,
    replace_metadata: bool,
    // Track setter calls, including metadata(empty), which sends no directive.
    legacy_metadata_requested: bool,
    preserve_metadata_requested: bool,
    content_type: Option<String>,
    content_language: Option<String>,
    content_encoding: Option<String>,
    content_disposition: Option<String>,
    cache_control: Option<String>,
    expires: Option<String>,
    storage_class: Option<StorageClass>,
    object_acl: Option<ObjectAcl>,
    forbid_overwrite: bool,
    server_side_encryption: Option<ServerSideEncryption>,
}

impl<'a> CopyObject<'a> {
    /// Require `x-oss-copy-source-if-match` for the source ETag.
    ///
    /// This detects a changed source; it is not destination write protection.
    pub fn source_etag_match(mut self, etag: ETag) -> Self {
        self.source_etag_match = Some(etag);
        self
    }

    /// Explicitly replace destination metadata.
    ///
    /// Omitted means no directive is sent. For a same-key copy OSS ignores the
    /// source metadata and uses request metadata, so pass it explicitly when
    /// the destination needs any.
    pub fn metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = metadata;
        self.replace_metadata = !self.metadata.is_empty();
        self.legacy_metadata_requested = true;
        self
    }

    /// Explicitly REPLACE destination metadata, even with an empty map.
    ///
    /// Use this to clear all user metadata. For a same-key copy this is the
    /// only way to make metadata behavior explicit; OSS otherwise ignores
    /// source metadata and uses request metadata.
    pub fn replace_metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = metadata;
        self.replace_metadata = true;
        self.legacy_metadata_requested = true;
        self
    }

    /// Replace the destination metadata with an exact HEAD observation.
    ///
    /// This is opt-in and sends the signed `x-oss-metadata-directive: REPLACE`
    /// header plus the exact raw standard metadata headers and `x-oss-meta-*`
    /// values carried by [`CopyObjectMetadata`]. OSS documents that a same-key
    /// copy whose bucket has never enabled versioning ignores source metadata
    /// regardless of the directive and uses the metadata in the request, so
    /// replaying a [`HeadObject::send_with_copy_metadata`] snapshot is how the
    /// observed metadata is kept.
    ///
    /// Do not combine this with [`Self::metadata`] or [`Self::replace_metadata`].
    /// [`Self::send`] rejects mixed setters in either order before any request.
    ///
    /// Metadata is the only thing this method preserves. Server-side
    /// encryption is never inherited and must be set with
    /// [`Self::server_side_encryption`]; the object ACL is reset to the bucket
    /// default unless [`Self::object_acl`] is set; tags copy independently
    /// because OSS defaults `x-oss-tagging-directive` to `Copy`.
    pub fn preserve_metadata(mut self, metadata: CopyObjectMetadata) -> Self {
        self.content_type = metadata.content_type;
        self.content_language = metadata.content_language;
        self.content_encoding = metadata.content_encoding;
        self.content_disposition = metadata.content_disposition;
        self.cache_control = metadata.cache_control;
        self.expires = metadata.expires;
        self.metadata = metadata.metadata;
        self.replace_metadata = true;
        self.preserve_metadata_requested = true;
        self
    }

    /// Set the destination storage class, e.g. for a transition copy.
    pub fn storage_class(mut self, storage_class: StorageClass) -> Self {
        self.storage_class = Some(storage_class);
        self
    }

    /// Set the signed `x-oss-object-acl` header for the destination.
    ///
    /// A same-key copy resets an object to the bucket-default ACL unless this
    /// is set. [`ObjectAcl::Unknown`] is rejected before any request because
    /// this SDK never sends an unmodeled or fallback ACL value.
    pub fn object_acl(mut self, acl: ObjectAcl) -> Self {
        self.object_acl = Some(acl);
        self
    }

    /// Set the signed `x-oss-forbid-overwrite: true` header on this copy.
    pub fn forbid_overwrite(mut self) -> Self {
        self.forbid_overwrite = true;
        self
    }

    /// Explicitly encrypt the destination; encryption is never inherited.
    ///
    /// For KMS, pass [`ServerSideEncryption::Kms`] with the key id.
    pub fn server_side_encryption(mut self, algorithm: ServerSideEncryption) -> Self {
        self.server_side_encryption = Some(algorithm);
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<CopyObjectResponse, Error> {
        validate_bucket(Operation::CopyObject, self.bucket)?;
        validate_key(Operation::CopyObject, self.key)?;
        validate_bucket(Operation::CopyObject, self.source_bucket)?;
        validate_key(Operation::CopyObject, self.source_key)?;
        if matches!(self.object_acl, Some(ObjectAcl::Unknown)) {
            return Err(Error::invalid(
                Some(Operation::CopyObject),
                "object ACL must be one of the documented writable values",
            ));
        }
        if self.preserve_metadata_requested {
            if self.legacy_metadata_requested {
                return Err(Error::invalid(
                    Some(Operation::CopyObject),
                    "preserve_metadata cannot be combined with metadata or replace_metadata",
                ));
            }
            // Replay-only validation. The legacy `metadata`/`replace_metadata`
            // path keeps its original behavior; this only refuses a snapshot
            // that cannot be sent exactly.
            let mut seen = BTreeSet::new();
            for name in self.metadata.keys() {
                if name.is_empty()
                    || HeaderName::from_bytes(format!("x-oss-meta-{name}").as_bytes()).is_err()
                {
                    return Err(Error::invalid(
                        Some(Operation::CopyObject),
                        "user metadata names must form a valid x-oss-meta-* header name",
                    ));
                }
                if !seen.insert(name.to_ascii_lowercase()) {
                    return Err(Error::invalid(
                        Some(Operation::CopyObject),
                        "user metadata names must be unique ignoring case",
                    ));
                }
            }
        }
        let mut request = PreparedRequest::new(
            Operation::CopyObject,
            Method::PUT,
            self.bucket,
            Some(self.key),
        );
        request.header(
            "x-oss-copy-source",
            format!(
                "/{}/{}",
                self.source_bucket,
                percent_encode(self.source_key, true)
            ),
        );
        if let Some(etag) = &self.source_etag_match {
            request.header("x-oss-copy-source-if-match", etag.as_str());
        }
        if self.replace_metadata {
            request.header("x-oss-metadata-directive", "REPLACE");
            copy_metadata_standard_headers(&mut request, &self);
        }
        user_metadata_headers(&mut request, &self.metadata);
        storage_class_header(&mut request, self.storage_class);
        if let Some(acl) = self.object_acl {
            request.header("x-oss-object-acl", acl.as_str());
        }
        encryption_header(&mut request, self.server_side_encryption.as_ref());
        forbid_overwrite_header(&mut request, self.forbid_overwrite);
        let success = self.client.execute(request).await?;
        let headers = &success.headers;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::CopyObject,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "CopyObjectResult" {
            return Err(decode_unknown(
                Operation::CopyObject,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected CopyObject response document",
            ));
        }
        Ok(CopyObjectResponse {
            etag: root
                .child_text("ETag")
                .and_then(|value| ETag::parse(value).ok())
                .or_else(|| parse_etag(header_string(headers, "etag").as_deref())),
            last_modified: root.child_text("LastModified").map(ToOwned::to_owned),
            version_id: header_string(headers, "x-oss-version-id"),
            source_version_id: header_string(headers, "x-oss-copy-source-version-id"),
            crc64: header_string(headers, "x-oss-hash-crc64ecma")
                .as_deref()
                .and_then(parse_u64),
            server_side_encryption: parse_encryption(headers),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::initiate_multipart_upload`].
#[must_use = "call .send().await to start the multipart upload"]
pub struct InitiateMultipartUpload<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    content_type: Option<String>,
    storage_class: Option<StorageClass>,
    metadata: BTreeMap<String, String>,
    server_side_encryption: Option<ServerSideEncryption>,
}

impl<'a> InitiateMultipartUpload<'a> {
    /// Add a signed `content-type` header for the final object.
    pub fn content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Store the final object in `storage_class`.
    pub fn storage_class(mut self, storage_class: StorageClass) -> Self {
        self.storage_class = Some(storage_class);
        self
    }

    /// Set user metadata applied to the final object.
    pub fn metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = metadata;
        self
    }

    /// Explicitly encrypt all parts and the final object.
    ///
    /// For KMS, pass [`ServerSideEncryption::Kms`] with the key id.
    pub fn server_side_encryption(mut self, algorithm: ServerSideEncryption) -> Self {
        self.server_side_encryption = Some(algorithm);
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<InitiateMultipartUploadResponse, Error> {
        validate_bucket(Operation::InitiateMultipartUpload, self.bucket)?;
        validate_key(Operation::InitiateMultipartUpload, self.key)?;
        let mut request = PreparedRequest::new(
            Operation::InitiateMultipartUpload,
            Method::POST,
            self.bucket,
            Some(self.key),
        );
        request.query("uploads", None);
        // Ask OSS to URL-encode echoed keys, matching the official SDK and
        // keeping the response parseable for keys with XML-hostile bytes.
        request.query("encoding-type", Some("url".to_owned()));
        content_type_header(&mut request, self.content_type.as_deref());
        storage_class_header(&mut request, self.storage_class);
        user_metadata_headers(&mut request, &self.metadata);
        encryption_header(&mut request, self.server_side_encryption.as_ref());
        let success = self.client.execute(request).await?;
        let headers = &success.headers;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::InitiateMultipartUpload,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "InitiateMultipartUploadResult" {
            return Err(decode_unknown(
                Operation::InitiateMultipartUpload,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected InitiateMultipartUpload response document",
            ));
        }
        let key = match root.child_text_raw("Key") {
            Some(key) => decode_url_if_encoded(
                Operation::InitiateMultipartUpload,
                reqwest::StatusCode::OK,
                &root,
                key,
                success.diagnostics.clone(),
            )?,
            None => self.key.to_owned(),
        };
        let Some(upload_id) = root.child_text("UploadId") else {
            return Err(decode_unknown(
                Operation::InitiateMultipartUpload,
                Some(reqwest::StatusCode::OK),
                success.diagnostics.clone(),
                "InitiateMultipartUpload response has no UploadId",
            ));
        };
        Ok(InitiateMultipartUploadResponse {
            bucket: root.child_text("Bucket").unwrap_or(self.bucket).to_owned(),
            key,
            upload_id: upload_id.to_owned(),
            server_side_encryption: parse_encryption(headers),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::upload_part`].
#[must_use = "call .send().await to upload the part"]
pub struct UploadPart<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
    part_number: u32,
    body: UploadBody,
}

impl<'a> UploadPart<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<UploadPartResponse, Error> {
        validate_bucket(Operation::UploadPart, self.bucket)?;
        validate_key(Operation::UploadPart, self.key)?;
        check_upload_id(self.upload_id)
            .map_err(|message| Error::invalid(Some(Operation::UploadPart), message))?;
        check_part_number(self.part_number)
            .map_err(|message| Error::invalid(Some(Operation::UploadPart), message))?;
        let mut request = PreparedRequest::new(
            Operation::UploadPart,
            Method::PUT,
            self.bucket,
            Some(self.key),
        );
        request.query("partNumber", Some(self.part_number.to_string()));
        request.query("uploadId", Some(self.upload_id.to_owned()));
        request.empty_success_body = true;
        request.body(self.body);
        let success = self.client.execute(request).await?;
        let headers = &success.headers;
        Ok(UploadPartResponse {
            bucket: self.bucket.to_owned(),
            key: self.key.to_owned(),
            upload_id: self.upload_id.to_owned(),
            part_number: self.part_number,
            etag: parse_etag(header_string(headers, "etag").as_deref()),
            crc64: header_string(headers, "x-oss-hash-crc64ecma")
                .as_deref()
                .and_then(parse_u64),
            server_side_encryption: parse_encryption(headers),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::upload_part_copy`].
#[must_use = "call .send().await to copy an existing object into the part"]
pub struct UploadPartCopy<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
    part_number: u32,
    source_bucket: &'a str,
    source_key: &'a str,
    source_version_id: Option<String>,
    source_range: Option<(u64, Option<u64>)>,
    source_etag_match: Option<ETag>,
}

impl<'a> UploadPartCopy<'a> {
    /// Copy from a specific historical source version. The version id is
    /// appended to `x-oss-copy-source` after `?versionId=`, matching the
    /// official Go SDK.
    pub fn source_version_id(mut self, version_id: impl Into<String>) -> Self {
        self.source_version_id = Some(version_id.into());
        self
    }

    /// Copy `bytes=start-end` (inclusive) or `bytes=start-` when `end` is
    /// `None`. Omitted copies the whole source object.
    pub fn source_range(mut self, start: u64, end: Option<u64>) -> Self {
        self.source_range = Some((start, end));
        self
    }

    /// Require `x-oss-copy-source-if-match` for the source ETag.
    ///
    /// This only guards the source; `UploadPartCopy` has no destination
    /// compare-and-swap.
    pub fn source_etag_match(mut self, etag: ETag) -> Self {
        self.source_etag_match = Some(etag);
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<UploadPartCopyResponse, Error> {
        validate_bucket(Operation::UploadPartCopy, self.bucket)?;
        validate_key(Operation::UploadPartCopy, self.key)?;
        validate_bucket(Operation::UploadPartCopy, self.source_bucket)?;
        validate_key(Operation::UploadPartCopy, self.source_key)?;
        check_upload_id(self.upload_id)
            .map_err(|message| Error::invalid(Some(Operation::UploadPartCopy), message))?;
        check_part_number(self.part_number)
            .map_err(|message| Error::invalid(Some(Operation::UploadPartCopy), message))?;
        if let Some((start, Some(end))) = self.source_range {
            if end < start {
                return Err(Error::invalid(
                    Some(Operation::UploadPartCopy),
                    "source range end must not be smaller than its start",
                ));
            }
        }
        if let Some(etag) = &self.source_etag_match {
            if !etag.is_wire_safe() {
                return Err(Error::invalid(
                    Some(Operation::UploadPartCopy),
                    "source if-match ETag must be non-empty and free of control characters",
                ));
            }
        }
        if let Some(version_id) = &self.source_version_id {
            check_copy_source_version(version_id)
                .map_err(|message| Error::invalid(Some(Operation::UploadPartCopy), message))?;
        }
        let mut request = PreparedRequest::new(
            Operation::UploadPartCopy,
            Method::PUT,
            self.bucket,
            Some(self.key),
        );
        request.query("partNumber", Some(self.part_number.to_string()));
        request.query("uploadId", Some(self.upload_id.to_owned()));
        let mut source = format!(
            "/{}/{}",
            self.source_bucket,
            percent_encode(self.source_key, true)
        );
        if let Some(version_id) = &self.source_version_id {
            source.push_str("?versionId=");
            source.push_str(version_id);
        }
        request.header("x-oss-copy-source", source);
        if let Some((start, end)) = self.source_range {
            let value = match end {
                Some(end) => format!("bytes={start}-{end}"),
                None => format!("bytes={start}-"),
            };
            request.header("x-oss-copy-source-range", value);
        }
        if let Some(etag) = &self.source_etag_match {
            request.header("x-oss-copy-source-if-match", etag.as_str());
        }
        let success = self.client.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        // OSS may answer a malformed/unsatisfiable source range by copying the
        // whole object and omitting Content-Range.  A requested range therefore
        // requires an exact documented echo; anything else is an ambiguous
        // mutation and must never be retried blindly.
        if let Some((requested_start, requested_end)) = self.source_range {
            let mut ranges = success.headers.get_all("content-range").iter();
            let Some(raw) = ranges.next() else {
                return Err(decode_unknown(
                    Operation::UploadPartCopy,
                    Some(success.status),
                    diagnostics,
                    "UploadPartCopy source range response is missing Content-Range",
                ));
            };
            let range = raw.to_str().ok().and_then(parse_copy_part_content_range);
            let (Some((start, end, total)), None) = (range, ranges.next()) else {
                return Err(decode_unknown(
                    Operation::UploadPartCopy,
                    Some(success.status),
                    diagnostics,
                    "UploadPartCopy source range response has a malformed Content-Range",
                ));
            };
            let mismatch = start != requested_start
                || requested_end.map_or(end != total - 1, |expected| end != expected);
            if mismatch {
                return Err(decode_unknown(
                    Operation::UploadPartCopy,
                    Some(success.status),
                    diagnostics,
                    "UploadPartCopy Content-Range does not echo the requested range",
                ));
            }
        }
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::UploadPartCopy,
                Some(success.status),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "CopyPartResult" {
            return Err(decode_unknown(
                Operation::UploadPartCopy,
                Some(success.status),
                diagnostics,
                "unexpected UploadPartCopy response document",
            ));
        }
        let mut etags = root.children_named("ETag");
        let etag = etags
            .next()
            .filter(|node| node.children.is_empty() && etags.next().is_none())
            .and_then(|node| ETag::parse(&node.text).ok())
            .ok_or_else(|| {
                decode_unknown(
                    Operation::UploadPartCopy,
                    Some(success.status),
                    diagnostics.clone(),
                    "UploadPartCopy response requires exactly one childless valid ETag",
                )
            })?;
        Ok(UploadPartCopyResponse {
            bucket: self.bucket.to_owned(),
            key: self.key.to_owned(),
            upload_id: self.upload_id.to_owned(),
            part_number: self.part_number,
            etag: Some(etag),
            last_modified: root.child_text("LastModified").map(ToOwned::to_owned),
            source_version_id: header_string(&success.headers, "x-oss-copy-source-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::list_parts`].
#[must_use = "call .send().await to list parts"]
pub struct ListParts<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
    max_parts: u32,
    part_number_marker: Option<u32>,
}

impl<'a> ListParts<'a> {
    /// Set `max-parts` (1..=1000; default and maximum are 1000).
    pub fn max_parts(mut self, max_parts: u32) -> Self {
        self.max_parts = max_parts;
        self
    }

    /// Continue after the last part number of a previous page.
    pub fn part_number_marker(mut self, marker: u32) -> Self {
        self.part_number_marker = Some(marker);
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<ListPartsResponse, Error> {
        validate_bucket(Operation::ListParts, self.bucket)?;
        validate_key(Operation::ListParts, self.key)?;
        check_upload_id(self.upload_id)
            .map_err(|message| Error::invalid(Some(Operation::ListParts), message))?;
        check_max_parts(self.max_parts)
            .map_err(|message| Error::invalid(Some(Operation::ListParts), message))?;
        if let Some(marker) = self.part_number_marker {
            if marker > 0 {
                check_part_number(marker)
                    .map_err(|message| Error::invalid(Some(Operation::ListParts), message))?;
            }
        }
        let mut request = PreparedRequest::new(
            Operation::ListParts,
            Method::GET,
            self.bucket,
            Some(self.key),
        );
        request.query("uploadId", Some(self.upload_id.to_owned()));
        // Always request URL encoding so keys with XML-hostile bytes survive.
        request.query("encoding-type", Some("url".to_owned()));
        request.query("max-parts", Some(self.max_parts.to_string()));
        if let Some(marker) = self.part_number_marker {
            request.query("part-number-marker", Some(marker.to_string()));
        }
        let success = self.client.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::ListParts,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "ListPartsResult" {
            return Err(decode_unknown(
                Operation::ListParts,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected ListParts response document",
            ));
        }
        let key = match root.child_text_raw("Key") {
            Some(key) => decode_url_if_encoded(
                Operation::ListParts,
                reqwest::StatusCode::OK,
                &root,
                key,
                success.diagnostics.clone(),
            )?,
            None => self.key.to_owned(),
        };
        let mut parts = Vec::new();
        for part in root.children_named("Part") {
            let part_number = part
                .child_text("PartNumber")
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|number| (1..=10_000).contains(number));
            let etag = part
                .child_text("ETag")
                .and_then(|value| ETag::parse(value).ok());
            let (Some(part_number), Some(etag)) = (part_number, etag) else {
                return Err(decode_unknown(
                    Operation::ListParts,
                    Some(reqwest::StatusCode::OK),
                    success.diagnostics.clone(),
                    "ListParts returned a part without a valid number or ETag",
                ));
            };
            parts.push(PartSummary {
                part_number,
                etag,
                size: part
                    .child_text("Size")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0),
                last_modified: part.child_text("LastModified").map(ToOwned::to_owned),
                crc64: part.child_text("HashCrc64ecma").and_then(parse_u64),
            });
        }
        parts.sort_by_key(|part| part.part_number);
        if parts
            .windows(2)
            .any(|window| window[0].part_number == window[1].part_number)
        {
            return Err(decode_unknown(
                Operation::ListParts,
                Some(reqwest::StatusCode::OK),
                success.diagnostics.clone(),
                "ListParts returned duplicate part numbers",
            ));
        }
        Ok(ListPartsResponse {
            bucket: root.child_text("Bucket").unwrap_or(self.bucket).to_owned(),
            key,
            upload_id: root
                .child_text("UploadId")
                .unwrap_or(self.upload_id)
                .to_owned(),
            part_number_marker: root
                .child_text("PartNumberMarker")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
            next_part_number_marker: root
                .child_text("NextPartNumberMarker")
                .and_then(|value| value.parse().ok()),
            max_parts: root
                .child_text("MaxParts")
                .and_then(|value| value.parse().ok())
                .unwrap_or(self.max_parts),
            is_truncated: root
                .child_text("IsTruncated")
                .is_some_and(|value| value.eq_ignore_ascii_case("true")),
            storage_class: root.child_text("StorageClass").map(StorageClass::parse),
            parts,
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::complete_multipart_upload`].
#[must_use = "call .send().await to commit the upload"]
pub struct CompleteMultipartUpload<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
    parts: Vec<CompletedPart>,
    forbid_overwrite: bool,
}

impl<'a> CompleteMultipartUpload<'a> {
    /// Set the signed `x-oss-forbid-overwrite: true` header (the default).
    ///
    /// Same versioning caveat as [`PutObject::forbid_overwrite`].
    pub fn forbid_overwrite(mut self) -> Self {
        self.forbid_overwrite = true;
        self
    }

    /// Explicitly allow overwriting an existing object on commit.
    pub fn allow_overwrite(mut self) -> Self {
        self.forbid_overwrite = false;
        self
    }

    /// Send the request. The SDK never retries.
    ///
    /// An HTTP 200 carrying an `<Error>` body is returned as a service error
    /// with `may_have_applied` set, because OSS may still be finishing the
    /// commit. A success body without a bucket or key leaves the outcome
    /// unknown; reconcile the destination instead of replaying the request.
    pub async fn send(self) -> Result<CompleteMultipartUploadResponse, Error> {
        validate_bucket(Operation::CompleteMultipartUpload, self.bucket)?;
        validate_key(Operation::CompleteMultipartUpload, self.key)?;
        check_upload_id(self.upload_id)
            .map_err(|message| Error::invalid(Some(Operation::CompleteMultipartUpload), message))?;
        validate_parts(&self.parts)?;
        let mut request = PreparedRequest::new(
            Operation::CompleteMultipartUpload,
            Method::POST,
            self.bucket,
            Some(self.key),
        );
        request.query("uploadId", Some(self.upload_id.to_owned()));
        request.query("encoding-type", Some("url".to_owned()));
        forbid_overwrite_header(&mut request, self.forbid_overwrite);
        request.header("content-type", "application/xml");
        request.body(UploadBody::bytes(complete_body(&self.parts)));
        let success = self.client.execute(request).await?;
        let headers = &success.headers;
        let decode_error = |detail| {
            decode_unknown(
                Operation::CompleteMultipartUpload,
                Some(success.status),
                success.diagnostics.clone(),
                detail,
            )
        };
        let root = xml::parse(&success.body).map_err(|error| decode_error(error.message()))?;
        if root.name != "CompleteMultipartUploadResult" {
            return Err(decode_error(
                "unexpected CompleteMultipartUpload response document",
            ));
        }
        let bucket = root
            .child_text("Bucket")
            .filter(|bucket| !bucket.trim().is_empty())
            .ok_or_else(|| decode_error("CompleteMultipartUpload response has no Bucket"))?;
        // Do not trim a literal Key: spaces can be part of the object name.
        let key = root
            .child_text_raw("Key")
            .ok_or_else(|| decode_error("CompleteMultipartUpload response has no Key"))?;
        let key = decode_url_if_encoded(
            Operation::CompleteMultipartUpload,
            success.status,
            &root,
            key,
            success.diagnostics.clone(),
        )?;
        Ok(CompleteMultipartUploadResponse {
            location: root.child_text("Location").map(ToOwned::to_owned),
            bucket: bucket.to_owned(),
            key,
            upload_id: self.upload_id.to_owned(),
            etag: root
                .child_text("ETag")
                .and_then(|value| ETag::parse(value).ok()),
            crc64: header_string(headers, "x-oss-hash-crc64ecma")
                .as_deref()
                .and_then(parse_u64),
            version_id: header_string(headers, "x-oss-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::abort_multipart_upload`].
#[must_use = "call .send().await to abort the upload"]
pub struct AbortMultipartUpload<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
}

impl<'a> AbortMultipartUpload<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<AbortMultipartUploadResponse, Error> {
        validate_bucket(Operation::AbortMultipartUpload, self.bucket)?;
        validate_key(Operation::AbortMultipartUpload, self.key)?;
        check_upload_id(self.upload_id)
            .map_err(|message| Error::invalid(Some(Operation::AbortMultipartUpload), message))?;
        let mut request = PreparedRequest::new(
            Operation::AbortMultipartUpload,
            Method::DELETE,
            self.bucket,
            Some(self.key),
        );
        request.query("uploadId", Some(self.upload_id.to_owned()));
        request.empty_success_body = true;
        let success = self.client.execute(request).await?;
        Ok(AbortMultipartUploadResponse {
            bucket: self.bucket.to_owned(),
            key: self.key.to_owned(),
            upload_id: self.upload_id.to_owned(),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::list_buckets`].
#[must_use = "call .send().await to list buckets"]
pub struct ListBuckets<'a> {
    client: &'a Client,
    prefix: Option<String>,
    marker: Option<String>,
    max_keys: u32,
}

impl<'a> ListBuckets<'a> {
    /// Only return buckets whose names start with `prefix`.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Continue after a bucket name from a previous page.
    pub fn marker(mut self, marker: impl Into<String>) -> Self {
        self.marker = Some(marker.into());
        self
    }

    /// Set `max-keys` (1..=1000; default 100).
    pub fn max_keys(mut self, max_keys: u32) -> Self {
        self.max_keys = max_keys;
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<ListBucketsResponse, Error> {
        if let Some(prefix) = &self.prefix {
            check_prefix(prefix)
                .map_err(|message| Error::invalid(Some(Operation::ListBuckets), message))?;
        }
        if let Some(marker) = &self.marker {
            check_bucket_marker(marker)
                .map_err(|message| Error::invalid(Some(Operation::ListBuckets), message))?;
        }
        check_max_keys(self.max_keys)
            .map_err(|message| Error::invalid(Some(Operation::ListBuckets), message))?;
        let mut request = PreparedRequest::new_service(Operation::ListBuckets, Method::GET);
        request.query("max-keys", Some(self.max_keys.to_string()));
        if let Some(prefix) = &self.prefix {
            if !prefix.is_empty() {
                request.query("prefix", Some(prefix.clone()));
            }
        }
        if let Some(marker) = &self.marker {
            request.query("marker", Some(marker.clone()));
        }
        let success = self.client.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::ListBuckets,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "ListAllMyBucketsResult" {
            return Err(decode_unknown(
                Operation::ListBuckets,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected ListBuckets response document",
            ));
        }
        let owner = root.child("Owner");
        let mut buckets = Vec::new();
        if let Some(list) = root.child("Buckets") {
            for bucket in list.children_named("Bucket") {
                let Some(name) = bucket.child_text("Name") else {
                    return Err(decode_unknown(
                        Operation::ListBuckets,
                        Some(reqwest::StatusCode::OK),
                        success.diagnostics.clone(),
                        "ListBuckets returned a bucket without a name",
                    ));
                };
                buckets.push(BucketSummary {
                    name: name.to_owned(),
                    region: bucket.child_text("Region").map(ToOwned::to_owned),
                    location: bucket.child_text("Location").map(ToOwned::to_owned),
                    creation_date: bucket.child_text("CreationDate").map(ToOwned::to_owned),
                    storage_class: bucket.child_text("StorageClass").map(StorageClass::parse),
                    extranet_endpoint: bucket.child_text("ExtranetEndpoint").map(ToOwned::to_owned),
                });
            }
        }
        Ok(ListBucketsResponse {
            owner_id: owner
                .and_then(|owner| owner.child_text("ID"))
                .map(ToOwned::to_owned),
            owner_display_name: owner
                .and_then(|owner| owner.child_text("DisplayName"))
                .map(ToOwned::to_owned),
            prefix: decode_optional_if_encoded(
                Operation::ListBuckets,
                &root,
                root.child_text_raw("Prefix"),
                success.diagnostics.clone(),
            )?,
            marker: decode_optional_if_encoded(
                Operation::ListBuckets,
                &root,
                root.child_text_raw("Marker"),
                success.diagnostics.clone(),
            )?,
            max_keys: root
                .child_text("MaxKeys")
                .and_then(|value| value.parse().ok())
                .unwrap_or(self.max_keys),
            is_truncated: root
                .child_text("IsTruncated")
                .is_some_and(|value| value.eq_ignore_ascii_case("true")),
            next_marker: decode_optional_if_encoded(
                Operation::ListBuckets,
                &root,
                root.child_text_raw("NextMarker"),
                success.diagnostics.clone(),
            )?,
            buckets,
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::list_objects_v2`].
#[must_use = "call .send().await to list objects"]
pub struct ListObjectsV2<'a> {
    client: &'a Client,
    bucket: &'a str,
    prefix: Option<String>,
    delimiter: Option<String>,
    continuation_token: Option<String>,
    start_after: Option<String>,
    max_keys: u32,
}

impl<'a> ListObjectsV2<'a> {
    /// Only return keys that start with `prefix`.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Group keys that share this delimiter, for example `/`.
    pub fn delimiter(mut self, delimiter: impl Into<String>) -> Self {
        self.delimiter = Some(delimiter.into());
        self
    }

    /// Continue from a `NextContinuationToken` of a previous page.
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.continuation_token = Some(token.into());
        self
    }

    /// Start listing after this key (ignored when a token is set).
    pub fn start_after(mut self, key: impl Into<String>) -> Self {
        self.start_after = Some(key.into());
        self
    }

    /// Set `max-keys` (1..=1000; default 100).
    pub fn max_keys(mut self, max_keys: u32) -> Self {
        self.max_keys = max_keys;
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<ListObjectsV2Response, Error> {
        validate_bucket(Operation::ListObjectsV2, self.bucket)?;
        if let Some(prefix) = &self.prefix {
            check_prefix(prefix)
                .map_err(|message| Error::invalid(Some(Operation::ListObjectsV2), message))?;
        }
        if let Some(delimiter) = &self.delimiter {
            check_delimiter(delimiter)
                .map_err(|message| Error::invalid(Some(Operation::ListObjectsV2), message))?;
        }
        if let Some(token) = &self.continuation_token {
            check_token(token)
                .map_err(|message| Error::invalid(Some(Operation::ListObjectsV2), message))?;
        }
        if let Some(start_after) = &self.start_after {
            validate_key(Operation::ListObjectsV2, start_after)?;
        }
        check_max_keys(self.max_keys)
            .map_err(|message| Error::invalid(Some(Operation::ListObjectsV2), message))?;
        let mut request =
            PreparedRequest::new(Operation::ListObjectsV2, Method::GET, self.bucket, None);
        request.query("list-type", Some("2".to_owned()));
        request.query("encoding-type", Some("url".to_owned()));
        request.query("max-keys", Some(self.max_keys.to_string()));
        if let Some(prefix) = &self.prefix {
            if !prefix.is_empty() {
                request.query("prefix", Some(prefix.clone()));
            }
        }
        if let Some(delimiter) = &self.delimiter {
            request.query("delimiter", Some(delimiter.clone()));
        }
        if let Some(token) = &self.continuation_token {
            request.query("continuation-token", Some(token.clone()));
        }
        if let Some(start_after) = &self.start_after {
            request.query("start-after", Some(start_after.clone()));
        }
        let success = self.client.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::ListObjectsV2,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "ListBucketResult" {
            return Err(decode_unknown(
                Operation::ListObjectsV2,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected ListObjectsV2 response document",
            ));
        }
        let mut objects = Vec::new();
        for contents in root.children_named("Contents") {
            objects.push(parse_object_summary(
                Operation::ListObjectsV2,
                reqwest::StatusCode::OK,
                &root,
                contents,
                &success.diagnostics,
            )?);
        }
        let common_prefixes = common_prefixes_from_xml(
            Operation::ListObjectsV2,
            reqwest::StatusCode::OK,
            &root,
            &success.diagnostics,
        )?;
        Ok(ListObjectsV2Response {
            bucket: root
                .child_text("Name")
                .or_else(|| root.child_text("Bucket"))
                .unwrap_or(self.bucket)
                .to_owned(),
            prefix: decode_optional_if_encoded(
                Operation::ListObjectsV2,
                &root,
                root.child_text_raw("Prefix"),
                success.diagnostics.clone(),
            )?,
            delimiter: decode_optional_if_encoded(
                Operation::ListObjectsV2,
                &root,
                root.child_text_raw("Delimiter"),
                success.diagnostics.clone(),
            )?,
            start_after: decode_optional_if_encoded(
                Operation::ListObjectsV2,
                &root,
                root.child_text_raw("StartAfter"),
                success.diagnostics.clone(),
            )?,
            continuation_token: root
                .child_text_raw("ContinuationToken")
                .map(ToOwned::to_owned),
            next_continuation_token: decode_optional_if_encoded(
                Operation::ListObjectsV2,
                &root,
                root.child_text_raw("NextContinuationToken"),
                success.diagnostics.clone(),
            )?,
            max_keys: root
                .child_text("MaxKeys")
                .and_then(|value| value.parse().ok())
                .unwrap_or(self.max_keys),
            key_count: root
                .child_text("KeyCount")
                .and_then(|value| value.parse().ok()),
            is_truncated: root
                .child_text("IsTruncated")
                .is_some_and(|value| value.eq_ignore_ascii_case("true")),
            objects,
            common_prefixes,
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::list_objects`] (legacy V1 `?marker` pagination).
#[must_use = "call .send().await to list objects"]
pub struct ListObjects<'a> {
    client: &'a Client,
    bucket: &'a str,
    prefix: Option<String>,
    marker: Option<String>,
    delimiter: Option<String>,
    max_keys: u32,
}

impl<'a> ListObjects<'a> {
    /// Only return keys that start with `prefix`.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Continue after this key. Use the previous page's `next_marker`.
    pub fn marker(mut self, marker: impl Into<String>) -> Self {
        self.marker = Some(marker.into());
        self
    }

    /// Group keys that share this delimiter, for example `/`.
    pub fn delimiter(mut self, delimiter: impl Into<String>) -> Self {
        self.delimiter = Some(delimiter.into());
        self
    }

    /// Set `max-keys` (1..=1000; default 100).
    pub fn max_keys(mut self, max_keys: u32) -> Self {
        self.max_keys = max_keys;
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<ListObjectsResponse, Error> {
        validate_bucket(Operation::ListObjects, self.bucket)?;
        if let Some(prefix) = &self.prefix {
            check_encoded_prefix(prefix)
                .map_err(|message| Error::invalid(Some(Operation::ListObjects), message))?;
        }
        if let Some(marker) = &self.marker {
            check_key_marker(marker)
                .map_err(|message| Error::invalid(Some(Operation::ListObjects), message))?;
        }
        if let Some(delimiter) = &self.delimiter {
            check_encoded_delimiter(delimiter)
                .map_err(|message| Error::invalid(Some(Operation::ListObjects), message))?;
        }
        check_max_keys(self.max_keys)
            .map_err(|message| Error::invalid(Some(Operation::ListObjects), message))?;
        let mut request =
            PreparedRequest::new(Operation::ListObjects, Method::GET, self.bucket, None);
        // Like ListObjectsV2, always ask OSS to URL-encode echoed keys and
        // cursors so XML-hostile bytes survive the round trip.
        request.query("encoding-type", Some("url".to_owned()));
        request.query("max-keys", Some(self.max_keys.to_string()));
        if let Some(prefix) = &self.prefix {
            if !prefix.is_empty() {
                request.query("prefix", Some(prefix.clone()));
            }
        }
        if let Some(marker) = &self.marker {
            request.query("marker", Some(marker.clone()));
        }
        if let Some(delimiter) = &self.delimiter {
            request.query("delimiter", Some(delimiter.clone()));
        }
        let success = self.client.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::ListObjects,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "ListBucketResult" {
            return Err(decode_unknown(
                Operation::ListObjects,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected ListObjects response document",
            ));
        }
        let mut objects = Vec::new();
        for contents in root.children_named("Contents") {
            objects.push(parse_object_summary(
                Operation::ListObjects,
                reqwest::StatusCode::OK,
                &root,
                contents,
                &success.diagnostics,
            )?);
        }
        let common_prefixes = common_prefixes_from_xml(
            Operation::ListObjects,
            reqwest::StatusCode::OK,
            &root,
            &success.diagnostics,
        )?;
        let prefix = decode_optional_if_encoded(
            Operation::ListObjects,
            &root,
            root.child_text_raw("Prefix"),
            success.diagnostics.clone(),
        )?;
        let marker = decode_optional_if_encoded(
            Operation::ListObjects,
            &root,
            root.child_text_raw("Marker"),
            success.diagnostics.clone(),
        )?;
        let next_marker = decode_optional_if_encoded(
            Operation::ListObjects,
            &root,
            root.child_text_raw("NextMarker"),
            success.diagnostics.clone(),
        )?;
        let is_truncated =
            parse_listing_is_truncated(Operation::ListObjects, &root, success.diagnostics.clone())?;
        // A truncated page must carry a non-empty NextMarker; otherwise there
        // is no cursor to resume from and traversal is stranded.
        if is_truncated && next_marker.as_deref().is_none_or(str::is_empty) {
            return Err(decode_unknown(
                Operation::ListObjects,
                Some(reqwest::StatusCode::OK),
                success.diagnostics.clone(),
                "ListObjects response is truncated but missing NextMarker",
            ));
        }
        let delimiter = decode_optional_if_encoded(
            Operation::ListObjects,
            &root,
            root.child_text_raw("Delimiter"),
            success.diagnostics.clone(),
        )?;
        Ok(ListObjectsResponse {
            bucket: root
                .child_text("Name")
                .or_else(|| root.child_text("Bucket"))
                .unwrap_or(self.bucket)
                .to_owned(),
            prefix,
            marker,
            next_marker,
            delimiter,
            max_keys: root
                .child_text("MaxKeys")
                .and_then(|value| value.parse().ok())
                .unwrap_or(self.max_keys),
            is_truncated,
            objects,
            common_prefixes,
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::list_object_versions`].
#[must_use = "call .send().await to list object versions"]
pub struct ListObjectVersions<'a> {
    client: &'a Client,
    bucket: &'a str,
    prefix: Option<String>,
    key_marker: Option<String>,
    version_id_marker: Option<String>,
    delimiter: Option<String>,
    max_keys: u32,
}

impl<'a> ListObjectVersions<'a> {
    /// Only return keys that start with `prefix`.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Continue after this key. Send `version_id_marker` only to resume inside
    /// this key; a grouped-prefix page resumes with the key marker alone.
    pub fn key_marker(mut self, key_marker: impl Into<String>) -> Self {
        self.key_marker = Some(key_marker.into());
        self
    }

    /// Continue after this version of `key_marker`. Requires `key_marker`.
    pub fn version_id_marker(mut self, version_id_marker: impl Into<String>) -> Self {
        self.version_id_marker = Some(version_id_marker.into());
        self
    }

    /// Group keys that share this delimiter, for example `/`.
    pub fn delimiter(mut self, delimiter: impl Into<String>) -> Self {
        self.delimiter = Some(delimiter.into());
        self
    }

    /// Set `max-keys` (1..=1000; default 100).
    pub fn max_keys(mut self, max_keys: u32) -> Self {
        self.max_keys = max_keys;
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<ListObjectVersionsResponse, Error> {
        validate_bucket(Operation::ListObjectVersions, self.bucket)?;
        if let Some(prefix) = &self.prefix {
            check_encoded_prefix(prefix)
                .map_err(|message| Error::invalid(Some(Operation::ListObjectVersions), message))?;
        }
        if let Some(key_marker) = &self.key_marker {
            check_key_marker(key_marker)
                .map_err(|message| Error::invalid(Some(Operation::ListObjectVersions), message))?;
        }
        if let Some(version_id_marker) = &self.version_id_marker {
            check_version_id(version_id_marker)
                .map_err(|message| Error::invalid(Some(Operation::ListObjectVersions), message))?;
            // OSS documents that version-id-marker requires key-marker. Reject
            // the ambiguous request locally instead of signing an invalid one.
            if self.key_marker.is_none() {
                return Err(Error::invalid(
                    Some(Operation::ListObjectVersions),
                    "version-id-marker requires key-marker",
                ));
            }
        }
        if let Some(delimiter) = &self.delimiter {
            check_encoded_delimiter(delimiter)
                .map_err(|message| Error::invalid(Some(Operation::ListObjectVersions), message))?;
        }
        check_max_keys(self.max_keys)
            .map_err(|message| Error::invalid(Some(Operation::ListObjectVersions), message))?;
        let mut request = PreparedRequest::new(
            Operation::ListObjectVersions,
            Method::GET,
            self.bucket,
            None,
        );
        // `versions` is the signed subresource; all echoes are URL-encoded.
        request.query("versions", None);
        request.query("encoding-type", Some("url".to_owned()));
        request.query("max-keys", Some(self.max_keys.to_string()));
        if let Some(prefix) = &self.prefix {
            if !prefix.is_empty() {
                request.query("prefix", Some(prefix.clone()));
            }
        }
        if let Some(key_marker) = &self.key_marker {
            request.query("key-marker", Some(key_marker.clone()));
        }
        if let Some(version_id_marker) = &self.version_id_marker {
            request.query("version-id-marker", Some(version_id_marker.clone()));
        }
        if let Some(delimiter) = &self.delimiter {
            request.query("delimiter", Some(delimiter.clone()));
        }
        let success = self.client.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::ListObjectVersions,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "ListVersionsResult" {
            return Err(decode_unknown(
                Operation::ListObjectVersions,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected ListObjectVersions response document",
            ));
        }
        // Iterate the container children in document order: OSS interleaves
        // Version and DeleteMarker entries and orders each key newest-first.
        // Preserving that order is required for a correct traversal cursor.
        let mut entries = Vec::new();
        for child in &root.children {
            if child.name == "Version" || child.name == "DeleteMarker" {
                entries.push(parse_version_entry(
                    Operation::ListObjectVersions,
                    reqwest::StatusCode::OK,
                    &root,
                    child,
                    &success.diagnostics,
                )?);
            }
        }
        let common_prefixes = common_prefixes_from_xml(
            Operation::ListObjectVersions,
            reqwest::StatusCode::OK,
            &root,
            &success.diagnostics,
        )?;
        let prefix = decode_optional_if_encoded(
            Operation::ListObjectVersions,
            &root,
            root.child_text_raw("Prefix"),
            success.diagnostics.clone(),
        )?;
        let key_marker = decode_optional_if_encoded(
            Operation::ListObjectVersions,
            &root,
            root.child_text_raw("KeyMarker"),
            success.diagnostics.clone(),
        )?;
        // Version ids and version-id markers are opaque and are not part of
        // encoding-type=url.
        let version_id_marker = root
            .child_text_raw("VersionIdMarker")
            .map(ToOwned::to_owned);
        let next_key_marker = decode_optional_if_encoded(
            Operation::ListObjectVersions,
            &root,
            root.child_text_raw("NextKeyMarker"),
            success.diagnostics.clone(),
        )?;
        let next_version_id_marker = root
            .child_text_raw("NextVersionIdMarker")
            .map(ToOwned::to_owned);
        let is_truncated = parse_listing_is_truncated(
            Operation::ListObjectVersions,
            &root,
            success.diagnostics.clone(),
        )?;
        // A truncated page must carry a non-empty NextKeyMarker; otherwise the
        // primary cursor is missing and traversal is stranded. The secondary
        // NextVersionIdMarker is optional: a page that ends with a grouped
        // CommonPrefixes entry has no version id to resume from, and OSS may
        // return an empty NextVersionIdMarker for that page. A key-only resume
        // is therefore valid and must not be rejected.
        if is_truncated && next_key_marker.as_deref().is_none_or(str::is_empty) {
            return Err(decode_unknown(
                Operation::ListObjectVersions,
                Some(reqwest::StatusCode::OK),
                success.diagnostics.clone(),
                "ListObjectVersions response is truncated but missing NextKeyMarker",
            ));
        }
        let delimiter = decode_optional_if_encoded(
            Operation::ListObjectVersions,
            &root,
            root.child_text_raw("Delimiter"),
            success.diagnostics.clone(),
        )?;
        Ok(ListObjectVersionsResponse {
            bucket: root
                .child_text("Name")
                .or_else(|| root.child_text("Bucket"))
                .unwrap_or(self.bucket)
                .to_owned(),
            prefix,
            key_marker,
            version_id_marker,
            next_key_marker,
            next_version_id_marker,
            delimiter,
            max_keys: root
                .child_text("MaxKeys")
                .and_then(|value| value.parse().ok())
                .unwrap_or(self.max_keys),
            is_truncated,
            entries,
            common_prefixes,
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::get_object`].
#[must_use = "call .send().await to download the object"]
pub struct GetObject<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    range: Option<(u64, Option<u64>)>,
    if_match: Option<ETag>,
    version_id: Option<String>,
}

impl<'a> GetObject<'a> {
    /// Request `bytes=start-end` (inclusive) or `bytes=start-` when `end` is
    /// `None`.
    pub fn range(mut self, start: u64, end: Option<u64>) -> Self {
        self.range = Some((start, end));
        self
    }

    /// Only succeed when the current ETag matches.
    pub fn if_match(mut self, etag: ETag) -> Self {
        self.if_match = Some(etag);
        self
    }

    /// Read a specific historical version via the optional `versionId` query
    /// parameter. Omitted means the current version.
    pub fn version_id(mut self, version_id: impl Into<String>) -> Self {
        self.version_id = Some(version_id.into());
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<GetObjectResponse, Error> {
        validate_bucket(Operation::GetObject, self.bucket)?;
        validate_key(Operation::GetObject, self.key)?;
        if let Some((start, Some(end))) = self.range {
            if end < start {
                return Err(Error::invalid(
                    Some(Operation::GetObject),
                    "range end must not be smaller than its start",
                ));
            }
        }
        if let Some(etag) = &self.if_match {
            if !etag.is_wire_safe() {
                return Err(Error::invalid(
                    Some(Operation::GetObject),
                    "if-match ETag must be non-empty and free of control characters",
                ));
            }
        }
        if let Some(version_id) = &self.version_id {
            check_version_id(version_id)
                .map_err(|message| Error::invalid(Some(Operation::GetObject), message))?;
        }
        let mut request = PreparedRequest::new(
            Operation::GetObject,
            Method::GET,
            self.bucket,
            Some(self.key),
        );
        if let Some(version_id) = &self.version_id {
            request.query("versionId", Some(version_id.clone()));
        }
        if let Some((start, end)) = self.range {
            let value = match end {
                Some(end) => format!("bytes={start}-{end}"),
                None => format!("bytes={start}-"),
            };
            request.header("range", value);
            request.additional_headers.push("range".to_owned());
        }
        if let Some(etag) = &self.if_match {
            request.header("if-match", etag.as_str());
            request.additional_headers.push("if-match".to_owned());
        }
        let success = self.client.execute_stream(request).await?;
        let headers = &success.headers;
        let content_length = header_string(headers, "content-length")
            .as_deref()
            .and_then(parse_u64);
        Ok(GetObjectResponse {
            http_status: success.status.as_u16(),
            content_length,
            content_range: header_string(headers, "content-range"),
            content_type: header_string(headers, "content-type"),
            etag: parse_etag(header_string(headers, "etag").as_deref()),
            last_modified: header_string(headers, "last-modified"),
            storage_class: header_string(headers, "x-oss-storage-class")
                .as_deref()
                .map(StorageClass::parse),
            crc64: header_string(headers, "x-oss-hash-crc64ecma")
                .as_deref()
                .and_then(parse_u64),
            version_id: header_string(headers, "x-oss-version-id"),
            accept_ranges: header_string(headers, "accept-ranges"),
            server_side_encryption: parse_encryption(headers),
            diagnostics: success.diagnostics.clone(),
            body: crate::client::ObjectStream::new(
                success.body,
                success.diagnostics,
                content_length,
            ),
        })
    }
}

/// Builder for [`Client::delete_object`].
#[must_use = "call .send().await to delete the object"]
pub struct DeleteObject<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
}

impl<'a> DeleteObject<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<DeleteObjectResponse, Error> {
        validate_bucket(Operation::DeleteObject, self.bucket)?;
        validate_key(Operation::DeleteObject, self.key)?;
        let mut request = PreparedRequest::new(
            Operation::DeleteObject,
            Method::DELETE,
            self.bucket,
            Some(self.key),
        );
        request.empty_success_body = true;
        let success = self.client.execute(request).await?;
        let headers = &success.headers;
        Ok(DeleteObjectResponse {
            bucket: self.bucket.to_owned(),
            key: self.key.to_owned(),
            version_id: header_string(headers, "x-oss-version-id"),
            delete_marker: header_string(headers, "x-oss-delete-marker")
                .as_deref()
                .map(|value| value.eq_ignore_ascii_case("true")),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::delete_multiple_objects`].
#[must_use = "call .send().await to delete the objects"]
pub struct DeleteMultipleObjects<'a> {
    client: &'a Client,
    bucket: &'a str,
    keys: Vec<String>,
    quiet: bool,
}

impl<'a> DeleteMultipleObjects<'a> {
    /// Ask for quiet mode: OSS returns an empty body. The successful request
    /// then confirms only that the batch was accepted.
    pub fn quiet(mut self, quiet: bool) -> Self {
        self.quiet = quiet;
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<DeleteMultipleObjectsResponse, Error> {
        validate_bucket(Operation::DeleteMultipleObjects, self.bucket)?;
        check_delete_keys(self.keys.len())
            .map_err(|message| Error::invalid(Some(Operation::DeleteMultipleObjects), message))?;
        for key in &self.keys {
            validate_key(Operation::DeleteMultipleObjects, key)?;
        }
        let body = delete_multiple_body(&self.keys, self.quiet);
        let mut request = PreparedRequest::new(
            Operation::DeleteMultipleObjects,
            Method::POST,
            self.bucket,
            None,
        );
        request.query("delete", None);
        // OSS verifies this exact digest against the exact body bytes.
        request.header("content-md5", base64_encode(&md5(&body)));
        request.header("content-type", "application/xml");
        request.body(UploadBody::bytes(body));
        let success = self.client.execute(request).await?;
        if success.body.is_empty() {
            if self.quiet {
                return Ok(DeleteMultipleObjectsResponse {
                    quiet: true,
                    deleted: Vec::new(),
                    errors: Vec::new(),
                    diagnostics: success.diagnostics,
                });
            }
            return Err(decode_unknown(
                Operation::DeleteMultipleObjects,
                Some(success.status),
                success.diagnostics,
                "DeleteMultipleObjects returned no verbose result body",
            ));
        }
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::DeleteMultipleObjects,
                Some(success.status),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "DeleteResult" {
            return Err(decode_unknown(
                Operation::DeleteMultipleObjects,
                Some(success.status),
                diagnostics,
                "unexpected DeleteMultipleObjects response document",
            ));
        }
        let mut deleted = Vec::new();
        for item in root.children_named("Deleted") {
            if let Some(key) = item.child_text_raw("Key") {
                deleted.push(decode_url_if_encoded(
                    Operation::DeleteMultipleObjects,
                    success.status,
                    &root,
                    key,
                    success.diagnostics.clone(),
                )?);
            }
        }
        let mut errors = Vec::new();
        for item in root.children_named("Error") {
            let Some(key) = item.child_text_raw("Key") else {
                continue;
            };
            let Some(code) = item.child_text("Code") else {
                continue;
            };
            errors.push(DeleteObjectError {
                // The key identifies what needs reconciliation; it is the exact
                // decoded value, never a redacted one.
                key: decode_url_if_encoded(
                    Operation::DeleteMultipleObjects,
                    success.status,
                    &root,
                    key,
                    success.diagnostics.clone(),
                )?,
                // Code and Message are service-controlled diagnostics and may
                // echo request credentials; scrub them with this request's
                // redactor (AccessKey id/secret, STS token, Authorization).
                code: success.scrub(code).unwrap_or_default(),
                message: success.scrub_opt(item.child_text_raw("Message").map(ToOwned::to_owned)),
            });
        }
        Ok(DeleteMultipleObjectsResponse {
            quiet: self.quiet,
            deleted,
            errors,
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::restore_object`].
#[must_use = "call .send().await to submit the restore request"]
pub struct RestoreObject<'a> {
    client: &'a Client,
    bucket: &'a str,
    key: &'a str,
    days: Option<u32>,
    tier: Option<RestoreTier>,
}

impl<'a> RestoreObject<'a> {
    /// Set the restore duration in days (1..=365).
    ///
    /// OSS documents 1-7 for Archive and 1-365 for Cold/Deep Cold Archive.
    /// This SDK enforces only the 1-365 union; the class-specific limit is
    /// application policy.
    pub fn days(mut self, days: u32) -> Self {
        self.days = Some(days);
        self
    }

    /// Set the Cold/Deep Cold Archive restore priority. Omitted means OSS's
    /// default (`Standard`).
    pub fn tier(mut self, tier: RestoreTier) -> Self {
        self.tier = Some(tier);
        self
    }

    /// Send the request. The SDK never retries.
    ///
    /// Returns [`RestoreOutcome::InProgress`] for the documented
    /// `409 RestoreAlreadyInProgress` response because an already-running
    /// restore is an expected state, not a failure; the request id stays in
    /// `diagnostics`.
    pub async fn send(self) -> Result<RestoreObjectResponse, Error> {
        validate_bucket(Operation::RestoreObject, self.bucket)?;
        validate_key(Operation::RestoreObject, self.key)?;
        let days = self.days.ok_or_else(|| {
            Error::invalid(Some(Operation::RestoreObject), "restore days is required")
        })?;
        check_restore_days(days)
            .map_err(|message| Error::invalid(Some(Operation::RestoreObject), message))?;
        let body = restore_body(days, self.tier);
        let mut request = PreparedRequest::new(
            Operation::RestoreObject,
            Method::POST,
            self.bucket,
            Some(self.key),
        );
        request.query("restore", None);
        request.header("content-type", "application/xml");
        request.empty_success_body = true;
        request.body(UploadBody::bytes(body));
        let success = match self.client.execute(request).await {
            Ok(success) => success,
            Err(Error::Service(service)) if service.is_restore_in_progress() => {
                return Ok(RestoreObjectResponse {
                    bucket: self.bucket.to_owned(),
                    key: self.key.to_owned(),
                    outcome: RestoreOutcome::InProgress,
                    priority: None,
                    version_id: None,
                    diagnostics: diagnostics_from_service(&service),
                });
            }
            Err(error) => return Err(error),
        };
        let headers = &success.headers;
        let outcome = if success.status == reqwest::StatusCode::ACCEPTED {
            RestoreOutcome::Started
        } else {
            RestoreOutcome::AlreadyRestored
        };
        Ok(RestoreObjectResponse {
            bucket: self.bucket.to_owned(),
            key: self.key.to_owned(),
            outcome,
            priority: header_string(headers, "x-oss-object-restore-priority")
                .as_deref()
                .and_then(parse_restore_tier),
            version_id: header_string(headers, "x-oss-version-id"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Builder for [`Client::list_multipart_uploads`].
#[must_use = "call .send().await to list multipart uploads"]
pub struct ListMultipartUploads<'a> {
    client: &'a Client,
    bucket: &'a str,
    prefix: Option<String>,
    key_marker: Option<String>,
    upload_id_marker: Option<String>,
    max_uploads: u32,
}

impl<'a> ListMultipartUploads<'a> {
    /// Only return uploads whose keys start with `prefix`.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Continue after this key. OSS pagination uses both markers together.
    pub fn key_marker(mut self, key_marker: impl Into<String>) -> Self {
        self.key_marker = Some(key_marker.into());
        self
    }

    /// Continue after this upload id. Send it with the matching key marker.
    pub fn upload_id_marker(mut self, upload_id_marker: impl Into<String>) -> Self {
        self.upload_id_marker = Some(upload_id_marker.into());
        self
    }

    /// Set `max-uploads` (1..=1000; default 1000).
    pub fn max_uploads(mut self, max_uploads: u32) -> Self {
        self.max_uploads = max_uploads;
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<ListMultipartUploadsResponse, Error> {
        validate_bucket(Operation::ListMultipartUploads, self.bucket)?;
        if let Some(prefix) = &self.prefix {
            check_prefix(prefix).map_err(|message| {
                Error::invalid(Some(Operation::ListMultipartUploads), message)
            })?;
        }
        if let Some(key_marker) = &self.key_marker {
            check_key_marker(key_marker).map_err(|message| {
                Error::invalid(Some(Operation::ListMultipartUploads), message)
            })?;
        }
        if let Some(upload_id_marker) = &self.upload_id_marker {
            check_upload_id(upload_id_marker).map_err(|message| {
                Error::invalid(Some(Operation::ListMultipartUploads), message)
            })?;
        }
        check_max_keys(self.max_uploads)
            .map_err(|message| Error::invalid(Some(Operation::ListMultipartUploads), message))?;
        let mut request = PreparedRequest::new(
            Operation::ListMultipartUploads,
            Method::GET,
            self.bucket,
            None,
        );
        request.query("uploads", None);
        request.query("encoding-type", Some("url".to_owned()));
        request.query("max-uploads", Some(self.max_uploads.to_string()));
        if let Some(prefix) = &self.prefix {
            if !prefix.is_empty() {
                request.query("prefix", Some(prefix.clone()));
            }
        }
        if let Some(key_marker) = &self.key_marker {
            request.query("key-marker", Some(key_marker.clone()));
        }
        if let Some(upload_id_marker) = &self.upload_id_marker {
            request.query("upload-id-marker", Some(upload_id_marker.clone()));
        }
        let success = self.client.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = xml::parse(&success.body).map_err(|error| {
            decode_unknown(
                Operation::ListMultipartUploads,
                Some(reqwest::StatusCode::OK),
                diagnostics.clone(),
                error.message(),
            )
        })?;
        if root.name != "ListMultipartUploadsResult" {
            return Err(decode_unknown(
                Operation::ListMultipartUploads,
                Some(reqwest::StatusCode::OK),
                diagnostics,
                "unexpected ListMultipartUploads response document",
            ));
        }
        let mut uploads = Vec::new();
        for upload in root.children_named("Upload") {
            let Some(key) = upload.child_text_raw("Key") else {
                return Err(decode_unknown(
                    Operation::ListMultipartUploads,
                    Some(reqwest::StatusCode::OK),
                    success.diagnostics.clone(),
                    "ListMultipartUploads returned an upload without a Key",
                ));
            };
            let Some(upload_id) = upload.child_text_raw("UploadId") else {
                return Err(decode_unknown(
                    Operation::ListMultipartUploads,
                    Some(reqwest::StatusCode::OK),
                    success.diagnostics.clone(),
                    "ListMultipartUploads returned an upload without an UploadId",
                ));
            };
            uploads.push(MultipartUploadSummary {
                key: decode_url_if_encoded(
                    Operation::ListMultipartUploads,
                    reqwest::StatusCode::OK,
                    &root,
                    key,
                    success.diagnostics.clone(),
                )?,
                upload_id: upload_id.to_owned(),
                initiated: upload.child_text("Initiated").map(ToOwned::to_owned),
                storage_class: upload.child_text("StorageClass").map(StorageClass::parse),
            });
        }
        let mut common_prefixes = Vec::new();
        for common in root.children_named("CommonPrefixes") {
            if let Some(prefix) = common.child_text_raw("Prefix") {
                common_prefixes.push(decode_url_if_encoded(
                    Operation::ListMultipartUploads,
                    reqwest::StatusCode::OK,
                    &root,
                    prefix,
                    success.diagnostics.clone(),
                )?);
            }
        }
        Ok(ListMultipartUploadsResponse {
            bucket: root.child_text("Bucket").unwrap_or(self.bucket).to_owned(),
            prefix: decode_optional_if_encoded(
                Operation::ListMultipartUploads,
                &root,
                root.child_text_raw("Prefix"),
                success.diagnostics.clone(),
            )?,
            delimiter: decode_optional_if_encoded(
                Operation::ListMultipartUploads,
                &root,
                root.child_text_raw("Delimiter"),
                success.diagnostics.clone(),
            )?,
            key_marker: decode_optional_if_encoded(
                Operation::ListMultipartUploads,
                &root,
                root.child_text_raw("KeyMarker"),
                success.diagnostics.clone(),
            )?,
            upload_id_marker: root.child_text_raw("UploadIdMarker").map(ToOwned::to_owned),
            next_key_marker: decode_optional_if_encoded(
                Operation::ListMultipartUploads,
                &root,
                root.child_text_raw("NextKeyMarker"),
                success.diagnostics.clone(),
            )?,
            next_upload_id_marker: root
                .child_text_raw("NextUploadIdMarker")
                .map(ToOwned::to_owned),
            max_uploads: root
                .child_text("MaxUploads")
                .and_then(|value| value.parse().ok())
                .unwrap_or(self.max_uploads),
            is_truncated: root
                .child_text("IsTruncated")
                .is_some_and(|value| value.eq_ignore_ascii_case("true")),
            uploads,
            common_prefixes,
            diagnostics: success.diagnostics,
        })
    }
}

fn check_delimiter(delimiter: &str) -> Result<(), String> {
    if delimiter.is_empty() {
        return Err("delimiter must not be empty".into());
    }
    if delimiter.len() > 8 || delimiter.bytes().any(|byte| byte < 0x20) {
        return Err("delimiter must be a short, control-free string".into());
    }
    Ok(())
}

/// Validate a `delimiter` for the two new native listings that always
/// request `encoding-type=url`.
///
/// The official ListObjects and ListObjectVersions contract explicitly permits
/// a `delimiter` containing characters XML 1.0 cannot represent when
/// `encoding-type` is specified. Only the non-empty requirement and the
/// existing short-delimiter policy remain; control characters are no longer
/// rejected here so the value round-trips via percent encoding.
fn check_encoded_delimiter(delimiter: &str) -> Result<(), String> {
    if delimiter.is_empty() {
        return Err("delimiter must not be empty".into());
    }
    if delimiter.len() > 8 {
        return Err("delimiter must be a short string".into());
    }
    Ok(())
}

fn check_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("continuation token must not be empty".into());
    }
    if token.len() > 8192
        || token
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7f || byte == b' ')
    {
        return Err("continuation token must be printable ASCII without spaces".into());
    }
    Ok(())
}

fn diagnostics_from_service(service: &crate::error::ServiceError) -> Diagnostics {
    Diagnostics {
        request_id: service.request_id.clone(),
        host_id: service.host_id.clone(),
        ec: service.ec.clone(),
        server_time_ms: service.server_time_ms,
        ..Diagnostics::default()
    }
}

fn delete_multiple_body(keys: &[String], quiet: bool) -> Vec<u8> {
    let mut body = String::from("<Delete><Quiet>");
    body.push_str(if quiet { "true" } else { "false" });
    body.push_str("</Quiet>");
    for key in keys {
        body.push_str("<Object><Key>");
        body.push_str(&escape_xml_text(key));
        body.push_str("</Key></Object>");
    }
    body.push_str("</Delete>");
    body.into_bytes()
}

fn restore_body(days: u32, tier: Option<RestoreTier>) -> Vec<u8> {
    let mut body = format!("<RestoreRequest><Days>{days}</Days>");
    if let Some(tier) = tier {
        body.push_str("<JobParameters><Tier>");
        body.push_str(tier.as_str());
        body.push_str("</Tier></JobParameters>");
    }
    body.push_str("</RestoreRequest>");
    body.into_bytes()
}

fn parse_etag(value: Option<&str>) -> Option<ETag> {
    value.and_then(|value| ETag::parse(value).ok())
}

fn parse_encryption(headers: &HeaderMap) -> Option<ServerSideEncryption> {
    let algorithm = header_string(headers, "x-oss-server-side-encryption")?;
    let key_id = header_string(headers, "x-oss-server-side-encryption-key-id");
    Some(ServerSideEncryption::parse(&algorithm, key_id))
}

fn parse_u64(value: &str) -> Option<u64> {
    value.trim().parse().ok()
}

fn validate_parts(parts: &[CompletedPart]) -> Result<(), Error> {
    if parts.is_empty() {
        return Err(Error::invalid(
            Some(Operation::CompleteMultipartUpload),
            "at least one completed part is required",
        ));
    }
    let mut previous = 0u32;
    for part in parts {
        check_part_number(part.part_number)
            .map_err(|message| Error::invalid(Some(Operation::CompleteMultipartUpload), message))?;
        if part.part_number <= previous {
            return Err(Error::invalid(
                Some(Operation::CompleteMultipartUpload),
                "completed parts must be unique and strictly ascending",
            ));
        }
        previous = part.part_number;
        if !part.etag.is_wire_safe() {
            return Err(Error::invalid(
                Some(Operation::CompleteMultipartUpload),
                "completed part ETags must be non-empty and free of control characters",
            ));
        }
    }
    Ok(())
}

fn escape_xml_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            // Quotes are legal in element text and OSS examples keep the ETag
            // quotes literal, so they are left untouched.
            _ => out.push(character),
        }
    }
    out
}

fn complete_body(parts: &[CompletedPart]) -> Vec<u8> {
    let mut body = String::from("<CompleteMultipartUpload>");
    for part in parts {
        body.push_str("<Part><PartNumber>");
        body.push_str(&part.part_number.to_string());
        body.push_str("</PartNumber><ETag>");
        body.push_str(&escape_xml_text(part.etag.as_str()));
        body.push_str("</ETag></Part>");
    }
    body.push_str("</CompleteMultipartUpload>");
    body.into_bytes()
}

fn decode_url_if_encoded(
    operation: Operation,
    status: reqwest::StatusCode,
    root: &xml::Node,
    key: &str,
    diagnostics: Diagnostics,
) -> Result<String, Error> {
    // Only decode when OSS explicitly says it URL-encoded the value, matching
    // the documented `encoding-type=url` / `url2` contract. Percent decoding
    // never treats `+` as space.
    let encoded = root.child_text("EncodingType").is_some_and(|value| {
        value.eq_ignore_ascii_case("url") || value.eq_ignore_ascii_case("url2")
    });
    if encoded {
        percent_decode(key).map_err(|message| {
            Error::OutcomeUnknown(Box::new(crate::error::OutcomeUnknown::new(
                operation,
                crate::error::UnknownPhase::Decode,
                Some(status.as_u16()),
                diagnostics,
                message,
                None,
            )))
        })
    } else {
        Ok(key.to_owned())
    }
}

fn decode_optional_if_encoded(
    operation: Operation,
    root: &xml::Node,
    value: Option<&str>,
    diagnostics: Diagnostics,
) -> Result<Option<String>, Error> {
    match value {
        Some(value) => Ok(Some(decode_url_if_encoded(
            operation,
            reqwest::StatusCode::OK,
            root,
            value,
            diagnostics,
        )?)),
        None => Ok(None),
    }
}

fn parse_object_summary(
    operation: Operation,
    status: reqwest::StatusCode,
    root: &xml::Node,
    contents: &xml::Node,
    diagnostics: &Diagnostics,
) -> Result<ObjectSummary, Error> {
    let Some(key) = contents.child_text_raw("Key") else {
        return Err(decode_unknown(
            operation,
            Some(status),
            diagnostics.clone(),
            "listing returned an object without a Key",
        ));
    };
    Ok(ObjectSummary {
        key: decode_url_if_encoded(operation, status, root, key, diagnostics.clone())?,
        last_modified: contents.child_text("LastModified").map(ToOwned::to_owned),
        etag: contents
            .child_text("ETag")
            .and_then(|value| ETag::parse(value).ok()),
        size: contents.child_text("Size").and_then(parse_u64),
        storage_class: contents.child_text("StorageClass").map(StorageClass::parse),
        restore_info: contents.child_text("RestoreInfo").map(parse_restore_info),
    })
}

fn common_prefixes_from_xml(
    operation: Operation,
    status: reqwest::StatusCode,
    root: &xml::Node,
    diagnostics: &Diagnostics,
) -> Result<Vec<String>, Error> {
    let mut common_prefixes = Vec::new();
    for common in root.children_named("CommonPrefixes") {
        if let Some(prefix) = common.child_text_raw("Prefix") {
            common_prefixes.push(decode_url_if_encoded(
                operation,
                status,
                root,
                prefix,
                diagnostics.clone(),
            )?);
        }
    }
    Ok(common_prefixes)
}

fn parse_optional_bool(value: &str) -> Option<bool> {
    if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// Parse the required `IsTruncated` element of a native listing.
///
/// OSS documents exactly `true` or `false`. For ListObjects and
/// ListObjectVersions a missing or unrecognized value is a malformed success
/// document: coercing it to `false` would silently hide a truncated page and
/// strand the caller's traversal. ListObjectsV2 keeps its existing tolerant
/// parse, so this helper is used only by the two native listing operations.
fn parse_listing_is_truncated(
    operation: Operation,
    root: &xml::Node,
    diagnostics: Diagnostics,
) -> Result<bool, Error> {
    let Some(value) = root.child_text("IsTruncated") else {
        return Err(decode_unknown(
            operation,
            Some(reqwest::StatusCode::OK),
            diagnostics,
            "listing response is missing IsTruncated",
        ));
    };
    parse_optional_bool(value).ok_or_else(|| {
        decode_unknown(
            operation,
            Some(reqwest::StatusCode::OK),
            diagnostics,
            "listing response IsTruncated is not true or false",
        )
    })
}

fn parse_version_entry(
    operation: Operation,
    status: reqwest::StatusCode,
    root: &xml::Node,
    node: &xml::Node,
    diagnostics: &Diagnostics,
) -> Result<ObjectVersionEntry, Error> {
    let Some(key) = node.child_text_raw("Key") else {
        return Err(decode_unknown(
            operation,
            Some(status),
            diagnostics.clone(),
            "ListObjectVersions returned an entry without a Key",
        ));
    };
    let key = decode_url_if_encoded(operation, status, root, key, diagnostics.clone())?;
    // Version ids are opaque and are not part of encoding-type=url, so they
    // are retained exactly rather than percent-decoded.
    let version_id = node.child_text_raw("VersionId").map(ToOwned::to_owned);
    let is_latest = node.child_text("IsLatest").and_then(parse_optional_bool);
    let last_modified = node.child_text("LastModified").map(ToOwned::to_owned);
    if node.name == "DeleteMarker" {
        return Ok(ObjectVersionEntry::DeleteMarker(DeleteMarker {
            key,
            version_id,
            is_latest,
            last_modified,
        }));
    }
    Ok(ObjectVersionEntry::Version(ObjectVersion {
        key,
        version_id,
        is_latest,
        last_modified,
        etag: node
            .child_text("ETag")
            .and_then(|value| ETag::parse(value).ok()),
        size: node.child_text("Size").and_then(parse_u64),
        storage_class: node
            .child_text("StorageClass")
            .map(parse_version_storage_class),
        restore_info: node.child_text("RestoreInfo").map(parse_restore_info),
    }))
}

/// Parse the `StorageClass` element of `ListObjectVersions`.
///
/// The official version-listing example for a bucket that never enabled
/// versioning returns the S3-compatible uppercase `<StorageClass>STANDARD</StorageClass>`,
/// while the versioned examples return `Standard`; both denote the same OSS
/// Standard class. Only this version-listing parser accepts the uppercase
/// alias. [`StorageClass::parse`] and every other listing keep their existing
/// exact wire values, so this is a local compatibility mapping rather than a
/// broad change.
fn parse_version_storage_class(value: &str) -> StorageClass {
    if value.trim() == "STANDARD" {
        StorageClass::Standard
    } else {
        StorageClass::parse(value)
    }
}

fn collect_metadata(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    for (name, value) in headers {
        if let Some(suffix) = name.as_str().strip_prefix("x-oss-meta-") {
            metadata.insert(
                suffix.to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            );
        }
    }
    metadata
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_class_covers_oss_classes() {
        assert_eq!(StorageClass::DeepColdArchive.as_str(), "DeepColdArchive");
        assert_eq!(
            StorageClass::parse("ColdArchive"),
            StorageClass::ColdArchive
        );
        assert_eq!(
            StorageClass::parse("DeepColdArchive"),
            StorageClass::DeepColdArchive
        );
        assert_eq!(StorageClass::parse("bucket-class"), StorageClass::Unknown);
    }

    #[test]
    fn completed_parts_must_be_ascending_and_unique() {
        let ok = vec![
            CompletedPart::new(1, "\"a\""),
            CompletedPart::new(5, "\"b\""),
        ];
        assert!(validate_parts(&ok).is_ok());
        let duplicate = vec![
            CompletedPart::new(1, "\"a\""),
            CompletedPart::new(1, "\"b\""),
        ];
        assert!(validate_parts(&duplicate).is_err());
        let descending = vec![
            CompletedPart::new(5, "\"a\""),
            CompletedPart::new(1, "\"b\""),
        ];
        assert!(validate_parts(&descending).is_err());
        assert!(validate_parts(&[]).is_err());
    }

    #[test]
    fn complete_body_escapes_etags() {
        let body = String::from_utf8(complete_body(&[CompletedPart::new(2, "\"a&b\"")])).unwrap();
        assert_eq!(
            body,
            "<CompleteMultipartUpload><Part><PartNumber>2</PartNumber><ETag>\"a&amp;b\"</ETag></Part></CompleteMultipartUpload>"
        );
    }

    #[test]
    fn restore_info_parses_in_progress_and_restored_with_comma_date() {
        let in_progress = parse_restore_info("ongoing-request=\"true\"");
        assert_eq!(in_progress.state, RestoreState::InProgress);
        assert!(in_progress.expiry.is_none());
        assert_eq!(in_progress.raw, "ongoing-request=\"true\"");

        let restored = parse_restore_info(
            "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\"",
        );
        assert_eq!(restored.state, RestoreState::Restored);
        assert_eq!(
            restored.expiry.as_deref(),
            Some("Fri, 21 Dec 2012 00:00:00 GMT")
        );

        let unknown = parse_restore_info("something else");
        assert_eq!(unknown.state, RestoreState::Unknown);
        assert_eq!(unknown.raw, "something else");

        let malformed_flag = parse_restore_info("ongoing-request=\"maybe\"");
        assert_eq!(malformed_flag.state, RestoreState::Unknown);
        assert_eq!(malformed_flag.raw, "ongoing-request=\"maybe\"");

        // `Restored` requires the expiry that OSS documents for the completed
        // state. Missing, empty, or unparseable expiry stays Unknown so a
        // caller never treats an object as readable indefinitely.
        for malformed in [
            "ongoing-request=\"false\"",
            "ongoing-request=\"false\", expiry-date=\"\"",
            "ongoing-request=\"false\", expiry-date=\"not-a-date\"",
            "ongoing-request=\"false\", expiry-date=\"Fri, 32 Dec 2012 00:00:00 GMT\"",
            "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00\"",
            "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00 XYZ\"",
        ] {
            let info = parse_restore_info(malformed);
            assert_eq!(info.state, RestoreState::Unknown, "value {malformed:?}");
            assert!(info.expiry.is_none(), "value {malformed:?}");
            assert_eq!(info.raw, malformed);
        }
    }

    #[test]
    fn delete_multiple_body_is_exact_and_escaped() {
        let body = delete_multiple_body(&["a&b".into(), "dir/c d".into()], false);
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "<Delete><Quiet>false</Quiet><Object><Key>a&amp;b</Key></Object><Object><Key>dir/c d</Key></Object></Delete>"
        );
        let body = delete_multiple_body(&["k".into()], true);
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "<Delete><Quiet>true</Quiet><Object><Key>k</Key></Object></Delete>"
        );
    }

    #[test]
    fn restore_body_includes_tier_only_when_set() {
        assert_eq!(
            String::from_utf8(restore_body(2, None)).unwrap(),
            "<RestoreRequest><Days>2</Days></RestoreRequest>"
        );
        assert_eq!(
            String::from_utf8(restore_body(
                30,
                Some(RestoreTier::Expedited),
            ))
            .unwrap(),
            "<RestoreRequest><Days>30</Days><JobParameters><Tier>Expedited</Tier></JobParameters></RestoreRequest>"
        );
    }

    #[test]
    fn object_acl_parse_is_exact_and_never_falls_back_to_default() {
        assert_eq!(ObjectAcl::parse("default"), ObjectAcl::Default);
        assert_eq!(ObjectAcl::parse("private"), ObjectAcl::Private);
        assert_eq!(ObjectAcl::parse("public-read"), ObjectAcl::PublicRead);
        assert_eq!(
            ObjectAcl::parse("public-read-write"),
            ObjectAcl::PublicReadWrite
        );
        assert_eq!(ObjectAcl::parse(" public-read "), ObjectAcl::PublicRead);

        for value in [
            "authenticated-read",
            "PUBLIC-READ",
            "Private",
            "Default",
            "",
            " ",
            "public-read-write-extra",
        ] {
            let acl = ObjectAcl::parse(value);
            assert_eq!(acl, ObjectAcl::Unknown, "value {value:?}");
            assert_ne!(acl, ObjectAcl::Default, "value {value:?}");
        }
    }

    #[test]
    fn object_acl_xml_requires_one_grant_and_keeps_unknown_raw() {
        let diagnostics = crate::error::Diagnostics::default();
        let root = xml::parse(
            br#"<AccessControlPolicy xmlns="https://example.test/">
                <Owner><ID>owner-1</ID><DisplayName>owner name</DisplayName></Owner>
                <AccessControlList><Grant>public-read </Grant></AccessControlList>
            </AccessControlPolicy>"#,
        )
        .unwrap();
        let parsed = parse_object_acl(&root, reqwest::StatusCode::OK, diagnostics.clone()).unwrap();
        assert_eq!(parsed.acl, ObjectAcl::PublicRead);
        assert!(parsed.raw_acl.is_none());
        assert_eq!(parsed.owner_id.as_deref(), Some("owner-1"));
        assert_eq!(parsed.owner_display_name.as_deref(), Some("owner name"));

        let root = xml::parse(
            br#"<AccessControlPolicy><AccessControlList><Grant>authenticated-read</Grant></AccessControlList></AccessControlPolicy>"#,
        )
        .unwrap();
        let parsed = parse_object_acl(&root, reqwest::StatusCode::OK, diagnostics.clone()).unwrap();
        assert_eq!(parsed.acl, ObjectAcl::Unknown);
        assert_ne!(parsed.acl, ObjectAcl::Default);
        assert_eq!(parsed.raw_acl.as_deref(), Some("authenticated-read"));

        for malformed in [
            r#"<AccessControlPolicy><Owner><ID>owner-1</ID></Owner></AccessControlPolicy>"#,
            r#"<AccessControlPolicy><AccessControlList><Grant> </Grant></AccessControlList></AccessControlPolicy>"#,
            r#"<AccessControlPolicy><AccessControlList><Grant>private</Grant><Grant>public-read</Grant></AccessControlList></AccessControlPolicy>"#,
            r#"<AccessControlPolicy><AccessControlList><Grant><Name>private</Name></Grant></AccessControlList></AccessControlPolicy>"#,
            r#"<AccessControlPolicyX><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicyX>"#,
            r#"<AccessControlPolicy>junk<AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>"#,
            r#"<AccessControlPolicy><AccessControlList>junk<Grant>private</Grant></AccessControlList></AccessControlPolicy>"#,
        ] {
            let root = xml::parse(malformed.as_bytes()).unwrap();
            match parse_object_acl(&root, reqwest::StatusCode::OK, diagnostics.clone()) {
                Err(Error::OutcomeUnknown(unknown)) => {
                    assert_eq!(unknown.operation, Operation::GetObjectAcl);
                    assert_eq!(unknown.phase, crate::error::UnknownPhase::Decode);
                    assert_eq!(unknown.http_status, Some(200));
                    assert!(!unknown.may_have_applied);
                }
                other => panic!("expected a decode error for {malformed:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn copy_metadata_snapshot_is_exact_and_never_partial() {
        let mut headers = HeaderMap::new();
        let sha256 = "a".repeat(64);
        for (name, value) in [
            ("content-type", "text/plain; charset=utf-8"),
            ("content-language", "zh-CN"),
            ("content-encoding", "gzip"),
            ("content-disposition", "attachment; filename=\"report.txt\""),
            ("cache-control", "max-age=3600, public"),
            ("expires", "Wed, 21 Oct 2037 07:28:00 GMT"),
            ("x-oss-meta-sha256", sha256.as_str()),
            ("x-oss-meta-Attempt-Token", "token-1"),
        ] {
            headers.append(
                name.parse::<reqwest::header::HeaderName>().unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        let metadata = replayable_copy_metadata(&headers).unwrap();
        assert_eq!(
            metadata.content_type.as_deref(),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(metadata.content_language.as_deref(), Some("zh-CN"));
        assert_eq!(metadata.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(
            metadata.content_disposition.as_deref(),
            Some("attachment; filename=\"report.txt\"")
        );
        assert_eq!(
            metadata.cache_control.as_deref(),
            Some("max-age=3600, public")
        );
        assert_eq!(
            metadata.expires.as_deref(),
            Some("Wed, 21 Oct 2037 07:28:00 GMT")
        );
        assert_eq!(
            metadata.metadata.get("sha256").map(String::as_str),
            Some(sha256.as_str())
        );
        assert_eq!(
            metadata.metadata.get("attempt-token").map(String::as_str),
            Some("token-1")
        );

        // Exact equality is available for before/after HEAD comparisons.
        assert_eq!(metadata, metadata.clone());
    }

    #[test]
    fn copy_metadata_rejects_ambiguous_or_unrepresentable_head_observations() {
        let base = |headers: &mut HeaderMap| {
            headers.append("content-type", HeaderValue::from_str("text/plain").unwrap());
        };

        // x-oss-persistent-headers carries custom headers that CopyObject has
        // no documented request-header form for.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-persistent-headers",
            HeaderValue::from_str("key1:dmFsdWU=").unwrap(),
        );
        assert_eq!(replayable_copy_metadata(&headers), None);

        // Custom persistent metadata can also be returned as an individual
        // header with no bundle (developer.aliyun.com/article/499171).
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append("myheader1", HeaderValue::from_str("myvalue1").unwrap());
        assert_eq!(replayable_copy_metadata(&headers), None);

        // Duplicate user-metadata names are ambiguous; one value cannot be
        // replayed without dropping the other.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append("x-oss-meta-tag", HeaderValue::from_str("one").unwrap());
        headers.append("x-oss-meta-tag", HeaderValue::from_str("two").unwrap());
        assert_eq!(replayable_copy_metadata(&headers), None);

        // Duplicate standard metadata headers are equally ambiguous.
        let mut headers = HeaderMap::new();
        headers.append("cache-control", HeaderValue::from_str("no-cache").unwrap());
        headers.append("cache-control", HeaderValue::from_str("max-age=1").unwrap());
        assert_eq!(replayable_copy_metadata(&headers), None);

        // An empty x-oss-meta- suffix is not a user metadata name.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append("x-oss-meta-", HeaderValue::from_str("value").unwrap());
        assert_eq!(replayable_copy_metadata(&headers), None);

        // Invalid UTF-8 header bytes cannot be represented losslessly as a
        // String, so they are not advertised as replayable.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-meta-bad",
            HeaderValue::from_bytes(&[0xc3, 0x28]).unwrap(),
        );
        assert_eq!(replayable_copy_metadata(&headers), None);
    }

    #[test]
    fn copy_metadata_gates_on_exactly_replayable_encryption() {
        let base = |headers: &mut HeaderMap| {
            headers.append("content-type", HeaderValue::from_str("text/plain").unwrap());
        };

        // Plaintext: no encryption headers at all is a supported, exact
        // observation.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        assert!(replayable_copy_metadata(&headers).is_some());

        // AES256 without a key id is supported; there is no key id to lose.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-server-side-encryption",
            HeaderValue::from_static("AES256"),
        );
        assert!(replayable_copy_metadata(&headers).is_some());

        // KMS with one exact, non-empty key id is supported.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-server-side-encryption",
            HeaderValue::from_static("KMS"),
        );
        headers.append(
            "x-oss-server-side-encryption-key-id",
            HeaderValue::from_static("kms-key-1"),
        );
        assert!(replayable_copy_metadata(&headers).is_some());

        // A raw algorithm that only matches after trimming is not the wire
        // value the ordinary parser and COPY request use.
        for raw in [" AES256 ", "AES256\t", "\tAES256"] {
            let mut headers = HeaderMap::new();
            base(&mut headers);
            headers.append(
                "x-oss-server-side-encryption",
                HeaderValue::from_str(raw).unwrap(),
            );
            assert_eq!(replayable_copy_metadata(&headers), None, "{raw:?}");
        }

        // The ordinary parser truncates before trimming; padding past the cap
        // can hide the algorithm while the trimmed raw text still looks valid.
        let padded_algorithm = format!("{}AES256", "\u{a0}".repeat(1024));
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-server-side-encryption",
            HeaderValue::from_bytes(padded_algorithm.as_bytes()).unwrap(),
        );
        assert_eq!(replayable_copy_metadata(&headers), None);

        // A KMS key id is replayed verbatim; raw/parsed differences such as
        // trimming, internal control filtering, or parser truncation would
        // copy a different key.
        for raw in [
            " key-1 ".to_owned(),
            "key-\tid".to_owned(),
            "k".repeat(1025),
        ] {
            let mut headers = HeaderMap::new();
            base(&mut headers);
            headers.append(
                "x-oss-server-side-encryption",
                HeaderValue::from_static("KMS"),
            );
            headers.append(
                "x-oss-server-side-encryption-key-id",
                HeaderValue::from_str(&raw).unwrap(),
            );
            assert_eq!(replayable_copy_metadata(&headers), None, "{raw:?}");
        }

        // The parser cap itself is not a mismatch when the raw id is exactly
        // the parsed id and sends unchanged.
        let max_key_id = "k".repeat(1024);
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-server-side-encryption",
            HeaderValue::from_static("KMS"),
        );
        headers.append(
            "x-oss-server-side-encryption-key-id",
            HeaderValue::from_str(&max_key_id).unwrap(),
        );
        assert!(replayable_copy_metadata(&headers).is_some());

        // An orphan key id has no algorithm binding it; ordinary HEAD would
        // lose it, so no replay snapshot is offered.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-server-side-encryption-key-id",
            HeaderValue::from_static("kms-key-1"),
        );
        assert_eq!(replayable_copy_metadata(&headers), None);

        // AES256 with a key id would silently drop the key id on replay.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-server-side-encryption",
            HeaderValue::from_static("AES256"),
        );
        headers.append(
            "x-oss-server-side-encryption-key-id",
            HeaderValue::from_static("kms-key-1"),
        );
        assert_eq!(replayable_copy_metadata(&headers), None);

        // KMS without a key id cannot be reproduced exactly.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-server-side-encryption",
            HeaderValue::from_static("KMS"),
        );
        assert_eq!(replayable_copy_metadata(&headers), None);

        // An empty encryption header is ambiguous presence, not plaintext.
        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append("x-oss-server-side-encryption", HeaderValue::from_static(""));
        assert_eq!(replayable_copy_metadata(&headers), None);

        let mut headers = HeaderMap::new();
        base(&mut headers);
        headers.append(
            "x-oss-server-side-encryption",
            HeaderValue::from_static("KMS"),
        );
        headers.append(
            "x-oss-server-side-encryption-key-id",
            HeaderValue::from_static(""),
        );
        assert_eq!(replayable_copy_metadata(&headers), None);

        // Duplicate encryption headers are ambiguous; ordinary HEAD keeps only
        // the first value.
        for duplicate in [
            "x-oss-server-side-encryption",
            "x-oss-server-side-encryption-key-id",
        ] {
            let mut headers = HeaderMap::new();
            base(&mut headers);
            headers.append(
                "x-oss-server-side-encryption",
                HeaderValue::from_static("KMS"),
            );
            headers.append(
                "x-oss-server-side-encryption-key-id",
                HeaderValue::from_static("kms-key-1"),
            );
            headers.append(duplicate, HeaderValue::from_static("duplicate"));
            assert_eq!(replayable_copy_metadata(&headers), None, "{duplicate}");
        }

        // Non-UTF-8 encryption bytes cannot be observed exactly.
        for undecodable in [
            "x-oss-server-side-encryption",
            "x-oss-server-side-encryption-key-id",
        ] {
            let mut headers = HeaderMap::new();
            base(&mut headers);
            headers.append(
                "x-oss-server-side-encryption",
                HeaderValue::from_static("KMS"),
            );
            headers.append(
                "x-oss-server-side-encryption-key-id",
                HeaderValue::from_static("kms-key-1"),
            );
            headers.append(undecodable, HeaderValue::from_bytes(&[0xc3, 0x28]).unwrap());
            assert_eq!(replayable_copy_metadata(&headers), None, "{undecodable}");
        }

        // Server-side data encryption is a separate manual path; any
        // presence, including an empty value, declines the replay snapshot.
        for value in ["SM4", ""] {
            let mut headers = HeaderMap::new();
            base(&mut headers);
            headers.append(
                "x-oss-server-side-data-encryption",
                HeaderValue::from_str(value).unwrap(),
            );
            assert_eq!(replayable_copy_metadata(&headers), None);
        }

        // Algorithms outside the supported replay set are unsupported even
        // when ordinary HEAD models them faithfully.
        for value in ["SM4", "custom"] {
            let mut headers = HeaderMap::new();
            base(&mut headers);
            headers.append(
                "x-oss-server-side-encryption",
                HeaderValue::from_str(value).unwrap(),
            );
            assert_eq!(replayable_copy_metadata(&headers), None, "{value}");
        }
    }

    #[test]
    fn check_encoded_prefix_allows_xml_inexpressible_chars() {
        // Control chars and percent-encoded literal allowed (max 1023 bytes).
        assert!(check_encoded_prefix("").is_ok());
        assert!(check_encoded_prefix("ctl\u{1}%2F").is_ok());
        assert!(check_encoded_prefix(&"p".repeat(1023)).is_ok());
        assert!(check_encoded_prefix(&"p".repeat(1024)).is_err());
        assert!(check_encoded_prefix("/abs").is_err());
        // The legacy check_prefix still rejects controls.
        assert!(check_prefix("ctl\u{1}%2F").is_err());
    }

    #[test]
    fn check_encoded_delimiter_allows_xml_inexpressible_chars() {
        assert!(check_encoded_delimiter("\u{1}").is_ok());
        assert!(check_encoded_delimiter("short").is_ok());
        assert!(check_encoded_delimiter("").is_err());
        assert!(check_encoded_delimiter(&"d".repeat(9)).is_err());
        // The legacy check_delimiter still rejects controls.
        assert!(check_delimiter("\u{1}").is_err());
    }

    #[test]
    fn parse_listing_is_truncated_rejects_missing_and_invalid() {
        let diag = Diagnostics::default();
        let missing = xml::parse(b"<ListBucketResult/>").unwrap();
        assert!(
            parse_listing_is_truncated(Operation::ListObjects, &missing, diag.clone()).is_err()
        );
        let invalid =
            xml::parse(b"<ListBucketResult><IsTruncated>maybe</IsTruncated></ListBucketResult>")
                .unwrap();
        assert!(
            parse_listing_is_truncated(Operation::ListObjects, &invalid, diag.clone()).is_err()
        );
        let ok_false =
            xml::parse(b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
                .unwrap();
        assert!(
            !parse_listing_is_truncated(Operation::ListObjects, &ok_false, diag.clone()).unwrap()
        );
        let ok_true =
            xml::parse(b"<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>")
                .unwrap();
        assert!(parse_listing_is_truncated(Operation::ListObjects, &ok_true, diag).unwrap());
    }

    #[test]
    fn version_storage_class_accepts_documented_standard_alias_only_for_versions() {
        // The official never-versioned fixture uses uppercase STANDARD.
        assert_eq!(
            parse_version_storage_class("STANDARD"),
            StorageClass::Standard
        );
        assert_eq!(
            parse_version_storage_class(" Standard "),
            StorageClass::Standard
        );
        // Other listings keep exact parse: STANDARD is Unknown there.
        assert_eq!(StorageClass::parse("STANDARD"), StorageClass::Unknown);
        // Real OSS values still work.
        assert_eq!(
            parse_version_storage_class("Standard"),
            StorageClass::Standard
        );
        assert_eq!(parse_version_storage_class("IA"), StorageClass::Ia);
        // Only the exact documented alias is accepted.
        assert_eq!(
            parse_version_storage_class("STANDARD_IA"),
            StorageClass::Unknown
        );
    }
}
