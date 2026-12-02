use std::collections::BTreeMap;

use reqwest::header::HeaderMap;
use reqwest::Method;

use crate::client::{decode_unknown, header_string, Client, PreparedRequest, UploadBody};
use crate::encoding::{
    check_max_parts, check_part_number, check_upload_id, percent_decode, percent_encode,
    validate_bucket, validate_key, ETag,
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
    pub restore: Option<String>,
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
            storage_class: None,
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
}

impl<'a> HeadObject<'a> {
    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<HeadObjectResponse, Error> {
        validate_bucket(Operation::HeadObject, self.bucket)?;
        validate_key(Operation::HeadObject, self.key)?;
        let request = PreparedRequest::new(
            Operation::HeadObject,
            Method::HEAD,
            self.bucket,
            Some(self.key),
        );
        let success = self.client.execute(request).await?;
        let headers = &success.headers;
        Ok(HeadObjectResponse {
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
            server_side_data_encryption: header_string(
                headers,
                "x-oss-server-side-data-encryption",
            ),
            restore: header_string(headers, "x-oss-restore"),
            transition_time: header_string(headers, "x-oss-transition-time"),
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
    storage_class: Option<StorageClass>,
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
        self
    }

    /// Set the destination storage class, e.g. for a transition copy.
    pub fn storage_class(mut self, storage_class: StorageClass) -> Self {
        self.storage_class = Some(storage_class);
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
        }
        user_metadata_headers(&mut request, &self.metadata);
        storage_class_header(&mut request, self.storage_class);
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
        let key = match root.child_text("Key") {
            Some(key) => decode_key_if_encoded(
                Operation::InitiateMultipartUpload,
                reqwest::StatusCode::OK,
                &root,
                key,
                success.diagnostics.clone(),
            )?,
            None => self.key.to_owned(),
        };
        let upload_id = root.child_text("UploadId").unwrap_or_default().to_owned();
        if upload_id.is_empty() {
            return Err(decode_unknown(
                Operation::InitiateMultipartUpload,
                Some(reqwest::StatusCode::OK),
                success.diagnostics.clone(),
                "InitiateMultipartUpload response has no UploadId",
            ));
        }
        Ok(InitiateMultipartUploadResponse {
            bucket: root.child_text("Bucket").unwrap_or(self.bucket).to_owned(),
            key,
            upload_id,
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
        let key = match root.child_text("Key") {
            Some(key) => decode_key_if_encoded(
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
            .child("Bucket")
            .map(|node| node.text.as_str())
            .filter(|bucket| !bucket.trim().is_empty())
            .ok_or_else(|| decode_error("CompleteMultipartUpload response has no Bucket"))?;
        // Do not trim a literal Key: spaces can be part of the object name.
        let key = root
            .child("Key")
            .map(|node| node.text.as_str())
            .filter(|key| !key.is_empty())
            .ok_or_else(|| decode_error("CompleteMultipartUpload response has no Key"))?;
        let key = decode_key_if_encoded(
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

fn decode_key_if_encoded(
    operation: Operation,
    status: reqwest::StatusCode,
    root: &xml::Node,
    key: &str,
    diagnostics: Diagnostics,
) -> Result<String, Error> {
    // Only decode when OSS explicitly says it URL-encoded the key, matching the
    // documented `encoding-type=url` contract.
    let encoded = root
        .child_text("EncodingType")
        .is_some_and(|value| value.eq_ignore_ascii_case("url"));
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
}
