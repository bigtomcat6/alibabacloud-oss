//! Native OSS bucket management and common bucket configuration.
//!
//! Every operation here uses a closed, typed surface: callers choose a method
//! or builder; they cannot supply an HTTP method, path, query parameter, or
//! subresource. Subresource names are fixed in this module.
//!
//! Mutating operations never retry, never delete bucket contents implicitly,
//! and never delete object versions. `DeleteBucket` sends exactly one DELETE
//! and leaves OSS's "bucket must be empty" rule to the service. Configuration
//! `Put*` calls replace the whole configuration (OSS overwrite semantics),
//! exactly as the native API documents.
//!
//! XML configuration payloads are generated from typed values, escaped, and
//! parsed back locally to prove the document root and XML syntax before any
//! socket is opened. The bucket policy is validated as JSON (object root,
//! `Version`/`Statement` shape, 16 KiB total, 4095-byte string fields).
//!
//! Scope is deliberately explicit: bucket ACL, versioning, lifecycle, CORS,
//! logging, default encryption, tags, policy, and Block Public Access are
//! covered. Other bucket configuration families (website, referer, inventory,
//! replication, and similar) are not exposed. The policy response remains the
//! exact JSON document because a policy is intentionally an opaque,
//! service-defined document.
//!
//! The lifecycle model covers the common documented rule fields, but it is not
//! a full lifecycle model. `GetBucketLifecycle` rejects unmodeled elements,
//! elements nested inside scalars, and duplicate singletons, because a lossy
//! read followed by a full-replacement PUT could change or delete rules. A
//! read-only `AtimeBase` annotation is intentionally ignored.
//! The overlap header `x-oss-allow-same-action-overlap` is opt-in via
//! [`Client::put_bucket_lifecycle_allow_same_action_overlap`]; the default
//! `put_bucket_lifecycle` omits it.

use std::collections::BTreeSet;

use reqwest::Method;
use time::{Date, Month};

use crate::client::{decode_unknown, header_string, Client, PreparedRequest, UploadBody};
use crate::encoding::{base64_encode, check_bucket, md5, validate_bucket};
use crate::error::{Diagnostics, Error, Operation};
use crate::ops::{StorageClass, VersioningStatus};
use crate::xml;

const MAX_CONFIG_BODY: usize = 4 * 1024 * 1024;
const MAX_CORS_BODY: usize = 16 * 1024;
const MAX_POLICY_BODY: usize = 16 * 1024;
const MAX_CORS_RULES: usize = 20;
const MAX_LIFECYCLE_RULES: usize = 1000;
const MAX_BUCKET_TAGS: usize = 20;
const MAX_POLICY_FIELD: usize = 4095;
const MAX_TAG_KEY: usize = 64;
const MAX_TAG_VALUE: usize = 128;

/// ACL of a bucket as returned by `GetBucketAcl` and accepted by
/// `PutBucketAcl` / `CreateBucket`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BucketAcl {
    Private,
    PublicRead,
    PublicReadWrite,
    /// A grant this version does not model. Retained as `Unknown`; it is never
    /// coerced to `Private`, and cannot be sent by `PutBucketAcl`.
    Unknown,
}

impl BucketAcl {
    /// The documented wire value, or `None` for [`BucketAcl::Unknown`].
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Private => Some("private"),
            Self::PublicRead => Some("public-read"),
            Self::PublicReadWrite => Some("public-read-write"),
            Self::Unknown => None,
        }
    }

    /// Parse a bucket ACL grant.
    pub fn parse(value: &str) -> Self {
        match value.trim() {
            "private" => Self::Private,
            "public-read" => Self::PublicRead,
            "public-read-write" => Self::PublicReadWrite,
            _ => Self::Unknown,
        }
    }
}

/// Bucket data redundancy requested by `CreateBucket`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataRedundancy {
    Lrs,
    Zrs,
}

impl DataRedundancy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lrs => "LRS",
            Self::Zrs => "ZRS",
        }
    }
}

/// One region returned by `DescribeRegions`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegionInfo {
    pub region: Option<String>,
    pub internet_endpoint: Option<String>,
    pub internal_endpoint: Option<String>,
    pub accelerate_endpoint: Option<String>,
}

/// Response of a successful `DescribeRegions`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DescribeRegionsResponse {
    pub regions: Vec<RegionInfo>,
    pub diagnostics: Diagnostics,
}

/// Builder for [`Client::describe_regions`].
#[must_use = "call .send().await to query regions"]
pub struct DescribeRegions<'a> {
    client: &'a Client,
    regions: Option<String>,
}

impl<'a> DescribeRegions<'a> {
    /// Restrict the response to one region ID, for example `oss-cn-hangzhou`.
    pub fn regions(mut self, regions: impl Into<String>) -> Self {
        self.regions = Some(regions.into());
        self
    }

    /// Send the request. The SDK never retries.
    pub async fn send(self) -> Result<DescribeRegionsResponse, Error> {
        if let Some(regions) = &self.regions {
            validate_region_filter(regions)
                .map_err(|message| Error::invalid(Some(Operation::DescribeRegions), message))?;
        }
        let mut request = PreparedRequest::new_service(Operation::DescribeRegions, Method::GET);
        request.query("regions", self.regions.clone());
        let success = self.client.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = response_root(
            Operation::DescribeRegions,
            &success.body,
            &diagnostics,
            "RegionInfoList",
            "unexpected DescribeRegions response document",
        )?;
        let regions = root
            .children_named("RegionInfo")
            .map(|info| RegionInfo {
                region: info.child_text("Region").map(ToOwned::to_owned),
                internet_endpoint: info.child_text("InternetEndpoint").map(ToOwned::to_owned),
                internal_endpoint: info.child_text("InternalEndpoint").map(ToOwned::to_owned),
                accelerate_endpoint: info.child_text("AccelerateEndpoint").map(ToOwned::to_owned),
            })
            .collect();
        Ok(DescribeRegionsResponse {
            regions,
            diagnostics,
        })
    }
}

/// Owner information reported with bucket ACL and bucket info.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketOwner {
    pub id: Option<String>,
    pub display_name: Option<String>,
}

/// Server-side encryption information embedded in `GetBucketInfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketSseInfo {
    pub sse_algorithm: Option<String>,
    pub kms_master_key_id: Option<String>,
    pub kms_data_encryption: Option<String>,
}

/// Access-log destination embedded in `GetBucketInfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketPolicyInfo {
    pub log_bucket: Option<String>,
    pub log_prefix: Option<String>,
}

/// Typed bucket information from `GetBucketInfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketInfo {
    pub name: Option<String>,
    pub access_monitor: Option<String>,
    pub location: Option<String>,
    pub creation_date: Option<String>,
    pub extranet_endpoint: Option<String>,
    pub intranet_endpoint: Option<String>,
    pub acl: Option<BucketAcl>,
    pub raw_acl: Option<String>,
    pub data_redundancy_type: Option<String>,
    pub owner: Option<BucketOwner>,
    pub storage_class: Option<StorageClass>,
    pub resource_group_id: Option<String>,
    pub sse: Option<BucketSseInfo>,
    pub versioning: Option<VersioningStatus>,
    pub transfer_acceleration: Option<String>,
    pub cross_region_replication: Option<String>,
    pub bucket_policy: Option<BucketPolicyInfo>,
    pub comment: Option<String>,
    pub block_public_access: Option<bool>,
    pub bucket_resource_type: Option<String>,
    pub agentic_bucket_name: Option<String>,
}

/// Response of a successful `GetBucketInfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketInfoResponse {
    pub info: BucketInfo,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `GetBucketLocation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketLocationResponse {
    pub location: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `GetBucketStat`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GetBucketStatResponse {
    pub storage: Option<u64>,
    pub object_count: Option<u64>,
    pub multipart_upload_count: Option<u64>,
    pub live_channel_count: Option<u64>,
    pub last_modified_time: Option<u64>,
    pub standard_storage: Option<u64>,
    pub standard_object_count: Option<u64>,
    pub infrequent_access_storage: Option<u64>,
    pub infrequent_access_real_storage: Option<u64>,
    pub infrequent_access_object_count: Option<u64>,
    pub archive_storage: Option<u64>,
    pub archive_real_storage: Option<u64>,
    pub archive_object_count: Option<u64>,
    pub cold_archive_storage: Option<u64>,
    pub cold_archive_real_storage: Option<u64>,
    pub cold_archive_object_count: Option<u64>,
    pub deep_cold_archive_storage: Option<u64>,
    pub deep_cold_archive_real_storage: Option<u64>,
    pub deep_cold_archive_object_count: Option<u64>,
    pub multipart_part_count: Option<u64>,
    pub delete_marker_count: Option<u64>,
    pub diagnostics: Diagnostics,
}

impl GetBucketStatResponse {
    fn empty(diagnostics: Diagnostics) -> Self {
        Self {
            diagnostics,
            ..Self::default()
        }
    }
}

/// Response of a successful `CreateBucket` (`PutBucket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateBucketResponse {
    pub location: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Builder for [`Client::create_bucket`].
#[must_use = "call .send().await to create the bucket"]
pub struct CreateBucket<'a> {
    client: &'a Client,
    bucket: &'a str,
    storage_class: Option<StorageClass>,
    data_redundancy: Option<DataRedundancy>,
    acl: Option<BucketAcl>,
    resource_group_id: Option<String>,
}

impl<'a> CreateBucket<'a> {
    /// Set the bucket storage class.
    pub fn storage_class(mut self, storage_class: StorageClass) -> Self {
        self.storage_class = Some(storage_class);
        self
    }

    /// Set the bucket data redundancy type.
    pub fn data_redundancy(mut self, data_redundancy: DataRedundancy) -> Self {
        self.data_redundancy = Some(data_redundancy);
        self
    }

    /// Set the initial bucket ACL.
    pub fn acl(mut self, acl: BucketAcl) -> Self {
        self.acl = Some(acl);
        self
    }

    /// Set the resource group ID.
    pub fn resource_group_id(mut self, resource_group_id: impl Into<String>) -> Self {
        self.resource_group_id = Some(resource_group_id.into());
        self
    }

    /// Send the request. The SDK never retries.
    ///
    /// This does not create any object. Repeating `PutBucket` against an
    /// existing bucket can modify bucket metadata according to OSS semantics;
    /// the SDK does not make that request idempotent for you.
    pub async fn send(self) -> Result<CreateBucketResponse, Error> {
        validate_bucket(Operation::PutBucket, self.bucket)?;
        let storage_class = match self.storage_class {
            Some(StorageClass::Unknown) => {
                return Err(Error::invalid(
                    Some(Operation::PutBucket),
                    "storage class must be a known bucket storage class",
                ));
            }
            other => other,
        };
        let acl = match self.acl {
            Some(BucketAcl::Unknown) => {
                return Err(Error::invalid(
                    Some(Operation::PutBucket),
                    "bucket ACL must be private, public-read, or public-read-write",
                ));
            }
            other => other,
        };
        if let Some(resource_group_id) = &self.resource_group_id {
            validate_resource_group_id(resource_group_id)
                .map_err(|message| Error::invalid(Some(Operation::PutBucket), message))?;
        }

        let mut body = String::from("<CreateBucketConfiguration>");
        if let Some(storage_class) = storage_class {
            body.push_str("<StorageClass>");
            body.push_str(storage_class.as_str());
            body.push_str("</StorageClass>");
        }
        if let Some(data_redundancy) = self.data_redundancy {
            body.push_str("<DataRedundancyType>");
            body.push_str(data_redundancy.as_str());
            body.push_str("</DataRedundancyType>");
        }
        let has_body = body != "<CreateBucketConfiguration>";
        body.push_str("</CreateBucketConfiguration>");
        let body = body.into_bytes();
        if has_body {
            validate_xml_payload(
                Operation::PutBucket,
                "CreateBucketConfiguration",
                &body,
                MAX_CONFIG_BODY,
            )?;
        }

        let mut request =
            PreparedRequest::new(Operation::PutBucket, Method::PUT, self.bucket, None);
        if let Some(acl) = acl {
            request.header("x-oss-acl", acl.as_str().expect("unknown ACL was rejected"));
        }
        if let Some(resource_group_id) = &self.resource_group_id {
            request.header("x-oss-resource-group-id", resource_group_id);
        }
        if has_body {
            request.header("content-type", "application/xml");
            request.header("content-md5", base64_encode(&md5(&body)));
            request.body(UploadBody::bytes(body));
        }
        request.empty_success_body = true;
        let success = self.client.execute(request).await?;
        Ok(CreateBucketResponse {
            location: header_string(&success.headers, "location"),
            diagnostics: success.diagnostics,
        })
    }
}

/// Response of a successful `DeleteBucket`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `GetBucketAcl`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketAclResponse {
    pub owner: Option<BucketOwner>,
    pub acl: BucketAcl,
    /// The exact grant text, retained when [`BucketAcl::Unknown`] is returned.
    pub raw_acl: Option<String>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketAcl`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketAclResponse {
    pub bucket: String,
    pub acl: BucketAcl,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketVersioning`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketVersioningResponse {
    pub bucket: String,
    pub status: VersioningStatus,
    pub diagnostics: Diagnostics,
}

/// Status accepted by `PutBucketVersioning`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleStatus {
    Enabled,
    Disabled,
    /// Not a documented request value. A `GetBucketLifecycle` response that
    /// contains an unrecognized status is preserved as `Unknown`.
    Unknown,
}

impl LifecycleStatus {
    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Enabled => Some("Enabled"),
            Self::Disabled => Some("Disabled"),
            Self::Unknown => None,
        }
    }

    fn parse(value: &str) -> Self {
        match value.trim() {
            "Enabled" => Self::Enabled,
            "Disabled" => Self::Disabled,
            _ => Self::Unknown,
        }
    }
}

/// One bucket tag.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketTag {
    pub key: String,
    pub value: String,
}

impl BucketTag {
    /// Create a tag key/value pair. Validation happens when the tag is sent.
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

/// Expiration action of a lifecycle rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleExpiration {
    pub days: Option<u32>,
    pub created_before_date: Option<String>,
    pub expired_object_delete_marker: Option<bool>,
}

/// Storage-class transition action of a lifecycle rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleTransition {
    pub days: Option<u32>,
    pub created_before_date: Option<String>,
    pub storage_class: StorageClass,
    pub is_access_time: Option<bool>,
    pub return_to_std_when_visit: Option<bool>,
    pub allow_small_file: Option<bool>,
}

/// Abort-incomplete-multipart-upload action of a lifecycle rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleAbortMultipartUpload {
    pub days: Option<u32>,
    pub created_before_date: Option<String>,
}

/// Noncurrent-version expiration action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoncurrentVersionExpiration {
    pub noncurrent_days: u32,
}

/// Noncurrent-version storage-class transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoncurrentVersionTransition {
    pub noncurrent_days: u32,
    pub storage_class: StorageClass,
    pub is_access_time: Option<bool>,
    pub return_to_std_when_visit: Option<bool>,
    pub allow_small_file: Option<bool>,
}

/// One `Not` exclusion in a lifecycle filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleNot {
    pub prefix: Option<String>,
    pub tag: Option<BucketTag>,
}

/// Lifecycle rule filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleFilter {
    pub not: Vec<LifecycleNot>,
    pub object_size_greater_than: Option<u64>,
    pub object_size_less_than: Option<u64>,
}

/// One lifecycle rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleRule {
    pub id: Option<String>,
    pub prefix: String,
    pub status: LifecycleStatus,
    pub expiration: Option<LifecycleExpiration>,
    pub transitions: Vec<LifecycleTransition>,
    pub abort_multipart_upload: Option<LifecycleAbortMultipartUpload>,
    pub tags: Vec<BucketTag>,
    pub noncurrent_version_expiration: Option<NoncurrentVersionExpiration>,
    pub noncurrent_version_transitions: Vec<NoncurrentVersionTransition>,
    pub filter: Option<LifecycleFilter>,
}

/// Lifecycle configuration sent to and returned by OSS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleConfiguration {
    pub rules: Vec<LifecycleRule>,
}

impl LifecycleConfiguration {
    /// Validate the documented shape and limits without network I/O.
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.is_empty() {
            return Err("at least one lifecycle rule is required".into());
        }
        if self.rules.len() > MAX_LIFECYCLE_RULES {
            return Err("at most 1000 lifecycle rules are allowed".into());
        }
        for rule in &self.rules {
            validate_lifecycle_rule(rule)?;
        }
        Ok(())
    }

    /// Serialize the documented XML body. Call [`Self::validate`] first.
    pub fn to_xml(&self) -> Vec<u8> {
        let mut body = String::from("<LifecycleConfiguration>");
        for rule in &self.rules {
            body.push_str("<Rule>");
            if let Some(id) = &rule.id {
                if !id.is_empty() {
                    push_element(&mut body, "ID", id);
                }
            }
            push_element(&mut body, "Prefix", &rule.prefix);
            push_element(
                &mut body,
                "Status",
                rule.status.as_str().unwrap_or("Unknown"),
            );
            if let Some(expiration) = &rule.expiration {
                body.push_str("<Expiration>");
                if let Some(days) = expiration.days {
                    push_element(&mut body, "Days", &days.to_string());
                }
                if let Some(date) = &expiration.created_before_date {
                    push_element(&mut body, "CreatedBeforeDate", date);
                }
                if let Some(marker) = expiration.expired_object_delete_marker {
                    push_element(&mut body, "ExpiredObjectDeleteMarker", &marker.to_string());
                }
                body.push_str("</Expiration>");
            }
            for transition in &rule.transitions {
                body.push_str("<Transition>");
                push_transition_fields(
                    &mut body,
                    transition.days,
                    transition.created_before_date.as_deref(),
                    transition.storage_class,
                    transition.is_access_time,
                    transition.return_to_std_when_visit,
                    transition.allow_small_file,
                );
                body.push_str("</Transition>");
            }
            if let Some(abort) = &rule.abort_multipart_upload {
                body.push_str("<AbortMultipartUpload>");
                if let Some(days) = abort.days {
                    push_element(&mut body, "Days", &days.to_string());
                }
                if let Some(date) = &abort.created_before_date {
                    push_element(&mut body, "CreatedBeforeDate", date);
                }
                body.push_str("</AbortMultipartUpload>");
            }
            for tag in &rule.tags {
                body.push_str("<Tag>");
                push_element(&mut body, "Key", &tag.key);
                push_element(&mut body, "Value", &tag.value);
                body.push_str("</Tag>");
            }
            if let Some(expiration) = &rule.noncurrent_version_expiration {
                body.push_str("<NoncurrentVersionExpiration>");
                push_element(
                    &mut body,
                    "NoncurrentDays",
                    &expiration.noncurrent_days.to_string(),
                );
                body.push_str("</NoncurrentVersionExpiration>");
            }
            for transition in &rule.noncurrent_version_transitions {
                body.push_str("<NoncurrentVersionTransition>");
                push_element(
                    &mut body,
                    "NoncurrentDays",
                    &transition.noncurrent_days.to_string(),
                );
                push_element(&mut body, "StorageClass", transition.storage_class.as_str());
                if let Some(value) = transition.is_access_time {
                    push_element(&mut body, "IsAccessTime", &value.to_string());
                }
                if let Some(value) = transition.return_to_std_when_visit {
                    push_element(&mut body, "ReturnToStdWhenVisit", &value.to_string());
                }
                if let Some(value) = transition.allow_small_file {
                    push_element(&mut body, "AllowSmallFile", &value.to_string());
                }
                body.push_str("</NoncurrentVersionTransition>");
            }
            if let Some(filter) = &rule.filter {
                body.push_str("<Filter>");
                for not in &filter.not {
                    body.push_str("<Not>");
                    if let Some(prefix) = &not.prefix {
                        push_element(&mut body, "Prefix", prefix);
                    }
                    if let Some(tag) = &not.tag {
                        body.push_str("<Tag>");
                        push_element(&mut body, "Key", &tag.key);
                        push_element(&mut body, "Value", &tag.value);
                        body.push_str("</Tag>");
                    }
                    body.push_str("</Not>");
                }
                if let Some(value) = filter.object_size_greater_than {
                    push_element(&mut body, "ObjectSizeGreaterThan", &value.to_string());
                }
                if let Some(value) = filter.object_size_less_than {
                    push_element(&mut body, "ObjectSizeLessThan", &value.to_string());
                }
                body.push_str("</Filter>");
            }
            body.push_str("</Rule>");
        }
        body.push_str("</LifecycleConfiguration>");
        body.into_bytes()
    }
}

/// Response of a successful `GetBucketLifecycle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketLifecycleResponse {
    pub configuration: LifecycleConfiguration,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketLifecycle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketLifecycleResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `DeleteBucketLifecycle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketLifecycleResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// A method allowed by a CORS rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsMethod {
    Get,
    Put,
    Delete,
    Post,
    Head,
    /// Not a documented CORS method. Preserved from a response; rejected by
    /// `PutBucketCors`.
    Unknown,
}

impl CorsMethod {
    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Get => Some("GET"),
            Self::Put => Some("PUT"),
            Self::Delete => Some("DELETE"),
            Self::Post => Some("POST"),
            Self::Head => Some("HEAD"),
            Self::Unknown => None,
        }
    }

    fn parse(value: &str) -> Self {
        match value.trim() {
            "GET" => Self::Get,
            "PUT" => Self::Put,
            "DELETE" => Self::Delete,
            "POST" => Self::Post,
            "HEAD" => Self::Head,
            _ => Self::Unknown,
        }
    }
}

/// One CORS rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorsRule {
    pub allowed_origins: Vec<String>,
    pub allowed_methods: Vec<CorsMethod>,
    pub allowed_headers: Vec<String>,
    pub expose_headers: Vec<String>,
    pub max_age_seconds: Option<u64>,
}

/// CORS configuration sent to and returned by OSS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorsConfiguration {
    pub rules: Vec<CorsRule>,
    pub response_vary: Option<bool>,
}

impl CorsConfiguration {
    /// Validate the documented shape and limits without network I/O.
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.is_empty() {
            return Err("at least one CORS rule is required".into());
        }
        if self.rules.len() > MAX_CORS_RULES {
            return Err("at most 20 CORS rules are allowed".into());
        }
        for rule in &self.rules {
            if rule.allowed_origins.is_empty() {
                return Err("every CORS rule requires at least one allowed origin".into());
            }
            if rule.allowed_methods.is_empty() {
                return Err("every CORS rule requires at least one allowed method".into());
            }
            for origin in &rule.allowed_origins {
                validate_cors_value(origin, true, "allowed origin")?;
            }
            for method in &rule.allowed_methods {
                if method.as_str().is_none() {
                    return Err("CORS method must be GET, PUT, DELETE, POST, or HEAD".into());
                }
            }
            for header in &rule.allowed_headers {
                validate_cors_value(header, true, "allowed header")?;
            }
            for header in &rule.expose_headers {
                validate_cors_value(header, false, "expose header")?;
            }
        }
        Ok(())
    }

    /// Serialize the documented XML body. Call [`Self::validate`] first.
    pub fn to_xml(&self) -> Vec<u8> {
        let mut body = String::from("<CORSConfiguration>");
        for rule in &self.rules {
            body.push_str("<CORSRule>");
            for origin in &rule.allowed_origins {
                push_element(&mut body, "AllowedOrigin", origin);
            }
            for method in &rule.allowed_methods {
                push_element(
                    &mut body,
                    "AllowedMethod",
                    method.as_str().unwrap_or("Unknown"),
                );
            }
            for header in &rule.allowed_headers {
                push_element(&mut body, "AllowedHeader", header);
            }
            for header in &rule.expose_headers {
                push_element(&mut body, "ExposeHeader", header);
            }
            if let Some(max_age) = rule.max_age_seconds {
                push_element(&mut body, "MaxAgeSeconds", &max_age.to_string());
            }
            body.push_str("</CORSRule>");
        }
        if let Some(response_vary) = self.response_vary {
            push_element(&mut body, "ResponseVary", &response_vary.to_string());
        }
        body.push_str("</CORSConfiguration>");
        body.into_bytes()
    }
}

/// Response of a successful `GetBucketCors`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketCorsResponse {
    pub configuration: CorsConfiguration,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketCors`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketCorsResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `DeleteBucketCors`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketCorsResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Access-log destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggingEnabled {
    pub target_bucket: String,
    pub target_prefix: Option<String>,
    pub logging_role: Option<String>,
}

/// Logging configuration sent to and returned by OSS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketLoggingStatus {
    pub logging_enabled: Option<LoggingEnabled>,
}

impl BucketLoggingStatus {
    /// Serialize the documented XML body. Validation is done by
    /// [`Client::put_bucket_logging`].
    pub fn to_xml(&self) -> Vec<u8> {
        let mut body = String::from("<BucketLoggingStatus>");
        if let Some(enabled) = &self.logging_enabled {
            body.push_str("<LoggingEnabled>");
            push_element(&mut body, "TargetBucket", &enabled.target_bucket);
            if let Some(prefix) = &enabled.target_prefix {
                push_element(&mut body, "TargetPrefix", prefix);
            }
            if let Some(role) = &enabled.logging_role {
                push_element(&mut body, "LoggingRole", role);
            }
            body.push_str("</LoggingEnabled>");
        }
        body.push_str("</BucketLoggingStatus>");
        body.into_bytes()
    }
}

/// Response of a successful `GetBucketLogging`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketLoggingResponse {
    pub status: BucketLoggingStatus,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketLogging`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketLoggingResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `DeleteBucketLogging`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketLoggingResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Default bucket encryption algorithm. Unrecognized response values are kept
/// in `Other` and cannot be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncryptionAlgorithm {
    Aes256,
    Kms,
    Sm4,
    Other(String),
}

impl EncryptionAlgorithm {
    fn as_str(&self) -> &str {
        match self {
            Self::Aes256 => "AES256",
            Self::Kms => "KMS",
            Self::Sm4 => "SM4",
            Self::Other(value) => value,
        }
    }

    fn parse(value: &str) -> Self {
        match value.trim() {
            "AES256" => Self::Aes256,
            "KMS" => Self::Kms,
            "SM4" => Self::Sm4,
            other => Self::Other(other.to_owned()),
        }
    }

    fn is_known(&self) -> bool {
        !matches!(self, Self::Other(_))
    }
}

/// KMS data-encryption algorithm. Only `SM4` is documented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsDataEncryption {
    Sm4,
    Other(String),
}

impl KmsDataEncryption {
    fn as_str(&self) -> &str {
        match self {
            Self::Sm4 => "SM4",
            Self::Other(value) => value,
        }
    }

    fn parse(value: &str) -> Self {
        match value.trim() {
            "SM4" => Self::Sm4,
            other => Self::Other(other.to_owned()),
        }
    }

    fn is_known(&self) -> bool {
        !matches!(self, Self::Other(_))
    }
}

/// Default server-side encryption rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyServerSideEncryptionByDefault {
    pub sse_algorithm: EncryptionAlgorithm,
    pub kms_master_key_id: Option<String>,
    pub kms_data_encryption: Option<KmsDataEncryption>,
}

/// Bucket encryption rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketEncryptionRule {
    pub apply_server_side_encryption_by_default: ApplyServerSideEncryptionByDefault,
}

impl BucketEncryptionRule {
    /// Validate the documented algorithm/key relationships.
    pub fn validate(&self) -> Result<(), String> {
        let apply = &self.apply_server_side_encryption_by_default;
        if !apply.sse_algorithm.is_known() {
            return Err("SSE algorithm must be AES256, KMS, or SM4".into());
        }
        if apply.sse_algorithm != EncryptionAlgorithm::Kms && apply.kms_master_key_id.is_some() {
            return Err("KMSMasterKeyID is only valid when SSEAlgorithm is KMS".into());
        }
        if apply.sse_algorithm != EncryptionAlgorithm::Kms && apply.kms_data_encryption.is_some() {
            return Err("KMSDataEncryption is only valid when SSEAlgorithm is KMS".into());
        }
        if let Some(key_id) = &apply.kms_master_key_id {
            if key_id.is_empty() {
                return Err("KMSMasterKeyID must not be empty when provided".into());
            }
            if key_id.len() > 1024 {
                return Err("KMSMasterKeyID must be at most 1024 bytes".into());
            }
            check_xml_text(key_id, "KMSMasterKeyID")?;
        }
        if let Some(data_encryption) = &apply.kms_data_encryption {
            if !data_encryption.is_known() {
                return Err("KMSDataEncryption must be SM4".into());
            }
        }
        Ok(())
    }

    /// Serialize the documented XML body. Call [`Self::validate`] first.
    pub fn to_xml(&self) -> Vec<u8> {
        let apply = &self.apply_server_side_encryption_by_default;
        let mut body =
            String::from("<ServerSideEncryptionRule><ApplyServerSideEncryptionByDefault>");
        push_element(&mut body, "SSEAlgorithm", apply.sse_algorithm.as_str());
        if let Some(data_encryption) = &apply.kms_data_encryption {
            push_element(&mut body, "KMSDataEncryption", data_encryption.as_str());
        }
        if let Some(key_id) = &apply.kms_master_key_id {
            push_element(&mut body, "KMSMasterKeyID", key_id);
        }
        body.push_str("</ApplyServerSideEncryptionByDefault></ServerSideEncryptionRule>");
        body.into_bytes()
    }
}

/// Response of a successful `GetBucketEncryption`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketEncryptionResponse {
    pub rule: BucketEncryptionRule,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketEncryption`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketEncryptionResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `DeleteBucketEncryption`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketEncryptionResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `GetBucketTags`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketTagsResponse {
    pub tags: Vec<BucketTag>,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketTags`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketTagsResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `DeleteBucketTags`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketTagsResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `GetBucketPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketPolicyResponse {
    /// The exact UTF-8 JSON document returned by OSS.
    pub policy: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketPolicyResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `DeleteBucketPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketPolicyResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Block Public Access configuration.
///
/// There is deliberately no `Default`: `BlockPublicAccess` is an explicit
/// security decision, and a default of `false` would silently disable the
/// bucket-level block.
///
/// Disabling the block (or deleting it with
/// [`Client::delete_bucket_public_access_block`]) does not make a bucket public
/// by itself, but it lets existing bucket ACL, bucket policy, or object ACL
/// grants take effect again. That is especially dangerous when the account has
/// no account-level Block Public Access. Review those grants before disabling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicAccessBlockConfiguration {
    pub block_public_access: bool,
}

impl PublicAccessBlockConfiguration {
    /// Explicitly block or allow public access for the bucket.
    #[must_use]
    pub fn new(block_public_access: bool) -> Self {
        Self {
            block_public_access,
        }
    }

    fn to_xml(self) -> Vec<u8> {
        format!(
            "<PublicAccessBlockConfiguration><BlockPublicAccess>{}</BlockPublicAccess></PublicAccessBlockConfiguration>",
            self.block_public_access
        )
        .into_bytes()
    }
}

/// Response of a successful `GetBucketPublicAccessBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetBucketPublicAccessBlockResponse {
    pub configuration: PublicAccessBlockConfiguration,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `PutBucketPublicAccessBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutBucketPublicAccessBlockResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

/// Response of a successful `DeleteBucketPublicAccessBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketPublicAccessBlockResponse {
    pub bucket: String,
    pub diagnostics: Diagnostics,
}

impl Client {
    /// Start a `DescribeRegions` request.
    pub fn describe_regions(&self) -> DescribeRegions<'_> {
        DescribeRegions {
            client: self,
            regions: None,
        }
    }

    /// Read bucket metadata without listing or reading objects.
    pub async fn get_bucket_info(&self, bucket: &str) -> Result<GetBucketInfoResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketInfo,
                bucket,
                "bucketInfo",
                "BucketInfo",
                "unexpected GetBucketInfo response document",
            )
            .await?;
        let detail = "unexpected GetBucketInfo response document";
        let info_node = root
            .child("Bucket")
            .ok_or_else(|| decode_failure(Operation::GetBucketInfo, diagnostics.clone(), detail))?;
        let raw_acl = info_node
            .child("AccessControlList")
            .and_then(|acl| acl.child_text("Grant"))
            .map(ToOwned::to_owned);
        let info = BucketInfo {
            name: info_node.child_text("Name").map(ToOwned::to_owned),
            access_monitor: info_node.child_text("AccessMonitor").map(ToOwned::to_owned),
            location: info_node.child_text("Location").map(ToOwned::to_owned),
            creation_date: info_node.child_text("CreationDate").map(ToOwned::to_owned),
            extranet_endpoint: info_node
                .child_text("ExtranetEndpoint")
                .map(ToOwned::to_owned),
            intranet_endpoint: info_node
                .child_text("IntranetEndpoint")
                .map(ToOwned::to_owned),
            acl: raw_acl.as_deref().map(BucketAcl::parse),
            raw_acl,
            data_redundancy_type: info_node
                .child_text("DataRedundancyType")
                .map(ToOwned::to_owned),
            owner: info_node.child("Owner").map(|owner| BucketOwner {
                id: owner.child_text("ID").map(ToOwned::to_owned),
                display_name: owner.child_text("DisplayName").map(ToOwned::to_owned),
            }),
            storage_class: info_node
                .child_text("StorageClass")
                .map(StorageClass::parse),
            resource_group_id: info_node
                .child_text("ResourceGroupId")
                .map(ToOwned::to_owned),
            sse: info_node
                .child("ServerSideEncryptionRule")
                .map(|sse| BucketSseInfo {
                    sse_algorithm: sse.child_text("SSEAlgorithm").map(ToOwned::to_owned),
                    kms_master_key_id: sse.child_text("KMSMasterKeyID").map(ToOwned::to_owned),
                    kms_data_encryption: sse.child_text("KMSDataEncryption").map(ToOwned::to_owned),
                }),
            versioning: info_node
                .child_text("Versioning")
                .map(parse_versioning_info),
            transfer_acceleration: info_node
                .child_text("TransferAcceleration")
                .map(ToOwned::to_owned),
            cross_region_replication: info_node
                .child_text("CrossRegionReplication")
                .map(ToOwned::to_owned),
            bucket_policy: info_node
                .child("BucketPolicy")
                .map(|policy| BucketPolicyInfo {
                    log_bucket: policy.child_text("LogBucket").map(ToOwned::to_owned),
                    log_prefix: policy.child_text_raw("LogPrefix").map(ToOwned::to_owned),
                }),
            comment: info_node.child_text_raw("Comment").map(ToOwned::to_owned),
            block_public_access: child_bool(info_node, "BlockPublicAccess").map_err(|_| {
                decode_failure(Operation::GetBucketInfo, diagnostics.clone(), detail)
            })?,
            bucket_resource_type: info_node
                .child_text("BucketResourceType")
                .map(ToOwned::to_owned),
            agentic_bucket_name: info_node
                .child_text("AgenticBucketName")
                .map(ToOwned::to_owned),
        };
        Ok(GetBucketInfoResponse { info, diagnostics })
    }

    /// Read the bucket region constraint.
    pub async fn get_bucket_location(
        &self,
        bucket: &str,
    ) -> Result<GetBucketLocationResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketLocation,
                bucket,
                "location",
                "LocationConstraint",
                "unexpected GetBucketLocation response document",
            )
            .await?;
        let location = root.text.trim();
        Ok(GetBucketLocationResponse {
            location: (!location.is_empty()).then(|| location.to_owned()),
            diagnostics,
        })
    }

    /// Read bucket storage and object counts.
    pub async fn get_bucket_stat(&self, bucket: &str) -> Result<GetBucketStatResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketStat,
                bucket,
                "stat",
                "BucketStat",
                "unexpected GetBucketStat response document",
            )
            .await?;
        let detail = "unexpected GetBucketStat response document";
        let mut stat = GetBucketStatResponse::empty(diagnostics.clone());
        macro_rules! field {
            ($field:ident, $name:literal) => {
                stat.$field = child_u64(&root, $name).map_err(|_| {
                    decode_failure(Operation::GetBucketStat, diagnostics.clone(), detail)
                })?;
            };
        }
        field!(storage, "Storage");
        field!(object_count, "ObjectCount");
        field!(multipart_upload_count, "MultipartUploadCount");
        field!(live_channel_count, "LiveChannelCount");
        field!(last_modified_time, "LastModifiedTime");
        field!(standard_storage, "StandardStorage");
        field!(standard_object_count, "StandardObjectCount");
        field!(infrequent_access_storage, "InfrequentAccessStorage");
        field!(
            infrequent_access_real_storage,
            "InfrequentAccessRealStorage"
        );
        field!(
            infrequent_access_object_count,
            "InfrequentAccessObjectCount"
        );
        field!(archive_storage, "ArchiveStorage");
        field!(archive_real_storage, "ArchiveRealStorage");
        field!(archive_object_count, "ArchiveObjectCount");
        field!(cold_archive_storage, "ColdArchiveStorage");
        field!(cold_archive_real_storage, "ColdArchiveRealStorage");
        field!(cold_archive_object_count, "ColdArchiveObjectCount");
        field!(deep_cold_archive_storage, "DeepColdArchiveStorage");
        field!(deep_cold_archive_real_storage, "DeepColdArchiveRealStorage");
        field!(deep_cold_archive_object_count, "DeepColdArchiveObjectCount");
        field!(multipart_part_count, "MultipartPartCount");
        field!(delete_marker_count, "DeleteMarkerCount");
        stat.diagnostics = diagnostics;
        Ok(stat)
    }

    /// Create a bucket. This never creates objects inside it.
    pub fn create_bucket<'a>(&'a self, bucket: &'a str) -> CreateBucket<'a> {
        CreateBucket {
            client: self,
            bucket,
            storage_class: None,
            data_redundancy: None,
            acl: None,
            resource_group_id: None,
        }
    }

    /// Delete an empty bucket. This never deletes objects or versions first.
    pub async fn delete_bucket(&self, bucket: &str) -> Result<DeleteBucketResponse, Error> {
        let diagnostics = self
            .delete_bucket_config(Operation::DeleteBucket, bucket, None)
            .await?;
        Ok(DeleteBucketResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Read the bucket ACL.
    pub async fn get_bucket_acl(&self, bucket: &str) -> Result<GetBucketAclResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketAcl,
                bucket,
                "acl",
                "AccessControlPolicy",
                "unexpected GetBucketAcl response document",
            )
            .await?;
        let owner = root.child("Owner").map(|owner| BucketOwner {
            id: owner.child_text("ID").map(ToOwned::to_owned),
            display_name: owner.child_text("DisplayName").map(ToOwned::to_owned),
        });
        let raw_acl = root
            .child("AccessControlList")
            .and_then(|acl| acl.child_text("Grant"))
            .map(ToOwned::to_owned);
        let acl = raw_acl
            .as_deref()
            .map(BucketAcl::parse)
            .unwrap_or(BucketAcl::Unknown);
        Ok(GetBucketAclResponse {
            owner,
            acl,
            raw_acl,
            diagnostics,
        })
    }

    /// Replace the bucket ACL.
    pub async fn put_bucket_acl(
        &self,
        bucket: &str,
        acl: BucketAcl,
    ) -> Result<PutBucketAclResponse, Error> {
        validate_bucket(Operation::PutBucketAcl, bucket)?;
        let value = acl.as_str().ok_or_else(|| {
            Error::invalid(
                Some(Operation::PutBucketAcl),
                "bucket ACL must be private, public-read, or public-read-write",
            )
        })?;
        let mut request = PreparedRequest::new(Operation::PutBucketAcl, Method::PUT, bucket, None);
        request.query("acl", None);
        request.header("x-oss-acl", value);
        request.empty_success_body = true;
        let success = self.execute(request).await?;
        Ok(PutBucketAclResponse {
            bucket: bucket.to_owned(),
            acl,
            diagnostics: success.diagnostics,
        })
    }

    /// Set versioning to `Enabled` or `Suspended`.
    ///
    /// `NeverEnabled` and `Unknown` are read states, not request values, and
    /// are rejected locally. Existing `GetBucketVersioning` remains unchanged.
    pub async fn put_bucket_versioning(
        &self,
        bucket: &str,
        status: VersioningStatus,
    ) -> Result<PutBucketVersioningResponse, Error> {
        validate_bucket(Operation::PutBucketVersioning, bucket)?;
        let status_value = match status {
            VersioningStatus::Enabled => "Enabled",
            VersioningStatus::Suspended => "Suspended",
            VersioningStatus::NeverEnabled | VersioningStatus::Unknown => {
                return Err(Error::invalid(
                    Some(Operation::PutBucketVersioning),
                    "versioning status must be Enabled or Suspended",
                ));
            }
        };
        let body = format!(
            "<VersioningConfiguration><Status>{status_value}</Status></VersioningConfiguration>"
        )
        .into_bytes();
        validate_xml_payload(
            Operation::PutBucketVersioning,
            "VersioningConfiguration",
            &body,
            MAX_CONFIG_BODY,
        )?;
        let diagnostics = self
            .put_bucket_config(
                Operation::PutBucketVersioning,
                bucket,
                "versioning",
                body,
                "application/xml",
            )
            .await?;
        Ok(PutBucketVersioningResponse {
            bucket: bucket.to_owned(),
            status,
            diagnostics,
        })
    }

    /// Read the lifecycle configuration.
    pub async fn get_bucket_lifecycle(
        &self,
        bucket: &str,
    ) -> Result<GetBucketLifecycleResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketLifecycle,
                bucket,
                "lifecycle",
                "LifecycleConfiguration",
                "unexpected GetBucketLifecycle response document",
            )
            .await?;
        let configuration = parse_lifecycle_configuration(&root, &diagnostics)?;
        Ok(GetBucketLifecycleResponse {
            configuration,
            diagnostics,
        })
    }

    /// Replace the whole lifecycle configuration. Never applies rules itself.
    pub async fn put_bucket_lifecycle(
        &self,
        bucket: &str,
        configuration: LifecycleConfiguration,
    ) -> Result<PutBucketLifecycleResponse, Error> {
        self.put_bucket_lifecycle_inner(bucket, configuration, false)
            .await
    }

    /// Replace the whole lifecycle configuration and explicitly allow rules
    /// whose prefixes overlap for the same action type.
    ///
    /// Sends `x-oss-allow-same-action-overlap: true`. OSS otherwise rejects
    /// rules such as `dir1/` expiring after 180 days and `dir1/dir2/` expiring
    /// after 30 days with `Overlap for same action type Expiration`. The header
    /// is documented by the native `PutBucketLifecycle` API; the default
    /// [`Self::put_bucket_lifecycle`] omits it and keeps OSS's default
    /// (`false`). This never applies rules itself.
    pub async fn put_bucket_lifecycle_allow_same_action_overlap(
        &self,
        bucket: &str,
        configuration: LifecycleConfiguration,
    ) -> Result<PutBucketLifecycleResponse, Error> {
        self.put_bucket_lifecycle_inner(bucket, configuration, true)
            .await
    }

    async fn put_bucket_lifecycle_inner(
        &self,
        bucket: &str,
        configuration: LifecycleConfiguration,
        allow_same_action_overlap: bool,
    ) -> Result<PutBucketLifecycleResponse, Error> {
        validate_bucket(Operation::PutBucketLifecycle, bucket)?;
        configuration
            .validate()
            .map_err(|message| Error::invalid(Some(Operation::PutBucketLifecycle), message))?;
        let body = configuration.to_xml();
        validate_xml_payload(
            Operation::PutBucketLifecycle,
            "LifecycleConfiguration",
            &body,
            MAX_CONFIG_BODY,
        )?;
        let overlap_header =
            allow_same_action_overlap.then_some(("x-oss-allow-same-action-overlap", "true"));
        let diagnostics = self
            .put_bucket_config_with_header(
                Operation::PutBucketLifecycle,
                bucket,
                "lifecycle",
                body,
                "application/xml",
                overlap_header,
            )
            .await?;
        Ok(PutBucketLifecycleResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Delete the lifecycle configuration.
    pub async fn delete_bucket_lifecycle(
        &self,
        bucket: &str,
    ) -> Result<DeleteBucketLifecycleResponse, Error> {
        let diagnostics = self
            .delete_bucket_config(Operation::DeleteBucketLifecycle, bucket, Some("lifecycle"))
            .await?;
        Ok(DeleteBucketLifecycleResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Read the CORS configuration.
    pub async fn get_bucket_cors(&self, bucket: &str) -> Result<GetBucketCorsResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketCors,
                bucket,
                "cors",
                "CORSConfiguration",
                "unexpected GetBucketCors response document",
            )
            .await?;
        let rules = root
            .children_named("CORSRule")
            .map(parse_cors_rule)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                decode_failure(
                    Operation::GetBucketCors,
                    diagnostics.clone(),
                    "unexpected GetBucketCors response document",
                )
            })?;
        let response_vary = child_bool(&root, "ResponseVary").map_err(|_| {
            decode_failure(
                Operation::GetBucketCors,
                diagnostics.clone(),
                "unexpected GetBucketCors response document",
            )
        })?;
        Ok(GetBucketCorsResponse {
            configuration: CorsConfiguration {
                rules,
                response_vary,
            },
            diagnostics,
        })
    }

    /// Replace the whole CORS configuration.
    pub async fn put_bucket_cors(
        &self,
        bucket: &str,
        configuration: CorsConfiguration,
    ) -> Result<PutBucketCorsResponse, Error> {
        validate_bucket(Operation::PutBucketCors, bucket)?;
        configuration
            .validate()
            .map_err(|message| Error::invalid(Some(Operation::PutBucketCors), message))?;
        let body = configuration.to_xml();
        validate_xml_payload(
            Operation::PutBucketCors,
            "CORSConfiguration",
            &body,
            MAX_CORS_BODY,
        )?;
        let diagnostics = self
            .put_bucket_config(
                Operation::PutBucketCors,
                bucket,
                "cors",
                body,
                "application/xml",
            )
            .await?;
        Ok(PutBucketCorsResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Delete all CORS rules.
    pub async fn delete_bucket_cors(
        &self,
        bucket: &str,
    ) -> Result<DeleteBucketCorsResponse, Error> {
        let diagnostics = self
            .delete_bucket_config(Operation::DeleteBucketCors, bucket, Some("cors"))
            .await?;
        Ok(DeleteBucketCorsResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Read the access-logging configuration.
    pub async fn get_bucket_logging(
        &self,
        bucket: &str,
    ) -> Result<GetBucketLoggingResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketLogging,
                bucket,
                "logging",
                "BucketLoggingStatus",
                "unexpected GetBucketLogging response document",
            )
            .await?;
        let logging_enabled = match root.child("LoggingEnabled") {
            None => None,
            Some(enabled) => {
                let target_bucket = enabled
                    .child_text("TargetBucket")
                    .ok_or_else(|| {
                        decode_failure(
                            Operation::GetBucketLogging,
                            diagnostics.clone(),
                            "unexpected GetBucketLogging response document",
                        )
                    })?
                    .to_owned();
                Some(LoggingEnabled {
                    target_bucket,
                    target_prefix: enabled
                        .child_text_raw("TargetPrefix")
                        .map(ToOwned::to_owned),
                    logging_role: enabled.child_text("LoggingRole").map(ToOwned::to_owned),
                })
            }
        };
        Ok(GetBucketLoggingResponse {
            status: BucketLoggingStatus { logging_enabled },
            diagnostics,
        })
    }

    /// Enable access logging to a target bucket.
    ///
    /// This never writes logs itself. Use `delete_bucket_logging` to disable.
    pub async fn put_bucket_logging(
        &self,
        bucket: &str,
        enabled: LoggingEnabled,
    ) -> Result<PutBucketLoggingResponse, Error> {
        validate_bucket(Operation::PutBucketLogging, bucket)?;
        check_bucket(&enabled.target_bucket).map_err(|message| {
            Error::invalid(
                Some(Operation::PutBucketLogging),
                format!("target bucket: {message}"),
            )
        })?;
        if let Some(prefix) = &enabled.target_prefix {
            if prefix.len() > 1023 {
                return Err(Error::invalid(
                    Some(Operation::PutBucketLogging),
                    "target prefix must be at most 1023 bytes",
                ));
            }
            check_xml_text(prefix, "target prefix")
                .map_err(|message| Error::invalid(Some(Operation::PutBucketLogging), message))?;
        }
        if let Some(role) = &enabled.logging_role {
            if role.is_empty() || role.len() > 255 {
                return Err(Error::invalid(
                    Some(Operation::PutBucketLogging),
                    "logging role must be 1..=255 bytes",
                ));
            }
            if !role
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                return Err(Error::invalid(
                    Some(Operation::PutBucketLogging),
                    "logging role may only contain ASCII letters, digits, '-', '_' and '.'",
                ));
            }
        }
        let body = BucketLoggingStatus {
            logging_enabled: Some(enabled),
        }
        .to_xml();
        validate_xml_payload(
            Operation::PutBucketLogging,
            "BucketLoggingStatus",
            &body,
            MAX_CONFIG_BODY,
        )?;
        let diagnostics = self
            .put_bucket_config(
                Operation::PutBucketLogging,
                bucket,
                "logging",
                body,
                "application/xml",
            )
            .await?;
        Ok(PutBucketLoggingResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Disable access logging.
    pub async fn delete_bucket_logging(
        &self,
        bucket: &str,
    ) -> Result<DeleteBucketLoggingResponse, Error> {
        let diagnostics = self
            .delete_bucket_config(Operation::DeleteBucketLogging, bucket, Some("logging"))
            .await?;
        Ok(DeleteBucketLoggingResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Read the default bucket encryption rule.
    pub async fn get_bucket_encryption(
        &self,
        bucket: &str,
    ) -> Result<GetBucketEncryptionResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketEncryption,
                bucket,
                "encryption",
                "ServerSideEncryptionRule",
                "unexpected GetBucketEncryption response document",
            )
            .await?;
        let detail = "unexpected GetBucketEncryption response document";
        let apply = root
            .child("ApplyServerSideEncryptionByDefault")
            .ok_or_else(|| {
                decode_failure(Operation::GetBucketEncryption, diagnostics.clone(), detail)
            })?;
        let algorithm = apply.child_text("SSEAlgorithm").ok_or_else(|| {
            decode_failure(Operation::GetBucketEncryption, diagnostics.clone(), detail)
        })?;
        Ok(GetBucketEncryptionResponse {
            rule: BucketEncryptionRule {
                apply_server_side_encryption_by_default: ApplyServerSideEncryptionByDefault {
                    sse_algorithm: EncryptionAlgorithm::parse(algorithm),
                    kms_master_key_id: apply.child_text("KMSMasterKeyID").map(ToOwned::to_owned),
                    kms_data_encryption: apply
                        .child_text("KMSDataEncryption")
                        .map(KmsDataEncryption::parse),
                },
            },
            diagnostics,
        })
    }

    /// Replace the default bucket encryption rule.
    pub async fn put_bucket_encryption(
        &self,
        bucket: &str,
        rule: BucketEncryptionRule,
    ) -> Result<PutBucketEncryptionResponse, Error> {
        validate_bucket(Operation::PutBucketEncryption, bucket)?;
        rule.validate()
            .map_err(|message| Error::invalid(Some(Operation::PutBucketEncryption), message))?;
        let body = rule.to_xml();
        validate_xml_payload(
            Operation::PutBucketEncryption,
            "ServerSideEncryptionRule",
            &body,
            MAX_CONFIG_BODY,
        )?;
        let diagnostics = self
            .put_bucket_config(
                Operation::PutBucketEncryption,
                bucket,
                "encryption",
                body,
                "application/xml",
            )
            .await?;
        Ok(PutBucketEncryptionResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Delete the default bucket encryption rule.
    pub async fn delete_bucket_encryption(
        &self,
        bucket: &str,
    ) -> Result<DeleteBucketEncryptionResponse, Error> {
        let diagnostics = self
            .delete_bucket_config(
                Operation::DeleteBucketEncryption,
                bucket,
                Some("encryption"),
            )
            .await?;
        Ok(DeleteBucketEncryptionResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Read all bucket tags.
    pub async fn get_bucket_tags(&self, bucket: &str) -> Result<GetBucketTagsResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketTags,
                bucket,
                "tagging",
                "Tagging",
                "unexpected GetBucketTags response document",
            )
            .await?;
        let mut tags = Vec::new();
        if let Some(tag_set) = root.child("TagSet") {
            for tag in tag_set.children_named("Tag") {
                let key = tag.child_text_raw("Key").ok_or_else(|| {
                    decode_failure(
                        Operation::GetBucketTags,
                        diagnostics.clone(),
                        "unexpected GetBucketTags response document",
                    )
                })?;
                tags.push(BucketTag {
                    key: key.to_owned(),
                    value: tag.child_text_raw("Value").unwrap_or_default().to_owned(),
                });
            }
        }
        Ok(GetBucketTagsResponse { tags, diagnostics })
    }

    /// Replace all bucket tags (1..=20 pairs).
    pub async fn put_bucket_tags(
        &self,
        bucket: &str,
        tags: Vec<BucketTag>,
    ) -> Result<PutBucketTagsResponse, Error> {
        validate_bucket(Operation::PutBucketTags, bucket)?;
        validate_tag_set(&tags, 1, MAX_BUCKET_TAGS)
            .map_err(|message| Error::invalid(Some(Operation::PutBucketTags), message))?;
        let body = tags_to_xml(&tags);
        validate_xml_payload(Operation::PutBucketTags, "Tagging", &body, MAX_CONFIG_BODY)?;
        let diagnostics = self
            .put_bucket_config(
                Operation::PutBucketTags,
                bucket,
                "tagging",
                body,
                "application/xml",
            )
            .await?;
        Ok(PutBucketTagsResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Delete all bucket tags. This never touches object tags.
    pub async fn delete_bucket_tags(
        &self,
        bucket: &str,
    ) -> Result<DeleteBucketTagsResponse, Error> {
        let diagnostics = self
            .delete_bucket_config(Operation::DeleteBucketTags, bucket, Some("tagging"))
            .await?;
        Ok(DeleteBucketTagsResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Read the bucket policy JSON document.
    pub async fn get_bucket_policy(&self, bucket: &str) -> Result<GetBucketPolicyResponse, Error> {
        validate_bucket(Operation::GetBucketPolicy, bucket)?;
        let mut request =
            PreparedRequest::new(Operation::GetBucketPolicy, Method::GET, bucket, None);
        request.query("policy", None);
        let success = self.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let policy = std::str::from_utf8(&success.body).map_err(|_| {
            decode_failure(
                Operation::GetBucketPolicy,
                diagnostics.clone(),
                "unexpected GetBucketPolicy response document",
            )
        })?;
        let value: serde_json::Value = serde_json::from_str(policy).map_err(|_| {
            decode_failure(
                Operation::GetBucketPolicy,
                diagnostics.clone(),
                "unexpected GetBucketPolicy response document",
            )
        })?;
        if !value.is_object() {
            return Err(decode_failure(
                Operation::GetBucketPolicy,
                diagnostics,
                "unexpected GetBucketPolicy response document",
            ));
        }
        Ok(GetBucketPolicyResponse {
            policy: policy.to_owned(),
            diagnostics: success.diagnostics,
        })
    }

    /// Replace the bucket policy with a validated JSON document.
    ///
    /// The policy is validated locally (object root, `Version` string,
    /// `Statement` array, `Allow`/`Deny` effects, 16 KiB total, 4095-byte
    /// string fields) before any request is sent.
    pub async fn put_bucket_policy(
        &self,
        bucket: &str,
        policy: impl Into<String>,
    ) -> Result<PutBucketPolicyResponse, Error> {
        validate_bucket(Operation::PutBucketPolicy, bucket)?;
        let policy = policy.into();
        validate_policy(&policy)
            .map_err(|message| Error::invalid(Some(Operation::PutBucketPolicy), message))?;
        let diagnostics = self
            .put_bucket_config(
                Operation::PutBucketPolicy,
                bucket,
                "policy",
                policy.into_bytes(),
                "application/json",
            )
            .await?;
        Ok(PutBucketPolicyResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Delete the bucket policy.
    pub async fn delete_bucket_policy(
        &self,
        bucket: &str,
    ) -> Result<DeleteBucketPolicyResponse, Error> {
        let diagnostics = self
            .delete_bucket_config(Operation::DeleteBucketPolicy, bucket, Some("policy"))
            .await?;
        Ok(DeleteBucketPolicyResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Read Block Public Access.
    pub async fn get_bucket_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<GetBucketPublicAccessBlockResponse, Error> {
        let (root, diagnostics) = self
            .get_bucket_config_root(
                Operation::GetBucketPublicAccessBlock,
                bucket,
                "publicAccessBlock",
                "PublicAccessBlockConfiguration",
                "unexpected GetBucketPublicAccessBlock response document",
            )
            .await?;
        let detail = "unexpected GetBucketPublicAccessBlock response document";
        let block_public_access = child_bool(&root, "BlockPublicAccess")
            .map_err(|_| {
                decode_failure(
                    Operation::GetBucketPublicAccessBlock,
                    diagnostics.clone(),
                    detail,
                )
            })?
            .ok_or_else(|| {
                decode_failure(
                    Operation::GetBucketPublicAccessBlock,
                    diagnostics.clone(),
                    detail,
                )
            })?;
        Ok(GetBucketPublicAccessBlockResponse {
            configuration: PublicAccessBlockConfiguration {
                block_public_access,
            },
            diagnostics,
        })
    }

    /// Replace Block Public Access.
    ///
    /// Disabling the block (configuration `false`) removes the bucket-level
    /// block; existing public grants may then take effect, especially when no
    /// account-level block is enabled.
    pub async fn put_bucket_public_access_block(
        &self,
        bucket: &str,
        configuration: PublicAccessBlockConfiguration,
    ) -> Result<PutBucketPublicAccessBlockResponse, Error> {
        validate_bucket(Operation::PutBucketPublicAccessBlock, bucket)?;
        let body = configuration.to_xml();
        validate_xml_payload(
            Operation::PutBucketPublicAccessBlock,
            "PublicAccessBlockConfiguration",
            &body,
            MAX_CONFIG_BODY,
        )?;
        let diagnostics = self
            .put_bucket_config(
                Operation::PutBucketPublicAccessBlock,
                bucket,
                "publicAccessBlock",
                body,
                "application/xml",
            )
            .await?;
        Ok(PutBucketPublicAccessBlockResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    /// Delete Block Public Access.
    ///
    /// Deleting the bucket-level block can let existing public grants take
    /// effect, especially when no account-level block is enabled.
    pub async fn delete_bucket_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<DeleteBucketPublicAccessBlockResponse, Error> {
        let diagnostics = self
            .delete_bucket_config(
                Operation::DeleteBucketPublicAccessBlock,
                bucket,
                Some("publicAccessBlock"),
            )
            .await?;
        Ok(DeleteBucketPublicAccessBlockResponse {
            bucket: bucket.to_owned(),
            diagnostics,
        })
    }

    async fn get_bucket_config_root(
        &self,
        operation: Operation,
        bucket: &str,
        subresource: &'static str,
        expected_root: &'static str,
        detail: &'static str,
    ) -> Result<(xml::Node, Diagnostics), Error> {
        validate_bucket(operation, bucket)?;
        let mut request = PreparedRequest::new(operation, Method::GET, bucket, None);
        request.query(subresource, None);
        let success = self.execute(request).await?;
        let diagnostics = success.diagnostics.clone();
        let root = response_root(
            operation,
            &success.body,
            &diagnostics,
            expected_root,
            detail,
        )?;
        Ok((root, diagnostics))
    }

    async fn put_bucket_config(
        &self,
        operation: Operation,
        bucket: &str,
        subresource: &'static str,
        body: Vec<u8>,
        content_type: &'static str,
    ) -> Result<Diagnostics, Error> {
        self.put_bucket_config_with_header(operation, bucket, subresource, body, content_type, None)
            .await
    }

    async fn put_bucket_config_with_header(
        &self,
        operation: Operation,
        bucket: &str,
        subresource: &'static str,
        body: Vec<u8>,
        content_type: &'static str,
        extra_header: Option<(&'static str, &'static str)>,
    ) -> Result<Diagnostics, Error> {
        validate_bucket(operation, bucket)?;
        let mut request = PreparedRequest::new(operation, Method::PUT, bucket, None);
        request.query(subresource, None);
        request.header("content-type", content_type);
        request.header("content-md5", base64_encode(&md5(&body)));
        if let Some((name, value)) = extra_header {
            request.header(name, value);
        }
        request.empty_success_body = true;
        request.body(UploadBody::bytes(body));
        let success = self.execute(request).await?;
        Ok(success.diagnostics)
    }

    async fn delete_bucket_config(
        &self,
        operation: Operation,
        bucket: &str,
        subresource: Option<&'static str>,
    ) -> Result<Diagnostics, Error> {
        validate_bucket(operation, bucket)?;
        let mut request = PreparedRequest::new(operation, Method::DELETE, bucket, None);
        if let Some(subresource) = subresource {
            request.query(subresource, None);
        }
        request.empty_success_body = true;
        let success = self.execute(request).await?;
        Ok(success.diagnostics)
    }
}

fn response_root(
    operation: Operation,
    body: &[u8],
    diagnostics: &Diagnostics,
    expected: &'static str,
    detail: &'static str,
) -> Result<xml::Node, Error> {
    let root =
        xml::parse(body).map_err(|_| decode_failure(operation, diagnostics.clone(), detail))?;
    if root.name != expected {
        return Err(decode_failure(operation, diagnostics.clone(), detail));
    }
    Ok(root)
}

fn decode_failure(operation: Operation, diagnostics: Diagnostics, detail: &'static str) -> Error {
    decode_unknown(
        operation,
        Some(reqwest::StatusCode::OK),
        diagnostics,
        detail,
    )
}

fn parse_versioning_info(value: &str) -> VersioningStatus {
    match value.trim() {
        "Enabled" => VersioningStatus::Enabled,
        "Suspended" => VersioningStatus::Suspended,
        _ => VersioningStatus::Unknown,
    }
}

fn child_bool(node: &xml::Node, name: &str) -> Result<Option<bool>, ()> {
    match node.child_text(name) {
        None => Ok(None),
        Some(value) if value.eq_ignore_ascii_case("true") => Ok(Some(true)),
        Some(value) if value.eq_ignore_ascii_case("false") => Ok(Some(false)),
        Some(_) => Err(()),
    }
}

fn child_u64(node: &xml::Node, name: &str) -> Result<Option<u64>, ()> {
    match node.child_text(name) {
        None => Ok(None),
        Some(value) => value.parse().map(Some).map_err(|_| ()),
    }
}

fn child_u32(node: &xml::Node, name: &str) -> Result<Option<u32>, ()> {
    match node.child_text(name) {
        None => Ok(None),
        Some(value) => value.parse().map(Some).map_err(|_| ()),
    }
}

fn validate_region_filter(regions: &str) -> Result<(), String> {
    if regions.is_empty() {
        return Err("regions filter must not be empty".into());
    }
    if regions.len() > 255 {
        return Err("regions filter must be at most 255 bytes".into());
    }
    if !regions.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("regions filter must be printable ASCII".into());
    }
    Ok(())
}

fn validate_resource_group_id(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err("resource group id must be 1..=128 bytes".into());
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err("resource group id may only contain ASCII letters, digits, '-' and '_'".into());
    }
    Ok(())
}

fn validate_xml_payload(
    operation: Operation,
    expected_root: &'static str,
    body: &[u8],
    limit: usize,
) -> Result<(), Error> {
    if body.len() > limit {
        return Err(Error::invalid(
            Some(operation),
            "configuration body exceeds the size limit",
        ));
    }
    let root = xml::parse(body).map_err(|_| {
        Error::invalid(
            Some(operation),
            "configuration body is not a valid XML document",
        )
    })?;
    if root.name != expected_root {
        return Err(Error::invalid(
            Some(operation),
            "configuration body has an unexpected root element",
        ));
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
            _ => out.push(character),
        }
    }
    out
}

fn push_element(out: &mut String, name: &str, value: &str) {
    out.push('<');
    out.push_str(name);
    out.push('>');
    out.push_str(&escape_xml_text(value));
    out.push_str("</");
    out.push_str(name);
    out.push('>');
}

fn check_xml_text(value: &str, description: &str) -> Result<(), String> {
    if value
        .chars()
        .any(|character| character < '\u{20}' || character == '\u{7f}')
    {
        return Err(format!("{description} must not contain control characters"));
    }
    Ok(())
}

fn validate_created_before_date(value: &str) -> Result<(), String> {
    let Some(date) = value.strip_suffix("T00:00:00.000Z") else {
        return Err("CreatedBeforeDate must use yyyy-MM-ddT00:00:00.000Z".into());
    };
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || !parts
            .iter()
            .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err("CreatedBeforeDate must use yyyy-MM-ddT00:00:00.000Z".into());
    }
    let year: i32 = parts[0].parse().map_err(|_| "invalid CreatedBeforeDate")?;
    let month: u8 = parts[1].parse().map_err(|_| "invalid CreatedBeforeDate")?;
    let day: u8 = parts[2].parse().map_err(|_| "invalid CreatedBeforeDate")?;
    let month = Month::try_from(month).map_err(|_| "invalid CreatedBeforeDate month")?;
    Date::from_calendar_date(year, month, day).map_err(|_| "invalid CreatedBeforeDate")?;
    Ok(())
}

fn validate_lifecycle_rule(rule: &LifecycleRule) -> Result<(), String> {
    if let Some(id) = &rule.id {
        if id.chars().count() > 256 {
            return Err("lifecycle rule ID must be at most 256 characters".into());
        }
        check_xml_text(id, "lifecycle rule ID")?;
    }
    if rule.prefix.len() > 1023 {
        return Err("lifecycle prefix must be at most 1023 bytes".into());
    }
    check_xml_text(&rule.prefix, "lifecycle prefix")?;
    if rule.status.as_str().is_none() {
        return Err("lifecycle status must be Enabled or Disabled".into());
    }

    if let Some(expiration) = &rule.expiration {
        if expiration.days.is_some() && expiration.created_before_date.is_some() {
            return Err("Expiration Days and CreatedBeforeDate are mutually exclusive".into());
        }
        if let Some(days) = expiration.days {
            if days == 0 {
                return Err("Expiration Days must be at least 1".into());
            }
        }
        if let Some(date) = &expiration.created_before_date {
            validate_created_before_date(date)?;
        }
        if expiration.expired_object_delete_marker == Some(true)
            && (expiration.days.is_some() || expiration.created_before_date.is_some())
        {
            return Err(
                "ExpiredObjectDeleteMarker=true cannot be combined with Days or CreatedBeforeDate"
                    .into(),
            );
        }
        if expiration.expired_object_delete_marker == Some(false)
            && expiration.days.is_none()
            && expiration.created_before_date.is_none()
        {
            return Err(
                "ExpiredObjectDeleteMarker=false requires Days or CreatedBeforeDate".into(),
            );
        }
        if expiration.days.is_none()
            && expiration.created_before_date.is_none()
            && expiration.expired_object_delete_marker.is_none()
        {
            return Err(
                "Expiration requires Days, CreatedBeforeDate, or ExpiredObjectDeleteMarker".into(),
            );
        }
    }

    for transition in &rule.transitions {
        validate_action_days(
            transition.days,
            transition.created_before_date.as_deref(),
            "Transition",
        )?;
        validate_transition_storage_class(transition.storage_class)?;
        validate_access_time(
            transition.is_access_time,
            transition.return_to_std_when_visit,
        )?;
    }

    if let Some(abort) = &rule.abort_multipart_upload {
        validate_action_days(
            abort.days,
            abort.created_before_date.as_deref(),
            "AbortMultipartUpload",
        )?;
    }

    if !rule.tags.is_empty() {
        validate_tag_set(&rule.tags, 1, MAX_BUCKET_TAGS)?;
    }
    if let Some(expiration) = &rule.noncurrent_version_expiration {
        if expiration.noncurrent_days == 0 {
            return Err("NoncurrentDays must be at least 1".into());
        }
    }
    for transition in &rule.noncurrent_version_transitions {
        if transition.noncurrent_days == 0 {
            return Err("NoncurrentDays must be at least 1".into());
        }
        validate_transition_storage_class(transition.storage_class)?;
        validate_access_time(
            transition.is_access_time,
            transition.return_to_std_when_visit,
        )?;
    }
    if let Some(filter) = &rule.filter {
        if filter.not.len() > 100 {
            return Err("a lifecycle Filter allows at most 100 Not elements".into());
        }
        for not in &filter.not {
            if not.prefix.is_none() && not.tag.is_none() {
                return Err("lifecycle Not requires a Prefix or Tag".into());
            }
            if let Some(prefix) = &not.prefix {
                if prefix.is_empty() {
                    return Err("lifecycle Not Prefix must not be empty".into());
                }
                if prefix.len() > 1023 {
                    return Err("lifecycle Not Prefix must be at most 1023 bytes".into());
                }
                check_xml_text(prefix, "lifecycle Not Prefix")?;
            }
            if let Some(tag) = &not.tag {
                validate_tag(tag)?;
            }
        }
        if filter.object_size_greater_than == Some(0) || filter.object_size_less_than == Some(0) {
            return Err("lifecycle object size bounds must be positive".into());
        }
        if let (Some(greater), Some(less)) = (
            filter.object_size_greater_than,
            filter.object_size_less_than,
        ) {
            if greater >= less {
                return Err("ObjectSizeGreaterThan must be smaller than ObjectSizeLessThan".into());
            }
        }
    }

    if rule.expiration.is_none()
        && rule.transitions.is_empty()
        && rule.abort_multipart_upload.is_none()
        && rule.noncurrent_version_expiration.is_none()
        && rule.noncurrent_version_transitions.is_empty()
    {
        return Err("a lifecycle rule requires at least one action".into());
    }
    Ok(())
}

fn validate_action_days(
    days: Option<u32>,
    created_before_date: Option<&str>,
    action: &str,
) -> Result<(), String> {
    if days.is_some() && created_before_date.is_some() {
        return Err(format!(
            "{action} Days and CreatedBeforeDate are mutually exclusive"
        ));
    }
    if days.is_none() && created_before_date.is_none() {
        return Err(format!("{action} requires Days or CreatedBeforeDate"));
    }
    if let Some(days) = days {
        if days == 0 {
            return Err(format!("{action} Days must be at least 1"));
        }
    }
    if let Some(date) = created_before_date {
        validate_created_before_date(date)?;
    }
    Ok(())
}

fn validate_transition_storage_class(storage_class: StorageClass) -> Result<(), String> {
    if matches!(
        storage_class,
        StorageClass::Ia
            | StorageClass::Archive
            | StorageClass::ColdArchive
            | StorageClass::DeepColdArchive
    ) {
        Ok(())
    } else {
        Err("transition storage class must be IA, Archive, ColdArchive, or DeepColdArchive".into())
    }
}

fn validate_access_time(
    is_access_time: Option<bool>,
    return_to_std_when_visit: Option<bool>,
) -> Result<(), String> {
    if return_to_std_when_visit.is_some() && is_access_time != Some(true) {
        return Err("ReturnToStdWhenVisit is only valid when IsAccessTime is true".into());
    }
    if is_access_time == Some(true) && return_to_std_when_visit.is_none() {
        return Err("ReturnToStdWhenVisit is required when IsAccessTime is true".into());
    }
    Ok(())
}

fn push_transition_fields(
    out: &mut String,
    days: Option<u32>,
    created_before_date: Option<&str>,
    storage_class: StorageClass,
    is_access_time: Option<bool>,
    return_to_std_when_visit: Option<bool>,
    allow_small_file: Option<bool>,
) {
    if let Some(days) = days {
        push_element(out, "Days", &days.to_string());
    }
    if let Some(date) = created_before_date {
        push_element(out, "CreatedBeforeDate", date);
    }
    push_element(out, "StorageClass", storage_class.as_str());
    if let Some(value) = is_access_time {
        push_element(out, "IsAccessTime", &value.to_string());
    }
    if let Some(value) = return_to_std_when_visit {
        push_element(out, "ReturnToStdWhenVisit", &value.to_string());
    }
    if let Some(value) = allow_small_file {
        push_element(out, "AllowSmallFile", &value.to_string());
    }
}

/// Check the entire tree before reading fields: `child` would otherwise take
/// the first match, and text readers would discard nested elements.
fn validate_lifecycle_xml(node: &xml::Node) -> Result<(), &'static str> {
    let (singletons, repeated): (&[&str], &[&str]) = match node.name.as_str() {
        "LifecycleConfiguration" => (&[], &["Rule"]),
        "Rule" => (
            &[
                "ID",
                "Prefix",
                "Status",
                "Expiration",
                "AbortMultipartUpload",
                "NoncurrentVersionExpiration",
                "Filter",
                // Read-only timestamp for when the bucket enabled access tracking.
                "AtimeBase",
            ],
            &["Transition", "NoncurrentVersionTransition", "Tag"],
        ),
        "Expiration" => (
            &["Days", "CreatedBeforeDate", "ExpiredObjectDeleteMarker"],
            &[],
        ),
        "Transition" => (
            &[
                "Days",
                "CreatedBeforeDate",
                "StorageClass",
                "IsAccessTime",
                "ReturnToStdWhenVisit",
                "AllowSmallFile",
            ],
            &[],
        ),
        "AbortMultipartUpload" => (&["Days", "CreatedBeforeDate"], &[]),
        "Tag" => (&["Key", "Value"], &[]),
        "NoncurrentVersionExpiration" => (&["NoncurrentDays"], &[]),
        "NoncurrentVersionTransition" => (
            &[
                "NoncurrentDays",
                "StorageClass",
                "IsAccessTime",
                "ReturnToStdWhenVisit",
                "AllowSmallFile",
            ],
            &[],
        ),
        "Filter" => (&["ObjectSizeGreaterThan", "ObjectSizeLessThan"], &["Not"]),
        "Not" => (&["Prefix", "Tag"], &[]),
        _ => (&[], &[]), // Scalar fields have no child elements.
    };
    let mut seen = BTreeSet::new();
    for child in &node.children {
        let name = child.name.as_str();
        if singletons.contains(&name) {
            if !seen.insert(name) {
                return Err("duplicate singleton element in GetBucketLifecycle response");
            }
        } else if !repeated.contains(&name) {
            return Err("unsupported element in GetBucketLifecycle response");
        }
        validate_lifecycle_xml(child)?;
    }
    Ok(())
}

fn parse_lifecycle_configuration(
    root: &xml::Node,
    diagnostics: &Diagnostics,
) -> Result<LifecycleConfiguration, Error> {
    validate_lifecycle_xml(root).map_err(|detail| {
        decode_failure(Operation::GetBucketLifecycle, diagnostics.clone(), detail)
    })?;
    let rules = root
        .children_named("Rule")
        .map(|rule| parse_lifecycle_rule(rule, diagnostics))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(LifecycleConfiguration { rules })
}

fn parse_lifecycle_rule(
    rule: &xml::Node,
    diagnostics: &Diagnostics,
) -> Result<LifecycleRule, Error> {
    let detail = "unexpected GetBucketLifecycle response document";
    let bad = || decode_failure(Operation::GetBucketLifecycle, diagnostics.clone(), detail);
    let expiration = match rule.child("Expiration") {
        None => None,
        Some(node) => Some(LifecycleExpiration {
            days: child_u32(node, "Days").map_err(|_| bad())?,
            created_before_date: node.child_text("CreatedBeforeDate").map(ToOwned::to_owned),
            expired_object_delete_marker: child_bool(node, "ExpiredObjectDeleteMarker")
                .map_err(|_| bad())?,
        }),
    };
    let transitions = rule
        .children_named("Transition")
        .map(|node| {
            Ok(LifecycleTransition {
                days: child_u32(node, "Days").map_err(|_| bad())?,
                created_before_date: node.child_text("CreatedBeforeDate").map(ToOwned::to_owned),
                storage_class: node
                    .child_text("StorageClass")
                    .map(StorageClass::parse)
                    .unwrap_or(StorageClass::Unknown),
                is_access_time: child_bool(node, "IsAccessTime").map_err(|_| bad())?,
                return_to_std_when_visit: child_bool(node, "ReturnToStdWhenVisit")
                    .map_err(|_| bad())?,
                allow_small_file: child_bool(node, "AllowSmallFile").map_err(|_| bad())?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let abort_multipart_upload = match rule.child("AbortMultipartUpload") {
        None => None,
        Some(node) => Some(LifecycleAbortMultipartUpload {
            days: child_u32(node, "Days").map_err(|_| bad())?,
            created_before_date: node.child_text("CreatedBeforeDate").map(ToOwned::to_owned),
        }),
    };
    let tags = rule
        .children_named("Tag")
        .map(|tag| {
            let key = tag.child_text_raw("Key").ok_or_else(bad)?.to_owned();
            Ok(BucketTag {
                key,
                value: tag.child_text_raw("Value").unwrap_or_default().to_owned(),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let noncurrent_version_expiration = rule
        .child("NoncurrentVersionExpiration")
        .map(|node| -> Result<NoncurrentVersionExpiration, Error> {
            let noncurrent_days = child_u32(node, "NoncurrentDays")
                .map_err(|_| bad())?
                .ok_or_else(bad)?;
            Ok(NoncurrentVersionExpiration { noncurrent_days })
        })
        .transpose()?;
    let noncurrent_version_transitions = rule
        .children_named("NoncurrentVersionTransition")
        .map(|node| {
            let noncurrent_days = child_u32(node, "NoncurrentDays")
                .map_err(|_| bad())?
                .ok_or_else(bad)?;
            Ok(NoncurrentVersionTransition {
                noncurrent_days,
                storage_class: node
                    .child_text("StorageClass")
                    .map(StorageClass::parse)
                    .unwrap_or(StorageClass::Unknown),
                is_access_time: child_bool(node, "IsAccessTime").map_err(|_| bad())?,
                return_to_std_when_visit: child_bool(node, "ReturnToStdWhenVisit")
                    .map_err(|_| bad())?,
                allow_small_file: child_bool(node, "AllowSmallFile").map_err(|_| bad())?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let filter = match rule.child("Filter") {
        None => None,
        Some(node) => Some(LifecycleFilter {
            not: node
                .children_named("Not")
                .map(|not| {
                    Ok(LifecycleNot {
                        // A Not prefix is an object-key prefix: keep its exact
                        // bytes, including leading Unicode whitespace, so a
                        // GET -> PUT roundtrip does not change the exclusion.
                        prefix: not.child_text_raw("Prefix").map(ToOwned::to_owned),
                        tag: match not.child("Tag") {
                            None => None,
                            Some(tag) => Some(BucketTag {
                                key: tag.child_text_raw("Key").ok_or_else(bad)?.to_owned(),
                                value: tag.child_text_raw("Value").unwrap_or_default().to_owned(),
                            }),
                        },
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?,
            object_size_greater_than: child_u64(node, "ObjectSizeGreaterThan")
                .map_err(|_| bad())?,
            object_size_less_than: child_u64(node, "ObjectSizeLessThan").map_err(|_| bad())?,
        }),
    };
    Ok(LifecycleRule {
        id: rule.child_text("ID").map(ToOwned::to_owned),
        prefix: rule.child_text_raw("Prefix").unwrap_or_default().to_owned(),
        status: rule
            .child_text("Status")
            .map(LifecycleStatus::parse)
            .unwrap_or(LifecycleStatus::Unknown),
        expiration,
        transitions,
        abort_multipart_upload,
        tags,
        noncurrent_version_expiration,
        noncurrent_version_transitions,
        filter,
    })
}

fn parse_cors_rule(rule: &xml::Node) -> Result<CorsRule, ()> {
    let values = |name: &str| {
        rule.children_named(name)
            .map(|node| node.text.trim())
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>()
    };
    Ok(CorsRule {
        allowed_origins: values("AllowedOrigin"),
        allowed_methods: values("AllowedMethod")
            .iter()
            .map(|value| CorsMethod::parse(value))
            .collect(),
        allowed_headers: values("AllowedHeader"),
        expose_headers: values("ExposeHeader"),
        max_age_seconds: child_u64(rule, "MaxAgeSeconds")?,
    })
}

fn validate_cors_value(value: &str, allow_wildcard: bool, description: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{description} must not be empty"));
    }
    if value.len() > 1024 {
        return Err(format!("{description} must be at most 1024 bytes"));
    }
    if value
        .chars()
        .any(|character| character < '\u{20}' || character == '\u{7f}')
    {
        return Err(format!("{description} must not contain control characters"));
    }
    if value
        .chars()
        .any(|character| matches!(character, '<' | '>' | '&' | '"' | '\''))
    {
        return Err(format!("{description} contains a forbidden character"));
    }
    let wildcards = value.chars().filter(|character| *character == '*').count();
    if wildcards > 1 || (!allow_wildcard && wildcards != 0) {
        return Err(format!("{description} has an invalid wildcard"));
    }
    Ok(())
}

fn validate_tag_set(tags: &[BucketTag], min: usize, max: usize) -> Result<(), String> {
    if tags.len() < min {
        return Err("at least one bucket tag is required".into());
    }
    if tags.len() > max {
        return Err(format!("at most {max} tags are allowed"));
    }
    let mut seen = BTreeSet::new();
    for tag in tags {
        validate_tag(tag)?;
        if !seen.insert(tag.key.as_str()) {
            return Err("bucket tag keys must be unique".into());
        }
    }
    Ok(())
}

fn validate_tag(tag: &BucketTag) -> Result<(), String> {
    if tag.key.is_empty() {
        return Err("tag key must not be empty".into());
    }
    if tag.key.len() > MAX_TAG_KEY {
        return Err("tag key must be at most 64 bytes".into());
    }
    if tag.key.starts_with("http://")
        || tag.key.starts_with("https://")
        || tag.key.starts_with("Aliyun")
    {
        return Err("tag key must not start with http://, https://, or Aliyun".into());
    }
    if tag.value.len() > MAX_TAG_VALUE {
        return Err("tag value must be at most 128 bytes".into());
    }
    check_xml_text(&tag.key, "tag key")?;
    check_xml_text(&tag.value, "tag value")?;
    Ok(())
}

fn tags_to_xml(tags: &[BucketTag]) -> Vec<u8> {
    let mut body = String::from("<Tagging><TagSet>");
    for tag in tags {
        body.push_str("<Tag>");
        push_element(&mut body, "Key", &tag.key);
        push_element(&mut body, "Value", &tag.value);
        body.push_str("</Tag>");
    }
    body.push_str("</TagSet></Tagging>");
    body.into_bytes()
}

fn validate_policy(policy: &str) -> Result<(), String> {
    if policy.len() > MAX_POLICY_BODY {
        return Err("policy must be at most 16 KiB".into());
    }
    let value: serde_json::Value =
        serde_json::from_str(policy).map_err(|_| "policy is not valid JSON")?;
    let object = value
        .as_object()
        .ok_or("policy JSON root must be an object")?;
    let version = object
        .get("Version")
        .and_then(serde_json::Value::as_str)
        .ok_or("policy Version must be a string")?;
    if version.is_empty() {
        return Err("policy Version must not be empty".into());
    }
    let statements = object
        .get("Statement")
        .and_then(serde_json::Value::as_array)
        .ok_or("policy Statement must be an array")?;
    for statement in statements {
        let statement = statement
            .as_object()
            .ok_or("every policy Statement must be an object")?;
        let effect = statement
            .get("Effect")
            .and_then(serde_json::Value::as_str)
            .ok_or("every policy Statement requires a string Effect")?;
        if effect != "Allow" && effect != "Deny" {
            return Err("policy Effect must be Allow or Deny".into());
        }
    }
    check_policy_field_lengths(&value)?;
    Ok(())
}

fn check_policy_field_lengths(value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                if key.len() > MAX_POLICY_FIELD {
                    return Err("policy field exceeds 4095 bytes".into());
                }
                check_policy_field_lengths(value)?;
            }
            Ok(())
        }
        serde_json::Value::Array(values) => {
            for value in values {
                check_policy_field_lengths(value)?;
            }
            Ok(())
        }
        serde_json::Value::String(value) if value.len() > MAX_POLICY_FIELD => {
            Err("policy field exceeds 4095 bytes".into())
        }
        _ => Ok(()),
    }
}
