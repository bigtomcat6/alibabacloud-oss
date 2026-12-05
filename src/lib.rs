//! A small async client for a narrow, typed subset of the native Aliyun OSS
//! REST API, using official V4 request signatures.
//!
//! This is **not** an S3-compatible client. Endpoints are virtual-hosted OSS
//! endpoints, canonicalization is OSS V4, and the typed operations mirror OSS
//! wire behavior. See `README.md` for design tradeoffs and
//! `docs/api-coverage.md` for the operation-level scope contract.
//!
//! A minimal upload:
//!
//! ```no_run
//! use bytes::Bytes;
//! use oss_native_sdk::{Client, Credentials};
//!
//! # async fn run() -> Result<(), oss_native_sdk::Error> {
//! let client = Client::builder()
//!     .credentials(Credentials::new("access-key-id", "access-key-secret"))
//!     .endpoint("oss-cn-hangzhou.aliyuncs.com")
//!     .region("cn-hangzhou")
//!     .build()?; // local validation only; no network request
//!
//! let response = client
//!     .put_object("examplebucket", "path/to/object.bin", Bytes::from_static(b"hello"))
//!     .content_type("application/octet-stream")
//!     .send()
//!     .await?;
//! println!("etag {:?}", response.etag);
//! # Ok(())
//! # }
//! ```

mod bucket;
mod client;
mod encoding;
mod error;
mod ops;
mod signer;
mod xml;

pub use bucket::{
    ApplyServerSideEncryptionByDefault, BucketAcl, BucketEncryptionRule, BucketInfo,
    BucketLoggingStatus, BucketOwner, BucketPolicyInfo, BucketSseInfo, BucketTag,
    CorsConfiguration, CorsMethod, CorsRule, CreateBucket, CreateBucketResponse, DataRedundancy,
    DeleteBucketCorsResponse, DeleteBucketEncryptionResponse, DeleteBucketLifecycleResponse,
    DeleteBucketLoggingResponse, DeleteBucketPolicyResponse, DeleteBucketPublicAccessBlockResponse,
    DeleteBucketResponse, DeleteBucketTagsResponse, DescribeRegions, DescribeRegionsResponse,
    EncryptionAlgorithm, GetBucketAclResponse, GetBucketCorsResponse, GetBucketEncryptionResponse,
    GetBucketInfoResponse, GetBucketLifecycleResponse, GetBucketLocationResponse,
    GetBucketLoggingResponse, GetBucketPolicyResponse, GetBucketPublicAccessBlockResponse,
    GetBucketStatResponse, GetBucketTagsResponse, KmsDataEncryption, LifecycleAbortMultipartUpload,
    LifecycleConfiguration, LifecycleExpiration, LifecycleFilter, LifecycleNot, LifecycleRule,
    LifecycleStatus, LifecycleTransition, LoggingEnabled, NoncurrentVersionExpiration,
    NoncurrentVersionTransition, PublicAccessBlockConfiguration, PutBucketAclResponse,
    PutBucketCorsResponse, PutBucketEncryptionResponse, PutBucketLifecycleResponse,
    PutBucketLoggingResponse, PutBucketPolicyResponse, PutBucketPublicAccessBlockResponse,
    PutBucketTagsResponse, PutBucketVersioningResponse, RegionInfo,
};
pub use client::{Client, ClientBuilder, Credentials, ObjectStream, UploadBody};
pub use encoding::ETag;
pub use error::{
    Diagnostics, Error, InvalidInput, Operation, OutcomeUnknown, ServiceError, UnknownPhase,
};
pub use ops::{
    AbortMultipartUpload, AbortMultipartUploadResponse, BucketSummary, CleanRestoredObjectResponse,
    CompleteMultipartUpload, CompleteMultipartUploadResponse, CompletedPart, CopyObject,
    CopyObjectMetadata, CopyObjectResponse, DeleteMarker, DeleteMultipleObjects,
    DeleteMultipleObjectsResponse, DeleteObject, DeleteObjectError, DeleteObjectResponse,
    DeleteObjectTagging, DeleteObjectTaggingResponse, GetBucketVersioningResponse, GetObject,
    GetObjectAcl, GetObjectAclResponse, GetObjectMeta, GetObjectMetaResponse, GetObjectResponse,
    GetObjectTagging, GetObjectTaggingResponse, GetSymlink, GetSymlinkResponse, HeadObject,
    HeadObjectResponse, InitiateMultipartUpload, InitiateMultipartUploadResponse, ListBuckets,
    ListBucketsResponse, ListMultipartUploads, ListMultipartUploadsResponse, ListObjectVersions,
    ListObjectVersionsResponse, ListObjects, ListObjectsResponse, ListObjectsV2,
    ListObjectsV2Response, ListParts, ListPartsResponse, MultipartUploadSummary, ObjectAcl,
    ObjectSummary, ObjectTag, ObjectVersion, ObjectVersionEntry, PartSummary, PutObject,
    PutObjectAcl, PutObjectAclResponse, PutObjectResponse, PutObjectTagging,
    PutObjectTaggingResponse, PutSymlink, PutSymlinkResponse, RestoreInfo, RestoreObject,
    RestoreObjectResponse, RestoreOutcome, RestoreState, RestoreTier, ServerSideEncryption,
    StorageClass, UploadPart, UploadPartCopy, UploadPartCopyResponse, UploadPartResponse,
    VersioningStatus,
};
