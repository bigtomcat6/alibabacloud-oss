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

mod client;
mod encoding;
mod error;
mod ops;
mod signer;
mod xml;

pub use client::{Client, ClientBuilder, Credentials, ObjectStream, UploadBody};
pub use encoding::ETag;
pub use error::{
    Diagnostics, Error, InvalidInput, Operation, OutcomeUnknown, ServiceError, UnknownPhase,
};
pub use ops::{
    AbortMultipartUpload, AbortMultipartUploadResponse, BucketSummary, CompleteMultipartUpload,
    CompleteMultipartUploadResponse, CompletedPart, CopyObject, CopyObjectMetadata,
    CopyObjectResponse, DeleteMultipleObjects, DeleteMultipleObjectsResponse, DeleteObject,
    DeleteObjectError, DeleteObjectResponse, GetBucketVersioningResponse, GetObject, GetObjectAcl,
    GetObjectAclResponse, GetObjectResponse, HeadObject, HeadObjectResponse,
    InitiateMultipartUpload, InitiateMultipartUploadResponse, ListBuckets, ListBucketsResponse,
    ListMultipartUploads, ListMultipartUploadsResponse, ListObjectsV2, ListObjectsV2Response,
    ListParts, ListPartsResponse, MultipartUploadSummary, ObjectAcl, ObjectSummary, PartSummary,
    PutObject, PutObjectResponse, RestoreInfo, RestoreObject, RestoreObjectResponse,
    RestoreOutcome, RestoreState, RestoreTier, ServerSideEncryption, StorageClass, UploadPart,
    UploadPartResponse, VersioningStatus,
};
