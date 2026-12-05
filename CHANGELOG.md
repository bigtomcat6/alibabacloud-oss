# Changelog

This repository contains two independently versioned, **unpublished**
(`publish = false`) crates. Dates are local working dates, not release dates.

## oss-native-sdk 0.2.0 — 2026-12-05

Scope: 58 typed native OSS operations out of the 162 wrappers in the pinned
Go SDK v1.6.2 core (`58/162`, 35.8%). This is a bounded, operation-level slice,
not full OSS parity; fields, error codes, and unlisted families remain gaps.
See [`docs/api-coverage.md`](docs/api-coverage.md) and
[`docs/official-sdk-parity.md`](docs/official-sdk-parity.md).

Added since the 0.1.0 slice:

- Read/traversal: `GetObjectMeta`, legacy `ListObjects`, and
  `ListObjectVersions` with explicit version/delete-marker entries.
- Object subresources: `UploadPartCopy`, `PutObjectAcl`, object tagging,
  symlinks, and `CleanRestoredObject`.
- Bucket/region management (30 typed operations): bucket basics/info/stat/
  location, ACL, versioning write, lifecycle, CORS, logging, default encryption,
  tags, bucket policy (raw validated JSON by design), Block Public Access, and
  `DescribeRegions`.
- `versionId` on `GetObject`, `HeadObject`, `GetObjectAcl`, and
  `GetObjectMeta`; explicit historical-source selection only on
  `UploadPartCopy`. `CopyObject` always copies the current source and only
  reports the version it copied (`x-oss-copy-source-version-id`).
- Exact signed request/signature loopback tests: 204 total (55 unit, 22
  `tests/bucket.rs`, 126 `tests/loopback.rs`, 1 doc test).

### Migration from 0.1.0: exhaustive `Operation` matches

`oss_native_sdk::Operation` gained 41 variants (the 58 operations total less
the 17 pre-existing ones) and is **not** `#[non_exhaustive]`. Downstream
`match` arms over `Operation` must add the new variants or a wildcard arm, e.g.:

```rust
match operation {
    Operation::PutObject | Operation::UploadPart => { /* ... */ }
    // ... existing arms ...
    _ => { /* new variants: GetObjectMeta, PutBucketCors, DescribeRegions, ... */ }
}
```

`Operation::as_str()` and `Operation::may_mutate()` remain the authoritative
name/mutation mapping; 18 of the 30 new bucket/region operations are mutating.
No other public shape was intentionally broken.

No live endpoint was called: all tests are hermetic loopback/fixture tests with
synthetic credentials. No cloud credentials, no billable request, and no
real-cloud acceptance is claimed.

## oss-s3-compat 0.1.0 — first release snapshot

Independent crate under [`s3-compat/`](s3-compat/README.md), not a workspace
member and not a dependency of `oss-native-sdk`. It is a thin, explicit
configuration facade over `aws-sdk-s3 = 1.163.0` (and a generic S3 endpoint
mode), not a second S3 client. 18 hermetic tests (17 wire + 1 doc), no live
request.

Caveats:

- Alibaba mode is **virtual-host-only** and enforces the `s3.oss-{region}`
  host before signing; the SDK's path-style fallback is rejected. Generic S3
  mode keeps the SDK's addressing preference, including path-style fallback.
- `DeleteObjects` carries the SDK's required CRC32 checksum and **no**
  `Content-MD5`; OSS's native bulk delete requires `Content-MD5`, so use the
  native API for that path. Live OSS behavior is unverified.
- Unknown-length streams can still use `aws-chunked`/`UNSIGNED-PAYLOAD`; only
  known-length bodies are tested. Presigned PUT URLs are bearer credentials
  with no payload binding.
- Retries disabled, optional checksums `WhenRequired`, credentials explicit
  only, HTTPS only in Alibaba mode.

See [`s3-compat/README.md`](s3-compat/README.md) for the full boundary, wire
assertions, and links to Alibaba's S3 compatibility documentation.
