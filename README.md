# oss-native-sdk

A small async Rust client for a narrow, typed slice of the native Alibaba Cloud
OSS REST API, using OSS V4 request signatures.

> **Unofficial and independent.** This project is not affiliated with or
> endorsed by Alibaba Cloud. It is not an S3 client and not a replacement for
> the official OSS SDKs.

Status: native `oss-native-sdk` 0.2.0 and standalone S3 facade `oss-s3-compat`
0.1.0. Both are `publish = false`, not on crates.io, and not tagged. Use a
pinned Git revision or a local checkout.

## What it is

- 58 typed native OSS operations across objects, multipart uploads, listings,
  restore, ACLs, and a bounded set of bucket/region operations.
- OSS-native signing and wire behavior, not AWS SigV4 and not S3 addressing.
- Explicit failure semantics: local input errors are separate from service
  errors and from `OutcomeUnknown` for requests that may have been sent.
- No automatic retries, redirects, pagination, or versioning preflights. The
  caller decides.

This is deliberately a narrow SDK. “Not in the tree” means out of scope, not a
promise of a future wrapper. See the scope contract before adopting it.

## Choose the native crate or the S3 facade

- **Native `oss-native-sdk`** — use this when you want OSS V4 signing,
  OSS-specific operations, and no `aws-sdk-s3` dependency.
- **`oss-s3-compat`** — a separate, independently buildable facade over
  `aws-sdk-s3 = 1.163.0`. Use it when existing AWS SDK code needs an explicit
  OSS-compatible configuration. It is not a second S3 client.

## Getting started (native)

The crate is not published to a registry. Pin the verified public `main`
revision, or use a local checkout:

```toml
[dependencies]
oss-native-sdk = { git = "https://github.com/bigtomcat6/alibabacloud-oss.git", rev = "70e12c986fa89a44b8da73d05be88c73debb8cd1" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```toml
# Local checkout instead:
oss-native-sdk = { path = "../alibabacloud-oss" }
```

A minimal read-only example reads configuration from the environment:

```rust
use oss_native_sdk::{Client, Credentials};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let var = |name: &str| std::env::var(name).map_err(|_| format!("{name} is not set"));
    let endpoint = var("OSS_ENDPOINT")?;
    let region = var("OSS_REGION")?;
    let bucket = var("OSS_BUCKET")?;

    let client = Client::builder()
        .endpoint(endpoint)
        .region(region)
        .credentials(Credentials::new(
            var("OSS_ACCESS_KEY_ID")?,
            var("OSS_ACCESS_KEY_SECRET")?,
        ))
        .build()?;

    let page = client
        .list_objects_v2(&bucket)
        .max_keys(10)
        .send()
        .await?;

    for object in page.objects {
        println!("{}", object.key);
    }
    Ok(())
}
```

Set `OSS_ENDPOINT` (for example `oss-cn-hangzhou.aliyuncs.com`),
`OSS_REGION`, `OSS_BUCKET`, `OSS_ACCESS_KEY_ID`, and `OSS_ACCESS_KEY_SECRET`.
The example only lists objects. `build()` performs no I/O, so a configuration
error fails before anything is billed.

## S3-compatible facade

The standalone crate lives in [`s3-compat/`](s3-compat/README.md). It is
independently versioned at 0.1.0, `publish = false`, and not installed from a
registry. It uses virtual-hosted addressing for OSS and has a narrower tested
surface than `aws-sdk-s3`; native bulk delete remains the native API path.

```sh
cd s3-compat
cargo test --locked
```

See its README for the exact endpoint rules, supported subset, checksums, and
streaming limits.

## Scope and limits

- Coverage is 58 typed operations, not full OSS. Bucket policy is locally
  validated raw JSON, not a typed policy model; several bucket families and
  object-processing APIs are absent.
- Tests are hermetic loopback and fixture tests. No live OSS request, real
  credential, or billable operation is claimed.
- The native crate does not provide full S3 compatibility. The S3 facade is a
  configuration layer, not a compatibility guarantee.
- Version addressing is limited to the operations listed in the scope contract.

## Documentation

- [API coverage and operation boundaries](docs/api-coverage.md)
- [Native usage, design notes, and verification details](docs/native-usage.md)
- [Parity baseline against the official Go SDK](docs/official-sdk-parity.md)
- [Changelog](CHANGELOG.md)

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
```

Tests use synthetic credentials and a loopback HTTP server; no cloud account is
required. Focused issues and pull requests are welcome. Keep the operation-level
scope narrow, add wire-level tests for behavior changes, and update the coverage
contract when adding an operation.

## License

Apache-2.0. See [LICENSE](LICENSE).