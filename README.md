# SBOM Experiment

Empirical comparison of SBOM generation approaches for Go and Rust binaries.

## Hypothesis

Built-in mechanisms (`debug/buildinfo` for Go, `cargo-auditable` for Rust) are precise about language dependencies but blind to C/system libraries linked at build time. Image scanners (Trivy, Syft/Grype, Docker Scout) are imprecise about language dependencies but better at detecting C/system libraries in the image filesystem.

## Test programs

| Program | Language | Language deps | C dependency |
|---|---|---|---|
| `go-app` | Go (CGO_ENABLED=1) | `github.com/google/uuid` | OpenSSL via CGO |
| `rust-app` | Rust (standard) | `openssl`, `uuid`, `serde`, `serde_json` | OpenSSL via `openssl-sys` |
| `rust-app-auditable` | Rust (cargo-auditable) | Same as above | Same as above |

## What CI does

1. Builds three Docker images (Go, Rust standard, Rust auditable)
2. Extracts built-in metadata (`go version -m`, `.dep-v0` section check, `ldd`)
3. Scans each image with Trivy, Syft, Grype, and Docker Scout
4. Uploads all raw results as artifacts
5. Generates a summary in the GitHub Actions step summary
