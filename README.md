# CrossBox

CrossBox is a hardened, deterministic virtual appliance launcher intended for commercial distribution on Windows, Linux, and macOS.

## Security Position

- Host OS and LAN are treated as hostile by design.
- Runtime binary integrity is enforced through pinned SHA-256 checksums.
- No shell invocation is used for runtime execution.
- Configuration parsing is strict (`deny_unknown_fields`) to block silent misconfiguration.
- Networking defaults to explicit user-mode NAT; no implicit bridge mode is enabled.

## Known Platform and Dependency Risks

- QEMU itself is a large attack surface and periodically receives security advisories.
- Hypervisor acceleration backends (`kvm`, `whpx`, `hvf`) are host-specific and non-deterministic.
- VirtualBox SDK introduces platform and licensing complexity for commercial distribution.

Deterministic alternative implemented here:
- Use `qemu-system-x86_64` with software emulation (`accel=tcg`) and a pinned SHA-256 binary.
- Bundle exact runtime binaries per OS under `runtime/<os>/` and verify hashes before launch.
- Verify runtime and appliance image against an Ed25519-signed release manifest before launch.

## Build

```bash
cargo build --release
```

## Validate Configuration

```bash
cargo run -- validate --config ./crossbox.example.toml
```

## Run Preflight Gate

Use preflight to validate startup-critical controls without launching the VM.

```bash
cargo run -- preflight --config ./crossbox.example.toml
```

Preflight checks include:
- strict config validation
- runtime binary resolution
- runtime SHA-256 policy enforcement
- signed manifest verification (when enabled)

## Run Appliance

```bash
cargo run -- run --config ./crossbox.example.toml
```

## Generate Signed Manifest

Use the offline signing command to produce deterministic release artifacts.

```bash
cargo run -- sign-manifest --runtime ./runtime/windows/qemu-system-x86_64.exe --disk ./images/dme-appliance.qcow2 --private-key ./secure/release-ed25519-private.b64 --manifest-out ./manifests/release-manifest.toml --signature-out ./manifests/release-manifest.sig.b64 --public-key-out ./manifests/release-ed25519-pub.b64
```

Private key requirements:
- Base64-encoded 32-byte Ed25519 private key seed.
- Keep private key outside distributed packages.
- Run signing in an isolated, offline build environment.

## Build Locked Release Artifacts

Use the locked release command to run a fail-closed deterministic packaging sequence.

```bash
cargo run -- build-locked-release --config ./crossbox.example.toml --private-key ./secure/release-ed25519-private.b64 --output-dir ./release
```

Generated artifacts:
- `release-manifest.toml`
- `release-manifest.sig.b64`
- `release-ed25519-pub.b64`
- `release.lock.toml`

Fail-closed sequence:
- Validate application config.
- Require explicit `runtime.binary_path` and existing disk image file.
- Create signed manifest from actual runtime and disk hashes.
- Verify the generated manifest and signature against those exact artifacts.
- Emit immutable hash lock file for audit and deployment attestation.

## Offload Lightweight Linux Image To VM

Use this command to stage a minimal Linux image into the configured VM disk path.

```bash
cargo run -- offload-light-linux --config ./crossbox.example.toml --source-image ./images/alpine-virt-light.qcow2 --source-sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --max-image-mib 512
```

Fail-closed controls:
- Requires a pinned source SHA-256 hash.
- Rejects symlink source and target paths.
- Enforces lightweight image size cap (default 512 MiB).
- Uses staging copy with post-copy and post-rename hash verification.
- Automatically verifies signed manifest bindings when `supply_chain.require_signed_manifest=true`.

Policy requirement for offload + signed manifest mode:
- Set `runtime.binary_path` to a concrete runtime binary path so runtime+disk tuple verification can be performed during offload.

Security note:
- Pulling cloud images directly at runtime introduces supply-chain nondeterminism and transport dependency.
- Deterministic alternative used here: pre-stage a vetted local image artifact and offload only when hash-pinned.

## Signed Manifest Enforcement

CrossBox supports deterministic release verification using an Ed25519-signed TOML manifest.

- Manifest file includes:
  - `runtime_binary_sha256`
  - `disk_image_sha256`
- Signature file stores base64-encoded 64-byte Ed25519 signature over raw manifest bytes.
- Public key file stores base64-encoded 32-byte Ed25519 public key.
- When `supply_chain.require_signed_manifest=true`, launch aborts unless signature and hashes match exactly.

Recommended production policy:
- Keep `security.require_sha256=true` and `supply_chain.require_signed_manifest=true`.
- Generate signatures in an offline signing environment.
- Distribute public verification key with launcher package only.

## Commercial Packaging Requirements

- Bundle runtime binaries in:
  - `runtime/windows/qemu-system-x86_64.exe`
  - `runtime/linux/qemu-system-x86_64`
  - `runtime/macos/qemu-system-x86_64`
- Pin and track SHA-256 values per binary release.
- Maintain an SBOM and CVE triage process for each runtime upgrade.
- Distribute signed binaries and signed appliance images.
- Keep guest services mTLS-only; do not expose plaintext service ports.
