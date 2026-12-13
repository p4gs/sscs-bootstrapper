# Verified external tool bootstrapping

`sscsb init` attempts the tools in the registry. Commands that run a specific
tool reconcile their dependency before using it; read-only inventory commands
do not install tools. The configured pre-commit hook only provisions missing
scanners or an enabled pre-commit SAST engine. It does not update a working
scanner mid-commit or install tools when the repository has no config. Missing
policy and incomplete configured scanner runs block by default.

Reconcile one tool explicitly with `sscsb tools sync gitleaks`, or use
`sscsb tools sync` to try the full registry. The target is the exact reviewed
pin. A verified managed tool is preferred. If there is no managed copy, an unmanaged
tool at that version can be reused; a different version is not overwritten. The verified managed executable is selected for the current
SSCSB process. No sudo, shell installation script, global package-manager
upgrade, or persistent PATH change is used.

Disable provisioning with any one of:

- CLI: `sscsb init --no-auto-tools` (global for CLI and direct hook entry points).
- Environment: `SSCSB_NO_AUTO_TOOLS=1` (also inherited by Git hook invocations).
- Persistent repository config:

  ```toml
  [general]
  auto_install_tools = false
  ```

Any opt-out wins; a false env var does not override an opt-out in the file.
The opt-out controls downloads, not detector settings or verdicts.

## Trust and support boundary

The installed binary uses a bundled catalog of exact URLs and SHA-256 values
collected from official upstream release metadata and publisher checksums
where present. Verification is performed on the bytes **before** extraction.
Gitleaks and TruffleHog also carry independently verified executable hashes,
checked on extraction and cache reuse. Only explicitly selected regular entries
are written into a private
cache outside the repository. Arch/OS use native names; WSL uses Linux assets.
The download check does not attest an already installed system binary merely
because its version matches. A compromised account or compiler is outside this
cache's trust boundary.

A registry entry is not a promise that upstream publishes a compatible
verified artifact. Unsupported cells are reported by tool and platform. Do not
substitute x86 emulation, an unreviewed source build, or an unpinned package
manager. Sighthound's pinned tag supplies source only and reports a different
program version. On macOS 14+ and glibc 2.34+ Linux (each x86_64 or arm64),
Semgrep and Model Signing stage isolated, fully hash-locked wheels when a
trusted compatible CPython 3.12 is already installed. Windows wheels are
review evidence, not enabled runtime support. See
[Python tool provisioning](tool-bootstrap-python.md).

With an existing trusted compatible Node runtime, npm uses the official exact
SHA-512-verified package tree with bundled dependencies. SSCSB does not install
Node or invoke an npm package installer. The Windows x86_64 OpenGrep bundle
keeps its six reviewed DLLs beside the executable. Other unsupported multi-file
release shapes and manual installations remain explicit.

## How SSCSB proposes pin bumps

The maintainer command `sscsb tools propose-pins [--tool <id>]` queries official
release sources in a separate review lane. A weekly read-only workflow and
manual dispatch run the same command. Neither the command nor the scheduled job
has write credentials; they emit a candidate report. Normal installs never
invoke the proposer. Renovate can still bump Rust dependencies but is not the
authority for these tools.

The proposer holds back any release published less than seven days ago, and
any release whose publication time the source does not report, with the
status `release_too_new` or `release_age_unknown`. It checks this before it
fetches a single asset, so a freshly published release, including one signed
with stolen keys, is never proposed until it has been public for a week.

It then traces the release tag through the upstream repository's API, peeling
an annotated tag to its commit, and asks whether that commit is on the
upstream default branch. A tag on history the project never merged is held
with the status `tag_not_on_default_branch`; a tag it cannot trace is held as
`tag_provenance_unverified`. The report records the commit
(`tag_commit`), the answer (`tag_on_default_branch`), and whether GitHub marks
the release immutable (`immutable_release`), with a note when it does not.

A candidate review compares the old and proposed version and every previously
supported OS/architecture, exact asset identity and digest, publisher checksum
or trusted signature/attestation, archive layout, and platform loss. Re-hash the extracted Gitleaks and TruffleHog
binaries and re-check the OpenGrep Windows companion DLL allowlist on bumps. A
publisher checksum and the release API digest are two consistency signals,
not the equivalent of a signed provenance claim. Missing upstream access,
mismatches, missing platform rows, unsigned or unverified evidence, and changed
payload shapes require review; never silently carry a hash across releases.
For Python packages review the entire platform wheel closure, and for npm review
the exact registry artifact and supported Node runtime independently.

A maintainer applies the selected update to the reviewed registry in a signed
draft PR. CI must check the tuple, manifest/asset digest, existing coverage
and fixture behavior, and validate any newly supported native target without
secrets. Package candidates do not execute in the discovery workflow. The
maintainer decides whether to accept a platform loss or signing-policy change.
Only an approved, signed release ships new runtime pins. No auto-merge.
