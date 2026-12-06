# Python tool bootstrap: trust and compatibility

Semgrep 1.169.0 and Model Signing 1.1.1 are Python distributions, not portable
single-executable releases. Their wheel SHA-256 alone does not authenticate
what a network-enabled package installer resolves transitively. Treat each OS,
CPU, interpreter, and Linux libc floor as a separate support row; never use an
unverified sdist build, implicit extra, or fallback package index.

## Proposed installation contract

1. Use an existing trusted, absolute, non-repository CPython runtime. The
   selected lock must explicitly match its minor version, implementation and
   wheel tags. Check the environment markers, runtime version and applicable
   platform bounds before provisioning. Don't auto-install Python or mutate the
   system's interpreter or packages.
2. Download only the exact official PyPI wheel URLs in the reviewed lock.
   Match every wheel's SHA-256 and bounded length before any archive extraction
   or installer invocation. Authenticate the complete, applicable dependency
   graph. Preserve distinct installation environments for the two tools.
3. An explicitly vetted local installer may import the verified wheel set
   into a staging venv using only local files, `--no-index --require-hashes
   --only-binary :all:` and network isolation. Do not execute package scripts,
   plugins, tests, or arbitrary code as part of provisioning. Review filesystem
   escape and code-loading behaviors such as wheel `.pth` records, duplicate
   paths and symlinks before considering installation supported. Use a private
   versioned location, an atomic install, and separate verified receipts.
4. Check the cache without changing it when opted out. Invoke Semgrep from the
   selected venv and Model Signing via that same environment's trusted Python
   and an isolated module invocation. Never put a package directory on the
   host PATH, fall back to untrusted `PYTHONPATH`, or run a package during
   installation just to parse its version. Disallow unreviewed optional
   extras, including hardware-token or telemetry additions.

## Updating a reviewed lock

Generate candidate closures from the exact PyPI project/version and applicable
platform-specific wheel metadata. Review transitive package additions, versions,
markers, wheel tags, cryptographic evidence, and unsupported platforms before
accepting. PyPI's recorded wheel digest is integrity evidence, not a substitute
for an upstream publisher signature where one is available. Use independently
verified artifact and metadata digests, retain the working reviewed lock when
the index is unreachable or an asset is missing, and never resolve dependencies
at application run time. Document and review the resolution timestamp, Python
version, libc/macOS minimum and wheel ABI used by each supported target.

No real Python package installation, vendor code execution, or runtime
integration is implied by resolving and recording a compatible wheel closure.

## Reviewed wheel evidence for the current pins

The reviewed CPython 3.12 lock rows resolve for two macOS 14 or later targets
(arm64 and x86-64), two glibc 2.34 or later Linux targets (aarch64 and x86-64),
and native Windows x86-64. The other interpreter or libc versions, emulated
targets, and additional extras are not established here.

| Tool | macOS arm64 and x86-64 | Linux aarch64 and x86-64 | Windows x86-64 | Windows ARM64 |
| --- | --- | --- | --- | --- |
| Model Signing 1.1.1 | 32 wheels per target | 32 wheels per target | 32 wheels | No compatible `rfc3161-client` wheel in the range required by Sigstore |
| Semgrep 1.169.0 | 66 wheels per target | 66 wheels per target | 67-wheel closure; `pywin32.pth` requires separate runtime review | No compatible native root wheel |

The independent archive scan matched every selected wheel's full file SHA-256
and length to official PyPI, and its embedded metadata SHA-256 to the
documented wheel metadata. Only the Windows x86-64 Semgrep closure contained
a `.pth` file. It is evidence for review, not an authorization to execute
startup hooks or report that route supported. Semgrep requires the
OpenTelemetry 0.58b0 instrumentation series through upstream dependency
constraints. No unrelated prerelease was selected. The audited marker set
has no Python 3.12 patch-specific or OS release/build-specific conditions;
this assertion should be rechecked for each update, not inferred from the minor
version alone.

To reproduce the candidate matrix without installing or executing packages,
use the shipped read-only generator with a trusted Python 3.13 and its
already installed pip's vendored PEP parsing support. It uses curl and PyPI
[Simple API JSON](https://peps.python.org/pep-0691/) and validates the
[per-wheel metadata](https://peps.python.org/pep-0658/) digest where available.
If no metadata sidecar has an official digest, the generator first verifies
the bounded wheel itself and reads only its metadata member. The recorded
default snapshot is 2026-12-05 21:26 UTC. Used tags choose one wheel per
distribution and only prereleases requested by an explicit applicable
dependency constraint. The trusted lock files are inputs to review; updating
a tool or dependency requires a new review rather than copying over them
automatically.

```sh
export SSCSB_PY_LOCK_SCRATCH="$(mktemp -d)"
python3.13 -I assets/python-tool-locks/generate.py macos-arm64 \
  'semgrep==1.169.0' 'model-signing==1.1.1'
```

Other target arguments are `macos-x86_64`, `linux-x86_64`,
`linux-aarch64`, `windows-amd64`, and `windows-arm64`. Use
`SSCSB_PY_LOCK_SNAPSHOT` (an explicit UTC ISO 8601 timestamp) when proposing
new dependencies. A historical run can correctly differ if PyPI yanks or
removes an artifact since the first review; compare against the recorded
official digests and investigate rather than allowing a silent replacement.

Official sources: [Semgrep 1.169.0](https://pypi.org/project/semgrep/1.169.0/#files),
[Model Signing 1.1.1](https://pypi.org/project/model-signing/1.1.1/#files),
[Sigstore releases](https://pypi.org/project/sigstore/#history), and
[the rfc3161-client distribution](https://pypi.org/project/rfc3161-client/#files).
