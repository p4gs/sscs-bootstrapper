# Phase 1 — Commit integrity

The commit is the boundary. Everything downstream — the SBOM, the scan, the
provenance, the release — describes code that got in through a commit. If a
credential, an unreviewed dependency, or an unattributed AI change can walk
through that boundary, nothing further down the chain can undo it.

Phase 1 puts eleven controls on that boundary; the ten with a backing tool or template are listed below.

| Control | What it does | Backing tool | Default |
|---------|--------------|--------------|---------|
| `secrets` | Blocks credentials at pre-commit and pre-push | TruffleHog, Gitleaks | on |
| `commit-signing` | Hardware-backed, human-only signing on protected branches | git + OpenSSH | on |
| `agent-signing` | Verifiable AI-agent signatures on feature branches (never valid on protected branches); adds a server-side policy gate | git + OpenSSH, `gh`, ssh-tpm-agent | off |
| `branch-protection` | Verifies GitHub's protected-branch rules are actually set | `gh` | on |
| `actions-audit` | Flags mutable action refs and missing/over-broad permissions | (native) | on |
| `gittuf` | Signed, forge-independent policy over who may change which git refs (RSL), verified in CI | gittuf | off |
| `ai-trailers` | Validates AI-Assisted / AI-Tool / AI-Model / AI-Role trailers | (native) | on |
| `ai-dep-gate` | Extra gates when an AI commit adds a dependency or a shell command | (native) | on |
| `pr-template` | PR template asking what the AI wrote | (native) | on |
| `ai-receipts` | Cryptographic receipts binding a commit to a tool/model/role | Cosign | off |

> **Six of these are invisible to a repository scan.** `commit-signing`,
> `agent-signing`, `signing-model` (Phase 1's own reporting control),
> `ai-trailers`, `ai-dep-gate` and `ai-receipts` ask what a *development
> environment* does — which key git will
> sign with, whether the installed hooks actually block a bad trailer. A clone
> cannot answer that, so the public directory scores them `unverified`.
> `sscsb scan --local` runs them where they are observable and signs the
> result with the key git already signs your commits with; the signature
> verifies against the `allowed_signers` file this repository commits. See
> [local-scan.md](local-scan.md).

## How the hooks work

`sscsb init` writes POSIX shell shims into `.sscsb/hooks/` and points git at them
with `core.hooksPath`. The shims contain no logic. They delegate:

```sh
#!/bin/sh
# This shim only delegates; policy logic lives in the sscsb CLI (Rust).
exec sscsb hook pre-commit "$@"
```

Two consequences worth stating plainly.

**The shims fail closed.** If `sscsb` is not on `PATH`, the hook does not shrug
and let the commit through — it exits non-zero and tells you why. A security
control that silently disappears when its binary is missing is worse than no
control, because you believe you have one.

**`core.hooksPath` is a single switch.** Your hooks live in the repository, are
visible in `git status`, and travel with a clone. There is no `.git/hooks`
tampering to detect, because nothing is installed there.

### pre-commit

Runs against the **staged content**, not your working tree — the thing that is
actually about to be committed. `sscsb` materializes the staged blobs into a
temporary directory and scans that.

- **TruffleHog** in filesystem mode, `--results=verified,unknown`. Verified means
  it called the provider and the credential is live. Unknown means it looks like a
  credential and could not be checked. Both block.
- **Gitleaks** in directory mode against the same staged snapshot.
- **SAST** (if `sast` is enabled and `pre_commit = true`) over the staged files;
  blocking-severity findings block, and so does a staged file the engine could
  not read. See [phase-4.md](phase-4.md).

The hook attempts to provision any missing configured scanner from the reviewed
pin unless automatic tools are disabled. If either requested scanner cannot
complete, the commit is **blocked** by default. A missing config is not an
opt-out; restore it with `sscsb init` before committing. The same rule holds
for a SAST gate you switched on that cannot run — a missing
engine, or a mistyped `engine =` name. That is the fail-closed rule again:
`sscsb` will not let you believe you are being scanned when you are not, and
`general.fail_open = true` is the single, explicit, documented way to say you
would rather be warned than stopped. It applies to every arm of every hook.

### commit-msg

Validates AI provenance trailers, and applies the AI gates. See
[ai-provenance.md](ai-provenance.md) for the full contract. In short:

- If `AI-Assisted: true` is present, `AI-Tool`, `AI-Model`, and `AI-Role` must all
  be present, and the role must be one of `draft`, `review`, `test`, `refactor`.
- If that AI-assisted commit **touches a dependency manifest**, it must also carry
  `AI-Dependency-Review: approved` — and every newly-introduced package must be in
  the approved baseline. A human has to have looked.
- If it **adds a shell script**, it must carry `AI-Command-Review: approved`.

The point is not the trailer. The point is that an AI cannot add a dependency or a
shell command to your repository without a human explicitly saying, in the commit
itself, that they reviewed it.

### pre-push

Reads the refs being pushed on stdin (git's actual pre-push protocol), and for
each one:

- **Range secret scan.** TruffleHog `git --since-commit` and Gitleaks
  `--log-opts` over exactly the commits you are about to publish. Pre-commit only
  ever saw one commit at a time; this sees the range, including anything that
  arrived by rebase, cherry-pick, or `--no-verify`.
- **Signing enforcement**, below.

Branch deletions are never blocked.

## The signing guard

This is the control most worth understanding, because it is the one that encodes
the rule that humans, CI, and AI never share a key.

`.sscsb/policy/signers.toml` classifies every identity:

```toml
[[signer]]
principal = "you@example.com"
class = "human"              # human | ci | ai
hardware_backed = true
ssh_public_key = "sk-ssh-ed25519@openssh.com AAAA…"
```

From that, `sscsb` **generates** `.sscsb/policy/allowed_signers` — the file git
uses to decide whether a signature is valid — and points `gpg.ssh.allowedSignersFile`
at it. The generator has one rule that cannot be configured away:

> **The protected-branch gate keys on the signer's CLASS, not on presence in
> `allowed_signers`.**

Be precise here, because there are two separate mechanisms and only one of them is
absolute.

**Conditional.** While the `agent-signing` control is off — the default — an
`ai`-class key is not written into `allowed_signers` at all, so an AI signature
cannot be verification-valid anywhere: the material needed to verify it is not
there. Switch that control on and the key *is* written, deliberately, so an agent's
commit verifies as a genuine agent signature on a feature branch.

**Absolute.** The protected-branch check resolves the principal git reports back to
`signers.toml` and refuses anything whose class is not `human`. That holds whichever
way the first mechanism is set, and no configuration key changes it. An AI with
write access to the policy file still cannot promote itself in the same push,
because the server-side gate reads the trusted policy from the base revision rather
than from the tree the pusher controls.

On a **protected branch** (`main` and `master` by default; configurable), pre-push then requires
that every commit in the range is:

1. **Signed** — git reports a good signature;
2. by a key in `allowed_signers`;
3. whose class is **`human`**;
4. and, if `require_hardware_backed = true` (the default), marked as hardware-backed.

Anything else is blocked, with the offending commit named.

CI-class keys exist so that a CI identity can sign artifacts and attestations —
not protected-branch commits. AI-class entries exist so you can *record* that an AI
identity exists and have the system actively refuse it.

### Merge commits

A merge commit whose parents include AI-assisted work is checked for review
evidence, so the merge is not a laundering path for commits that would have been
blocked individually.

## Branch protection

`sscsb verify branch-protection` asks GitHub what the rules on the branch actually
are (`gh api repos/{owner}/{repo}/rules/branches/{branch}` — which covers both
rulesets and classic protection) and reports the gaps: pull requests not required,
force-push allowed, signatures not required, status checks missing.

It reports. It does not silently change your repository's governance. If `gh` is
missing or unauthenticated, or no GitHub repo is configured, the control reports
`DEGRADED` and says which.

## Actions audit

Every YAML document in every workflow in `.github/workflows/` is parsed and
checked for (every document, because a `---` separator is not the end of a file
and sscsb must not call a file clean on the strength of the half it read):

- **Mutable action refs.** `uses: actions/checkout@v4` is a tag. Tags move. The
  audit requires a 40-character commit SHA.
- **Missing or over-broad `permissions:`.** No block at all means the job inherits
  whatever the repository default is — historically `write-all`. Every job should
  declare least privilege. "Over-broad" is not just the literal string
  `write-all`; three further shapes are called out, each chosen to stay silent on
  ordinary correct workflows:
  - **`write-all` spelled out.** Write on five or more of the GITHUB_TOKEN's
    fifteen scopes is the same grant with extra typing. The most privileged job
    `sscsb` itself ships — a release that pushes the release, publishes a
    package, mints an OIDC token and writes an attestation — needs four, so the
    threshold sits above every real workflow rather than at the edge of one.
    (Error.)
  - **CI tampering held together with publishing rights.** `actions: write`
    reaches outside the job's own build: it can replace another run's artifacts
    and caches. Held alongside `contents`/`packages`/`attestations`/
    `deployments`/`id-token` write, one compromised step can poison the build
    *and* ship the result — which neither half can do alone. (Warn.)
  - **Write scopes at the top level.** A top-level grant goes to every job that
    does not override it, including the one that only runs the test suite, and
    to every job added later. The finding names the jobs that inherit it (Warn),
    or notes that the grant is currently overridden by all of them and is
    therefore latent rather than live (Info).
- Self-hosted runners, and other patterns extended in [phase-4.md](phase-4.md).

There is one sanctioned exception, `slsa-framework/slsa-github-generator`, which
**must** be tag-referenced: its trust model depends on the builder ref, and
slsa-verifier validates it. That exception is a single named entry in the auditor,
not a general escape hatch — and it ends at the repository boundary, so
`slsa-framework/slsa-github-generator-anything-else` is a different repository
and inherits nothing from it.

`sscsb`'s own shipped templates are held to this: a test asserts that every
workflow template it installs passes this very audit.

## Committed binary artifacts

```sh
sscsb verify binary-artifacts
```

A compiled program checked in beside the source is code nobody reviewed, and a
build ships it as if it had been built from that source — the xz backdoor
travelled as a "test file". `binary-artifacts` reads the leading bytes of every
file git tracks, so an ELF, PE or Mach-O executable is found whatever it is
called (an executable committed as `logo.png` is still an executable), and it
names the archives that carry compiled code by extension — `.jar`, `.war`,
`.pyc`, `.whl`, `.wasm`, `.dex`, `.rpm`, `.deb`, `.msi`, `.so`, `.dylib`,
`.dll`, `.o`, `.a`, `.iso`. Images, fonts and documents are data and are never
flagged. Only what git tracks is examined: a binary under an ignored `target/`
is the working tree's business, not the repository's. Any finding fails the
control and names the path; the fix is to build it in CI from source, or fetch
it pinned by digest at build time.

## Webhook secrets

```sh
sscsb verify webhooks
```

A repository webhook without a shared secret lets anyone who learns its URL
forge the event that drives a deploy or CI receiver — a supply-chain path with
no commit in it. OpenSSF Scorecard registers a Webhooks check for exactly this,
gated behind an experimental flag that no default install sets, so it has never
run for anyone. `webhooks` reads every hook through `gh api` and fails on an
active hook with no secret or with `insecure_ssl` on, naming the hook's URL
without its query string. It reads with whatever token the lane holds: a
maintainer's `gh auth login` grants `repo`, which includes `read:repo_hook`, so
the local lane sees hooks by default. A workflow's `GITHUB_TOKEN` cannot read
them at all — GitHub answers 404, not 403 — and the control reports `DEGRADED`
with `degraded_reason = no-access` naming the scope. Unverified is never a pass.

## Turning things off

```sh
sscsb disable ai-receipts     # already off by default
sscsb disable branch-protection
sscsb verify
```

A disabled control does not run — the hook path short-circuits before the tool is
invoked. This is tested: disabling `secrets` and committing a planted credential
succeeds, which is exactly what "off" has to mean for the toggle to be trustworthy.

## Configuration

```toml
[general]
# Branches where human-only signing and merge policy are enforced.
protected_branches = ["main", "master"]
# fail_open = true would let hooks pass when scanners are missing. Keep false.
fail_open = false
# Set false to opt out of installation and updates to reviewed tool pins.
auto_install_tools = true
# github_repo = "owner/repo"  # set to enable GitHub API checks

[controls.secrets]
enabled = true
trufflehog = true
gitleaks = true
pre_push_range_scan = true

[controls.commit-signing]
enabled = true
require_hardware_backed = true
require_review_evidence_for_ai_merges = true
```

`.sscsb/config.toml` is generated from the control registry, so a control can
never exist in the code without appearing in your config, or vice versa. Edits
preserve your comments.
