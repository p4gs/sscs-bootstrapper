# Phase 2 — Know your dependencies

You cannot secure what you cannot enumerate. Phase 2 answers three questions
continuously: *what is in this project*, *what is known to be wrong with it*, and —
the question the AI era added — *is this package even real?*

| Control | What it does | Backing tool | Default |
|---------|--------------|--------------|---------|
| `sbom` | CycloneDX (default) or SPDX SBOM | Syft | on |
| `vuln-scan` | Vulnerabilities, secrets, misconfigurations | Trivy + OSV-Scanner V2 | on |
| `scorecard` | Scores the repository's own security posture | Scorecard (CI) | on |
| `renovate` | Dependency updates, digest-pinned, lockfile maintenance, 3-day release-age wait | Renovate | on |
| `package-trust` | Existence checks, typosquat heuristics, human approval | (native) | on |
| `bumblebee` | Known-compromised packages, MCP servers, extensions and agent skills present on the endpoint | Bumblebee | off |
| `grype` | SBOM-first vulnerability scanning | Grype | off |
| `socket-firewall` | Malicious-package blocking at install time | Socket | off |
| `socket-firewall-ci` | Committed workflows route each job's first install through `sfw` | (native) | off |

## SBOM

```sh
sscsb sbom                          # CycloneDX JSON → .sscsb/out/sbom.cdx.json
sscsb sbom --format spdx-json
```

Syft does the work. `sscsb` picks the format, runs it against the repository,
validates that the output is actually a well-formed BOM of the requested flavor,
and writes it where the rest of the pipeline expects to find it — the scanner, the
attestation step in [phase 3](phase-3.md), Dependency-Track and GUAC in
[phase 5](phase-5.md).

An unsupported `--format` is an error, not a silent fallback to the default.
Build output (`target/` at any depth) and the `.git` object store are excluded:
neither is the repository's dependency inventory, and cataloguing a built
`target/` tree turns a seconds-long scan into minutes.

**`sscsb verify sbom` generates the document.** It used to check that Syft was
on PATH and pass — the same presence test OpenSSF Scorecard's SBOM check makes.
Now it runs `sscsb sbom` under the control's `format`, validates the shape, and
reports how many components it catalogued. Syft absent is `DEGRADED` with
`degraded_reason = tool-missing`; Syft failing, or writing something that is not
the requested BOM, is `scan-error`; a valid document with no components is
`no-inventory` — an empty SBOM proves nothing about the tree.

## Vulnerability scanning

```sh
sscsb scan                          # Trivy + OSV-Scanner
sscsb scan --grype                  # also Grype, against a fresh SBOM
sscsb scan --vex path/to/vex.json   # suppress with OpenVEX
```

Two scanners, because they disagree usefully. **Trivy** is broad: OS packages,
language dependencies, secrets, and IaC misconfigurations in one pass.
**OSV-Scanner V2** is lockfile-exact and maps to the OSV database, which is the
one upstream ecosystems actually publish into.

One detail that matters more than it should: **Trivy exits 0 even when it finds
critical vulnerabilities.** Its exit code tells you whether Trivy ran, not whether
your project is clean. A CI job that trusts Trivy's exit status is a CI job that
never fails. `sscsb` parses the JSON and gates on the findings — the exit code is
used only to detect that the tool itself broke. (OSV-Scanner differs again: `0`
clean, `1` findings, `128` no packages found. These are not interchangeable, and
treating them as such is how scanners get quietly disarmed.)

Findings are gated against a configurable threshold:

```toml
[controls.vuln-scan]
enabled = true
fail_on = "high"      # critical | high | medium | low
# vex = "vex.openvex.json"   # optional, repo-relative: applied by `verify` too
```

**`sscsb verify vuln-scan` runs this scan.** It used to check that Trivy and
OSV-Scanner were on PATH and pass — the same presence test OpenSSF Scorecard's
Vulnerabilities check makes, and no deeper, so CI enforced nothing. Now every
installed scanner runs (at least one must), the VEX named above is applied, and a
finding at or above `fail_on` is a `FAIL` that names it. When the gate cannot
verify, it says which way: no scanner installed is `DEGRADED` with
`degraded_reason = tool-missing`; a scanner that is installed but did not
complete — a vulnerability database it could not reach — is `scan-error`, never a
quiet pass from the empty half of a run; OSV-Scanner alone answering "no packages
found" is `no-inventory` (Scorecard's silent clean on that exit is deliberately
not copied); a `fail_on` that is not a severity is `unconfigured`. The reason
rides on the `verify --format json` row so a consumer can tell "the tool was
absent" from "the tool ran and failed", which is the difference between committed
evidence that still stands and evidence that does not.

A `fail_on` that is not one of those four is a configuration error, not a
default. It used to rank below `low` — which meant `fail_on = "error"` gated on
*everything*, a misconfigured threshold wearing the appearance of a strict one.

**A severity we could not determine is not a low severity.** Advisory databases
disagree about where they put a rating: GHSA states a label (`MODERATE`, which
is this scale's `medium`), while RUSTSEC and PYSEC records carry no label at all
and state a CVSS vector instead — in the OSV `severity` array, or under
`affected[].database_specific.cvss`. `sscsb` reads all of them and scores v3
vectors, because a finding that reads `unknown` cannot be gated on, and reading
one field only left 13 of 25 findings in a real `osv-scanner` run unrateable.
What is still genuinely unrated after that breaches **every** threshold and is
reported with its count. The way to stand one down is a VEX statement, which
says so out loud:

```sh
sscsb vex create --vuln RUSTSEC-2024-0375 --product pkg:cargo/atty \
  --status not_affected --justification vulnerable_code_not_present
```

### Suppression is allowed. Silence is not.

The scanners take configuration out of the repository without being asked:
Trivy reads `trivy.yaml` and `.trivyignore` from the directory it scans,
OSV-Scanner reads `osv-scanner.toml` from the tree. Committing the file is the
whole install step. On one fixture a `trivy.yaml` of `severity: [CRITICAL]`
took a scan from 3 findings to 1, and a single `[[IgnoredVulns]]` entry took
OSV-Scanner from 8 to 6 — and the report said nothing at all.

`sscsb` does not override these files. They are legitimate, and this repo's own
`.trivyignore` is the example: two container rules that cannot model an
OSS-Fuzz build image, waived with per-ID rationale in the file. Overriding a
deliberate waiver would break real decisions and push people into disabling
scanning altogether, which is worse than the waiver. What was wrong was never
that suppression exists — it was that it was invisible.

So `sscsb` inherits the waiver and states it, the way it already states VEX
suppressions:

```text
note: scanner config: trivy.yaml is present and trivy loads it automatically, and it
      NARROWS this scan: severity=[CRITICAL] (only these severities are reported at all)
note: scanner config: .trivyignore is present with 1 entr(ies): CVE-2021-25900
suppressed: CVE-2021-25900 (smallvec) — trivy ignored via .trivyignore: reviewed 2026-08
suppressed: RUSTSEC-2021-0003 and 2 aliases — osv-scanner filtered out: not reachable here
```

Two layers, because one is not enough. The `suppressed:` rows come from the
scanners themselves — Trivy's `--show-suppressed`, OSV-Scanner's stderr (which
is the only place it says so; its JSON never mentions a filtered vulnerability,
even under `--all-vulns`). The `note:` lines come from reading the config files
directly, which is the *only* signal for `trivy.yaml` narrowing: findings
excluded by a `severity` allowlist or a `skip-dirs` entry are filtered before
they are findings, and Trivy reports nothing about them even when asked to show
suppressions. `sscsb verify` prints the same inventory. It does not change the
verdict — a documented waiver is a decision, not a failure — so if you want a
gate on it, `verify --strict` plus a review of that inventory is the place.

## Dependency pinning

```sh
sscsb verify dependency-pinning
```

OpenSSF Scorecard's Pinned-Dependencies check reads three things `actions-audit`
was never scoped for: Dockerfile base images, shell downloads, and package
installs typed into a script. `dependency-pinning` reads all three, in workflow
`run:` steps, composite-action steps, Dockerfile `RUN` lines and committed shell
scripts — and one thing neither tool reads: a package manifest with no tracked
lockfile. It checks exact Git index blobs and the corresponding current worktree
files, so it sees staged changes and tracked edits before staging. Untracked
inputs are out of scope. A relevant path that cannot be read as an ordinary
file in either layer is a finding, not clean evidence.

What fails: a `FROM image:tag` with no `@sha256:` digest (a variable, `scratch`
and a stage alias are fine); a download piped straight into a shell; a downloaded
file made executable with no `sha256sum --check`, `cosign verify-blob`,
`gh attestation verify` or `slsa-verifier` step anywhere in the same script; a
`pip install`, `go install` or `npm install <name>` that names no version at all,
or a range or tag instead of one; a root `package.json`, `Cargo.toml`,
`pyproject.toml` or `go.mod` — or a nested `Cargo.toml` declaring a workspace —
with no readable regular lockfile in the Git index and worktree. A `pip` or
`npm` install pinned to an exact version
but not a hash, and a `requirements.txt` with versions but no `--hash=` lines,
are warnings: they name one release, which is a real decision, and hash pinning
is the stricter form the message asks for.

Two deliberate boundaries. A bare `npm install` of the project's own manifest is
`actions-audit`'s lockfile-exact finding and is not counted again here, so one
line never yields two findings. And a crate declaring
`[package.metadata] cargo-fuzz = true` is reported as information, not a
finding: cargo-fuzz ignores `Cargo.lock` by design and the crate is never built
for release.

### Terraform and OpenTofu

A provider release signed with a stolen registry key reaches a project only
when `terraform init` is free to pick a new release. So `dependency-pinning`
also reads `.tf` and `.tofu` files (never `.terraform/`, which holds downloaded
copies of other people's modules) and the workflow and script lines that run
`init`:

| Check | Result |
|---|---|
| Every root module has a committed `.terraform.lock.hcl` | Degraded |
| Providers in `required_providers` name one release (`version = "5.31.0"`) | Degraded |
| Registry modules have an exact `version`; git module sources use `?ref=` with a full commit SHA | Degraded |
| No `terraform init -upgrade` or `tofu init -upgrade` in workflows or scripts | Degraded |
| Lock entries carry `zh:` hashes and `h1:` hashes for more than one platform | Info |
| `init` in a workflow uses `-lockfile=readonly` | Info |

A root module is a directory that declares `required_providers`, a `backend`
or a `cloud` block, and that no other module in the repository sources by a
local path; a child module is locked by the root that calls it. The lock file
covers providers only, which is why modules need their own exact pins.

These findings make the control `Degraded` (with
`degraded_reason = advisory`), never `Fail`, so a repository that passed before
Terraform was checked does not start failing on upgrade. An `Error` anywhere
else still fails it. A repository with no Terraform files sees no change.

To fix a thin lock, run `terraform providers lock` with one `-platform=` per OS
you run `init` on (for example `-platform=linux_amd64 -platform=darwin_arm64`).
Renovate's template groups Terraform provider and module updates, pins ranges
to one release, and moves the lock file in the same PR, after the same
release-age wait as every other update.

## Package trust — the AI-era control

A model will confidently tell you to install a package that does not exist. If an
attacker has *registered* that hallucinated name — "slopsquatting" — the
suggestion becomes an install becomes an execution. And a package named `tokoi` is
one keystroke from `tokio`, which is the oldest trick in the registry.

`sscsb deps` addresses all three:

```sh
sscsb deps baseline           # approve everything currently in your manifests
sscsb deps check              # existence + typosquat, against the live registries
sscsb deps check --offline    # skip network lookups; heuristics still run
sscsb deps approve npm:left-pad
sscsb deps list
```

**Existence.** Every package is checked against its own public registry —
crates.io, npm, PyPI, the Go module proxy, RubyGems. A package that is *not found*
is reported as a likely hallucination or slopsquatting target, and must not be
approved without verification. This is a network call; `--offline` skips it.

A lookup that cannot be *answered* — DNS failure, a proxy, a registry 503 — is a
**problem**, not a note: `sscsb deps check` reports it and exits non-zero, and
`sscsb deps approve` refuses without `--force`. An outage is not evidence that a
package exists, and the alternative is a control that reports every hallucinated
name in the manifest as clean the moment the network hiccups. `--offline` is how
you decline the existence check deliberately; the heuristics still run.

**Typosquat proximity.** A new package name within one edit of a popular package
in the same ecosystem is flagged, with the name it shadows. The distance is
**Damerau**-Levenshtein, not plain Levenshtein — because the single most common
typosquat shape is an adjacent transposition (`tokoi` for `tokio`, `reqeusts` for
`requests`), which plain Levenshtein scores as distance *2* and would wave straight
through. Hyphen/underscore confusion (`serde-json` for `serde_json`) is caught
separately, and so is case confusion — which is why the curated lists cover all
five ecosystems including Go, where `github.com/Sirupsen/logrus` and
`github.com/sirupsen/logrus` are two different module paths that read the same.

One exception, because it is a *family* and not a typo: two names that differ
only in a trailing digit of the same length — `sha1`/`sha2`/`sha3`,
`base32`/`base64`, `gopkg.in/yaml.v2`/`gopkg.in/yaml.v3` — do not shadow each
other. A trailing digit is the whole semantic payload of such a name; nobody
mistypes it, and picking the wrong one lands you on a different *real* package
that fails to compile. Only that shape is exempt: `boto` still shadows `boto3`
(one side has no digits) and `sha22` still shadows `sha2` (the digit runs differ
in length), and every one of these names still goes through the existence check,
which is the arm that actually knows whether a name is real.

**Where manifests are looked for.** Everywhere git tracks one, not just the repo
root — `sub/package.json` and `services/api/requirements.txt` count. The commit
gate has always matched a staged manifest by filename anywhere in the tree, so
anything it can block on is something `sscsb deps baseline` can bless in bulk.
The search is git's index, not a filesystem walk, so `node_modules/`, `target/`
and anything else your `.gitignore` covers stays out of the baseline.

**What counts as a declaration.** The FILENAME decides how a manifest is read,
not its contents: `pyproject.toml` is TOML and `requirements.txt` is
line-oriented, even though both are PyPI. So `pyproject.toml` is read as TOML,
never scanned line by line — including when its TOML does not parse, which
yields no dependencies rather than its own key names. (A manifest the parser
cannot read is not thereby a manifest that declares nothing: the commit gate
refuses to let an unparseable one through as "no new dependencies", which is
the case that matters.) Every section that installs code is read: PEP 621 `[project]`
and its extras, PEP 735 `[dependency-groups]`, **Poetry**
(`[tool.poetry.dependencies]`, the legacy `dev-dependencies`, per-group
dependencies, and `[[tool.poetry.source]]`), PDM, uv and Hatch. Poetry's
`git`/`path`/`url`/`source` origins are classified like any other non-registry
source, so repointing a Poetry dependency is a fresh trust decision rather than
an unchanged name.

Both checks are individually switchable, and the switches are real — they gate
every place the check runs, not just the sentence `sscsb verify` prints about them:

```toml
[controls.package-trust]
enabled = true
registry_check = true    # false: no public existence lookup (private/air-gapped registries)
typosquat_check = true   # false: no edit-distance heuristic (a name legitimately close to a popular one)
```

"Every place" is three: `sscsb deps check`, the warnings printed when you approve
a package, and the **commit-msg gate that actually blocks**. A toggle reaching
only the advisory two would be the defect these keys were fixed for — you switch
the heuristic off because your dependency is legitimately one edit from a popular
name, and it still stops your commit.

Switching an annotation off never switches the *gate* off: a new unapproved
dependency is still blocked, it is simply no longer also described as a possible
typosquat. And neither key can re-enable resolving a `path`/`git`/`url`
dependency by name — that is a correctness rule, not a policy setting. A public
package sharing a path dependency's name is an unrelated package, and no
configuration should be able to bring that confusion back.

Turning either off is reported by `sscsb verify` as an `INFO`, naming the check
that is not running — a control working with half its checks off must not read the
same as one working whole. `sscsb deps check` says the same thing in its own
output, once per run, for the same reason it explains why a path dependency was
not resolved: a check that did not run has to say so, or "checked and found
nothing" and "never checked" are the same silence.

**Human approval.** New packages introduced by a **staged** manifest change are
compared against the previous revision and against your approved baseline. Anything
new and unapproved blocks the commit — and if the commit is AI-assisted, it needs
the `AI-Dependency-Review: approved` trailer *as well*. Approval is an explicit,
recorded human act.

This is why the first thing to do after `sscsb init` is `sscsb deps baseline`:
without it, your existing dependencies look brand new and the first commit is
blocked. That is the control working, and it is also mildly annoying, which is why
it is step 2 of the printed next-steps.

## Scorecard and Renovate

Both are CI-side and installed by `sscsb init` as SHA-pinned workflows.

**Scorecard** grades the repository itself — branch protection, pinned
dependencies, dangerous workflow patterns, signing, and so on. It is the outside
view of everything the other phases do from the inside.

**Renovate** ships with `config:recommended`, plus:

- `helpers:pinGitHubActionDigestsToSemver` — updates keep actions pinned to
  **digests**, with the human-readable version in a trailing comment. Renovate
  bumping you from a pinned SHA to a floating tag would quietly undo
  [phase 1](phase-1.md)'s Actions audit; this is the setting that prevents it.
- `security:openssf-scorecard` — surfaces each dependency's Scorecard rating in the
  PR, so an update to a package with a collapsing posture is visible at review
  time.
- `osvVulnerabilityAlerts` — vulnerability-driven updates from OSV.
- `lockFileMaintenance` — keeps the lockfile fresh, which is what makes
  lockfile-exact scanning meaningful.
- `minimumReleaseAge: "3 days"` — Renovate holds every non-security update
  until the release has been public for three days. A release signed with
  stolen maintainer keys is usually spotted and pulled within that window, so
  the update PR never proposes it. `internalChecksFilter: "strict"` and
  `prCreation: "not-pending"` keep the branch pending, with no PR, until the
  wait is over; `internalChecksAsSuccess` lets that age check alone turn the
  branch green, because CI runs on `pull_request`. Vulnerability fixes and
  lockfile maintenance set `minimumReleaseAge: null` and are not held.

`sscsb verify` reports `renovate` as degraded when the config has no
release-age wait, or one of zero. A repository that accepts that risk can say
so:

```toml
[controls.renovate]
require_release_age = false
```

The wait only delays an update; it does not judge it. A compromise that stays
unnoticed for longer than three days still arrives, so the wait complements
signature and provenance checks rather than replacing them.

## Endpoint exposure — the machine, not the repository

Every other control in this phase asks a question about the *repository*. **Bumblebee**
(`sscsb enable bumblebee`) asks one about the *machine the work happens on*: is anything
installed here that appears in a catalog of known-compromised releases?

> **These controls are invisible to a repository scan.** `package-trust`,
> `bumblebee`, `grype` and `socket-firewall` — like `commit-signing` and the AI
> controls in [phase-1](phase-1.md) — describe a development environment, not a
> tree of files. Anyone cloning your repository can only score them
> `unverified`, which is honest and also why a repository with a perfect posture
> reads *provisional* in the public directory. `sscsb scan --local` runs them
> where they are observable and signs the result with the key git already signs
> your commits with, so the finding is attributable rather than merely asserted.
> See [local-scan.md](local-scan.md).

That is a different surface, and it is the one the 2024-2026 worm campaigns actually
landed on. Bumblebee inventories npm, PyPI, Go, RubyGems and Composer packages — and,
more to the point, **MCP server configs, editor extensions, browser extensions, agent
skills, and Homebrew receipts**. Nothing else in `sscsb` looks at those.

```sh
sscsb enable bumblebee
# .sscsb/config.toml
#   [controls.bumblebee]
#   profile = "baseline"     # user-global roots (default) | "project" to scope to this repo
#   catalog = ""             # path to a JSON exposure catalog, or a directory of them
sscsb verify bumblebee
```

It reads only static files — no `npm ls`, no `pip show`, no source-file reads — and the
binary is Go with a zero-dependency `go.mod`.

**Things worth knowing before you trust the output:**

- **Findings do not change bumblebee's exit code.** A scan that matches a compromised
  package exits `0`, exactly like a clean one. `sscsb` parses the NDJSON record stream
  rather than the exit status; a control that gated on `$?` would pass through every
  compromise it found.
- **A scan that cannot be shown to have finished is a `FAIL`, not a pass.** "Zero
  findings" and "the scan died early" produce the same empty result, so `sscsb` requires
  bumblebee's end-of-run `scan_summary` record before it will report clean.
- **Catalogs use `schema_version` `"0.1.0"`, and wildcards do not work.** Upstream's
  README documents `"0.2.0"` and `versions: ["*"]`; the shipped v0.1.2 binary rejects the
  former outright and silently matches nothing on the latter. Matching is exact
  `(ecosystem, name, version)`. A catalog written from the README is a gate that never
  fires — so `sscsb` refuses to count a wildcard-only entry as criteria and fails the
  control rather than reporting a clean scan that checked nothing.
- **What the scan could NOT read is only ever said on stderr.** stdout carries findings
  and the summary; `record_type=diagnostic` rows go to stderr, and a config bumblebee
  cannot parse appears there at `warn` while the run still exits `0` with a `complete`
  summary. `sscsb` reads that stream on every run — not just failed ones — so a clean
  scan that dropped a subject reports `DEGRADED` naming the file it could not read,
  rather than `PASS`. `--strict` gates on it.
- **`profile = "project"` scopes the scan to the repository**, which for most repos means
  none of the MCP / extension / agent-skill roots are reached, and for a Rust repo means
  nothing is inventoried at all. If a scan inventories zero artifacts the control `FAIL`s
  rather than calling the endpoint clean. The default is `baseline` for that reason.
- **"It inventoried something" is not the same as "it inventoried the endpoint."** The
  artifact count is one aggregate number, and a machine whose only populated root is the
  Homebrew Cellar can clear it with thousands of receipts while no MCP config, editor or
  browser extension, or agent skill was ever opened — the four classes this control
  exists for. `sscsb` reads the summary's `roots[].kind` list, reports which of those
  classes a clean run actually covered, and refuses to call a run that reached none of
  them a `PASS`: `DEGRADED` under `profile = "project"` (fixable — point it at
  `baseline`), `INFO` under `baseline` (this endpoint simply has none of those roots, so
  the run verified installed packages only).

`sscsb` ships **no** catalog. A stale threat feed that reports clean is worse than no
feed, so the catalog is yours to point at — upstream publishes them under `threat_intel/`.
With no catalog configured the control reports `INFO` and says so, because an inventory
with nothing to match against is context, not a passing security control.

Off by default: it needs a catalog you may not have, which is the same reason
Dependency-Track and GUAC are off. Note also that bumblebee has **no Cargo/Rust
ecosystem** — for a Rust repository the value is the endpoint surface, not the lockfile.

## The optional ones

**Grype** (`sscsb enable grype`) scans the SBOM rather than the source tree. If
your workflow is SBOM-first — you build a BOM, then reason about it — Grype fits
that shape better than Trivy. For most people it duplicates coverage Trivy already
provides, which is why it is off by default rather than absent.

**Socket** (`sscsb enable socket-firewall`) blocks malicious packages at install
time, catching install-scripts, obfuscated payloads, and telemetry exfiltration
that a CVE database will never list because they were never disclosed — they were
just published. `sscsb verify socket-firewall` asks one question: is the `sfw`
CLI on **this machine's** PATH? Absent is `DEGRADED`, present is `PASS`.

Socket Firewall **Free** needs neither an account nor an API key — an earlier
version of this page said it needed an account, and that was wrong. It is off by
default for a different reason: putting a proxy in front of every install is a
decision about how your builds fetch, not a binary you drop in.

## Socket Firewall in CI — the half a clone can check

`socket-firewall` describes a machine. `socket-firewall-ci`
(`sscsb enable socket-firewall-ci`) asks the repository-observable question
instead: **do this repository's committed workflows put their package-manager
installs behind Socket Firewall?** The two are additive and independent —
enabling one does nothing to the other.

Every subject is a file committed at HEAD under `.github/workflows/`, read
through `git show HEAD:<path>`, so an uncommitted edit is never evidence and
anyone cloning the repository reaches the same verdict. No tool is run and no
network call is made.

### Only Socket Firewall Free's ecosystems can fail

Socket Firewall Free proxies exactly **npm, yarn, pnpm, pip (including
`python -m pip`), uv and cargo**. Go, Maven, Gradle, Bundler, gem, dotnet and
NuGet are Enterprise-only; bun, composer, apt, brew and rustup are not proxied at
any tier. Only a free-tier acquisition can produce a `FAIL` — failing a
maintainer for an ecosystem the free tool *cannot* protect would be a false
positive by construction. Enterprise and unsupported acquisitions are reported as
information, and a repository whose only installs are Enterprise-tier verifies
`INFO`, never `PASS` and never `FAIL`.

### The first-acquisition rule

The unit of judgement is **(job, ecosystem)**, and a local composite action
(`uses: ./…`) is spliced into the calling job at the position of the step that
uses it. For each pair, the **first** acquisition in step order must carry the
`sfw` prefix:

```yaml
- run: sfw cargo fetch --locked        # ← the one step that has to change
- run: cargo build --release --locked  # reads the filtered cache; silent
```

That is a one-step remedy per job, and it is why the control does not demand a
prefix on every matrix `cargo test`.

### Acquiring subcommands are an allowlist

`npm ci|install|i|add`, `yarn install|add` (a bare `yarn` is `yarn install`),
`pnpm install|i|add|fetch`, `pip install|download`, `uv pip install|sync|add|
tool install`, and `cargo fetch|add|install|update|build|test|check|clippy|bench|
doc|run|publish|llvm-cov|nextest`. **An unrecognised subcommand is not an
acquisition** — `cargo fmt`, `npm run build` and `npm test` are silent, and
detection fails open on purpose: a missed install is a gap disclosed below, while
an invented one sends a maintainer to fix something that is not broken.

Recognition runs on the same shell tokeniser `sscsb` uses for signing steps, not
on string matching, so an install inside a heredoc, a comment or a quoted string
is text rather than a command, and `sudo`, `env`, `time` and `FOO=1` prefixes
hide neither the manager (`sudo npm ci` fails) nor the firewall (`sudo sfw npm
ci` passes).

### What it does not fail on, deliberately

`sscsb`'s cosign recogniser treats `!`, condition position, `set +e`, `||`, `|`
and `&` as shortfalls, because a signature whose failure was swallowed proves
nothing. None of those apply here and importing them would be a bug:
`sfw npm ci || true` still ran the install **through the firewall**, which is the
whole question.

### Verdicts

| Verdict | When |
|---------|------|
| `PASS` | every first free-tier acquisition per (job, ecosystem) carries `sfw` |
| `FAIL` | at least one does not |
| `INFO` | an inventory exists, but no free-tier acquisition is in it |
| `DEGRADED` `no-inventory` | workflows parsed, no acquisition of any tier found — nothing was verified, which is not a pass |
| `DEGRADED` `scan-error` | HEAD could not be read, so no committed content is available |

A workflow reachable only by hand (`workflow_dispatch`, `workflow_call` with no
caller), one GitHub would refuse to run, a job or step switched off with a
constant-false `if:`, and a `run:` body handed to something other than a POSIX
shell are each named in the output as **not examined** rather than silently
counted as clean.

### Four disclosed misses

1. **PATH shimming is not read.** `SocketDev/action`'s `shims: true` — which
   puts firewall shims on PATH so an *unprefixed* install is proxied anyway — is
   unreleased upstream. When it ships, an unprefixed install under it will be
   protected and this control will still read it as unprotected.
2. **Indirect acquisition is not followed.** `npm run build` whose package
   script installs, or a `make deps` target that does, is invisible here. Only
   the command written in the `run:` body is judged.
3. **Composites are spliced one level deep.** A composite action that itself
   uses another local action is named in the output and not followed.
4. **It proves what the workflow says, not what happened.** A `PASS` means the
   committed YAML routes the install through `sfw`. It is not evidence that the
   workflow ran, that `sfw` resolved on PATH when it did, or that the proxy
   blocked anything.

Its own repository is the worked example: `sscsb` itself **fails** this control
today, with six findings across `ci.yml` and `release.yml`, and it ships off so
that gap is visible rather than silently absorbed.
