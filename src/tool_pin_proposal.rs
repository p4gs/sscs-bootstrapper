//! Advisory-only version discovery for maintainers. Runtime provisioning never
//! imports this report. A maintainer reviews the proposed lock changes and CI
//! before a future SSCSB release can use a new artifact.

use crate::{tool_assets, tools};
use anyhow::{bail, Context as _, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io::Read, time::Duration};

fn source(id: &str) -> Option<&'static tool_assets::ReleaseSource> {
    let locked = tool_assets::release_source(id)?;
    if !locked.repo.is_empty() && tool_assets::assets().iter().any(|asset| asset.tool == id) {
        Some(locked)
    } else {
        None
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    /// When GitHub published the release. Absent on drafts, and on any
    /// response that is not what it claims to be — either way the candidate
    /// is held, because its age cannot be shown.
    #[serde(default)]
    published_at: Option<String>,
    /// GitHub's immutable-release flag: once published, the release's assets
    /// and tag can no longer change. Absent on older API responses.
    #[serde(default)]
    immutable: Option<bool>,
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    name: String,
    id: u64,
    size: u64,
    digest: Option<String>,
}

#[derive(Serialize)]
struct Candidate {
    os: &'static str,
    arch: &'static str,
    current_url: Option<&'static str>,
    current_sha256: Option<&'static str>,
    current_binary_sha256: Option<&'static str>,
    proposed_url: Option<String>,
    artifact: Option<String>,
    proposed_sha256: Option<String>,
    proposed_asset_id: Option<u64>,
    proposed_size: Option<u64>,
    proposed_signature_url: Option<String>,
    expected_archive_member: Option<String>,
    verification: &'static str,
    note: Option<String>,
}

#[derive(Serialize)]
struct Proposal {
    tool: &'static str,
    current_version: &'static str,
    candidate_version: Option<String>,
    candidate_tag: Option<String>,
    source: Option<String>,
    /// This endpoint is discovery only, not an installation source.
    release_api: Option<String>,
    checksum_manifest: Option<String>,
    checksum_manifest_sha256: Option<String>,
    /// The commit the candidate tag resolves to, read from the upstream API.
    tag_commit: Option<String>,
    /// Whether that commit is on the upstream default branch.
    tag_on_default_branch: Option<bool>,
    /// Whether GitHub reports the upstream release as immutable.
    immutable_release: Option<bool>,
    status: &'static str,
    note: Option<String>,
    targets: Vec<Candidate>,
}

const PLATFORMS: [(&str, &str); 7] = [
    ("linux", "x86_64"),
    ("linux", "aarch64"),
    ("linux", "arm"),
    ("macos", "x86_64"),
    ("macos", "aarch64"),
    ("windows", "x86_64"),
    ("windows", "aarch64"),
];

fn stable_version(tag: &str) -> Option<([u32; 3], &str)> {
    let version = tag.strip_prefix('v').unwrap_or(tag);
    if version.len() > 32 {
        return None;
    }
    let mut parts = [0; 3];
    let mut seen = 0;
    for (i, part) in version.split('.').enumerate() {
        if i >= parts.len()
            || part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        parts[i] = part.parse().ok()?;
        seen += 1;
    }
    (seen >= 2).then_some((parts, version))
}

fn basename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

fn sha256(value: &str) -> Option<String> {
    (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

fn api_digest(asset: &ReleaseAsset) -> Option<String> {
    sha256(asset.digest.as_deref()?.strip_prefix("sha256:")?)
}

/// Reject ambiguous duplicate records even when their digest agrees.
fn checksum_rows(body: &str) -> Result<BTreeMap<String, String>> {
    let mut rows = BTreeMap::new();
    for line in body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let pair = if let Some(bsd) = line.strip_prefix("SHA256 (") {
            bsd.split_once(") = ").map(|(name, digest)| (digest, name))
        } else {
            line.split_once(char::is_whitespace)
                .map(|(digest, name)| (digest, name.trim_start().trim_start_matches('*')))
        };
        let (digest, name) = pair.context("invalid checksum record")?;
        let digest = sha256(digest).context("invalid SHA-256 checksum record")?;
        // Some releases include archives under a report-relative path. No
        // path from the manifest is opened, downloaded or used in a join.
        let name = name.strip_prefix("./").unwrap_or(name);
        if name.chars().any(char::is_control) || name.is_empty() {
            bail!("malformed checksum filename");
        }
        if rows.insert(name.to_owned(), digest).is_some() {
            bail!("duplicate checksum filename");
        }
    }
    if rows.is_empty() {
        bail!("checksum manifest contains no records");
    }
    Ok(rows)
}

fn release_url(repo: &str, tag: &str, file: &str) -> String {
    format!("https://github.com/{repo}/releases/download/{tag}/{file}")
}

// Accept only the public official GitHub CDN. Do not use asset URLs supplied
// by a release response, redirects to other destinations, or a caller's token.
fn allowed_cdn(location: &str) -> bool {
    let Some(path) = location
        .strip_prefix("https://release-assets.githubusercontent.com/")
        .or_else(|| location.strip_prefix("https://objects.githubusercontent.com/"))
    else {
        return false;
    };
    !path.starts_with('/')
        && !path.is_empty()
        && !path.contains('\\')
        && !location
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn fetch(agent: &ureq::Agent, url: &str, limit: u64, accept: &str) -> Result<Vec<u8>> {
    let mut next = url.to_owned();
    for hop in 0..=3 {
        let response =
            agent
                .get(&next)
                .set("Accept", accept)
                .call()
                .map_err(|error| match error {
                    ureq::Error::Status(status, _) => anyhow::anyhow!(
                        "official GitHub request returned HTTP {status} (hop {hop})"
                    ),
                    // Do not include the response URL: CDN queries are signed.
                    ureq::Error::Transport(error) => {
                        anyhow::anyhow!(
                            "official GitHub transport failed ({:?}, hop {hop})",
                            error.kind()
                        )
                    }
                })?;
        if matches!(response.status(), 301 | 302 | 303 | 307 | 308) {
            let location = response
                .header("Location")
                .context("redirect missing destination")?;
            if !allowed_cdn(location) {
                bail!("unexpected release asset redirect destination");
            }
            next = location.to_owned();
            continue;
        }
        if response.status() != 200 {
            bail!("unexpected GitHub response status {}", response.status());
        }
        let mut bytes = Vec::new();
        response
            .into_reader()
            .take(limit + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            bail!("GitHub response exceeded size limit");
        }
        return Ok(bytes);
    }
    bail!("too many release asset redirects");
}

fn coherent_assets(release: &Release) -> Result<BTreeMap<&str, &ReleaseAsset>> {
    if release.assets.len() > 500 {
        bail!("release asset count exceeded limit");
    }
    let mut names = BTreeMap::new();
    for asset in &release.assets {
        if names.insert(asset.name.as_str(), asset).is_some() {
            bail!("duplicate release asset filename");
        }
    }
    Ok(names)
}

fn corroborate(bytes: &[u8], manifest: &ReleaseAsset) -> Result<BTreeMap<String, String>> {
    let expected =
        api_digest(manifest).context("release API did not supply a SHA-256 for the manifest")?;
    if hex::encode(Sha256::digest(bytes)) != expected {
        bail!("checksum manifest bytes disagree with release API digest");
    }
    checksum_rows(std::str::from_utf8(bytes).context("checksum manifest is not UTF-8")?)
}

fn propose_target(
    spec: &tools::ToolSpec,
    source: &tool_assets::ReleaseSource,
    version_and_tag: (&str, &str),
    platform: (&'static str, &'static str),
    assets: &BTreeMap<&str, &ReleaseAsset>,
    manifest: Option<&BTreeMap<String, String>>,
) -> Candidate {
    let (version, tag) = version_and_tag;
    let (os, arch) = platform;
    let mut out = Candidate {
        os,
        arch,
        current_url: None,
        current_sha256: None,
        current_binary_sha256: None,
        proposed_url: None,
        artifact: None,
        proposed_sha256: None,
        proposed_asset_id: None,
        proposed_size: None,
        proposed_signature_url: None,
        expected_archive_member: None,
        verification: "unsupported_current_target",
        note: None,
    };
    let Some(old) = tool_assets::asset(spec.id, os, arch) else {
        out.note = Some(tool_assets::unsupported_reason(spec.id, os, arch).to_owned());
        return out;
    };
    out.current_url = Some(old.url);
    out.current_sha256 = Some(old.sha256);
    out.current_binary_sha256 = old.binary_sha256;
    let filename = old.name.replace(spec.pinned_version, version);
    if !basename(&filename) {
        out.verification = "review_required";
        out.note = Some("current asset pattern is not safe for mechanical substitution".into());
        return out;
    }
    out.artifact = Some(filename.clone());
    if old.kind != "raw" {
        out.expected_archive_member = Some(old.member.replace(spec.pinned_version, version));
    }
    let Some(asset) = assets.get(filename.as_str()) else {
        out.verification = "missing_candidate_asset";
        out.note = Some(
            "expected exact filename is missing; do not pick an architecture by guessing".into(),
        );
        return out;
    };
    if asset.id == 0 || asset.size == 0 {
        out.verification = "invalid_candidate_asset_metadata";
        return out;
    }
    out.proposed_url = Some(release_url(source.repo, tag, &filename));
    out.proposed_asset_id = Some(asset.id);
    out.proposed_size = Some(asset.size);
    if let Some(name) = old
        .signature_url
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
    {
        let name = name.replace(spec.pinned_version, version);
        if basename(&name) && assets.contains_key(name.as_str()) {
            // The signature is an evidence lead, not a verified identity.
            out.proposed_signature_url = Some(release_url(source.repo, tag, &name));
        }
    }
    let Some(digest) = api_digest(asset) else {
        out.verification = "missing_github_sha256";
        return out;
    };
    out.proposed_sha256 = Some(digest.clone());
    match manifest.and_then(|m| m.get(&filename)) {
        Some(checksum) if checksum == &digest => {
            out.verification = "vendor_manifest_corroborated";
            out.note = Some(
                "Digest only. Review release and inspect exact archive member before locking."
                    .into(),
            );
        }
        Some(_) => {
            out.verification = "digest_disagreement";
            out.note = Some(
                "Official checksum and GitHub asset digest disagree; reject the candidate.".into(),
            );
        }
        None => {
            out.verification = "github_digest_only";
            out.note = Some(
                "Review required: no matching corroborated manifest row or verified signature."
                    .into(),
            );
        }
    }
    out
}

/// How long a release must have been public before it is proposed as a pin.
///
/// A release signed with stolen keys is usually spotted, and pulled, within
/// days. sscsb's own pins are installed by default on every bootstrapped
/// machine, so they wait longer than the 3 days the Renovate template uses.
/// The review workflow runs weekly, so this delays a pin by one run at most.
const MIN_RELEASE_AGE_DAYS: i64 = 7;

fn proposal(spec: &tools::ToolSpec, agent: &ureq::Agent) -> Proposal {
    proposal_with_fetch(spec, jiff::Timestamp::now(), |url, limit, accept| {
        fetch(agent, url, limit, accept)
    })
}

/// Where an upstream release tag points, and whether that commit is history
/// the upstream project merged to its default branch.
struct TagProvenance {
    commit: String,
    default_branch: String,
    on_default_branch: bool,
}

/// Resolve `tag` to a commit through the upstream repository's public API,
/// peeling annotated tags, then ask GitHub's compare API whether that commit
/// is reachable from the default branch (`behind` or `identical` means it is).
/// A tag on a branch nobody merged is how a compromised maintainer account
/// ships a release the project never reviewed.
fn tag_provenance(
    repo: &str,
    tag: &str,
    fetch_public: &impl Fn(&str, u64, &str) -> Result<Vec<u8>>,
) -> Result<TagProvenance> {
    const JSON: &str = "application/vnd.github+json";
    let get = |url: &str| -> Result<serde_json::Value> {
        let body = fetch_public(url, 1024 * 1024, JSON)?;
        serde_json::from_slice(&body).context("malformed GitHub metadata")
    };
    let field = |v: &serde_json::Value, path: &[&str]| -> Option<String> {
        let mut cur = v;
        for key in path {
            cur = cur.get(key)?;
        }
        cur.as_str().map(str::to_owned)
    };
    let is_sha = |s: &str| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let reference = get(&format!(
        "https://api.github.com/repos/{repo}/git/ref/tags/{tag}"
    ))?;
    let mut kind = field(&reference, &["object", "type"]).context("tag ref has no type")?;
    let mut sha = field(&reference, &["object", "sha"]).context("tag ref has no target")?;
    for _ in 0..3 {
        if kind != "tag" {
            break;
        }
        if !is_sha(&sha) {
            bail!("tag object id is not a commit-style SHA");
        }
        let object = get(&format!(
            "https://api.github.com/repos/{repo}/git/tags/{sha}"
        ))?;
        kind = field(&object, &["object", "type"]).context("tag object has no type")?;
        sha = field(&object, &["object", "sha"]).context("tag object has no target")?;
    }
    if kind != "commit" || !is_sha(&sha) {
        bail!("tag does not resolve to a commit");
    }
    let meta = get(&format!("https://api.github.com/repos/{repo}"))?;
    let default_branch = field(&meta, &["default_branch"]).context("no default branch")?;
    if default_branch.is_empty()
        || !default_branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
    {
        bail!("default branch name is not one sscsb will put in a URL");
    }
    let compare = get(&format!(
        "https://api.github.com/repos/{repo}/compare/{default_branch}...{sha}"
    ))?;
    let status = field(&compare, &["status"]).context("compare has no status")?;
    let on_default_branch = match status.as_str() {
        "behind" | "identical" => true,
        "ahead" | "diverged" => false,
        other => bail!("unexpected compare status `{other}`"),
    };
    Ok(TagProvenance {
        commit: sha,
        default_branch,
        on_default_branch,
    })
}

/// `Some(note)` when the release is too new (or its age unknown) to propose.
fn release_age_hold(release: &Release, now: jiff::Timestamp) -> Option<(&'static str, String)> {
    let Some(published) = release
        .published_at
        .as_deref()
        .and_then(|t| t.parse::<jiff::Timestamp>().ok())
    else {
        return Some((
            "release_age_unknown",
            "GitHub reported no usable publish time for this release, so its age cannot be \
             shown; held until it can."
                .into(),
        ));
    };
    let ready = published + jiff::SignedDuration::from_hours(24 * MIN_RELEASE_AGE_DAYS);
    (ready > now).then(|| {
        (
            "release_too_new",
            format!(
                "Published {published}; held until {ready}, {MIN_RELEASE_AGE_DAYS} days after \
                 release, so a bad release has time to be spotted and pulled first."
            ),
        )
    })
}

fn proposal_with_fetch(
    spec: &tools::ToolSpec,
    now: jiff::Timestamp,
    fetch_public: impl Fn(&str, u64, &str) -> Result<Vec<u8>>,
) -> Proposal {
    let mut item = Proposal {
        tool: spec.id,
        current_version: spec.pinned_version,
        candidate_version: None,
        candidate_tag: None,
        source: None,
        release_api: None,
        checksum_manifest: None,
        checksum_manifest_sha256: None,
        tag_commit: None,
        tag_on_default_branch: None,
        immutable_release: None,
        status: "manual_source_review",
        note: None,
        targets: vec![],
    };
    let Some(source) = source(spec.id) else {
        item.note = Some(tool_assets::release_source(spec.id)
            .map(|locked| locked.unsupported_reason)
            .filter(|reason| !reason.is_empty())
            .unwrap_or("No reviewed native release resolver. This tool needs a separately reviewed ecosystem lock or upstream artifact.")
            .into());
        return item;
    };
    let api = format!(
        "https://api.github.com/repos/{}/releases/latest",
        source.repo
    );
    item.source = Some(format!("https://github.com/{}", source.repo));
    item.release_api = Some(api.clone());
    let result: Result<()> = (|| {
        let body = fetch_public(&api, 4 * 1024 * 1024, "application/vnd.github+json")?;
        let release: Release =
            serde_json::from_slice(&body).context("malformed GitHub release metadata")?;
        if release.draft || release.prerelease {
            item.status = "not_a_stable_release";
            return Ok(());
        }
        let (current, _) =
            stable_version(spec.pinned_version).context("locked version is not stable numeric")?;
        let Some((candidate, version)) = stable_version(&release.tag_name) else {
            item.status = "non_numeric_stable_tag";
            return Ok(());
        };
        item.candidate_version = Some(version.to_owned());
        item.candidate_tag = Some(release.tag_name.clone());
        if candidate <= current {
            item.status = if candidate == current {
                "up_to_date"
            } else {
                "downgrade_rejected"
            };
            return Ok(());
        }
        if let Some((status, note)) = release_age_hold(&release, now) {
            item.status = status;
            item.note = Some(note);
            return Ok(());
        }
        item.immutable_release = release.immutable;
        match tag_provenance(source.repo, &release.tag_name, &fetch_public) {
            Ok(found) => {
                item.tag_commit = Some(found.commit.clone());
                item.tag_on_default_branch = Some(found.on_default_branch);
                if !found.on_default_branch {
                    item.status = "tag_not_on_default_branch";
                    item.note = Some(format!(
                        "{} points at {}, which is not on {}'s default branch `{}`. A release \
                         cut from unreviewed history is held for manual review.",
                        release.tag_name, found.commit, source.repo, found.default_branch
                    ));
                    return Ok(());
                }
            }
            Err(error) => {
                item.status = "tag_provenance_unverified";
                item.note = Some(format!(
                    "Could not confirm that {} is on {}'s default branch: {error:#}. Held \
                     until it can be.",
                    release.tag_name, source.repo
                ));
                return Ok(());
            }
        }
        let assets = coherent_assets(&release)?;
        let mut manifest = None;
        if let Some(template) = source
            .checksum_manifest_url
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
        {
            let filename = template.replace(spec.pinned_version, version);
            if !basename(&filename) {
                bail!("invalid checked-in manifest filename template");
            }
            let url = release_url(source.repo, &release.tag_name, &filename);
            item.checksum_manifest = Some(url.clone());
            if let Some(asset) = assets.get(filename.as_str()) {
                match fetch_public(&url, 1024 * 1024, "application/octet-stream")
                    .and_then(|body| corroborate(&body, asset))
                {
                    Ok(rows) => {
                        item.checksum_manifest_sha256 = api_digest(asset);
                        manifest = Some(rows);
                    }
                    Err(error) => {
                        item.note = Some(format!("Checksum corroboration unavailable: {error:#}"))
                    }
                }
            } else {
                item.note = Some("Expected checksum manifest is absent from this release.".into());
            }
        }
        item.targets = PLATFORMS
            .into_iter()
            .map(|(os, arch)| {
                propose_target(
                    spec,
                    source,
                    (version, &release.tag_name),
                    (os, arch),
                    &assets,
                    manifest.as_ref(),
                )
            })
            .collect();
        let mut supported = item
            .targets
            .iter()
            .filter(|row| row.current_url.is_some())
            .peekable();
        item.status = if supported.peek().is_some()
            && supported.all(|row| row.verification == "vendor_manifest_corroborated")
        {
            "corroborated_proposal_review_required"
        } else {
            "incomplete_proposal_review_required"
        };
        if release.immutable != Some(true) {
            let warning = "GitHub does not report this upstream release as immutable, so its \
                           assets could be replaced after publication. The pinned SHA-256 \
                           still refuses a replaced asset; check the release page before \
                           accepting the pin.";
            item.note = Some(match item.note.take() {
                Some(earlier) => format!("{earlier} {warning}"),
                None => warning.into(),
            });
        }
        Ok(())
    })();
    if let Err(error) = result {
        item.status = "discovery_failed";
        item.note = Some(format!("{error:#}"));
    }
    item
}

/// Discover update candidates using official release metadata. Prints a JSON
/// review input; never edits pins, installs packages, or opens a PR.
pub fn propose(tool: Option<&str>) -> Result<()> {
    let specs = match tool {
        Some(id) => vec![tools::spec(id).with_context(|| format!("unknown tool `{id}`"))?],
        None => tools::TOOLS.iter().collect(),
    };
    let agent = ureq::builder()
        .timeout(Duration::from_secs(20))
        .redirects(0)
        .try_proxy_from_env(false)
        .user_agent("sscsb-pin-proposer/1.0")
        .build();
    let proposals: Vec<_> = specs
        .into_iter()
        .map(|spec| proposal(spec, &agent))
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": 1,
            "review_required": true,
            "notes": "Review vendor release notes, package and archive layout, supported architectures, signatures when available, then update the checked-in registry and lock together. Runtime never consumes this report.",
            "proposals": proposals,
        }))?
    );
    if proposals
        .iter()
        .any(|item| item.status == "discovery_failed")
    {
        bail!("one or more release metadata requests failed; see JSON report");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_now() -> jiff::Timestamp {
        "2026-12-01T00:00:00Z".parse().unwrap()
    }

    #[test]
    fn new_or_undated_releases_are_held_before_any_asset_is_fetched() {
        let spec = tools::spec("gitleaks").unwrap();
        for (published, expected) in [
            (Some("2026-11-30T00:00:00Z"), "release_too_new"),
            (Some("2026-11-24T01:00:00Z"), "release_too_new"),
            (None, "release_age_unknown"),
            (Some("not a time"), "release_age_unknown"),
        ] {
            let mut release = serde_json::json!({
                "tag_name": "v99.0.0",
                "draft": false,
                "prerelease": false,
                "assets": [],
            });
            if let Some(p) = published {
                release["published_at"] = serde_json::json!(p);
            }
            let report = proposal_with_fetch(spec, fixture_now(), |url, _, _| {
                assert_eq!(
                    url, "https://api.github.com/repos/gitleaks/gitleaks/releases/latest",
                    "a held release must not fetch its assets"
                );
                Ok(serde_json::to_vec(&release)?)
            });
            assert_eq!(report.status, expected, "{published:?}");
            assert_eq!(report.candidate_version.as_deref(), Some("99.0.0"));
            assert!(report.targets.is_empty());
            assert!(report.note.is_some());
        }
    }

    const GOOD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn tags_are_strict_and_sorted_numerically() {
        assert_eq!(stable_version("v1.99").unwrap().0, [1, 99, 0]);
        assert!(stable_version("v1.10.0").unwrap().0 > stable_version("v1.9.0").unwrap().0);
        for bad in [
            "latest",
            "v1.2.3-beta",
            "v1.2.3+build",
            "v1.2.3/other",
            "1.02.3",
            "１.2.3",
            "1.2.3.4",
        ] {
            assert!(stable_version(bad).is_none());
        }
    }

    #[test]
    fn checksum_manifest_parsing_and_corroboration() {
        let body = format!("{GOOD}  path-one.tar.gz\nSHA256 (path-two.zip) = {BAD}\n");
        let manifest = ReleaseAsset {
            name: "checksums.txt".into(),
            id: 11,
            size: 123,
            digest: Some(format!(
                "sha256:{}",
                hex::encode(Sha256::digest(body.as_bytes()))
            )),
        };
        let rows = corroborate(body.as_bytes(), &manifest).unwrap();
        assert_eq!(rows.get("path-one.tar.gz").unwrap(), GOOD);
        assert_eq!(rows.get("path-two.zip").unwrap(), BAD);
        assert!(corroborate(format!("{body}\n").as_bytes(), &manifest).is_err());
        assert!(checksum_rows(&format!("{GOOD}  a\n{GOOD} *a\n")).is_err());
    }

    #[test]
    fn redirects_reject_network_and_parser_escape() {
        assert!(allowed_cdn(
            "https://release-assets.githubusercontent.com/path?sig=fixture"
        ));
        for bad in [
            "http://objects.githubusercontent.com/path",
            "https://objects.githubusercontent.com.evil/path",
            "https://objects.githubusercontent.com@localhost/path",
            "https://objects.githubusercontent.com:8080/path",
            "https://objects.githubusercontent.com//evil",
            "https://objects.githubusercontent.com/\\evil",
            "//localhost/foo",
            "https://objects.githubusercontent.com/\r\npath",
        ] {
            assert!(!allowed_cdn(bad));
        }
    }

    #[test]
    fn candidate_row_never_uses_remote_urls_or_labels_disagreement_verified() {
        let spec = tools::spec("gitleaks").unwrap();
        let source = source(spec.id).unwrap();
        let locked = tool_assets::asset(spec.id, "linux", "x86_64").unwrap();
        let name = locked
            .url
            .rsplit('/')
            .next()
            .unwrap()
            .replace(spec.pinned_version, "9.0.0");
        let release = Release {
            tag_name: "v9.0.0".into(),
            draft: false,
            prerelease: false,
            published_at: None,
            immutable: None,
            assets: vec![ReleaseAsset {
                name: name.clone(),
                id: 52,
                size: 1234,
                digest: Some(format!("sha256:{GOOD}")),
            }],
        };
        let assets = coherent_assets(&release).unwrap();
        let wrong = BTreeMap::from([(name.clone(), BAD.to_owned())]);
        let good = BTreeMap::from([(name.clone(), GOOD.to_owned())]);
        for (manifest, expected) in [
            (None, "github_digest_only"),
            (Some(&wrong), "digest_disagreement"),
            (Some(&good), "vendor_manifest_corroborated"),
        ] {
            let row = propose_target(
                spec,
                source,
                ("9.0.0", &release.tag_name),
                ("linux", "x86_64"),
                &assets,
                manifest,
            );
            assert_eq!(row.verification, expected);
            assert_eq!(
                row.proposed_url.unwrap(),
                format!("https://github.com/gitleaks/gitleaks/releases/download/v9.0.0/{name}")
            );
        }
        let row = propose_target(
            spec,
            source,
            ("9.0.0", &release.tag_name),
            ("linux", "x86_64"),
            &BTreeMap::new(),
            Some(&good),
        );
        assert_eq!(row.verification, "missing_candidate_asset");
        assert!(row.proposed_url.is_none());
    }

    #[test]
    fn full_report_rejects_prereleases_downgrades_and_current_versions_without_fetching_assets() {
        let spec = tools::spec("gitleaks").unwrap();
        let current = format!("v{}", spec.pinned_version);
        for (tag, draft, prerelease, expected) in [
            ("v99.0.0", true, false, "not_a_stable_release"),
            ("v99.0.0", false, true, "not_a_stable_release"),
            ("v99.0.0-rc.1", false, false, "non_numeric_stable_tag"),
            ("v1.0.0", false, false, "downgrade_rejected"),
            (current.as_str(), false, false, "up_to_date"),
        ] {
            let release = serde_json::json!({
                "tag_name": tag,
                "draft": draft,
                "prerelease": prerelease,
                "assets": [],
            });
            let report = proposal_with_fetch(spec, fixture_now(), |url, _, _| {
                assert_eq!(
                    url,
                    "https://api.github.com/repos/gitleaks/gitleaks/releases/latest"
                );
                Ok(serde_json::to_vec(&release)?)
            });
            assert_eq!(report.status, expected);
            assert!(report.targets.is_empty());
        }
        let report = proposal_with_fetch(spec, fixture_now(), |_, _, _| {
            bail!("fixture network disabled")
        });
        assert_eq!(report.status, "discovery_failed");
        assert!(report.targets.is_empty());
    }

    const TAG_COMMIT: &str = "1111111111111111111111111111111111111111";
    const TAG_OBJECT: &str = "2222222222222222222222222222222222222222";

    /// The upstream metadata `tag_provenance` reads, for gitleaks: the tag ref
    /// (a bare commit, or an annotated tag object peeled to the commit), the
    /// repository's default branch, and the compare status of that commit
    /// against it. `None` for any other URL.
    fn upstream_meta(url: &str, ref_kind: &str, compare: &str) -> Option<Vec<u8>> {
        let api = "https://api.github.com/repos/gitleaks/gitleaks";
        let json = if url.starts_with(&format!("{api}/git/ref/tags/")) {
            let sha = if ref_kind == "tag" {
                TAG_OBJECT
            } else {
                TAG_COMMIT
            };
            serde_json::json!({"object": {"type": ref_kind, "sha": sha}})
        } else if url == format!("{api}/git/tags/{TAG_OBJECT}") {
            serde_json::json!({"object": {"type": "commit", "sha": TAG_COMMIT}})
        } else if url == api {
            serde_json::json!({"default_branch": "master"})
        } else if url == format!("{api}/compare/master...{TAG_COMMIT}") {
            serde_json::json!({"status": compare})
        } else {
            return None;
        };
        Some(serde_json::to_vec(&json).unwrap())
    }

    /// A candidate whose tag is not on the upstream default branch, or whose
    /// tag cannot be traced at all, is held before any asset is fetched; one
    /// on the default branch goes on, peeling an annotated tag to its commit,
    /// and says so when the upstream release is not immutable.
    #[test]
    fn candidates_are_held_unless_their_tag_is_on_the_upstream_default_branch() {
        let spec = tools::spec("gitleaks").unwrap();
        let release = |immutable: bool| {
            serde_json::json!({
                "tag_name": "v99.0.0",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-11-01T12:00:00Z",
                "immutable": immutable,
                "assets": [],
            })
        };
        let latest = "https://api.github.com/repos/gitleaks/gitleaks/releases/latest";
        for (kind, compare, expected) in [
            ("commit", "diverged", "tag_not_on_default_branch"),
            ("tag", "ahead", "tag_not_on_default_branch"),
        ] {
            let report = proposal_with_fetch(spec, fixture_now(), |url, _, _| {
                if url == latest {
                    return Ok(serde_json::to_vec(&release(true))?);
                }
                upstream_meta(url, kind, compare)
                    .ok_or_else(|| anyhow::anyhow!("asset fetched for a held tag: {url}"))
            });
            assert_eq!(report.status, expected, "{kind}/{compare}");
            assert_eq!(report.tag_commit.as_deref(), Some(TAG_COMMIT));
            assert_eq!(report.tag_on_default_branch, Some(false));
            assert!(report.note.unwrap().contains("default branch `master`"));
            assert!(report.targets.is_empty());
        }

        let report = proposal_with_fetch(spec, fixture_now(), |url, _, _| {
            if url == latest {
                return Ok(serde_json::to_vec(&release(true))?);
            }
            bail!("fixture network disabled")
        });
        assert_eq!(report.status, "tag_provenance_unverified");
        assert!(report.targets.is_empty());

        for (immutable, warned) in [(true, false), (false, true)] {
            let report = proposal_with_fetch(spec, fixture_now(), |url, _, _| {
                if url == latest {
                    return Ok(serde_json::to_vec(&release(immutable))?);
                }
                if let Some(meta) = upstream_meta(url, "tag", "behind") {
                    return Ok(meta);
                }
                bail!("no assets in this fixture")
            });
            assert_eq!(report.tag_on_default_branch, Some(true));
            assert_eq!(report.immutable_release, Some(immutable));
            assert_eq!(
                report
                    .note
                    .as_deref()
                    .is_some_and(|n| n.contains("immutable")),
                warned,
                "{:?}",
                report.note
            );
            assert_eq!(report.targets.len(), PLATFORMS.len());
        }
    }

    #[test]
    fn full_report_requires_every_existing_target_and_matching_manifest() {
        let spec = tools::spec("gitleaks").unwrap();
        let version = "99.0.0";
        let tag = format!("v{version}");
        let manifest_name = format!("gitleaks_{version}_checksums.txt");
        let names: Vec<_> = tool_assets::assets()
            .iter()
            .filter(|asset| asset.tool == spec.id)
            .map(|asset| asset.name.replace(spec.pinned_version, version))
            .collect();
        let checksum = names
            .iter()
            .map(|name| format!("{GOOD}  {name}\n"))
            .collect::<String>();
        for one_missing in [true, false] {
            let mut assets: Vec<_> = names
                .iter()
                .enumerate()
                .skip(usize::from(one_missing))
                .map(|(idx, name)| {
                    serde_json::json!({
                        "id": idx + 1,
                        "size": 123,
                        "name": name,
                        "digest": format!("sha256:{GOOD}"),
                        "browser_download_url": "https://untrusted.invalid/test",
                    })
                })
                .collect();
            assets.push(serde_json::json!({
                "id": 9999,
                "size": checksum.len(),
                "name": manifest_name,
                "digest": format!("sha256:{}", hex::encode(Sha256::digest(checksum.as_bytes()))),
            }));
            let release = serde_json::json!({
                "tag_name": tag,
                "draft": false,
                "prerelease": false,
                "published_at": "2026-11-01T12:00:00Z",
                "assets": assets,
            });
            let report = proposal_with_fetch(spec, fixture_now(), |url, _, _| {
                if url == "https://api.github.com/repos/gitleaks/gitleaks/releases/latest" {
                    Ok(serde_json::to_vec(&release)?)
                } else if let Some(meta) = upstream_meta(url, "commit", "behind") {
                    Ok(meta)
                } else {
                    assert_eq!(url, format!("https://github.com/gitleaks/gitleaks/releases/download/{tag}/{manifest_name}"));
                    Ok(checksum.as_bytes().to_vec())
                }
            });
            assert_eq!(report.candidate_version.as_deref(), Some(version));
            assert_eq!(report.targets.len(), PLATFORMS.len());
            let expected = if one_missing {
                "incomplete_proposal_review_required"
            } else {
                "corroborated_proposal_review_required"
            };
            assert_eq!(report.status, expected);
        }
    }
}
