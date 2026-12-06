//! Reviewed, build-embedded release artifact lock. Provisioning never selects a
//! new release by querying "latest" or accepts a checksum from the target repo.
//! The pin-proposal workflow updates these rows only through source review.

use serde::Deserialize;
use std::sync::OnceLock;

/// An exact upstream release file and the one executable it supplies.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub tool: &'static str,
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub asset_id: u64,
    pub name: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
    /// Independently verified digest of the selected binary (scanner pins).
    #[serde(default)]
    pub binary_sha256: Option<&'static str>,
    pub kind: &'static str,
    pub member: &'static str,
    pub size: u64,
    /// Upstream signature or provenance URL for reviewers. Installer trust
    /// comes from the pinned SHA-256, not from downloading this alongside it.
    pub signature_url: &'static str,
}

/// Provenance of a pin, including why it may not be installable.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSource {
    pub tool: &'static str,
    pub version: &'static str,
    pub repo: &'static str,
    pub tag: &'static str,
    pub release_id: u64,
    pub release_url: &'static str,
    pub evidence: &'static str,
    pub checksum_manifest_url: &'static str,
    pub checksum_manifest_sha256: &'static str,
    pub unsupported_reason: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "'de: 'static"))]
struct Catalog {
    schema_version: u64,
    sources: Vec<ReleaseSource>,
    assets: Vec<Asset>,
}

fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let catalog: Catalog = serde_json::from_str(include_str!("../assets/tool-releases.json"))
            .expect("checked-in SSCSB tool release catalog");
        assert_eq!(catalog.schema_version, 1, "SSCSB tool catalog version");
        catalog
    })
}

pub fn assets() -> &'static [Asset] {
    &catalog().assets
}

pub fn asset(tool: &str, os: &str, arch: &str) -> Option<&'static Asset> {
    assets()
        .iter()
        .find(|a| a.tool == tool && a.os == os && a.arch == arch)
}

pub fn release_sources() -> &'static [ReleaseSource] {
    &catalog().sources
}

pub fn release_source(tool: &str) -> Option<&'static ReleaseSource> {
    release_sources().iter().find(|source| source.tool == tool)
}

/// Deterministic user-readable reason when no reviewed native artifact is
/// locked for this target. WSL compatibility is evaluated by the caller, not
/// guessed from the host OS name in the release table.
pub fn unsupported_reason(tool: &str, os: &str, arch: &str) -> &'static str {
    if let Some(source) = release_source(tool) {
        if !source.unsupported_reason.is_empty() {
            return source.unsupported_reason;
        }
    } else {
        return "Unknown tool; no upstream release identity is configured.";
    }

    match (tool, os, arch) {
        ("opengrep", "windows", "aarch64") => {
            "The pinned release has no native Windows ARM64 archive."
        }
        ("ssh-tpm-agent", "macos" | "windows" | "wsl", _) => {
            "The TPM-backed agent is supported only on compatible Linux hosts; no native artifact here."
        }
        (_, "macos" | "linux" | "windows", "x86_64" | "aarch64") => {
            "No reviewed upstream native release artifact for this pinned OS/architecture."
        }
        _ => "This OS/architecture is outside the reviewed native bootstrap matrix.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn valid_hash(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    #[test]
    fn every_tool_has_exactly_one_locked_source_at_its_tool_spec_pin() {
        let tools = crate::tools::TOOLS;
        assert_eq!(release_sources().len(), tools.len());
        let mut names = BTreeSet::new();
        for source in release_sources() {
            assert!(names.insert(source.tool), "duplicate {}", source.tool);
            let spec = crate::tools::spec(source.tool).expect("known tool");
            assert_eq!(spec.pinned_version, source.version, "{}", source.tool);
            assert!(!source.evidence.is_empty());
            if source.repo.is_empty() {
                assert_eq!(source.tool, "npm");
                assert_eq!(source.release_id, 0);
                assert!(source
                    .release_url
                    .starts_with("https://registry.npmjs.org/npm/"));
            } else {
                assert!(source.release_id > 0);
                let expected = format!(
                    "https://github.com/{}/releases/tag/{}",
                    source.repo, source.tag
                );
                assert!(source.release_url.eq_ignore_ascii_case(&expected));
            }
            if !source.checksum_manifest_url.is_empty() {
                let origin = format!(
                    "https://github.com/{}/releases/download/{}/",
                    source.repo, source.tag
                );
                assert!(source.checksum_manifest_url.starts_with(&origin));
                assert!(valid_hash(source.checksum_manifest_sha256));
            } else {
                assert!(source.checksum_manifest_sha256.is_empty());
            }
        }
    }

    #[test]
    fn every_managed_target_has_one_exact_safe_artifact_and_official_origin() {
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for row in assets() {
            assert!(
                names.insert((row.tool, row.os, row.arch)),
                "duplicate {row:?}"
            );
            assert!(row.asset_id > 0 && ids.insert(row.asset_id));
            assert!(row.size > 0 && row.size <= 384 * 1024 * 1024);
            assert!(matches!(row.os, "macos" | "linux" | "windows"));
            assert!(matches!(row.arch, "x86_64" | "aarch64"));
            assert!(valid_hash(row.sha256), "{row:?}");
            if matches!(row.tool, "gitleaks" | "trufflehog") {
                assert!(row.binary_sha256.is_some_and(valid_hash), "{row:?}");
            } else {
                assert!(row.binary_sha256.is_none_or(valid_hash), "{row:?}");
            }
            let source = release_source(row.tool).expect("reviewed release source");
            assert!(source.unsupported_reason.is_empty(), "{row:?}");
            assert_eq!(source.version, row.version);
            let prefix = format!(
                "https://github.com/{}/releases/download/{}/",
                source.repo, source.tag
            );
            assert_eq!(row.url, format!("{prefix}{}", row.name));
            assert!(row.signature_url.is_empty() || row.signature_url.starts_with(&prefix));
            assert!(!row.name.is_empty());
            assert!(row
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)));
            match row.kind {
                "raw" => assert!(row.member.is_empty()),
                "tar.gz" | "zip" => {
                    assert!(row.name.ends_with(row.kind));
                    assert!(row.member.split('/').all(|part| {
                        !part.is_empty()
                            && part != "."
                            && part != ".."
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    }));
                }
                _ => panic!("unknown archive format: {row:?}"),
            }
        }
    }

    #[test]
    fn targets_distinguish_missing_upstream_and_unimplemented_bundle_support() {
        for tool in ["npm", "semgrep", "model-signing", "sighthound"] {
            assert!(asset(tool, "macos", "aarch64").is_none());
            assert!(!release_source(tool).unwrap().unsupported_reason.is_empty());
        }
        assert!(asset("ssh-tpm-agent", "linux", "aarch64").is_some());
        assert!(asset("ssh-tpm-agent", "wsl", "aarch64").is_none());
        let opengrep = asset("opengrep", "windows", "x86_64").unwrap();
        assert_eq!(opengrep.member, "opengrep.exe");
        assert_eq!(opengrep.kind, "zip");
        assert!(asset("opengrep", "windows", "aarch64").is_none());
        assert!(unsupported_reason("opengrep", "windows", "aarch64").contains("ARM64"));
        assert!(asset("oras", "windows", "aarch64").is_none());
    }
}
