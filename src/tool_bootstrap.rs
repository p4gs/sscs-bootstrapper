//! Decides when to provision tools. Versions and sources come from the
//! compiled catalog, never a repository, download response, or user argument.

use crate::{context::Ctx, exec, tool_assets, tool_install, tools};
use anyhow::{bail, Context as _, Result};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    path::{Path, PathBuf},
};

pub const OPT_OUT_ENV: &str = "SSCSB_NO_AUTO_TOOLS";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Normal CLI operation: provision missing or mismatched versions.
    Reconcile,
    /// Git hooks should not replace a working executable mid-commit.
    MissingOnly,
}

#[derive(Default)]
pub struct Summary {
    pub failed: Vec<&'static str>,
    pub unavailable: Vec<&'static str>,
}

fn enabled(flag: bool, env: Option<&OsStr>, config_enabled: bool) -> Result<bool> {
    if flag || !config_enabled {
        return Ok(false);
    }
    match env {
        None => Ok(true),
        Some(value) => match value.to_str().map(str::to_ascii_lowercase).as_deref() {
            Some("1" | "true" | "yes" | "on") => Ok(false),
            Some("0" | "false" | "no" | "off") => Ok(true),
            _ => bail!("{OPT_OUT_ENV} must be a boolean (1/0, true/false, yes/no, on/off)"),
        },
    }
}

fn cache_root(repo: Option<&std::path::Path>) -> Result<PathBuf> {
    let root = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("HOME").map(PathBuf::from)
    }
    .context("no private home directory is available for the SSCSB tool cache")?;
    if !root.is_absolute() {
        bail!("SSCSB tool cache requires an absolute home directory");
    }
    let root = root
        .canonicalize()
        .context("cannot resolve tool cache home")?;
    if repo.is_some_and(|repo| root.starts_with(repo)) {
        bail!("SSCSB will not install tools inside the current repository");
    }
    Ok(root.join(".sscsb-tool-cache"))
}

/// Inventory and explicit opt-outs may use already installed verified tools.
pub fn use_cached_inventory(repo: Option<&std::path::Path>) {
    let Ok(root) = cache_root(repo) else { return };
    for spec in tools::TOOLS {
        use_cached(spec, &root, repo);
    }
}

fn use_cached(spec: &tools::ToolSpec, root: &std::path::Path, repo: Option<&std::path::Path>) {
    if spec.id == "npm" {
        if let Some(repo) = repo {
            if let Ok(Some(npm)) = crate::npm_bootstrap::cached(root, repo) {
                exec::select_managed_npm(npm.node, npm.cli);
            }
        }
        return;
    }
    if crate::python_bootstrap::supports(spec) {
        if let Some(repo) = repo {
            if let Ok(Some(python)) = crate::python_bootstrap::cached(spec, root, repo) {
                exec::select_managed_python(spec.bin, python);
            }
        }
        return;
    }
    if let Some(asset) = tool_assets::asset(spec.id, std::env::consts::OS, std::env::consts::ARCH) {
        if let Ok(Some(path)) = tool_install::cached_binary(spec, asset, root) {
            exec::select_managed_tool(spec.bin, path);
        }
    }
}

// Opt-out controls provisioning, not whether a repository can select code
// that SSCSB will execute. Relative PATH entries are not safe to reuse in
// child processes that may run with a different working directory.
fn repository_controlled_path(candidate: &Path, repo: &Path) -> bool {
    !candidate.is_absolute()
        || candidate.starts_with(repo)
        || candidate
            .parent()
            .and_then(|dir| dir.canonicalize().ok())
            .is_none_or(|dir| dir.starts_with(repo))
        || candidate
            .canonicalize()
            .map_or(true, |resolved| resolved.starts_with(repo))
}

fn guard_external_path(spec: &tools::ToolSpec, repo: &Path) -> bool {
    if exec::managed_tool(spec.bin).is_none()
        && exec::find_in_path(spec.bin)
            .is_some_and(|candidate| repository_controlled_path(&candidate, repo))
    {
        exec::block_untrusted_tool(spec.bin);
        return true;
    }
    false
}

pub fn prepare<'a>(
    ctx: &Ctx,
    opt_out: bool,
    ids: impl IntoIterator<Item = &'a str>,
    mode: Mode,
) -> Result<Summary> {
    let auto = enabled(
        opt_out,
        std::env::var_os(OPT_OUT_ENV).as_deref(),
        ctx.config.as_ref().is_none_or(|c| c.auto_install_tools()),
    )?;
    let ids: BTreeSet<_> = ids.into_iter().collect();
    // Validate all requested IDs before doing any work (including downloads).
    let specs: Vec<_> = ids
        .into_iter()
        .map(|id| tools::spec(id).with_context(|| format!("unknown registered tool {id}")))
        .collect::<Result<_>>()?;
    let repo = ctx
        .root
        .canonicalize()
        .context("cannot resolve repository root")?;
    let mut result = Summary::default();
    if !auto {
        let root = cache_root(Some(&repo)).ok();
        for spec in specs {
            if let Some(root) = &root {
                use_cached(spec, root, Some(&repo));
            }
            if guard_external_path(spec, &repo) {
                result.failed.push(spec.id);
            }
        }
        return Ok(result);
    }
    let os = std::env::consts::OS; // WSL uses native Linux artifacts.
    let arch = std::env::consts::ARCH;
    let mut root = cache_root(Some(&repo)).ok();
    for spec in specs {
        let target = tool_assets::asset(spec.id, os, arch);
        // Prefer an authenticated cached release over PATH, including in
        // missing-only hooks. A corrupt managed copy is not an invitation
        // to execute a fallback with unproven provenance.
        if let Some(home) = &root {
            let cache = if spec.id == "npm" {
                crate::npm_bootstrap::cached(home, &repo)
                    .map(|cached| cached.map(|npm| exec::select_managed_npm(npm.node, npm.cli)))
            } else if crate::python_bootstrap::supports(spec) {
                crate::python_bootstrap::cached(spec, home, &repo).map(|cached| {
                    cached.map(|python| exec::select_managed_python(spec.bin, python))
                })
            } else if let Some(target) = target {
                tool_install::cached_binary(spec, target, home)
                    .map(|cached| cached.map(|path| exec::select_managed_tool(spec.bin, path)))
            } else {
                Ok(None)
            };
            match cache {
                Ok(Some(())) => continue,
                Ok(None) => {}
                Err(error) => {
                    exec::block_untrusted_tool(spec.bin);
                    eprintln!("sscsb: unusable managed {} {}: {error:#}; repair its cache before retrying", spec.id, spec.pinned_version);
                    result.failed.push(spec.id);
                    continue;
                }
            }
        }
        guard_external_path(spec, &repo);
        let external = tools::detect(spec);
        if let tools::ToolStatus::Found { version, .. } = external {
            if mode == Mode::MissingOnly || version.as_deref() == Some(spec.pinned_version) {
                continue;
            }
        }
        if spec.id == "npm" {
            if spec.pinned_version != crate::npm_bootstrap::VERSION {
                bail!("npm registry pin and verified package pin do not match");
            }
            if root.is_none() {
                root = Some(cache_root(Some(&repo))?);
            }
            match crate::npm_bootstrap::install(root.as_ref().unwrap(), &repo) {
                Ok(verified) => {
                    exec::select_managed_npm(verified.node, verified.cli);
                    eprintln!(
                        "sscsb: npm {} ready in the managed tool cache",
                        spec.pinned_version
                    );
                }
                Err(error) => {
                    eprintln!(
                        "sscsb: could not provision npm {}: {error:#}",
                        spec.pinned_version
                    );
                    result.failed.push(spec.id);
                }
            }
            continue;
        }
        if crate::python_bootstrap::supports(spec) {
            if root.is_none() {
                root = Some(cache_root(Some(&repo))?);
            }
            match crate::python_bootstrap::install(spec, root.as_ref().unwrap(), &repo) {
                Ok(Some(python)) => {
                    exec::select_managed_python(spec.bin, python);
                    eprintln!(
                        "sscsb: {} {} ready in the managed tool cache",
                        spec.id, spec.pinned_version
                    );
                }
                Ok(None) => result.unavailable.push(spec.id),
                Err(error) => {
                    eprintln!(
                        "sscsb: could not provision {} {}: {error:#}",
                        spec.id, spec.pinned_version
                    );
                    result.failed.push(spec.id);
                }
            }
            continue;
        }
        let Some(target) = target else {
            eprintln!(
                "sscsb: cannot provision {} {} on {os}/{arch}: {}",
                spec.id,
                spec.pinned_version,
                tool_assets::unsupported_reason(spec.id, os, arch)
            );
            result.unavailable.push(spec.id);
            continue;
        };
        if root.is_none() {
            root = Some(cache_root(Some(&repo))?);
        }
        // The installer independently checks the cached receipt and binary.
        let destination = tool_install::install(spec, target, root.as_ref().unwrap());
        match destination {
            Ok(path) => {
                exec::select_managed_tool(spec.bin, path);
                eprintln!(
                    "sscsb: {} {} ready in the managed tool cache",
                    spec.id, spec.pinned_version
                );
            }
            Err(error) => {
                eprintln!(
                    "sscsb: could not provision {} {}: {error:#}",
                    spec.id, spec.pinned_version
                );
                result.failed.push(spec.id);
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_scope_accepts_stable_external_location_not_repository_or_relative() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = root.join("repo");
        std::fs::create_dir(&repo).unwrap();
        let external = root.join("installed-tool");
        let local = repo.join("repo-tool");
        std::fs::write(&external, "fixture metadata only").unwrap();
        std::fs::write(&local, "fixture metadata only").unwrap();
        assert!(!repository_controlled_path(&external, &repo));
        assert!(repository_controlled_path(&local, &repo));
        assert!(repository_controlled_path(Path::new("bin/tool"), &repo));
        assert!(repository_controlled_path(&root.join("missing"), &repo));
        #[cfg(unix)]
        {
            let repo_link = repo.join("link-out");
            let external_link = root.join("link-in");
            std::os::unix::fs::symlink(&external, &repo_link).unwrap();
            std::os::unix::fs::symlink(&local, &external_link).unwrap();
            assert!(repository_controlled_path(&repo_link, &repo));
            assert!(repository_controlled_path(&external_link, &repo));
        }
    }

    #[test]
    fn any_opt_out_wins_and_typos_do_not_enable_downloads() {
        assert!(enabled(false, None, true).unwrap());
        assert!(!enabled(true, None, true).unwrap());
        assert!(!enabled(false, Some(OsStr::new("TRUE")), true).unwrap());
        assert!(!enabled(false, Some(OsStr::new("0")), false).unwrap());
        assert!(enabled(false, Some(OsStr::new("false")), true).unwrap());
        assert!(enabled(false, Some(OsStr::new("nah")), true).is_err());
        assert!(!enabled(true, Some(OsStr::new("nah")), true).unwrap());
    }
}
