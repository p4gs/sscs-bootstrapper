//! npm's registry artifact is an exact, prebuilt JS package with bundled
//! dependencies. No npm lifecycle script or installer runs during provisioning.
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::read::MultiGzDecoder;
use sha2::{Digest, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Seek},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const URL: &str = "https://registry.npmjs.org/npm/-/npm-11.6.2.tgz";
pub const VERSION: &str = "11.6.2";
const INTEGRITY: &str =
    "7iKzNfy8lWYs3zq4oFPa8EXZz5xt9gQNKJZau3B1ErLBb6bF7sBJ00x09485DOvRT2l5Gerbl3VlZNT57MxJVA==";
const ARCHIVE: &str = "verified.tgz";
const CLI: &str = "package/bin/npm-cli.js";
const MAX_DOWNLOAD: u64 = 16 * 1024 * 1024;
const MAX_EXPANDED: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = 4096;

#[derive(Debug)]
pub struct NpmInstall {
    pub node: PathBuf,
    pub cli: PathBuf,
}

pub fn install(cache_root: &Path, repo_root: &Path) -> Result<NpmInstall> {
    let node = trusted_node(repo_root)?;
    let repo = repo_root.canonicalize()?;
    ensure!(
        cache_root.is_absolute() && !cache_root.starts_with(&repo),
        "npm tool cache must use an absolute, non-repository location"
    );
    let parent = cache_root.parent().context("npm cache has no parent")?;
    ensure!(
        parent.canonicalize()? == parent,
        "npm cache has an indirect parent"
    );
    private_dir(cache_root, true)?;
    let family = cache_root.join("npm");
    private_dir(&family, true)?;
    let version = family.join(VERSION);
    let expected = STANDARD.decode(INTEGRITY)?;
    match fs::symlink_metadata(&version) {
        Ok(_) => validate_cached(&version, &expected)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let stage = private_tempdir(&family)?;
            let mut archive = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(stage.path().join(ARCHIVE))?;
            download(&mut archive)?;
            checked_archive(&mut archive, &expected)?;
            inspect(&mut archive, stage.path(), true)?;
            drop(archive);
            match fs::rename(stage.path(), &version) {
                Ok(()) => {}
                // A concurrent, complete installer may have won the same slot.
                Err(err) => {
                    if !version.exists() {
                        return Err(err).context("publish verified npm directory");
                    }
                    validate_cached(&version, &expected)?;
                }
            }
        }
        Err(err) => return Err(err).context("inspect npm cache"),
    }
    Ok(NpmInstall {
        node,
        cli: version.join(CLI),
    })
}

/// Use an existing valid package without downloading or repairing anything.
pub fn cached(cache_root: &Path, repo_root: &Path) -> Result<Option<NpmInstall>> {
    let family = cache_root.join("npm");
    let version = family.join(VERSION);
    match fs::symlink_metadata(&version) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
        Ok(_) => {}
    }
    let repo = repo_root.canonicalize()?;
    ensure!(
        cache_root.is_absolute() && !cache_root.starts_with(&repo),
        "npm tool cache must use an absolute, non-repository location"
    );
    private_dir(cache_root, false)?;
    private_dir(&family, false)?;
    validate_cached(&version, &STANDARD.decode(INTEGRITY)?)?;
    let node = trusted_node(&repo)?;
    Ok(Some(NpmInstall {
        node,
        cli: version.join(CLI),
    }))
}

fn node_version_ok(text: &str) -> bool {
    let Some(version) = text.trim().strip_prefix('v') else {
        return false;
    };
    let parts: Vec<_> = version.split('.').map(str::parse::<u32>).collect();
    matches!(parts.as_slice(), [Ok(20), Ok(minor), Ok(_patch)] if *minor >= 17)
        || matches!(parts.as_slice(), [Ok(22), Ok(minor), Ok(_patch)] if *minor >= 9)
        || matches!(parts.as_slice(), [Ok(major), Ok(_minor), Ok(_patch)] if *major >= 23)
}

fn trusted_node(repo: &Path) -> Result<PathBuf> {
    let candidate = crate::exec::find_in_path("node")
        .context("verified npm needs an existing compatible Node.js runtime")?;
    ensure!(
        candidate.is_absolute(),
        "Node.js must resolve through an absolute PATH entry"
    );
    let resolved = candidate.canonicalize()?;
    let repo = repo.canonicalize()?;
    let entry_dir = candidate
        .parent()
        .context("Node.js PATH entry has no parent")?;
    ensure!(
        !entry_dir.canonicalize()?.starts_with(&repo) && !resolved.starts_with(&repo),
        "will not run repository-local Node.js"
    );
    let meta = fs::symlink_metadata(&resolved)?;
    ensure!(
        meta.is_file() && !reparse(&meta),
        "Node.js is not a regular executable"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = rustix::process::geteuid().as_raw();
        for path in resolved.ancestors() {
            let meta = fs::symlink_metadata(path)?;
            ensure!(
                (meta.uid() == euid || meta.uid() == 0) && meta.mode() & 0o022 == 0,
                "Node.js and its directories must be owned by the user or root and not writable by other users"
            );
        }
    }
    let mut command = Command::new(&resolved);
    command
        .arg("--version")
        .current_dir(resolved.parent().context("Node.js has no parent")?);
    crate::exec::sanitize_managed_node(&mut command, &[]);
    let output = command.output().context("probe Node.js version")?;
    ensure!(
        output.status.success() && node_version_ok(std::str::from_utf8(&output.stdout)?),
        "npm {VERSION} requires Node.js ^20.17.0 or >=22.9.0"
    );
    Ok(resolved)
}

fn download(archive: &mut File) -> Result<()> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(45))
        .build();
    let response = agent
        .get(URL)
        .call()
        .map_err(|_| anyhow::anyhow!("official npm download failed"))?;
    ensure!(response.status() == 200, "unexpected npm registry response");
    let count = io::copy(&mut response.into_reader().take(MAX_DOWNLOAD + 1), archive)?;
    ensure!(
        (1..=MAX_DOWNLOAD).contains(&count),
        "npm archive exceeds download limit"
    );
    archive.sync_all()?;
    Ok(())
}

fn reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn private_dir(path: &Path, create: bool) -> Result<()> {
    if create {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && !reparse(&meta),
        "npm cache cannot use indirect directories"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
            "npm cache must be private and owned by the current user"
        );
    }
    Ok(())
}

fn private_tempdir(parent: &Path) -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".stage-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let dir = builder.tempdir_in(parent)?;
    private_dir(dir.path(), false)?;
    Ok(dir)
}

fn regular(path: &Path) -> Result<File> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && !reparse(&meta),
        "npm cache contains a non-regular file"
    );
    Ok(File::open(path)?)
}

fn checked_archive(archive: &mut File, expected: &[u8]) -> Result<()> {
    archive.rewind()?;
    let mut h = Sha512::new();
    let n = io::copy(&mut archive.take(MAX_DOWNLOAD + 1), &mut h)?;
    ensure!(
        (1..=MAX_DOWNLOAD).contains(&n),
        "npm archive exceeds download limit"
    );
    ensure!(
        &h.finalize()[..] == expected,
        "npm package SHA-512 integrity mismatch"
    );
    archive.rewind()?;
    Ok(())
}

// sscsb never uses tar's unpack methods. A cross-platform path alphabet,
// plus case folding and Win32 aliases, keeps archive and filesystem views
// consistent even when case-sensitive Linux CI is testing Windows payloads.
fn name(raw: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(raw)?;
    ensure!(
        text.len() <= 512 && text.starts_with("package/"),
        "unexpected npm archive root"
    );
    let mut count = 0;
    for part in text.split('/') {
        count += 1;
        let first = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        let dos = matches!(first.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (first.len() == 4
                && (first.starts_with("COM") || first.starts_with("LPT"))
                && first.as_bytes()[3].is_ascii_digit());
        ensure!(
            count <= 32
                && !part.is_empty()
                && part.len() <= 160
                && !dos
                && !part.ends_with(['.', ' '])
                && part.trim_start() == part
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-@+ ()".contains(&b)),
            "unsafe npm archive filename"
        );
    }
    Ok(text)
}

fn validate_cached(dir: &Path, expected: &[u8]) -> Result<()> {
    private_dir(dir, false)?;
    let mut archive = regular(&dir.join(ARCHIVE))?;
    checked_archive(&mut archive, expected)?;
    inspect(&mut archive, dir, false)
}

fn inspect(archive: &mut File, target: &Path, write: bool) -> Result<()> {
    let gz = MultiGzDecoder::new(archive).take(MAX_EXPANDED + 8 * 1024 * 1024);
    let mut tar = tar::Archive::new(gz);
    let mut expected_files = BTreeSet::new();
    let mut expected_dirs = BTreeSet::new();
    let mut spellings = BTreeMap::<String, String>::new();
    let mut length = 0;
    for member in tar.entries()? {
        let mut member = member?;
        ensure!(
            member.header().entry_type().is_file(),
            "npm archive must contain only regular files"
        );
        let raw = member.path_bytes();
        let rel = name(&raw)?.to_owned();
        ensure!(
            expected_files.len() < MAX_FILES && expected_files.insert(rel.clone()),
            "duplicate npm member or too many members"
        );
        let n = member.size();
        length += n.min(MAX_EXPANDED + 1);
        ensure!(length <= MAX_EXPANDED, "npm package exceeds expanded limit");
        let mut full = target.to_path_buf();
        let mut folded = String::new();
        let mut original = String::new();
        let components: Vec<_> = rel.split('/').collect();
        for (index, part) in components.iter().enumerate() {
            if index > 0 {
                folded.push('/');
                original.push('/');
            }
            folded.push_str(&part.to_ascii_lowercase());
            original.push_str(part);
            if let Some(prior) = spellings.insert(folded.clone(), original.clone()) {
                ensure!(prior == original, "npm archive has path aliases");
            }
            full.push(part);
            if index + 1 != components.len() {
                ensure!(
                    !expected_files.contains(&original),
                    "npm member cannot also be a directory"
                );
                if expected_dirs.insert(original.clone()) {
                    private_dir(&full, write)?;
                }
            }
        }
        ensure!(
            !expected_dirs.contains(&rel),
            "npm member cannot also be a directory"
        );
        if write {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(full)?;
            ensure!(
                io::copy(&mut member, &mut f)? == n,
                "truncated npm archive member"
            );
        } else {
            let existing = regular(&full)?;
            ensure!(
                existing.metadata()?.len() == n,
                "cached npm file size mismatch"
            );
            let mut actual = Sha512::new();
            let mut expected = Sha512::new();
            ensure!(
                io::copy(&mut member, &mut expected)? == n
                    && io::copy(&mut existing.take(n + 1), &mut actual)? == n
                    && expected.finalize() == actual.finalize(),
                "cached npm file integrity mismatch"
            );
        }
    }
    ensure!(
        expected_files.contains(CLI),
        "npm CLI entry missing from package"
    );
    if !write {
        // Reject extra files/directories: Node module resolution can prefer an
        // injected file over the expected dependency even without editing it.
        reject_extras(target, target, &expected_files, &expected_dirs)?;
    }
    Ok(())
}

fn reject_extras(
    root: &Path,
    dir: &Path,
    files: &BTreeSet<String>,
    dirs: &BTreeSet<String>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let rel = path
            .strip_prefix(root)?
            .to_str()
            .context("non-Unicode npm cache path")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        if rel == ARCHIVE || files.contains(&rel) {
            continue;
        }
        if dirs.contains(&rel) {
            private_dir(&path, false)?;
            reject_extras(root, &path, files, dirs)?;
        } else {
            bail!("unexpected file in verified npm cache");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    fn archive(root: &Path, items: &[(&str, &[u8], tar::EntryType)]) -> Vec<u8> {
        let mut pack = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for &(path, bytes, kind) in items {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(bytes.len() as u64);
            header.set_entry_type(kind);
            if kind.is_symlink() {
                header.set_link_name("unexpected").unwrap();
            }
            header.set_path(path).unwrap();
            header.set_cksum();
            pack.append(&header, bytes).unwrap();
        }
        let bytes = pack.into_inner().unwrap().finish().unwrap();
        File::create(root.join(ARCHIVE))
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        bytes
    }

    #[test]
    fn exact_node_compatibility() {
        for version in ["v20.17.0", "v20.30.1", "v22.9.0", "v24.0.0\n"] {
            assert!(node_version_ok(version));
        }
        for version in [
            "v18.20.5",
            "v20.16.9",
            "v21.99.0",
            "v22.8.99",
            "v22.9.0-rc.1",
            "v24",
            "junk v24.0.0",
        ] {
            assert!(!node_version_ok(version));
        }
    }

    #[test]
    fn safe_portable_names_only() {
        for bad in [
            "/package/abc",
            "package/../abc",
            "package/abc//def",
            "package/AUX.txt",
            "package/COM3",
            "package/back\\slash",
            "package/drive:C",
            "package/trailing.",
            "package/ unicode",
        ] {
            assert!(name(bad.as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(
            name(b"package/node_modules/@npmcli/file.js").unwrap(),
            "package/node_modules/@npmcli/file.js"
        );
    }

    #[test]
    fn exact_package_tree_is_checked_and_extra_or_mutated_files_rejected() {
        let outer = tempfile::tempdir().unwrap();
        let dir = private_tempdir(outer.path()).unwrap();
        let bytes = archive(
            dir.path(),
            &[
                (CLI, b"fixture cli", tar::EntryType::Regular),
                (
                    "package/node_modules/a/index.js",
                    b"fixture dep",
                    tar::EntryType::Regular,
                ),
            ],
        );
        let digest = Sha512::digest(bytes);
        let mut f = File::open(dir.path().join(ARCHIVE)).unwrap();
        assert!(checked_archive(&mut f, &[0; 64]).is_err());
        assert!(!dir.path().join("package").exists());
        checked_archive(&mut f, &digest).unwrap();
        inspect(&mut f, dir.path(), true).unwrap();
        validate_cached(dir.path(), &digest).unwrap();
        let extra = dir.path().join("package/node_modules/a.js");
        fs::write(&extra, b"unexpected").unwrap();
        assert!(validate_cached(dir.path(), &digest).is_err());
        fs::remove_file(extra).unwrap();
        fs::write(dir.path().join(CLI), b"fixture clx").unwrap();
        assert!(validate_cached(dir.path(), &digest).is_err());
    }

    #[test]
    fn symlinks_and_case_aliases_are_not_written_or_committed() {
        for items in [
            vec![
                (CLI, b"cli".as_slice(), tar::EntryType::Regular),
                (
                    "package/bin/symlink",
                    b"".as_slice(),
                    tar::EntryType::Symlink,
                ),
            ],
            vec![
                (CLI, b"cli".as_slice(), tar::EntryType::Regular),
                (
                    "package/Bin/alias.js",
                    b"alias".as_slice(),
                    tar::EntryType::Regular,
                ),
            ],
            vec![
                (CLI, b"cli".as_slice(), tar::EntryType::Regular),
                (CLI, b"duplicate".as_slice(), tar::EntryType::Regular),
            ],
        ] {
            let stage = tempfile::tempdir().unwrap();
            archive(stage.path(), &items);
            let mut f = File::open(stage.path().join(ARCHIVE)).unwrap();
            assert!(inspect(&mut f, stage.path(), true).is_err());
        }
    }
}
