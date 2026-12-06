//! An isolated, wheel-only cache for explicitly reviewed Python tool locks.
//! Only package files are installed; no pip, scripts, .pth, user site, or
//! package code participates in provisioning.

use crate::tools::ToolSpec;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, VecDeque},
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use url::Url;

const MODEL_SIGNING: &str =
    include_str!("../assets/python-tool-locks/model-signing-cp312-macos-arm64.json");
const SEMGREP: &str = include_str!("../assets/python-tool-locks/semgrep-cp312-macos-arm64.json");
const MODEL_SIGNING_MAC_X86: &str =
    include_str!("../assets/python-tool-locks/model-signing-cp312-macos-x86_64.json");
const SEMGREP_MAC_X86: &str =
    include_str!("../assets/python-tool-locks/semgrep-cp312-macos-x86_64.json");
const MODEL_SIGNING_LINUX_X86: &str =
    include_str!("../assets/python-tool-locks/model-signing-cp312-linux-x86_64.json");
const SEMGREP_LINUX_X86: &str =
    include_str!("../assets/python-tool-locks/semgrep-cp312-linux-x86_64.json");
const MODEL_SIGNING_LINUX_ARM: &str =
    include_str!("../assets/python-tool-locks/model-signing-cp312-linux-aarch64.json");
const SEMGREP_LINUX_ARM: &str =
    include_str!("../assets/python-tool-locks/semgrep-cp312-linux-aarch64.json");
const MAX_WHEEL: u64 = 128 * 1024 * 1024;
const MAX_ARCHIVES: u64 = 512 * 1024 * 1024;
const MAX_WHEELS: usize = 160;

#[derive(Debug)]
pub struct PythonTool {
    pub python: PathBuf,
    pub target: PathBuf,
    pub module: &'static str,
}

/// Constant bootstrap passed with `-I -S -B -c`; paths and the fixed module
/// name are separate arguments, never interpolated into this program.
pub const LAUNCH: &str = "import runpy, sys\np, m = sys.argv[1:3]\nsys.argv = [m, *sys.argv[3:]]\nsys.path.insert(0, p)\nrunpy.run_module(m, run_name='__main__', alter_sys=True)";

#[derive(Deserialize)]
struct Lock<'a> {
    schema: u32,
    index: &'a str,
    tool: &'a str,
    version: &'a str,
    #[serde(borrow)]
    target: Target<'a>,
    #[serde(borrow)]
    wheels: Vec<Wheel<'a>>,
}

#[derive(Deserialize)]
struct Target<'a> {
    platform: &'a str,
    python: &'a str,
    python_full_version: &'a str,
}

#[derive(Deserialize)]
struct Wheel<'a> {
    name: &'a str,
    version: &'a str,
    filename: &'a str,
    url: &'a str,
    sha256: &'a str,
    metadata_sha256: &'a str,
    size: u64,
    active_dependencies: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuntimeTarget {
    MacArm64,
    MacX86_64,
    LinuxArm64,
    LinuxX86_64,
}

impl RuntimeTarget {
    fn for_platform(os: &str, arch: &str) -> Option<Self> {
        match (os, arch) {
            ("macos", "aarch64") => Some(Self::MacArm64),
            ("macos", "x86_64") => Some(Self::MacX86_64),
            ("linux", "aarch64") => Some(Self::LinuxArm64),
            ("linux", "x86_64") => Some(Self::LinuxX86_64),
            // The Windows Semgrep lock contains .pth behavior, and none of
            // the Windows candidates passed this native-runtime guard.
            _ => None,
        }
    }

    fn host() -> Option<Self> {
        Self::for_platform(std::env::consts::OS, std::env::consts::ARCH)
    }

    fn label(self) -> &'static str {
        match self {
            Self::MacArm64 => "macOS 14 arm64",
            Self::MacX86_64 => "macOS 14 x86_64",
            Self::LinuxArm64 => "glibc >= 2.34 Linux aarch64",
            Self::LinuxX86_64 => "glibc >= 2.34 Linux x86_64",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::MacArm64 => "macos-arm64",
            Self::MacX86_64 => "macos-x86_64",
            Self::LinuxArm64 => "linux-aarch64",
            Self::LinuxX86_64 => "linux-x86_64",
        }
    }

    fn python_platform(self) -> &'static str {
        match self {
            Self::MacArm64 | Self::MacX86_64 => "darwin",
            Self::LinuxArm64 | Self::LinuxX86_64 => "linux",
        }
    }

    fn machine(self) -> &'static str {
        match self {
            Self::MacArm64 => "arm64",
            Self::LinuxArm64 => "aarch64",
            Self::MacX86_64 | Self::LinuxX86_64 => "x86_64",
        }
    }
}

struct Layout<'a> {
    source: &'a str,
    lock: Lock<'a>,
    module: &'static str,
    target: RuntimeTarget,
    family: PathBuf,
    directory: PathBuf,
}

pub fn supports(tool: &ToolSpec) -> bool {
    RuntimeTarget::host().is_some_and(|target| {
        builtin_lock(tool.id, target).is_some_and(|(_, source)| {
            parse_lock(source, tool.id, tool.pinned_version, target).is_ok()
        })
    })
}

fn builtin_lock(tool: &str, target: RuntimeTarget) -> Option<(&'static str, &'static str)> {
    let (model_signing, semgrep) = match target {
        RuntimeTarget::MacArm64 => (MODEL_SIGNING, SEMGREP),
        RuntimeTarget::MacX86_64 => (MODEL_SIGNING_MAC_X86, SEMGREP_MAC_X86),
        RuntimeTarget::LinuxArm64 => (MODEL_SIGNING_LINUX_ARM, SEMGREP_LINUX_ARM),
        RuntimeTarget::LinuxX86_64 => (MODEL_SIGNING_LINUX_X86, SEMGREP_LINUX_X86),
    };
    match tool {
        "model-signing" => Some(("model_signing", model_signing)),
        // The locked distribution has no semgrep/__main__.py. The publisher's
        // pysemgrep entry point invokes the OSS engine without the osemgrep
        // dispatcher searching for a host wrapper or provisioning Pro.
        "semgrep" => Some(("semgrep.console_scripts.pysemgrep", semgrep)),
        _ => None,
    }
}

impl Layout<'static> {
    fn new(tool: &ToolSpec, root: &Path, repo: &Path) -> Result<Option<Self>> {
        let Some(target) = RuntimeTarget::host() else {
            return Ok(None);
        };
        let Some((module, source)) = builtin_lock(tool.id, target) else {
            return Ok(None);
        };
        ensure!(
            root.is_absolute()
                && !root.starts_with(repo.canonicalize()?)
                && root
                    .parent()
                    .is_some_and(|p| p.canonicalize().is_ok_and(|x| x == p)),
            "Python tool cache must be private, absolute and outside the repository"
        );
        let lock = parse_lock(source, tool.id, tool.pinned_version, target)?;
        let family = root.join(tool.id);
        let directory = family.join(format!(
            "{}-cp312-{}-{}",
            lock.version,
            target.key(),
            hex::encode(Sha256::digest(source))
        ));
        Ok(Some(Self {
            source,
            lock,
            module,
            target,
            family,
            directory,
        }))
    }
}

/// Check an existing cache without downloading or modifying it.
pub fn cached(tool: &ToolSpec, root: &Path, repo: &Path) -> Result<Option<PythonTool>> {
    let Some(layout) = Layout::new(tool, root, repo)? else {
        return Ok(None);
    };
    match fs::symlink_metadata(&layout.directory) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    private_dir(root, false)?;
    private_dir(&layout.family, false)?;
    private_dir(&layout.directory, false)?;
    let python = trusted_python(repo, layout.target)?;
    verify_cached(&layout, &python)?;
    Ok(Some(PythonTool {
        python,
        target: layout.directory.join("site"),
        module: layout.module,
    }))
}

/// Provision an exact lock from official hashed wheel files only. `None`
/// means the tool/platform has no catalog lock; never guess a substitute.
pub fn install(tool: &ToolSpec, root: &Path, repo: &Path) -> Result<Option<PythonTool>> {
    let Some(layout) = Layout::new(tool, root, repo)? else {
        return Ok(None);
    };
    if let Some(found) = cached(tool, root, repo)? {
        return Ok(Some(found));
    }
    let python = trusted_python(repo, layout.target)?;
    private_dir(root, true)?;
    private_dir(&layout.family, true)?;
    let stage = tempfile::Builder::new()
        .prefix(".python-stage-")
        .tempdir_in(&layout.family)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700))?;
    }
    private_dir(stage.path(), false)?;
    let wheels = stage.path().join("wheels");
    let site = stage.path().join("site");
    private_dir(&wheels, true)?;
    private_dir(&site, true)?;

    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .try_proxy_from_env(false)
        .timeout(Duration::from_secs(45))
        .build();
    for wheel in &layout.lock.wheels {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(wheels.join(wheel.filename))?;
        let response = agent
            .get(wheel.url)
            .set("Accept-Encoding", "identity")
            .call()
            .map_err(|_| anyhow::anyhow!("official wheel download failed: {}", wheel.filename))?;
        ensure!(
            response.status() == 200,
            "unexpected wheel download response"
        );
        let received = io::copy(&mut response.into_reader().take(wheel.size + 1), &mut file)?;
        ensure!(
            received == wheel.size,
            "wrong wheel size: {}",
            wheel.filename
        );
        file.sync_all()?;
        verify_wheel(file, wheel)?;
    }
    // Review can re-authenticate every published byte from the original wheel
    // archive. No installer-produced RECORD or mutable receipt is trusted.
    inspect(
        &python,
        layout.source,
        stage.path(),
        layout.module,
        "extract",
    )?;
    match fs::rename(stage.path(), &layout.directory) {
        Ok(()) => {}
        // A concurrent complete installation may already occupy this version.
        Err(error) if layout.directory.exists() => {
            verify_cached(&layout, &python).context(error)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(Some(PythonTool {
        python,
        target: layout.directory.join("site"),
        module: layout.module,
    }))
}

fn parse_lock<'a>(
    input: &'a str,
    tool: &str,
    version: &str,
    target: RuntimeTarget,
) -> Result<Lock<'a>> {
    let lock: Lock<'_> =
        serde_json::from_str(input).context("invalid compiled Python tool lock")?;
    ensure!(
        lock.schema == 1
            && lock.index == "https://pypi.org/simple/"
            && lock.tool == tool
            && lock.version == version
            && lock.target.python == "CPython 3.12"
            && lock.target.python_full_version == "3.12.0"
            && lock.target.platform == target.label()
            && (1..=MAX_WHEELS).contains(&lock.wheels.len()),
        "Python tool lock does not match the supported runtime and pinned version"
    );
    let mut names = BTreeSet::new();
    let mut filenames = BTreeSet::new();
    let mut total = 0_u64;
    for wheel in &lock.wheels {
        ensure!(
            wheel.name == canonical_name(wheel.name)
                && names.insert(wheel.name)
                && filenames.insert(wheel.filename.to_ascii_lowercase())
                && wheel
                    .version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+_".contains(&b))
                && !wheel.version.is_empty()
                && wheel.filename.starts_with(&format!(
                    "{}-{}-",
                    wheel.name.replace('-', "_"),
                    wheel.version
                ))
                && wheel.filename.ends_with(".whl")
                && wheel_fits_target(wheel.filename, target)
                && wheel
                    .filename
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                && official_url(wheel.url, wheel.filename)
                && sha256(wheel.sha256)
                && sha256(wheel.metadata_sha256)
                && (1..=MAX_WHEEL).contains(&wheel.size),
            "invalid or duplicate wheel coordinate: {}",
            wheel.name
        );
        total += wheel.size;
    }
    ensure!(total <= MAX_ARCHIVES, "Python wheel closure is too large");
    let root = lock.wheels.iter().find(|w| w.name == tool);
    ensure!(
        root.is_some_and(|w| w.version == version),
        "Python lock omits the pinned root distribution"
    );
    // PEP 508 markers, extras, and numeric version ranges are reviewed when the
    // lock is generated. Runtime never resolves versions; ensure this frozen
    // active graph still has each reviewed dependency without orphan wheels.
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::from([tool.to_owned()]);
    while let Some(name) = queue.pop_front() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let wheel = lock
            .wheels
            .iter()
            .find(|w| w.name == name)
            .with_context(|| format!("missing active wheel {name}"))?;
        for requirement in &wheel.active_dependencies {
            let name_len = requirement
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
                .count();
            ensure!(name_len > 0, "invalid active dependency in the Python lock");
            queue.push_back(canonical_name(&requirement[..name_len]));
        }
    }
    ensure!(
        seen.len() == names.len(),
        "Python lock contains orphan wheels"
    );
    Ok(lock)
}

fn wheel_fits_target(filename: &str, target: RuntimeTarget) -> bool {
    let Some(stem) = filename.strip_suffix(".whl") else {
        return false;
    };
    let mut tags = stem.rsplitn(4, '-');
    let (Some(platforms), Some(abis), Some(pythons), Some(_)) =
        (tags.next(), tags.next(), tags.next(), tags.next())
    else {
        return false;
    };
    let python_abi = pythons.split('.').any(|py| {
        abis.split('.').any(|abi| match abi {
            "none" => matches!(py, "py3" | "py312" | "cp312"),
            "cp312" => py == "cp312",
            "abi3" => py
                .strip_prefix("cp3")
                .and_then(|minor| minor.parse::<u32>().ok())
                .is_some_and(|minor| (2..=12).contains(&minor)),
            _ => false,
        })
    });
    python_abi
        && platforms.split('.').any(|platform| {
            if platform == "any" {
                // A platform-independent wheel must not claim a binary ABI.
                return abis == "none";
            }
            match target {
                RuntimeTarget::MacArm64 | RuntimeTarget::MacX86_64 => platform
                    .strip_prefix("macosx_")
                    .and_then(parse_tag_version)
                    .is_some_and(|(major, minor, arch)| {
                        (major, minor) <= (14, 0)
                            && (arch == target.machine() || arch == "universal2")
                    }),
                RuntimeTarget::LinuxArm64 | RuntimeTarget::LinuxX86_64 => {
                    platform
                        .strip_prefix("manylinux_")
                        .and_then(parse_tag_version)
                        .is_some_and(|(major, minor, arch)| {
                            major == 2 && minor <= 34 && arch == target.machine()
                        })
                        || matches!(
                            (target, platform),
                            (
                                RuntimeTarget::LinuxX86_64,
                                "manylinux1_x86_64"
                                    | "manylinux2010_x86_64"
                                    | "manylinux2014_x86_64"
                            ) | (RuntimeTarget::LinuxArm64, "manylinux2014_aarch64")
                        )
                }
            }
        })
}

fn parse_tag_version(tag: &str) -> Option<(u32, u32, &str)> {
    let mut parts = tag.splitn(3, '_');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?,
    ))
}

fn canonical_name(value: &str) -> String {
    let mut result = String::new();
    for c in value.chars() {
        if "-_.".contains(c) {
            if !result.ends_with('-') {
                result.push('-');
            }
        } else {
            result.push(c.to_ascii_lowercase());
        }
    }
    result
}

fn sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn official_url(raw: &str, filename: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https"
        || url.host_str() != Some("files.pythonhosted.org")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.as_str() != raw
    {
        return false;
    }
    let parts: Vec<_> = url.path().split('/').collect();
    matches!(parts.as_slice(), ["", "packages", a, b, key, file]
        if a.len() == 2 && b.len() == 2 && key.len() == 60
        && [*a,*b,*key].iter().all(|s| s.bytes().all(|x| x.is_ascii_hexdigit()))
        && *file == filename)
}

fn verify_wheel(mut file: File, wheel: &Wheel<'_>) -> Result<()> {
    file.rewind()?;
    let mut digest = Sha256::new();
    let count = io::copy(&mut file.take(wheel.size + 1), &mut digest)?;
    ensure!(
        count == wheel.size && hex::encode(digest.finalize()) == wheel.sha256,
        "wheel does not match the exact reviewed digest: {}",
        wheel.filename
    );
    Ok(())
}

fn verify_cached(layout: &Layout<'_>, python: &Path) -> Result<()> {
    let wheels = layout.directory.join("wheels");
    private_dir(&wheels, false)?;
    private_dir(&layout.directory.join("site"), false)?;
    let expected: BTreeSet<_> = layout.lock.wheels.iter().map(|w| w.filename).collect();
    let found: BTreeSet<_> = fs::read_dir(&wheels)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<_>>()?;
    ensure!(
        found
            .iter()
            .filter_map(|p| p.to_str())
            .collect::<BTreeSet<_>>()
            == expected
            && found.len() == expected.len(),
        "Python wheel cache contains an unexpected or missing archive"
    );
    for wheel in &layout.lock.wheels {
        let path = wheels.join(wheel.filename);
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            meta.is_file() && !indirect(&meta),
            "indirect Python wheel archive"
        );
        verify_wheel(File::open(path)?, wheel)?;
    }
    inspect(
        python,
        layout.source,
        &layout.directory,
        layout.module,
        "verify",
    )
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
        meta.is_dir() && !indirect(&meta),
        "indirect Python tool cache directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
            "Python tool cache directory must be owned by the current user and private"
        );
    }
    Ok(())
}

fn indirect(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return metadata.file_attributes() & 0x400 != 0;
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

fn trusted_python(repo: &Path, target: RuntimeTarget) -> Result<PathBuf> {
    let candidate = crate::exec::find_in_path("python3.12")
        .context("Python tooling needs an existing trusted CPython 3.12 runtime")?;
    ensure!(
        candidate.is_absolute(),
        "CPython must resolve through an absolute PATH entry"
    );
    let repo = repo.canonicalize()?;
    let python = candidate.canonicalize()?;
    ensure!(
        !candidate.starts_with(&repo) && !python.starts_with(&repo),
        "refusing repository-local CPython"
    );
    let metadata = fs::symlink_metadata(&python)?;
    ensure!(
        metadata.is_file() && !indirect(&metadata),
        "CPython must be a regular executable"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = rustix::process::geteuid().as_raw();
        for path in python.ancestors() {
            let meta = fs::symlink_metadata(path)?;
            ensure!(
                (meta.uid() == uid || meta.uid() == 0) && meta.mode() & 0o022 == 0,
                "CPython executable and directories must not be writable by other users"
            );
        }
    }
    let output = Command::new(&python)
        .env_clear()
        .current_dir(python.parent().context("CPython has no parent directory")?)
        .args([
            "-I",
            "-S",
            "-B",
            "-c",
            PYTHON_PROBE,
            target.python_platform(),
            target.machine(),
        ])
        .output()
        .context("check CPython version and platform")?;
    ensure!(
        output.status.success() && output.stdout == b"ok\n",
        "Python tooling requires native stable CPython 3.12 for {}",
        target.label()
    );
    Ok(python)
}

const PYTHON_PROBE: &str = r#"
import os, platform, sys

def version(text):
    parts = text.split('.')
    if not parts or not all(p.isascii() and p.isdecimal() for p in parts):
        return ()
    return tuple(map(int, parts))

expected_os, expected_machine = sys.argv[1:]
if sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 12) or sys.version_info.releaselevel != 'final' or sys.platform != expected_os or platform.machine() != expected_machine:
    raise SystemExit(1)
if expected_os == 'darwin':
    if version(platform.mac_ver()[0]) < (14,):
        raise SystemExit(1)
elif expected_os == 'linux':
    # Query the running C library directly instead of guessing from the
    # filesystem, ldd text, a compatible layer, or a subprocess on PATH.
    try:
        libc = os.confstr('CS_GNU_LIBC_VERSION')
    except (OSError, ValueError):
        raise SystemExit(1)
    if not libc or not libc.startswith('glibc ') or version(libc[6:]) < (2, 34):
        raise SystemExit(1)
else:
    raise SystemExit(1)
print('ok')
"#;

fn inspect(python: &Path, lock: &str, dir: &Path, module: &str, mode: &str) -> Result<()> {
    let mut child = Command::new(python)
        .env_clear()
        .current_dir(dir)
        .args(["-I", "-S", "-B", "-c", WHEEL_AUDITOR, mode, module])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("start isolated wheel-format auditor")?;
    let write = child
        .stdin
        .take()
        .context("no wheel auditor input")?
        .write_all(lock.as_bytes());
    let out = child.wait_with_output()?;
    write.context("pass compiled lock to the wheel auditor")?;
    if !out.status.success() {
        let last = String::from_utf8_lossy(&out.stderr);
        bail!(
            "wheel layout validation failed: {}",
            last.lines().last().unwrap_or("no details")
        );
    }
    Ok(())
}

// A small restricted implementation of the Wheel layout, not a general ZIP
// extractor. Only reviewed package directories are materialized, and the
// same decoder compares every cached file directly to authenticated bytes.
const WHEEL_AUDITOR: &str = r#"
import hashlib
import json
import os
import stat
import sys
import zipfile

MAX_BYTES = 1024 * 1024 * 1024
MAX_ENTRIES = 100_000
mode, module = sys.argv[1:]
os.umask(0o077)
site = os.path.abspath('site')
lock = json.load(sys.stdin)
files = {}
directories = {}
total = 0
entries = 0

def require(ok, message):
    if not ok:
        raise ValueError(message)

def add_dir(parts):
    for n in range(1, len(parts) + 1):
        name = '/'.join(parts[:n])
        key = name.lower()
        require(key not in files and directories.get(key, name) == name, 'aliased wheel directory')
        directories[key] = name
        path = os.path.join(site, name)
        if mode == 'extract':
            os.makedirs(path, mode=0o700, exist_ok=True)
        elif mode == 'verify':
            entry = os.lstat(path)
            require(stat.S_ISDIR(entry.st_mode) and stat.S_IMODE(entry.st_mode) == 0o700 and entry.st_uid == os.getuid(), 'untrusted cached directory')

def path_parts(member, is_dir, distribution):
    # zipfile may truncate a malformed NUL name; use orig_filename as well.
    name = member.filename
    require(name == member.orig_filename, 'invalid wheel member name')
    if is_dir:
        name = name[:-1]
    parts = name.split('/')
    def reviewed_segment(i, p):
        if distribution == 'sigstore' and i == 2 and parts[:2] == ['sigstore', '_store'] and p in (
            'https%3A%2F%2Ftuf-repo-cdn.sigstage.dev', 'https%3A%2F%2Ftuf-repo-cdn.sigstore.dev'
        ):
            return True  # literal official resource path; never URL-decoded
        return p not in ('', '.', '..') and p.rstrip(' .') == p and all(
            c.isascii() and (c.isalnum() or c in '._-+@,=() []') for c in p
        )
    require(all(reviewed_segment(i, p) for i, p in enumerate(parts)), 'unsafe wheel member path')
    require(not any(p.lower().endswith(('.pth', '.pyc', '.pyo')) for p in parts), 'unsupported Python startup or bytecode member')
    return parts

for wheel in lock['wheels']:
    stem = wheel['filename'].rsplit('-', 3)[0]
    # Optional wheel build tags do not belong in .dist-info or .data names.
    stem = '-'.join(stem.split('-')[:2])
    metadata_path = stem + '.dist-info/METADATA'
    wheel_path = stem + '.dist-info/WHEEL'
    metadata_seen = False
    wheel_seen = False
    source_names = set()
    with zipfile.ZipFile(os.path.join('wheels', wheel['filename'])) as archive:
        for member in archive.infolist():
            entries += 1
            total += member.file_size
            require(entries <= MAX_ENTRIES and total <= MAX_BYTES, 'wheel extraction bounds exceeded')
            is_dir = member.is_dir()
            permissions = member.external_attr >> 16
            kind = stat.S_IFMT(permissions)
            require(kind in (0, stat.S_IFDIR if is_dir else stat.S_IFREG), 'wheel contains a link or special member')
            require(not (member.flag_bits & 1) and member.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), 'unsupported wheel member encoding')
            parts = path_parts(member, is_dir, wheel['name'])
            key = '/'.join(parts).lower()
            require(key not in source_names, 'duplicate wheel member')
            source_names.add(key)
            if parts[0].endswith('.data'):
                require(parts[0] == stem + '.data', 'unexpected wheel data root')
                if is_dir and len(parts) == 1:
                    continue
                require(parts[1] in ('purelib', 'platlib'), 'unsupported wheel data install scheme')
                parts = parts[2:]
                if is_dir and not parts:
                    continue
            if is_dir:
                require(member.file_size == 0, 'nonempty wheel directory member')
                # Ignore explicitly stored empty directories.
                continue
            add_dir(parts[:-1])
            name = '/'.join(parts)
            key = name.lower()
            require(key not in files and key not in directories, 'wheel path conflicts with another member')
            files[key] = name
            executable = module == 'semgrep.console_scripts.pysemgrep' and wheel['name'] == 'semgrep' and name == 'semgrep/bin/semgrep-core'
            path = os.path.join(site, name)
            if mode == 'verify':
                entry = os.lstat(path)
                require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1 and entry.st_size == member.file_size, 'unsafe cached wheel file')
                require(stat.S_IMODE(entry.st_mode) == (0o700 if executable else 0o600) and entry.st_uid == os.getuid(), 'unsafe cached wheel permissions')
            with archive.open(member) as src:
                digest = hashlib.sha256()
                size = 0
                data = bytearray()
                if mode == 'extract':
                    fd = os.open(path, os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o700 if executable else 0o600)
                    output = os.fdopen(fd, 'wb')
                elif mode == 'verify':
                    output = open(path, 'rb')
                else:
                    output = None
                try:
                    while True:
                        chunk = src.read(65_536)
                        if not chunk:
                            break
                        size += len(chunk)
                        require(size <= member.file_size, 'wheel member length mismatch')
                        digest.update(chunk)
                        if name == wheel_path:
                            require(size <= 65_536, 'invalid wheel header')
                            data.extend(chunk)
                        if mode == 'extract':
                            output.write(chunk)
                        elif mode == 'verify':
                            require(output.read(len(chunk)) == chunk, 'cached wheel bytes differ')
                    require(size == member.file_size, 'wheel member length mismatch')
                finally:
                    if output is not None:
                        output.close()
            if name == metadata_path:
                require(digest.hexdigest() == wheel['metadata_sha256'], 'wheel metadata digest mismatch')
                metadata_seen = True
            if name == wheel_path:
                require(data.startswith(b'Wheel-Version: 1.') or b'\nWheel-Version: 1.' in data, 'unsupported wheel format version')
                wheel_seen = True
    require(metadata_seen and wheel_seen, 'wheel lacks reviewed metadata')

if module == 'semgrep.console_scripts.pysemgrep':
    require('semgrep/console_scripts/pysemgrep.py' in files.values(), 'missing approved Semgrep module launcher')
    require('semgrep/bin/semgrep-core' in files.values(), 'missing approved Semgrep core')
else:
    require(module + '/__main__.py' in files.values(), 'missing approved wheel module launcher')
if mode == 'verify':
    visited_files = set()
    visited_dirs = set()
    for current, dirs, names in os.walk(site, followlinks=False):
        for name in dirs + names:
            path = os.path.join(current, name)
            relative = os.path.relpath(path, site).replace(os.sep, '/')
            entry = os.lstat(path)
            if stat.S_ISDIR(entry.st_mode):
                require(directories.get(relative.lower()) == relative and stat.S_IMODE(entry.st_mode) == 0o700 and entry.st_uid == os.getuid(), 'untrusted cached directory')
                visited_dirs.add(relative)
            else:
                require(files.get(relative.lower()) == relative and stat.S_ISREG(entry.st_mode), 'unexpected cached wheel entry')
                visited_files.add(relative)
    require(visited_files == set(files.values()) and visited_dirs == set(directories.values()), 'cached wheel layout differs')
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_targets_pin_a_complete_wheel_graph() {
        for (source, id, version, count) in [
            (MODEL_SIGNING, "model-signing", "1.1.1", 32),
            (SEMGREP, "semgrep", "1.169.0", 66),
        ] {
            let lock = parse_lock(source, id, version, RuntimeTarget::MacArm64).unwrap();
            assert_eq!(lock.wheels.len(), count);
            assert!(parse_lock(source, id, "unreviewed", RuntimeTarget::MacArm64).is_err());
            let mut missing: serde_json::Value = serde_json::from_str(source).unwrap();
            missing["wheels"].as_array_mut().unwrap().remove(0);
            assert!(
                parse_lock(&missing.to_string(), id, version, RuntimeTarget::MacArm64).is_err()
            );
        }
    }

    #[test]
    fn supported_platform_locks_bind_native_arch_and_abi() {
        use RuntimeTarget::{LinuxArm64, LinuxX86_64, MacArm64, MacX86_64};
        for (os, arch, target) in [
            ("macos", "aarch64", MacArm64),
            ("macos", "x86_64", MacX86_64),
            ("linux", "aarch64", LinuxArm64),
            ("linux", "x86_64", LinuxX86_64),
        ] {
            assert_eq!(RuntimeTarget::for_platform(os, arch), Some(target));
            for (tool, version) in [("semgrep", "1.169.0"), ("model-signing", "1.1.1")] {
                let (_, source) = builtin_lock(tool, target).unwrap();
                assert!(
                    parse_lock(source, tool, version, target).is_ok(),
                    "{target:?} {tool}"
                );
                let other = if target == LinuxX86_64 {
                    MacArm64
                } else {
                    LinuxX86_64
                };
                let relabeled = source.replace(target.label(), other.label());
                assert!(parse_lock(&relabeled, tool, version, other).is_err());
            }
        }
        assert_eq!(RuntimeTarget::for_platform("windows", "x86_64"), None);
        assert_eq!(RuntimeTarget::for_platform("windows", "aarch64"), None);
        assert_eq!(RuntimeTarget::for_platform("linux", "arm"), None);
        assert!(!wheel_fits_target(
            "a-1.0-cp313-cp313-macosx_11_0_arm64.whl",
            MacArm64
        ));
        assert!(!wheel_fits_target(
            "a-1.0-cp313-abi3-macosx_11_0_arm64.whl",
            MacArm64
        ));
        assert!(!wheel_fits_target(
            "a-1.0-cp312-cp312-manylinux_2_35_aarch64.whl",
            LinuxArm64
        ));
        assert!(!wheel_fits_target(
            "a-1.0-cp312-cp312-musllinux_1_2_aarch64.whl",
            LinuxArm64
        ));
        assert!(!wheel_fits_target(
            "a-1.0-cp312-cp312-macosx_15_0_arm64.whl",
            MacArm64
        ));
        assert!(wheel_fits_target(
            "a-1.0-cp312-cp312-manylinux_2_34_aarch64.whl",
            LinuxArm64
        ));
        assert!(wheel_fits_target(
            "a-1.0-cp311-abi3-macosx_11_0_universal2.whl",
            MacArm64
        ));
    }

    #[test]
    #[cfg(unix)]
    fn interpreter_probe_requires_exact_implementation_os_arch_and_glibc_floor() {
        let fixture = r#"
from collections import namedtuple
import os, platform, sys
major, minor, release, impl, os_name, cpu, library, expected_os, expected_cpu, probe = sys.argv[1:]
sys.version_info = namedtuple('Version', 'major minor micro releaselevel serial')(int(major), int(minor), 2, release, 0)
sys.implementation.name = impl
sys.platform = os_name
platform.machine = lambda: cpu
os.confstr = lambda name: library if library else None
sys.argv = ['probe', expected_os, expected_cpu]
exec(probe)
"#;
        for (major, minor, release, imp, platform, arch, libc, compatible) in [
            (
                "3",
                "12",
                "final",
                "cpython",
                "linux",
                "aarch64",
                "glibc 2.34",
                true,
            ),
            (
                "3",
                "12",
                "final",
                "cpython",
                "linux",
                "aarch64",
                "glibc 2.39",
                true,
            ),
            (
                "3",
                "12",
                "final",
                "cpython",
                "linux",
                "aarch64",
                "glibc 2.33",
                false,
            ),
            (
                "3",
                "12",
                "final",
                "cpython",
                "linux",
                "aarch64",
                "musl 1.2.5",
                false,
            ),
            ("3", "12", "final", "cpython", "linux", "aarch64", "", false),
            (
                "3",
                "12",
                "final",
                "cpython",
                "linux",
                "x86_64",
                "glibc 2.34",
                false,
            ),
            (
                "3",
                "12",
                "final",
                "cpython",
                "darwin",
                "aarch64",
                "glibc 2.34",
                false,
            ),
            (
                "3",
                "12",
                "final",
                "pypy",
                "linux",
                "aarch64",
                "glibc 2.34",
                false,
            ),
            (
                "3",
                "13",
                "final",
                "cpython",
                "linux",
                "aarch64",
                "glibc 2.34",
                false,
            ),
            (
                "3",
                "12",
                "candidate",
                "cpython",
                "linux",
                "aarch64",
                "glibc 2.34",
                false,
            ),
        ] {
            let out = Command::new("/usr/bin/python3")
                .env_clear()
                .args([
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    fixture,
                    major,
                    minor,
                    release,
                    imp,
                    platform,
                    arch,
                    libc,
                    "linux",
                    "aarch64",
                    PYTHON_PROBE,
                ])
                .output()
                .unwrap();
            assert_eq!(
                out.status.success() && out.stdout == b"ok\n",
                compatible,
                "{platform} {arch} {libc}"
            );
            if !compatible {
                assert_eq!(out.status.code(), Some(1));
            }
        }
    }

    #[test]
    fn non_pypi_wheel_endpoints_never_pass_validation() {
        let candidate = parse_lock(
            MODEL_SIGNING,
            "model-signing",
            "1.1.1",
            RuntimeTarget::MacArm64,
        )
        .unwrap();
        let wheel = &candidate.wheels[0];
        assert!(official_url(wheel.url, wheel.filename));
        for bad in [
            wheel.url.replace("https:", "http:"),
            wheel.url.replace(
                "files.pythonhosted.org",
                "files.pythonhosted.org.example.org",
            ),
            wheel.url.replace(
                "files.pythonhosted.org",
                "files.pythonhosted.org@evil.example",
            ),
            format!("{}?ref=other", wheel.url),
            format!("{}#fragment", wheel.url),
            wheel.url.replace("/packages/", "/packages/../packages/"),
        ] {
            assert!(!official_url(&bad, wheel.filename));
        }
    }

    #[cfg(unix)]
    fn fixture(case: &str) -> (tempfile::TempDir, String) {
        let temp = tempfile::tempdir().unwrap();
        private_dir(&temp.path().join("wheels"), true).unwrap();
        private_dir(&temp.path().join("site"), true).unwrap();
        let metadata = b"Name: fake\nVersion: 1.0\n";
        let filename = "fake-1.0-py3-none-any.whl";
        let mut command = Command::new("/usr/bin/python3");
        command.env_clear().current_dir(temp.path()).args([
            "-I",
            "-S",
            "-B",
            "-c",
            r#"
import stat, sys, zipfile
case = sys.argv[1]
with zipfile.ZipFile('wheels/fake-1.0-py3-none-any.whl', 'w') as archive:
    archive.writestr('fixture_tool/__main__.py', 'raise Exception("must not execute")')
    archive.writestr('fake-1.0.dist-info/METADATA', 'Name: fake\nVersion: 1.0\n')
    archive.writestr('fake-1.0.dist-info/WHEEL', 'Wheel-Version: 1.0\n')
    if case == 'escape':
        archive.writestr('../escape.py', 'never outside')
    if case == 'alias':
        archive.writestr('Fixture_Tool/alternate.txt', 'never alias')
    if case == 'startup':
        archive.writestr('inject.pth', 'import forbidden')
    if case == 'link':
        link = zipfile.ZipInfo('fixture_tool/linked.py')
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, '../elsewhere')
"#,
            case,
        ]);
        assert!(command.status().unwrap().success());
        let lock = serde_json::json!({ "wheels": [{
             "name": "fake",
             "filename": filename,
             "metadata_sha256": hex::encode(Sha256::digest(metadata))
        }]});
        (temp, lock.to_string())
    }

    #[test]
    #[cfg(unix)]
    fn never_runs_python_package_and_revalidates_all_cached_files() {
        let python = Path::new("/usr/bin/python3");
        let (temp, lock) = fixture("normal");
        inspect(python, &lock, temp.path(), "fixture_tool", "extract").unwrap();
        inspect(python, &lock, temp.path(), "fixture_tool", "verify").unwrap();
        let script = temp.path().join("site/fixture_tool/__main__.py");
        let mut changed = fs::read(&script).unwrap();
        changed[0] ^= 1;
        fs::write(&script, changed).unwrap();
        assert!(inspect(python, &lock, temp.path(), "fixture_tool", "verify").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn changed_archive_and_missing_size_are_refused_before_auditing() {
        let lock = parse_lock(
            MODEL_SIGNING,
            "model-signing",
            "1.1.1",
            RuntimeTarget::MacArm64,
        )
        .unwrap();
        let wheel = &lock.wheels[0];
        let mut input = tempfile::tempfile().unwrap();
        input.write_all(b"unverified bytes").unwrap();
        assert!(verify_wheel(input, wheel).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn wheel_layout_refuses_traversal_aliases_startup_code_and_links() {
        let python = Path::new("/usr/bin/python3");
        for case in ["escape", "alias", "startup", "link"] {
            let (temp, lock) = fixture(case);
            assert!(
                inspect(python, &lock, temp.path(), "fixture_tool", "extract").is_err(),
                "{case}"
            );
            assert!(!temp.path().join("escape.py").exists());
        }
    }
}
