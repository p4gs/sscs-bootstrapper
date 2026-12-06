//! Install only an exact release asset from the compiled registry. The download
//! is authenticated by its reviewed SHA-256 before any archive parser sees it.
//! No archive member is extracted using its own path or permissions.

use crate::{tool_assets::Asset, tools::ToolSpec};
use anyhow::{bail, ensure, Context, Result};
use flate2::read::MultiGzDecoder;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    time::Duration,
};
use url::Url;

const MAX_DOWNLOAD: u64 = 512 * 1024 * 1024;
const MAX_EXECUTABLE: u64 = 512 * 1024 * 1024;
const MAX_ARCHIVE: u64 = 1024 * 1024 * 1024;
const MAX_MEMBERS: usize = 16_384;
const REDIRECTS: usize = 3;
const RECEIPT: &str = "receipt.sha256";
// The official Windows ZIP needs these adjacent runtime libraries. Review this
// explicit allowlist whenever updating the pinned OpenGrep Windows asset.
const OPENGREP_WINDOWS_DLLS: &[&str] = &[
    "libgcc_s_seh-1.dll",
    "libgmp-10.dll",
    "libpcre2-8-0.dll",
    "libstdc++-6.dll",
    "libwinpthread-1.dll",
    "libzstd-1.dll",
];

/// Download, check and atomically publish the exact asset in a private user cache.
/// On failure, the previously published version and the user's PATH are untouched.
pub fn install(spec: &ToolSpec, target: &Asset, cache_root: &Path) -> Result<PathBuf> {
    let layout = Layout::new(spec, target, cache_root)?;
    if let Some(binary) = cached_binary(spec, target, cache_root)? {
        return Ok(binary);
    }

    for dir in layout.dirs(cache_root) {
        make_private_dir(&dir)?;
    }
    let mut payload = tempfile::tempfile_in(&layout.parent)?;
    download(target.url, target.size, &mut payload)?;
    publish(&layout, target, &mut payload)
}

/// Resolve a cache hit without downloading or executing anything. The receipt
/// detects accidental cache corruption, not an attacker with this user's file
/// permissions. No repository-controlled directory is consulted.
pub fn cached_binary(
    spec: &ToolSpec,
    target: &Asset,
    cache_root: &Path,
) -> Result<Option<PathBuf>> {
    let layout = Layout::new(spec, target, cache_root)?;
    for dir in layout.dirs(cache_root).iter().chain([&layout.version_dir]) {
        match fs::symlink_metadata(dir) {
            Ok(meta) => check_private_dir(dir, &meta)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        }
    }
    let binary = validate_install(&layout, target)?;
    Ok(Some(binary))
}

struct Layout {
    tool_dir: PathBuf,
    parent: PathBuf,
    version_dir: PathBuf,
    name: String,
    companions: &'static [&'static str],
}

impl Layout {
    fn new(spec: &ToolSpec, target: &Asset, cache_root: &Path) -> Result<Self> {
        ensure!(
            cache_root.is_absolute()
                && !cache_root.components().any(|c| c == Component::ParentDir)
                && cache_root.parent().is_some(),
            "tool cache must be an absolute per-user directory"
        );
        ensure!(
            target.tool == spec.id && target.version == spec.pinned_version,
            "release asset does not match the pinned tool and version"
        );
        ensure!(
            [spec.id, spec.bin, target.version, target.os, target.arch]
                .into_iter()
                .all(path_atom),
            "invalid component in release registry"
        );
        ensure!(valid_digest(target.sha256), "invalid release SHA-256");
        ensure!(
            (1..=MAX_DOWNLOAD).contains(&target.size),
            "invalid pinned release size"
        );
        let tool_dir = cache_root.join(spec.id);
        let parent = tool_dir.join(format!("{}-{}", target.os, target.arch));
        let version_dir = parent.join(target.version);
        let name = if target.os == "windows" {
            format!("{}.exe", spec.bin)
        } else {
            spec.bin.into()
        };
        let companions =
            if spec.id == "opengrep" && target.os == "windows" && target.arch == "x86_64" {
                ensure!(
                    target.kind == "zip" && target.member == "opengrep.exe",
                    "invalid OpenGrep Windows bundle pin"
                );
                OPENGREP_WINDOWS_DLLS
            } else {
                &[]
            };
        Ok(Self {
            tool_dir,
            parent,
            version_dir,
            name,
            companions,
        })
    }

    fn dirs(&self, root: &Path) -> [PathBuf; 3] {
        [root.to_owned(), self.tool_dir.clone(), self.parent.clone()]
    }
}

fn path_atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn make_private_dir(path: &Path) -> Result<()> {
    // Use one mkdir at a time, not create_dir_all over a cache hierarchy that
    // could include a symlink. The caller supplies an existing trusted parent.
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(err).with_context(|| format!("create tool cache {}", path.display()))
        }
    }
    check_private_dir(path, &fs::symlink_metadata(path)?)
}

fn check_private_dir(path: &Path, meta: &fs::Metadata) -> Result<()> {
    ensure!(
        meta.is_dir() && !unsafe_link(meta),
        "not a real tool cache directory: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
            "tool cache directory must be private and owned by the current user: {}",
            path.display()
        );
    }
    Ok(())
}

fn unsafe_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Windows junctions and other reparse points are not necessarily
        // reported as symbolic links by FileType.
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn regular_file(path: &Path, max: u64) -> Result<File> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && !unsafe_link(&meta) && meta.len() <= max,
        "invalid cached file: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o022 == 0
                && meta.nlink() == 1,
            "unsafe cached file permissions: {}",
            path.display()
        );
    }
    File::open(path).with_context(|| format!("opening cached tool file {}", path.display()))
}

fn validate_install(layout: &Layout, target: &Asset) -> Result<PathBuf> {
    // Source digest, primary hash, followed by each allowlisted companion hash.
    // The exact member names and order are compiled in rather than taken from
    // any mutable cache receipt.
    let max_receipt = 65 * (2 + layout.companions.len() as u64);
    let receipt = regular_file(&layout.version_dir.join(RECEIPT), max_receipt)?;
    let mut recorded = String::new();
    receipt
        .take(max_receipt + 1)
        .read_to_string(&mut recorded)?;
    let mut hashes = recorded
        .strip_suffix('\n')
        .context("invalid tool cache receipt")?
        .split('\n');
    ensure!(
        hashes.next() == Some(target.sha256),
        "tool cache receipt does not match the pinned release"
    );
    for (i, name) in std::iter::once(layout.name.as_str())
        .chain(layout.companions.iter().copied())
        .enumerate()
    {
        let expected = hashes
            .next()
            .filter(|h| valid_digest(h))
            .context("invalid tool cache receipt")?;
        if i == 0 {
            if let Some(locked) = target.binary_sha256 {
                ensure!(
                    expected == locked,
                    "cached executable receipt does not match its pinned binary SHA-256"
                );
            }
        }
        let mut file = regular_file(&layout.version_dir.join(name), MAX_EXECUTABLE)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                i != 0 || file.metadata()?.permissions().mode() & 0o100 != 0,
                "cached tool is not executable"
            );
        }
        #[cfg(not(unix))]
        let _ = i;
        ensure!(
            hash(&mut file)? == expected,
            "cached tool digest mismatch for {name}"
        );
    }
    ensure!(
        hashes.next().is_none(),
        "unexpected hash in tool cache receipt"
    );
    // An unrecognized adjacent binary/DLL must not reach the platform loader.
    for entry in fs::read_dir(&layout.version_dir)? {
        let name = entry?.file_name();
        ensure!(
            name == RECEIPT
                || name == layout.name.as_str()
                || layout.companions.iter().any(|expected| name == *expected),
            "unexpected file in tool cache version directory"
        );
    }
    Ok(layout.version_dir.join(&layout.name))
}

fn hash(reader: &mut impl Read) -> Result<String> {
    let mut sha = Sha256::new();
    io::copy(reader, &mut sha)?;
    Ok(hex::encode(sha.finalize()))
}

fn official_url(url: &Url, initial: bool) -> bool {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    match url.host_str() {
        Some("github.com") if initial => {
            // The catalog pins an exact release URL; no repository files or
            // remote 'latest' lookup can influence this route.
            let segments: Vec<_> = url.path_segments().into_iter().flatten().collect();
            segments.len() == 6
                && segments[2..4] == ["releases", "download"]
                && [segments[0], segments[1], segments[4], segments[5]]
                    .into_iter()
                    .all(path_atom)
                && segments[4] != "latest"
                && url.query().is_none()
        }
        Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com")
            if !initial =>
        {
            true
        }
        _ => false,
    }
}

fn download(raw: &str, expected_size: u64, output: &mut File) -> Result<()> {
    let client = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .build();
    let mut url = Url::parse(raw).context("malformed release URL")?;
    for step in 0..=REDIRECTS {
        ensure!(
            official_url(&url, step == 0),
            "refusing non-official tool release URL"
        );
        let response = match client
            .get(url.as_str())
            .set("Accept-Encoding", "identity")
            .call()
        {
            Ok(response) => response,
            // A ureq error may include a signed redirect URL. Never emit it.
            Err(_) => bail!("could not retrieve the pinned official release asset"),
        };
        match response.status() {
            200 => {
                if let Some(length) = response.header("Content-Length") {
                    ensure!(
                        length.parse::<u64>()? == expected_size,
                        "release asset size does not match the pin"
                    );
                }
                return copy_bounded(
                    response.into_reader(),
                    output,
                    expected_size,
                    "release asset",
                );
            }
            301 | 302 | 303 | 307 | 308 => {
                let next = response
                    .header("Location")
                    .context("release redirect has no destination")?;
                url = url
                    .join(next)
                    .map_err(|_| anyhow::anyhow!("release redirect has an invalid destination"))?;
            }
            _ => bail!("unexpected HTTP response for the pinned release asset"),
        }
    }
    bail!("too many release redirects")
}

fn copy_bounded(input: impl Read, output: &mut File, limit: u64, label: &str) -> Result<()> {
    let written = io::copy(&mut input.take(limit + 1), output)?;
    ensure!(
        (1..=limit).contains(&written),
        "{label} is empty or exceeds its size limit"
    );
    Ok(())
}

fn publish(layout: &Layout, target: &Asset, payload: &mut File) -> Result<PathBuf> {
    ensure!(
        payload.metadata()?.len() == target.size,
        "release asset size does not match the pin"
    );
    payload.seek(SeekFrom::Start(0))?;
    ensure!(
        hash(payload)? == target.sha256,
        "release asset SHA-256 mismatch"
    );
    payload.seek(SeekFrom::Start(0))?;

    let mut staging = tempfile::Builder::new();
    staging.prefix(".tool-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staging.permissions(fs::Permissions::from_mode(0o700));
    }
    let staging = staging.tempdir_in(&layout.parent)?;
    check_private_dir(staging.path(), &fs::symlink_metadata(staging.path())?)?;
    let mut receipt = tempfile::NamedTempFile::new_in(staging.path())?;
    writeln!(receipt, "{}", target.sha256)?;
    let primary = (target.member, layout.name.as_str(), true);
    let companions = layout.companions.iter().map(|&name| (name, name, false));
    for (member, name, executable) in std::iter::once(primary).chain(companions) {
        payload.seek(SeekFrom::Start(0))?;
        let mut staged = tempfile::NamedTempFile::new_in(staging.path())?;
        match target.kind {
            "raw" => copy_bounded(
                &mut *payload,
                staged.as_file_mut(),
                MAX_EXECUTABLE,
                "tool executable",
            )?,
            "tar.gz" => extract_tar(payload, member, staged.as_file_mut())?,
            "zip" => extract_zip(payload, member, staged.as_file_mut())
                .with_context(|| format!("extracting the pinned ZIP member {member}"))?,
            _ => bail!("unrecognized release asset format"),
        }
        let file = staged.as_file_mut();
        file.seek(SeekFrom::Start(0))?;
        let digest = hash(file)?;
        if executable {
            if let Some(locked) = target.binary_sha256 {
                ensure!(digest == locked, "extracted executable SHA-256 mismatch");
            }
        }
        writeln!(receipt, "{digest}")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(if executable {
                0o700
            } else {
                0o600
            }))?;
        }
        #[cfg(not(unix))]
        let _ = executable;
        file.sync_all()?;
        // Windows does not consistently permit renaming a populated directory
        // with open file handles. Close these before publishing the directory.
        drop(staged.persist(staging.path().join(name))?);
    }
    receipt.as_file().sync_all()?;
    drop(receipt.persist(staging.path().join(RECEIPT))?);
    match fs::rename(staging.path(), &layout.version_dir) {
        Ok(()) => {}
        Err(original) => {
            if let Ok(metadata) = fs::symlink_metadata(&layout.version_dir) {
                check_private_dir(&layout.version_dir, &metadata)?;
                // Another process may have installed the same exact release.
                return validate_install(layout, target);
            }
            return Err(original).context("publishing the verified tool");
        }
    }
    validate_install(layout, target)
}

fn normal_name(raw: &str) -> Result<&str> {
    let clean = raw.strip_prefix("./").unwrap_or(raw).trim_end_matches('/');
    ensure!(
        !clean.is_empty()
            && clean.len() <= 1024
            && clean.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && !part
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '\\' | ':'))
            }),
        "unsafe path in release archive"
    );
    Ok(clean)
}

fn extract_tar(payload: &mut File, expected: &str, output: &mut File) -> Result<()> {
    ensure!(
        normal_name(expected)? == expected,
        "invalid pinned archive member"
    );
    let mut tar = tar::Archive::new(MultiGzDecoder::new(payload).take(MAX_ARCHIVE + 1));
    let mut match_count = 0;
    let mut declared = 0_u64;
    for (i, entry) in tar.entries()?.enumerate() {
        ensure!(i < MAX_MEMBERS, "too many release archive entries");
        let entry = entry?;
        let kind = entry.header().entry_type();
        let bytes = entry.path_bytes();
        // Common tar writers include a harmless empty root directory.
        if matches!(bytes.as_ref(), b"." | b"./") && kind.is_dir() {
            continue;
        }
        let path = normal_name(std::str::from_utf8(&bytes)?)?;
        ensure!(
            kind.is_file() || kind.is_dir(),
            "release archive contains a link or special file"
        );
        declared = declared
            .checked_add(entry.size())
            .context("release archive size overflow")?;
        ensure!(
            declared <= MAX_ARCHIVE,
            "release archive expands beyond its size limit"
        );
        if path == expected {
            ensure!(
                kind.is_file() && match_count == 0,
                "release executable is ambiguous or not a regular file"
            );
            match_count += 1;
            copy_bounded(entry, output, MAX_EXECUTABLE, "tool executable")?;
        }
    }
    ensure!(
        match_count == 1,
        "pinned executable not found in release archive"
    );
    Ok(())
}

// The release catalog uses simple ZIP32 store/deflate archives. This bounded
// reader deliberately supports only that subset; no archive path is ever used
// to open a file. Do not add general-purpose extraction (or a streaming ZIP
// fallback that trusts local filenames). The expected archive digest is checked
// before this code is called.
fn extract_zip(payload: &mut File, expected: &str, output: &mut File) -> Result<()> {
    ensure!(
        normal_name(expected)? == expected,
        "invalid pinned archive member"
    );
    let length = payload.metadata()?.len();
    let tail_len = length.min(22 + 65_535);
    payload.seek(SeekFrom::Start(length - tail_len))?;
    let mut tail = vec![0; tail_len as usize];
    payload.read_exact(&mut tail)?;
    let end = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| {
            tail[i..].starts_with(b"PK\x05\x06")
                && i + 22 + usize::from(u16le(&tail[i + 20..])) == tail.len()
        })
        .context("ZIP end record absent")?;
    let end_offset = length - tail_len + end as u64;
    let end = &tail[end..];
    ensure!(u32le(&end[4..]) == 0, "split ZIP is not supported");
    let count = usize::from(u16le(&end[10..]));
    ensure!(
        (1..=MAX_MEMBERS).contains(&count) && count == usize::from(u16le(&end[8..])),
        "invalid ZIP member count"
    );
    let central = u64::from(u32le(&end[16..]));
    let central_size = u64::from(u32le(&end[12..]));
    ensure!(
        central + central_size == end_offset,
        "invalid ZIP central directory"
    );
    payload.seek(SeekFrom::Start(central))?;
    let mut chosen = None;
    let mut total = 0_u64;
    for _ in 0..count {
        let mut h = [0; 46];
        let start = payload.stream_position()?;
        ensure!(
            start + h.len() as u64 <= end_offset,
            "truncated ZIP central header"
        );
        payload.read_exact(&mut h)?;
        ensure!(h.starts_with(b"PK\x01\x02"), "bad ZIP central header");
        ensure!(u16le(&h[34..]) == 0, "split ZIP entry is not supported");
        let name_len = usize::from(u16le(&h[28..]));
        let skipped = u64::from(u16le(&h[30..])) + u64::from(u16le(&h[32..]));
        let next = start + h.len() as u64 + name_len as u64 + skipped;
        ensure!(
            (1..=1024).contains(&name_len) && next <= end_offset,
            "invalid ZIP member name or extra fields"
        );
        let mut name = vec![0; name_len];
        payload.read_exact(&mut name)?;
        let raw_name = std::str::from_utf8(&name)?;
        let path = normal_name(raw_name)?;
        let external = u32le(&h[38..]);
        let is_dir = raw_name.ends_with('/') || external & 0x10 != 0;
        let kind = if matches!(h[5], 3 | 19) {
            (external >> 16) & 0o170000
        } else {
            0
        };
        ensure!(
            (is_dir && matches!(kind, 0 | 0o040000)) || (!is_dir && matches!(kind, 0 | 0o100000)),
            "ZIP contains a link or special file"
        );
        let size = u64::from(u32le(&h[24..]));
        total += size;
        ensure!(total <= MAX_ARCHIVE, "ZIP expands beyond its size limit");
        if path == expected {
            ensure!(
                !is_dir && chosen.is_none(),
                "ZIP executable is ambiguous or not regular"
            );
            chosen = Some((h, name));
        }
        payload.seek(SeekFrom::Start(next))?;
    }
    ensure!(
        payload.stream_position()? == end_offset,
        "ZIP central directory count mismatch"
    );
    let (h, name) = chosen.context("pinned executable not found in ZIP archive")?;
    let flags = u16le(&h[8..]);
    let method = u16le(&h[10..]);
    let crc = u32le(&h[16..]);
    let compressed = u64::from(u32le(&h[20..]));
    let size = u64::from(u32le(&h[24..]));
    let offset = u64::from(u32le(&h[42..]));
    ensure!(
        // Bit 3: descriptor, bit 11: UTF-8, bits 1–2: deflate tuning.
        flags & !0x080e == 0 && matches!(method, 0 | 8),
        "unsupported ZIP encoding or compression"
    );
    ensure!(
        (1..=MAX_EXECUTABLE).contains(&size) && compressed > 0,
        "invalid ZIP executable length"
    );
    let mut local = [0; 30];
    ensure!(
        offset + local.len() as u64 <= central,
        "ZIP local header overlaps directory"
    );
    payload.seek(SeekFrom::Start(offset))?;
    payload.read_exact(&mut local)?;
    ensure!(local.starts_with(b"PK\x03\x04"), "bad ZIP local header");
    ensure!(
        u16le(&local[6..]) == flags && u16le(&local[8..]) == method,
        "ZIP headers disagree"
    );
    if flags & 8 == 0 {
        ensure!(
            local[14..26] == h[16..28],
            "ZIP headers disagree about the payload"
        );
    }
    let local_name = usize::from(u16le(&local[26..]));
    let data = offset + local.len() as u64 + local_name as u64 + u64::from(u16le(&local[28..]));
    ensure!(
        local_name == name.len() && data + compressed <= central,
        "invalid ZIP payload bounds"
    );
    let mut observed = vec![0; local_name];
    payload.read_exact(&mut observed)?;
    ensure!(observed == name, "ZIP member names disagree");
    payload.seek(SeekFrom::Start(data))?;
    if method == 8 {
        let mut wrapped = flate2::read::DeflateDecoder::new(payload.take(compressed));
        copy_bounded(&mut wrapped, output, size, "ZIP executable")?;
        ensure!(
            wrapped.total_in() == compressed,
            "ZIP deflate length mismatch"
        );
    } else {
        ensure!(size == compressed, "ZIP stored member size mismatch");
        copy_bounded(payload.take(compressed), output, size, "ZIP executable")?;
    }
    ensure!(
        output.metadata()?.len() == size,
        "ZIP executable length mismatch"
    );
    output.seek(SeekFrom::Start(0))?;
    let mut checksum = crc32fast::Hasher::new();
    let mut block = [0; 65_536];
    loop {
        let n = output.read(&mut block)?;
        if n == 0 {
            break;
        }
        checksum.update(&block[..n]);
    }
    ensure!(checksum.finalize() == crc, "ZIP executable CRC mismatch");
    Ok(())
}

fn u16le(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn u32le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Cursor;

    const TEST_SPEC: ToolSpec = ToolSpec {
        id: "fixture-tool",
        bin: "fixture-bin",
        pinned_version: "1.2.3",
        version_args: &[],
        homepage: "",
        brew: None,
        install_note: "",
    };

    fn fixture(kind: &'static str, member: &'static str, content: &[u8]) -> Asset {
        Asset {
            tool: "fixture-tool",
            version: "1.2.3",
            os: "linux",
            arch: "arm64",
            url: "https://github.com/example/fixture/releases/download/v1.2.3/a.tar.gz",
            asset_id: 1,
            name: "a.tar.gz",
            size: content.len() as u64,
            signature_url: "",
            binary_sha256: None,
            sha256: Box::leak(hash(&mut Cursor::new(content)).unwrap().into_boxed_str()),
            kind,
            member,
        }
    }

    fn payload(bytes: &[u8]) -> File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        file
    }

    fn private_layout(root: &Path, target: &Asset) -> Layout {
        let layout = Layout::new(&TEST_SPEC, target, root).unwrap();
        for dir in layout.dirs(root) {
            make_private_dir(&dir).unwrap();
        }
        layout
    }

    fn tar_file(entries: &[(&str, &[u8], tar::EntryType)]) -> Vec<u8> {
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(gz);
        for &(path, bytes, kind) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(kind);
            header.set_size(bytes.len() as u64);
            header.set_mode(0o777);
            // Write the path bytes directly so unsafe path fixtures don't get
            // cleaned by the archive writer before the reader sees them.
            header.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
            header.set_cksum();
            builder.append(&header, bytes).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn zip_file(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut output = Vec::new();
        let mut dir = Vec::new();
        for &(name, bytes) in entries {
            let offset = output.len() as u32;
            let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(bytes).unwrap();
            let zipped = enc.finish().unwrap();
            let crc = crc32fast::hash(bytes);
            let mut local = [0; 30];
            local[..4].copy_from_slice(b"PK\x03\x04");
            local[4] = 20;
            local[8] = 8;
            local[14..18].copy_from_slice(&crc.to_le_bytes());
            local[18..22].copy_from_slice(&(zipped.len() as u32).to_le_bytes());
            local[22..26].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
            local[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            output.extend(local);
            output.extend(name.as_bytes());
            output.extend(zipped);
            let mut central = [0; 46];
            central[..4].copy_from_slice(b"PK\x01\x02");
            central[5] = 3;
            central[6..32].copy_from_slice(&local[4..]);
            central[38..42].copy_from_slice(&(0o100644_u32 << 16).to_le_bytes());
            central[42..46].copy_from_slice(&offset.to_le_bytes());
            dir.extend(central);
            dir.extend(name.as_bytes());
        }
        let size = dir.len() as u32;
        let offset = output.len() as u32;
        output.append(&mut dir);
        let mut end = [0; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        let count = (entries.len() as u16).to_le_bytes();
        end[8..10].copy_from_slice(&count);
        end[10..12].copy_from_slice(&count);
        end[12..16].copy_from_slice(&size.to_le_bytes());
        end[16..20].copy_from_slice(&offset.to_le_bytes());
        output.extend(end);
        output
    }

    #[test]
    fn only_official_pinned_release_and_cdn_urls_allowed() {
        let good = "https://github.com/example/fixture/releases/download/v1.2.3/a.tar.gz";
        assert!(official_url(&Url::parse(good).unwrap(), true));
        for bad in [
            "http://github.com/example/fixture/releases/download/v1.2.3/a.tar.gz",
            "https://github.com.evil.example/example/fixture/releases/download/v1.2.3/a.tar.gz",
            "https://github.com@example.org/example/fixture/releases/download/v1.2.3/a.tar.gz",
            "https://github.com/example/fixture/releases/download/latest/a.tar.gz",
            "https://github.com/example/fixture/releases/download/v1.2.3/a.tar.gz?arbitrary=x",
            "https://release-assets.githubusercontent.com/a/b?token=example",
        ] {
            assert!(!official_url(&Url::parse(bad).unwrap(), true), "{bad}");
        }
        assert!(official_url(
            &Url::parse("https://release-assets.githubusercontent.com/a/b?token=example").unwrap(),
            false,
        ));
        assert!(!official_url(
            &Url::parse("https://github.com.example.org/x").unwrap(),
            false,
        ));
    }

    #[test]
    fn all_current_pins_match_the_installer_routes_and_limits() {
        for a in crate::tool_assets::assets() {
            let spec = crate::tools::spec(a.tool).expect("asset must name a known tool");
            let tmp = tempfile::tempdir().unwrap();
            Layout::new(spec, a, &tmp.path().join("tools")).unwrap();
            let parsed = Url::parse(a.url).unwrap();
            assert!(official_url(&parsed, true), "{}", a.tool);
            assert_eq!(parsed.path_segments().unwrap().next_back(), Some(a.name));
            if a.kind != "raw" {
                assert_eq!(normal_name(a.member).unwrap(), a.member);
            }
        }
    }

    #[test]
    fn corrupt_or_disagreeing_zip_headers_are_not_published() {
        let original = zip_file(&[("tool", b"contents")]);
        let central = original
            .windows(4)
            .position(|s| s == b"PK\x01\x02")
            .unwrap();
        for (index, byte) in [(30, b'z'), (central + 16, 0), (central + 41, 0xa0)] {
            let mut bytes = original.clone();
            bytes[index] = byte;
            assert_ne!(bytes, original);
            let tmp = tempfile::tempdir().unwrap();
            let target = fixture("zip", "tool", &bytes);
            let layout = private_layout(&tmp.path().join("tools"), &target);
            assert!(publish(&layout, &target, &mut payload(&bytes)).is_err());
            assert!(!layout.version_dir.exists());
        }
    }

    #[test]
    fn hash_failure_does_not_publish_or_mark_cache_hit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tools");
        let target = fixture("raw", "", b"expected");
        let layout = private_layout(&root, &target);
        let error = publish(&layout, &target, &mut payload(b"modified")).unwrap_err();
        assert!(error.to_string().contains("SHA-256 mismatch"));
        assert!(!layout.version_dir.exists());
        assert!(cached_binary(&TEST_SPEC, &target, &root).unwrap().is_none());
    }

    #[test]
    fn archive_checksum_is_not_a_substitute_for_the_pinned_scanner_binary() {
        let root = tempfile::tempdir().unwrap();
        let bytes = b"synthetic fixture";
        let mut target = fixture("raw", "", bytes);
        target.binary_sha256 =
            Some("0000000000000000000000000000000000000000000000000000000000000000");
        let root = root.path().join("cache");
        let layout = private_layout(&root, &target);
        let error = publish(&layout, &target, &mut payload(bytes)).unwrap_err();
        assert!(error.to_string().contains("extracted executable SHA-256"));
        assert!(!layout.version_dir.exists());
    }

    #[test]
    fn valid_archives_publish_only_the_pinned_member_and_corruption_is_detected() {
        let t = tar_file(&[
            ("MANUAL.md", b"ignore", tar::EntryType::Regular),
            ("./nested/tool", b"file", tar::EntryType::Regular),
        ]);
        let z = zip_file(&[("notes.txt", b"ignore"), ("nested/tool", b"file")]);
        for (kind, bytes) in [("tar.gz", t), ("zip", z)] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("tools");
            let target = fixture(kind, "nested/tool", &bytes);
            let layout = private_layout(&root, &target);
            let installed = publish(&layout, &target, &mut payload(&bytes)).unwrap();
            assert_eq!(fs::read(&installed).unwrap(), b"file");
            assert_eq!(fs::read_dir(&layout.version_dir).unwrap().count(), 2);
            assert_eq!(
                cached_binary(&TEST_SPEC, &target, &root).unwrap(),
                Some(installed.to_owned())
            );
            fs::write(&installed, b"someone changed it").unwrap();
            assert!(cached_binary(&TEST_SPEC, &target, &root).is_err());
        }
    }

    fn opengrep_fixture(bytes: &[u8]) -> (ToolSpec, Asset) {
        let spec = ToolSpec {
            id: "opengrep",
            bin: "opengrep",
            ..TEST_SPEC
        };
        let target = Asset {
            tool: "opengrep",
            os: "windows",
            arch: "x86_64",
            ..fixture("zip", "opengrep.exe", bytes)
        };
        (spec, target)
    }

    fn opengrep_members() -> Vec<(&'static str, &'static [u8])> {
        std::iter::once(("opengrep.exe", b"exe fixture".as_slice()))
            .chain(
                OPENGREP_WINDOWS_DLLS
                    .iter()
                    .map(|&name| (name, b"dll fixture".as_slice())),
            )
            .collect()
    }

    #[test]
    fn opengrep_dlls_are_atomically_installed_and_revalidated() {
        let mut entries = opengrep_members();
        entries.push(("arbitrary.dll", b"not installed"));
        let bytes = zip_file(&entries);
        let (spec, target) = opengrep_fixture(&bytes);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tools");
        let layout = Layout::new(&spec, &target, &root).unwrap();
        for dir in layout.dirs(&root) {
            make_private_dir(&dir).unwrap();
        }
        let binary = publish(&layout, &target, &mut payload(&bytes)).unwrap();
        assert_eq!(cached_binary(&spec, &target, &root).unwrap(), Some(binary));
        for name in OPENGREP_WINDOWS_DLLS {
            assert_eq!(
                fs::read(layout.version_dir.join(name)).unwrap(),
                b"dll fixture"
            );
        }
        let arbitrary = layout.version_dir.join("arbitrary.dll");
        assert!(!arbitrary.exists());
        // Prevent calling the executable if an unexpected adjacent DLL appears.
        fs::write(&arbitrary, b"bad").unwrap();
        assert!(cached_binary(&spec, &target, &root).is_err());
        fs::remove_file(arbitrary).unwrap();
        fs::write(layout.version_dir.join(OPENGREP_WINDOWS_DLLS[0]), b"wrong").unwrap();
        assert!(cached_binary(&spec, &target, &root).is_err());
        fs::remove_file(layout.version_dir.join(OPENGREP_WINDOWS_DLLS[0])).unwrap();
        assert!(cached_binary(&spec, &target, &root).is_err());
    }

    #[test]
    fn opengrep_missing_dll_does_not_publish_incomplete_bundle() {
        let mut entries = opengrep_members();
        entries.pop();
        let bytes = zip_file(&entries);
        let (spec, target) = opengrep_fixture(&bytes);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tools");
        let layout = Layout::new(&spec, &target, &root).unwrap();
        for dir in layout.dirs(&root) {
            make_private_dir(&dir).unwrap();
        }
        assert!(publish(&layout, &target, &mut payload(&bytes)).is_err());
        assert!(!layout.version_dir.exists());
        assert!(cached_binary(&spec, &target, &root).unwrap().is_none());
    }

    #[test]
    fn traversal_links_and_ambiguous_members_fail_without_publication() {
        let traversal = tar_file(&[
            ("tool", b"legitimate", tar::EntryType::Regular),
            ("../../outside", b"ignore", tar::EntryType::Regular),
        ]);
        let link = tar_file(&[("tool", b"", tar::EntryType::Symlink)]);
        let duplicate = tar_file(&[
            ("tool", b"file", tar::EntryType::Regular),
            ("./tool", b"another file", tar::EntryType::Regular),
        ]);
        let z = zip_file(&[("tool", b"legitimate"), ("../../outside", b"ignore")]);
        for (kind, bytes) in [
            ("tar.gz", traversal),
            ("tar.gz", link),
            ("tar.gz", duplicate),
            ("zip", z),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("tools");
            let target = fixture(kind, "tool", &bytes);
            let layout = private_layout(&root, &target);
            assert!(publish(&layout, &target, &mut payload(&bytes)).is_err());
            assert!(!layout.version_dir.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn cache_symlink_is_rejected_before_any_write() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tools");
        let other = tmp.path().join("target");
        fs::create_dir(&other).unwrap();
        symlink(&other, &root).unwrap();
        let a = fixture("raw", "", b"not downloaded");
        assert!(install(&TEST_SPEC, &a, &root).is_err());
        assert_eq!(fs::read_dir(other).unwrap().count(), 0);
    }
}
