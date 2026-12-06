//! Phase 5 observability & governance: Dependency-Track BOM upload, GUAC
//! ingestion, native OpenVEX generation, optional ORAS OCI push.

use crate::config::Config;
use crate::context::Ctx;
use crate::controls::{Outcome, VerifyResult};
use crate::exec;
use crate::tools;
use anyhow::{Context as _, Result};
use base64::Engine as _;
use std::path::Path;

// ─────────────────────────── Dependency-Track ───────────────────────────────

/// Authenticated Dependency-Track requests go only to the configured API.
fn dtrack_agent(timeout_secs: u64) -> ureq::Agent {
    ureq::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirects(0)
        .build()
}

fn dtrack_success(status: u16) -> Result<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    if (300..400).contains(&status) {
        anyhow::bail!("Dependency-Track redirected (HTTP {status}); configure the final API URL");
    }
    anyhow::bail!("Dependency-Track returned unexpected HTTP {status}")
}

/// Upload a CycloneDX BOM to Dependency-Track (`PUT /api/v1/bom`, X-Api-Key
/// auth, base64 BOM body, autoCreate by project name). The API key comes ONLY
/// from `DTRACK_API_KEY` in the environment — never from config files.
pub fn dtrack_upload(ctx: &Ctx, cfg: &Config, bom_path: &Path) -> Result<String> {
    let url = cfg
        .control_opt_str("dependency-track", "url")
        .filter(|u| !u.is_empty())
        .context(
            "dependency-track.url not configured in .sscsb/config.toml — \
             set it to your server (e.g. http://localhost:8081) or start one with \
             `docker compose -f .sscsb/templates/dependency-track-compose.yml up`",
        )?;
    let api_key = std::env::var("DTRACK_API_KEY").context(
        "DTRACK_API_KEY not set — create an API key in Dependency-Track \
         (Administration → Teams) and export DTRACK_API_KEY=<key>",
    )?;
    let project = cfg
        .control_opt_str("dependency-track", "project_name")
        .filter(|p| !p.is_empty())
        .or_else(|| ctx.origin_slug().map(|s| s.replace('/', "-")))
        .unwrap_or_else(|| "sscsb-project".to_string());
    let bom =
        std::fs::read(bom_path).with_context(|| format!("reading BOM {}", bom_path.display()))?;
    let payload = serde_json::json!({
        "projectName": project,
        "projectVersion": "default",
        "autoCreate": true,
        "bom": base64::engine::general_purpose::STANDARD.encode(&bom),
    });
    let endpoint = format!("{}/api/v1/bom", url.trim_end_matches('/'));
    let resp = dtrack_agent(30)
        .put(&endpoint)
        .set("X-Api-Key", &api_key)
        .set("Content-Type", "application/json")
        .send_string(&payload.to_string())
        .map_err(|e| anyhow::anyhow!("Dependency-Track upload failed: {e}"))?;
    dtrack_success(resp.status())?;
    let body: serde_json::Value = resp.into_json().unwrap_or_default();
    let token = body
        .get("token")
        .and_then(|t| t.as_str())
        .unwrap_or("<none>");
    Ok(format!(
        "BOM uploaded to {endpoint} (project `{project}`), processing token: {token}"
    ))
}

/// Ask a configured Dependency-Track server whether it is really there and
/// whether the API key in the environment is one it accepts.
///
/// `GET /api/version` is Dependency-Track's version endpoint — reaching it
/// proves the URL points at a live DT API server rather than at nothing, a
/// closed port, or the frontend. `X-Api-Key` travels on it (header only, never
/// the URL) so a server that rejects the credential answers 401/403 here
/// instead of at upload time.
///
/// Returns `Ok(description)` only for a 2xx. Everything else — transport error,
/// wrong status — is `Err(reason)`, because the whole point is that "could not
/// reach it" and "it works" must never collapse into the same verdict. Bounded
/// at 5s so `sscsb verify` cannot hang on a black-holed host.
fn dtrack_probe(url: &str, api_key: &str) -> Result<String, String> {
    let endpoint = format!("{}/api/version", url.trim_end_matches('/'));
    let agent = dtrack_agent(5);
    match agent.get(&endpoint).set("X-Api-Key", api_key).call() {
        Ok(resp) => {
            dtrack_success(resp.status()).map_err(|err| err.to_string())?;
            let body: serde_json::Value = resp.into_json().unwrap_or_default();
            let version = body
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("version unreported");
            Ok(format!("server reachable: {endpoint} ({version})"))
        }
        Err(ureq::Error::Status(code, _)) => Err(format!(
            "server at {endpoint} answered HTTP {code} — {} (an upload would fail the same way)",
            match code {
                401 | 403 => "DTRACK_API_KEY was rejected",
                404 => "not a Dependency-Track API server (is this the frontend port?)",
                _ => "unexpected response",
            }
        )),
        Err(e) => Err(format!("server at {endpoint} is unreachable: {e}")),
    }
}

pub fn verify_dtrack_control(ctx: &Ctx, cfg: &Config) -> VerifyResult {
    let mut messages = Vec::new();
    let url = cfg
        .control_opt_str("dependency-track", "url")
        .filter(|u| !u.is_empty());
    let compose = ctx
        .sscsb_dir()
        .join("templates")
        .join("dependency-track-compose.yml");
    if compose.is_file() {
        messages.push("docker-compose quickstart template installed".into());
    }
    match url {
        Some(u) => {
            messages.push(format!("server configured: {u}"));
            let Ok(key) = std::env::var("DTRACK_API_KEY") else {
                messages.push("DTRACK_API_KEY not set — upload will fail until exported".into());
                return VerifyResult::new("dependency-track", Outcome::Degraded, messages);
            };
            messages.push("DTRACK_API_KEY present in environment".into());
            // A non-empty URL string and a set environment variable are two
            // pieces of configuration, not a working integration: they were
            // equally true of an unreachable host and a junk key, which is why
            // `verify` used to say PASS and `dtrack upload` then said
            // "Connection refused". Only a live answer earns PASS.
            match dtrack_probe(&u, &key) {
                Ok(detail) => {
                    messages.push(detail);
                    VerifyResult::new("dependency-track", Outcome::Pass, messages)
                }
                Err(reason) => {
                    messages.push(reason);
                    messages.push(
                        "configuration present but the integration is UNVERIFIED — \
                         start the server (see docs/phase-5.md) or fix the URL/key"
                            .into(),
                    );
                    VerifyResult::new("dependency-track", Outcome::Degraded, messages)
                }
            }
        }
        None => {
            messages.push(
                "no server configured (dependency-track.url) — `sscsb dtrack upload` will \
                 explain how to start one; see docs/phase-5.md"
                    .into(),
            );
            VerifyResult::new("dependency-track", Outcome::Degraded, messages)
        }
    }
}

// ─────────────────────────── GUAC ───────────────────────────────────────────

/// Ingest SBOMs/attestations from `.sscsb/out` into GUAC via `guacone collect files`.
pub fn guac_ingest(ctx: &Ctx, dir: Option<&Path>) -> Result<String> {
    if !tools::is_available("guacone") {
        anyhow::bail!("{}", tools::degrade_message("guacone", ctx.platform));
    }
    let target = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ctx.sscsb_dir().join("out"));
    anyhow::ensure!(
        target.is_dir(),
        "nothing to ingest: {} does not exist — generate artifacts first (`sscsb sbom`)",
        target.display()
    );
    let target_s = target.display().to_string();
    let out = exec::run("guacone", &["collect", "files", &target_s], Some(&ctx.root))?;
    if !out.success() {
        anyhow::bail!(
            "guacone collect failed (exit {}): {} — is the GUAC compose stack running? \
             (see docs/phase-5.md)",
            out.status,
            out.stderr.trim()
        );
    }
    Ok(format!("ingested {} into GUAC", target.display()))
}

pub fn verify_guac_control(ctx: &Ctx) -> VerifyResult {
    match tools::detect(tools::spec("guacone").expect("registry")) {
        tools::ToolStatus::Found { version, .. } => VerifyResult::new(
            "guac",
            Outcome::Pass,
            vec![format!(
                "guacone {} available — `sscsb guac ingest` feeds .sscsb/out into the graph",
                version.unwrap_or_else(|| "?".into())
            )],
        ),
        tools::ToolStatus::Missing => VerifyResult::new(
            "guac",
            Outcome::Degraded,
            vec![
                tools::degrade_message("guacone", ctx.platform),
                "GUAC quickstart: wget guac-demo-compose.yaml from the guacsec/guac release, \
                 `docker compose up`; example graph queries in docs/phase-5.md"
                    .into(),
            ],
        ),
    }
}

// ─────────────────────────── OpenVEX ────────────────────────────────────────

pub struct VexArgs<'a> {
    pub vuln: &'a str,
    pub product: &'a str,
    pub status: &'a str,
    pub justification: Option<&'a str>,
}

pub const VEX_STATUSES: &[&str] = &["not_affected", "affected", "fixed", "under_investigation"];

/// Generate a minimal, valid OpenVEX document natively (vexctl-compatible;
/// vexctl adds merge/attest when installed).
pub fn vex_create(ctx: &Ctx, args: &VexArgs) -> Result<std::path::PathBuf> {
    anyhow::ensure!(
        VEX_STATUSES.contains(&args.status),
        "invalid status `{}` — one of {}",
        args.status,
        VEX_STATUSES.join("|")
    );
    if args.status == "not_affected" {
        anyhow::ensure!(
            args.justification.is_some(),
            "status not_affected requires --justification (OpenVEX spec)"
        );
    }
    let author = ctx
        .origin_slug()
        .map(|s| format!("https://github.com/{s}"))
        .unwrap_or_else(|| "sscsb".to_string());
    let now = crate::datetime::now_rfc3339();
    let mut statement = serde_json::json!({
        "vulnerability": { "name": args.vuln },
        "products": [{ "@id": args.product }],
        "status": args.status,
    });
    if let Some(j) = args.justification {
        statement["justification"] = serde_json::Value::String(j.to_string());
    }
    let doc = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": format!("https://openvex.dev/docs/sscsb-{}", &now[..10]),
        "author": author,
        "timestamp": now,
        "version": 1,
        "statements": [statement],
    });
    let out_dir = ctx.sscsb_dir().join("out");
    std::fs::create_dir_all(&out_dir)?;
    let path = out_dir.join(format!(
        "{}.vex.json",
        args.vuln.to_lowercase().replace(['/', ':'], "-")
    ));
    std::fs::write(&path, serde_json::to_string_pretty(&doc)?)?;
    Ok(path)
}

/// Verify every OpenVEX document this repository has actually produced.
///
/// This control used to be an unconditional `Pass` that examined nothing — the
/// one control in the registry that could not fail, shipping default-ON. A
/// control that cannot fail is not evidence of anything.
///
/// There is nothing to check by *default*, because `sscsb init` installs no VEX
/// artifact: documents are written on demand by `sscsb vex create`. So the
/// honest shape is the one `model-signing` already uses — `Info` while the
/// control does not apply to this repo, a real verdict once it does. The
/// discovery path is not an invented convention: `.sscsb/out/*.vex.json` is
/// exactly where `vex_create` writes (see `vex_create` above).
///
/// Each document is checked against the two properties `scan::apply_vex`
/// requires before it will suppress anything, so a document that passes here is
/// one that will actually be honoured at scan time rather than silently
/// ignored — a VEX file that suppresses nothing is worse than no VEX file,
/// because it looks like a decision that was recorded.
pub fn verify_openvex_control(ctx: &Ctx) -> VerifyResult {
    let mut messages: Vec<String> = Vec::new();

    let mut docs: Vec<std::path::PathBuf> = match std::fs::read_dir(ctx.sscsb_dir().join("out")) {
        Ok(entries) => entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.to_string_lossy().ends_with(".vex.json"))
            .collect(),
        // An absent out/ is the normal state of a repo that has never generated
        // a document, not a failure to read the directory.
        Err(_) => Vec::new(),
    };
    docs.sort();

    if docs.is_empty() {
        messages.push(
            "no OpenVEX documents in .sscsb/out — N/A for this repo until one is generated".into(),
        );
        messages.push(
            "generate: `sscsb vex create --vuln CVE-… --product pkg:… --status not_affected \
             --justification …`"
                .into(),
        );
        messages.push(
            "ingest: `sscsb scan --vex <file>` suppresses not_affected/fixed findings visibly"
                .into(),
        );
        return VerifyResult::new("openvex", Outcome::Info, messages);
    }

    let mut bad = 0usize;
    for path in &docs {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        match std::fs::read_to_string(path) {
            Err(e) => {
                bad += 1;
                messages.push(format!("{name}: unreadable — {e}"));
            }
            Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
                Err(e) => {
                    bad += 1;
                    messages.push(format!("{name}: not valid JSON — {e}"));
                }
                Ok(doc) => {
                    let context_ok = doc
                        .get("@context")
                        .and_then(|c| c.as_str())
                        .is_some_and(|c| c.contains("openvex.dev"));
                    let statements = doc
                        .get("statements")
                        .and_then(|s| s.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    if !context_ok {
                        bad += 1;
                        messages.push(format!(
                            "{name}: @context is not an openvex.dev namespace — \
                             `sscsb scan --vex` would reject it"
                        ));
                    } else if statements == 0 {
                        bad += 1;
                        messages.push(format!("{name}: no statements — it would suppress nothing"));
                    } else {
                        messages.push(format!("{name}: valid OpenVEX, {statements} statement(s)"));
                    }
                }
            },
        }
    }

    match tools::detect(tools::spec("vexctl").expect("registry")) {
        tools::ToolStatus::Found { version, .. } => messages.push(format!(
            "vexctl {} also available (merge/attest)",
            version.unwrap_or_else(|| "?".into())
        )),
        tools::ToolStatus::Missing => {
            messages.push("vexctl not installed (optional — brew install vexctl)".into());
        }
    }

    let outcome = if bad > 0 {
        Outcome::Fail
    } else {
        Outcome::Pass
    };
    VerifyResult::new("openvex", outcome, messages)
}

// ─────────────────────────── ORAS ───────────────────────────────────────────

pub fn oras_push(ctx: &Ctx, reference: &str, file: &Path) -> Result<String> {
    if !tools::is_available("oras") {
        anyhow::bail!("{}", tools::degrade_message("oras", ctx.platform));
    }
    let file_arg = format!("{}:application/json", file.display());
    let out = exec::run(
        "oras",
        &[
            "push",
            "--artifact-type",
            "application/vnd.cyclonedx+json",
            reference,
            &file_arg,
        ],
        Some(&ctx.root),
    )?;
    if !out.success() {
        anyhow::bail!(
            "oras push failed (exit {}): {}",
            out.status,
            out.stderr.trim()
        );
    }
    Ok(format!("pushed {} to {reference}", file.display()))
}

pub fn verify_oras_control(ctx: &Ctx) -> VerifyResult {
    match tools::detect(tools::spec("oras").expect("registry")) {
        tools::ToolStatus::Found { version, .. } => VerifyResult::new(
            "oras",
            Outcome::Pass,
            vec![format!(
                "oras {} available — `sscsb oras push <registry-ref> <file>`",
                version.unwrap_or_else(|| "?".into())
            )],
        ),
        tools::ToolStatus::Missing => VerifyResult::new(
            "oras",
            Outcome::Degraded,
            vec![tools::degrade_message("oras", ctx.platform)],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init;
    use crate::testutil::env_lock;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    // `DTRACK_API_KEY` is process-global, so the tests that set or clear it take
    // the crate's environment lock.
    //
    // This module used to serialize on a private `static ENV: Mutex<()>` of its
    // own. That excluded these tests from each other and from nothing else —
    // while thirty-odd tests elsewhere serialized on `testutil`'s lock, so the
    // two sets ran concurrently over one environment. `setenv(3)` is not
    // thread-safe even across different variable names (it may reallocate
    // `environ`), which is how `provenance::tests::cosign_sign_blob_degrades…`
    // came to fail in CI reporting its OWN fake `cosign` as broken despite
    // correctly holding `with_fake_tool`'s lock. One lock, or no lock.

    fn repo() -> (tempfile::TempDir, Ctx) {
        let dir = tempfile::tempdir().unwrap();
        exec::git(&["init", "-b", "main"], dir.path()).unwrap();
        init::bootstrap(dir.path()).unwrap();
        let ctx = Ctx::discover(dir.path()).unwrap();
        (dir, ctx)
    }

    /// Point the dependency-track control at `url`, the way a user would.
    fn set_url(ctx: &Ctx, url: &str) {
        let text = std::fs::read_to_string(ctx.config_path()).unwrap();
        let patched = text.replace(
            "[controls.dependency-track]\nenabled = false\nurl = \"\"",
            &format!("[controls.dependency-track]\nenabled = true\nurl = \"{url}\""),
        );
        assert_ne!(
            text, patched,
            "the generated [controls.dependency-track] block changed shape — fix this test"
        );
        std::fs::write(ctx.config_path(), patched).unwrap();
    }

    /// Minimal Dependency-Track stand-in: records the request it received and
    /// answers the way the real API does.
    struct StubDtrack {
        url: String,
        handle: std::thread::JoinHandle<(String, String)>,
    }

    fn stub_dtrack() -> StubDtrack {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut headers = String::new();
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(v) = line.to_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                headers.push_str(&line);
            }
            // Read exactly Content-Length bytes: replying early makes ureq
            // report a malformed response instead of the real behavior.
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            reader
                .get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n\
                      {\"token\":\"abc-123-processing\"}",
                )
                .unwrap();
            (headers, String::from_utf8(body).unwrap())
        });
        StubDtrack { url, handle }
    }

    #[test]
    fn dtrack_requires_a_final_success_status() {
        for status in [200, 202, 204] {
            assert!(dtrack_success(status).is_ok());
        }
        for status in [301, 302, 303, 307, 308] {
            let err = dtrack_success(status).unwrap_err();
            assert!(err.to_string().contains("configure the final API URL"));
        }
        assert!(dtrack_success(403).is_err());
    }

    #[test]
    fn dtrack_upload_sends_the_documented_api_contract() {
        let lock = env_lock();
        let (_d, ctx) = repo();
        let stub = stub_dtrack();
        set_url(&ctx, &stub.url);
        let ctx = Ctx::discover(&ctx.root).unwrap();
        let cfg = ctx.require_config().unwrap();

        let bom = ctx.root.join("bom.json");
        std::fs::write(&bom, r#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#).unwrap();
        lock.set(&[("DTRACK_API_KEY", Some("test-key-not-a-real-credential"))]);

        let msg = dtrack_upload(&ctx, cfg, &bom).unwrap();
        assert!(msg.contains("/api/v1/bom"));
        assert!(
            msg.contains("abc-123-processing"),
            "token must be surfaced: {msg}"
        );

        let (headers, body) = stub.handle.join().unwrap();
        let headers = headers.to_lowercase();
        // The key travels in a header — never in the URL, where it would leak
        // into access logs, proxy logs, and browser history.
        assert!(headers.contains("x-api-key: test-key-not-a-real-credential"));
        assert!(!msg.contains("test-key-not-a-real-credential"));

        let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(sent["autoCreate"], true);
        assert_eq!(sent["projectVersion"], "default");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(sent["bom"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#,
            "the BOM must arrive base64-encoded and byte-identical"
        );
    }

    #[test]
    fn dtrack_upload_refuses_without_url_or_api_key() {
        let lock = env_lock();
        let (_d, ctx) = repo();
        let cfg = ctx.require_config().unwrap();
        let bom = ctx.root.join("bom.json");
        std::fs::write(&bom, "{}").unwrap();

        // No server configured.
        lock.set(&[("DTRACK_API_KEY", Some("test-key-not-a-real-credential"))]);
        let err = dtrack_upload(&ctx, cfg, &bom).unwrap_err();
        assert!(format!("{err:#}").contains("dependency-track.url not configured"));

        // Server configured, but no key in the environment. The key is NEVER
        // read from the config file, so this must fail rather than fall back.
        lock.set(&[("DTRACK_API_KEY", None)]);
        set_url(&ctx, "http://127.0.0.1:1");
        let ctx = Ctx::discover(&ctx.root).unwrap();
        let cfg = ctx.require_config().unwrap();
        let err = dtrack_upload(&ctx, cfg, &bom).unwrap_err();
        assert!(format!("{err:#}").contains("DTRACK_API_KEY not set"));
    }

    #[test]
    fn dtrack_upload_surfaces_an_unreachable_server() {
        let lock = env_lock();
        let (_d, ctx) = repo();
        // Port 1 refuses connections — a down server must be reported, not swallowed.
        set_url(&ctx, "http://127.0.0.1:1");
        let ctx = Ctx::discover(&ctx.root).unwrap();
        let cfg = ctx.require_config().unwrap();
        let bom = ctx.root.join("bom.json");
        std::fs::write(&bom, "{}").unwrap();
        lock.set(&[("DTRACK_API_KEY", Some("test-key-not-a-real-credential"))]);

        let err = dtrack_upload(&ctx, cfg, &bom).unwrap_err();
        assert!(format!("{err:#}").contains("Dependency-Track upload failed"));

        // A missing BOM file is likewise an error, not an empty upload.
        let err = dtrack_upload(&ctx, cfg, &ctx.root.join("nope.json")).unwrap_err();
        assert!(format!("{err:#}").contains("reading BOM"));
    }

    /// A one-shot HTTP server that answers the next connection with
    /// `status_line` and `body`, then stops. Enough to stand in for a
    /// Dependency-Track `GET /api/version`.
    fn stub_http_once(
        status_line: &'static str,
        body: &'static str,
    ) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                request.push_str(&line);
            }
            reader
                .get_mut()
                .write_all(
                    format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            request
        });
        (url, handle)
    }

    #[test]
    fn dtrack_verify_reports_url_and_key_state_separately() {
        let lock = env_lock();
        let (_d, ctx) = repo();
        let cfg = ctx.require_config().unwrap();

        // No URL → degraded, and it says how to get one.
        let r = verify_dtrack_control(&ctx, cfg);
        assert_eq!(r.outcome, Outcome::Degraded);
        assert!(r
            .messages
            .iter()
            .any(|m| m.contains("no server configured")));

        set_url(&ctx, "http://127.0.0.1:1");
        let ctx = Ctx::discover(&ctx.root).unwrap();
        let cfg = ctx.require_config().unwrap();

        // URL but no key → degraded, naming the missing key.
        lock.set(&[("DTRACK_API_KEY", None)]);
        let r = verify_dtrack_control(&ctx, cfg);
        assert_eq!(r.outcome, Outcome::Degraded);
        assert!(r
            .messages
            .iter()
            .any(|m| m.contains("DTRACK_API_KEY not set")));
    }

    /// Regression (H10): PASS required only a non-empty `url` STRING and
    /// `DTRACK_API_KEY` merely being SET. Neither fact touches the network, so
    /// `verify` reported PASS for a server that was not running — and the very
    /// next `sscsb dtrack upload` said "Connection refused". Configuration is
    /// not verification.
    #[test]
    fn dtrack_verify_degrades_when_the_configured_server_is_unreachable() {
        let lock = env_lock();
        let (_d, ctx) = repo();
        // Port 1 refuses connections.
        set_url(&ctx, "http://127.0.0.1:1");
        let ctx = Ctx::discover(&ctx.root).unwrap();
        let cfg = ctx.require_config().unwrap();
        lock.set(&[("DTRACK_API_KEY", Some("test-key-not-a-real-credential"))]);

        let r = verify_dtrack_control(&ctx, cfg);
        assert_eq!(r.outcome, Outcome::Degraded, "{:?}", r.messages);
        assert!(
            r.messages.iter().any(|m| m.contains("is unreachable")),
            "{:?}",
            r.messages
        );
        assert!(r
            .messages
            .iter()
            .any(|m| m.contains("integration is UNVERIFIED")));
    }

    /// A server that rejects the key is likewise not a working integration.
    #[test]
    fn dtrack_verify_degrades_when_the_server_rejects_the_api_key() {
        let lock = env_lock();
        let (_d, ctx) = repo();
        let (url, handle) = stub_http_once("HTTP/1.1 401 Unauthorized", "{}");
        set_url(&ctx, &url);
        let ctx = Ctx::discover(&ctx.root).unwrap();
        let cfg = ctx.require_config().unwrap();
        lock.set(&[("DTRACK_API_KEY", Some("wrong-key-not-a-real-credential"))]);

        let r = verify_dtrack_control(&ctx, cfg);
        assert_eq!(r.outcome, Outcome::Degraded, "{:?}", r.messages);
        assert!(
            r.messages
                .iter()
                .any(|m| m.contains("DTRACK_API_KEY was rejected")),
            "{:?}",
            r.messages
        );
        handle.join().unwrap();
    }

    /// …and a live server that answers earns the PASS it used to get for free.
    /// The key travels in a header, never in the URL.
    #[test]
    fn dtrack_verify_passes_against_a_live_server() {
        let lock = env_lock();
        let (_d, ctx) = repo();
        let (url, handle) = stub_http_once("HTTP/1.1 200 OK", "{\"version\":\"5.0.2\"}");
        set_url(&ctx, &url);
        let ctx = Ctx::discover(&ctx.root).unwrap();
        let cfg = ctx.require_config().unwrap();
        lock.set(&[("DTRACK_API_KEY", Some("good-key-not-a-real-credential"))]);

        let r = verify_dtrack_control(&ctx, cfg);
        assert_eq!(r.outcome, Outcome::Pass, "{:?}", r.messages);
        assert!(
            r.messages
                .iter()
                .any(|m| m.contains("server reachable") && m.contains("5.0.2")),
            "{:?}",
            r.messages
        );

        let request = handle.join().unwrap().to_lowercase();
        assert!(request.contains("get /api/version"), "{request}");
        assert!(
            request.contains("x-api-key: good-key-not-a-real-credential"),
            "{request}"
        );
        assert!(
            !r.messages
                .iter()
                .any(|m| m.contains("good-key-not-a-real-credential")),
            "the key must never be echoed into the verdict"
        );
    }

    /// Reported (M18): `guac` and `oras` PASSED on a three-line shell script
    /// dropped onto PATH that was never made executable, flipping
    /// `sscsb verify --strict` from exit 1 (DEGRADED) to exit 0 (PASS).
    ///
    /// The A/B is deliberately tight: the same file, same content, same name,
    /// same PATH — only the execute bit changes between the two halves.
    #[cfg(unix)]
    #[test]
    fn guac_and_oras_refuse_a_non_executable_decoy_on_path() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, ctx) = repo();

        let dir = tempfile::tempdir().unwrap();
        let decoys: Vec<std::path::PathBuf> = ["guacone", "oras"]
            .iter()
            .map(|name| {
                let p = dir.path().join(name);
                std::fs::write(&p, "#!/bin/sh\n# a note, not a binary\necho hi\n").unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
                p
            })
            .collect();

        let (g, o) = crate::testutil::with_decoy_dir_on_path(dir.path(), || {
            (verify_guac_control(&ctx), verify_oras_control(&ctx))
        });
        assert_eq!(
            g.outcome,
            Outcome::Degraded,
            "a non-executable text file named `guacone` must not satisfy the guac control: {:?}",
            g.messages
        );
        assert_eq!(
            o.outcome,
            Outcome::Degraded,
            "a non-executable text file named `oras` must not satisfy the oras control: {:?}",
            o.messages
        );

        // Flip ONLY the execute bit: the same file, same name, same PATH — now
        // something the OS will run, which answers its version probe. Both
        // controls pass again, so the fix rejects un-runnable files rather than
        // real installs.
        for p in &decoys {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (g, o) = crate::testutil::with_decoy_dir_on_path(dir.path(), || {
            (verify_guac_control(&ctx), verify_oras_control(&ctx))
        });
        assert_eq!(g.outcome, Outcome::Pass, "{:?}", g.messages);
        assert_eq!(o.outcome, Outcome::Pass, "{:?}", o.messages);
    }

    #[test]
    fn guac_ingest_requires_the_tool_and_something_to_ingest() {
        let (_d, ctx) = repo();
        // Reads guacone's NATURAL presence on PATH, so it must not run while a
        // sibling test is masking or shimming PATH.
        let (err, available) = crate::sast::tests::serialized(|| {
            let err = guac_ingest(&ctx, None).unwrap_err();
            (err, tools::is_available("guacone"))
        });
        let msg = format!("{err:#}");
        if available {
            // Tool present, but .sscsb/out does not exist yet.
            assert!(msg.contains("nothing to ingest"), "{msg}");
        } else {
            assert!(msg.contains("guacone not found"), "{msg}");
            assert!(
                msg.contains("1.1.0"),
                "degrade message names the pinned version"
            );
        }
    }

    #[test]
    fn guac_verify_degrades_with_a_quickstart_hint_when_absent() {
        let (_d, ctx) = repo();
        let (r, available) = crate::sast::tests::serialized(|| {
            (verify_guac_control(&ctx), tools::is_available("guacone"))
        });
        if available {
            assert_eq!(r.outcome, Outcome::Pass);
        } else {
            assert_eq!(r.outcome, Outcome::Degraded);
            assert!(r.messages.iter().any(|m| m.contains("guacone not found")));
            assert!(r.messages.iter().any(|m| m.contains("docker compose")));
        }
    }

    #[test]
    fn vex_create_writes_a_valid_openvex_document() {
        let (_d, ctx) = repo();
        let path = vex_create(
            &ctx,
            &VexArgs {
                vuln: "CVE-2024-12345",
                product: "pkg:cargo/itoa@1.0.11",
                status: "not_affected",
                justification: Some("vulnerable_code_not_present"),
            },
        )
        .unwrap();
        assert!(path.ends_with("cve-2024-12345.vex.json"));

        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["@context"], "https://openvex.dev/ns/v0.2.0");
        assert_eq!(doc["version"], 1);
        assert!(doc["timestamp"].as_str().unwrap().contains('T'));
        let s = &doc["statements"][0];
        assert_eq!(s["vulnerability"]["name"], "CVE-2024-12345");
        assert_eq!(s["products"][0]["@id"], "pkg:cargo/itoa@1.0.11");
        assert_eq!(s["status"], "not_affected");
        assert_eq!(s["justification"], "vulnerable_code_not_present");
    }

    #[test]
    fn vex_create_enforces_the_openvex_status_rules() {
        let (_d, ctx) = repo();

        // `not_affected` without a justification is exactly the assertion OpenVEX
        // refuses to take on trust — and so do we.
        let err = vex_create(
            &ctx,
            &VexArgs {
                vuln: "CVE-2024-1",
                product: "pkg:cargo/x@1",
                status: "not_affected",
                justification: None,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("requires --justification"));

        // Other statuses do not need one.
        let path = vex_create(
            &ctx,
            &VexArgs {
                vuln: "CVE-2024-2",
                product: "pkg:cargo/x@1",
                status: "fixed",
                justification: None,
            },
        )
        .unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["statements"][0]["status"], "fixed");
        assert!(doc["statements"][0].get("justification").is_none());

        // An invented status is rejected rather than written out.
        let err = vex_create(
            &ctx,
            &VexArgs {
                vuln: "CVE-2024-3",
                product: "pkg:cargo/x@1",
                status: "wontfix",
                justification: None,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("invalid status"));
    }

    /// A repo that has never generated a VEX document gets `Info`, not `Pass`.
    /// This control was previously an unconditional `Pass` that read nothing —
    /// the only control in the registry that could not fail. `Info` is the same
    /// honest shape `model-signing` uses for "does not apply here".
    #[test]
    fn openvex_is_not_applicable_until_a_document_exists() {
        let (_d, ctx) = repo();
        let r = verify_openvex_control(&ctx);
        assert_eq!(
            r.outcome,
            Outcome::Info,
            "a control with nothing to check must not report Pass"
        );
        assert!(r.messages.iter().any(|m| m.contains("N/A for this repo")));
        assert!(r.messages.iter().any(|m| m.contains("sscsb vex create")));
    }

    /// The document `vex create` writes must verify, or generation and
    /// verification disagree about what a valid document is.
    #[test]
    fn openvex_passes_on_a_document_this_tool_generated() {
        let (_d, ctx) = repo();
        vex_create(
            &ctx,
            &VexArgs {
                vuln: "CVE-2024-12345",
                product: "pkg:cargo/serde",
                status: "not_affected",
                justification: Some("vulnerable_code_not_in_execute_path"),
            },
        )
        .unwrap();

        let r = verify_openvex_control(&ctx);
        assert_eq!(r.outcome, Outcome::Pass);
        assert!(r
            .messages
            .iter()
            .any(|m| m.contains("cve-2024-12345.vex.json") && m.contains("1 statement")));
    }

    /// A document that `scan --vex` would silently refuse to honour must not
    /// read as a satisfied control — that is the failure mode this control
    /// exists to catch. Both properties are the ones `apply_vex` actually
    /// requires.
    #[test]
    fn openvex_fails_on_a_document_that_would_suppress_nothing() {
        let (_d, ctx) = repo();
        let out = ctx.sscsb_dir().join("out");
        std::fs::create_dir_all(&out).unwrap();

        // Right shape, wrong namespace: apply_vex rejects it outright.
        std::fs::write(
            out.join("wrong-context.vex.json"),
            r#"{"@context":"https://example.invalid/ns","statements":[{"vulnerability":{"name":"CVE-1"}}]}"#,
        )
        .unwrap();
        let r = verify_openvex_control(&ctx);
        assert_eq!(r.outcome, Outcome::Fail);
        assert!(r.messages.iter().any(|m| m.contains("not an openvex.dev")));

        // Right namespace, no statements: parses, suppresses nothing.
        std::fs::remove_file(out.join("wrong-context.vex.json")).unwrap();
        std::fs::write(
            out.join("empty.vex.json"),
            r#"{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}"#,
        )
        .unwrap();
        let r = verify_openvex_control(&ctx);
        assert_eq!(r.outcome, Outcome::Fail);
        assert!(r.messages.iter().any(|m| m.contains("suppress nothing")));

        // Not JSON at all.
        std::fs::write(out.join("empty.vex.json"), "{ not json").unwrap();
        let r = verify_openvex_control(&ctx);
        assert_eq!(r.outcome, Outcome::Fail);
        assert!(r.messages.iter().any(|m| m.contains("not valid JSON")));
    }

    #[test]
    fn oras_push_reports_a_failed_push_rather_than_claiming_success() {
        let (_d, ctx) = repo();
        let file = ctx.root.join("sbom.cdx.json");
        std::fs::write(&file, r#"{"bomFormat":"CycloneDX"}"#).unwrap();
        // 127.0.0.1:1 is not a registry. Whether oras is installed or not, this
        // must be an Err — never an "uploaded!" message.
        let err = oras_push(&ctx, "127.0.0.1:1/x:tag", &file).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("oras push failed") || msg.contains("oras not found"),
            "{msg}"
        );
    }

    #[test]
    fn oras_verify_reflects_tool_presence() {
        let (_d, ctx) = repo();
        let (r, available) = crate::sast::tests::serialized(|| {
            (verify_oras_control(&ctx), tools::is_available("oras"))
        });
        if available {
            assert_eq!(r.outcome, Outcome::Pass);
            assert!(r.messages.iter().any(|m| m.contains("sscsb oras push")));
        } else {
            assert_eq!(r.outcome, Outcome::Degraded);
            assert!(r.messages.iter().any(|m| m.contains("oras not found")));
        }
    }

    #[test]
    fn vex_statuses_closed_set() {
        assert!(VEX_STATUSES.contains(&"not_affected"));
        assert!(!VEX_STATUSES.contains(&"wontfix"));
        assert_eq!(VEX_STATUSES.len(), 4);
    }
}
