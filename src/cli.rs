//! Command surface for `sscsb`. Thin: parses args, builds a `Ctx`, and
//! delegates to the modules. Exit codes: 0 success, 1 policy/verification
//! failure, 2 operational error.

use crate::config;
use crate::context::Ctx;
use crate::controls::{self, Outcome};
use crate::exec;
use crate::tool_bootstrap::{self, Mode};
use crate::{
    compliance, deps, distribution, hooks, init, local_scan, machine, observability, provenance,
    sast, sbom, scan, signers, tools,
};
use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "sscsb",
    version,
    about = "SSCS Bootstrapper — opinionated, modular software supply chain security \
             for solo developers and small teams in AI-heavy workflows",
    long_about = None
)]
struct Cli {
    /// Do not install missing tools or update existing tools to reviewed pins
    #[arg(long, global = true)]
    no_auto_tools: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Bootstrap the current repo: config, hooks, policies, CI templates
    Init,
    /// Show every control with enabled state and tool availability
    Status {
        /// Output format: text (default) or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Enable a control in .sscsb/config.toml
    Enable { control: String },
    /// Disable a control in .sscsb/config.toml
    Disable { control: String },
    /// Verify controls (all enabled ones, or the ones named)
    Verify {
        /// Specific control ids to verify
        controls: Vec<String>,
        /// Exit non-zero on DEGRADED as well as FAIL
        #[arg(long)]
        strict: bool,
        /// Output format: text (default) or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Render control → framework coverage (SLSA/SSDF/CRA/Badge)
    Report {
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Remediate remote GitHub settings: branch protection (OpenSSF-Scorecard
    /// alignment), or socket-firewall-ci (the rulesets that make its pull
    /// request gate binding). DRY-RUN unless --apply.
    Harden {
        /// Control to remediate (default: branch-protection)
        control: Option<String>,
        /// Actually write the changes (default: print the plan only)
        #[arg(long)]
        apply: bool,
        /// Also set the second-reviewer knobs (needs a 2nd maintainer; a solo
        /// owner cannot self-approve their own PRs)
        #[arg(long)]
        require_reviews: bool,
    },
    /// Git hook entry points (invoked by the installed shims)
    Hook {
        #[command(subcommand)]
        event: HookEvent,
    },
    /// Generate an SBOM with Syft
    Sbom {
        /// cyclonedx-json (default) or spdx-json
        #[arg(long)]
        format: Option<String>,
    },
    /// Vulnerability scan (Trivy + OSV-Scanner; optional VEX suppression), or
    /// with --local, a signed LOCAL-LANE record for the public directory
    Scan {
        /// OpenVEX document whose not_affected/fixed statements suppress findings
        #[arg(long)]
        vex: Option<PathBuf>,
        /// Also run Grype against a fresh SBOM (requires grype)
        #[arg(long)]
        grype: bool,
        /// LOCAL LANE. Run every control here, where the local-environment
        /// ones are observable, and sign the result with your git signing key.
        /// Writes .sscsb/scan-record.local.json and .json.sig — COMMIT BOTH.
        /// See docs/local-scan.md.
        #[arg(long)]
        local: bool,
        /// With --local: file the pointer submission to the directory's queue
        /// (requires the `gh` CLI, authenticated)
        #[arg(long)]
        submit: bool,
        /// With --local --submit: print the submission instead of filing it
        #[arg(long)]
        dry_run: bool,
        /// With --local: exit non-zero on DEGRADED as well as FAIL
        #[arg(long)]
        strict: bool,
    },
    /// Run SAST (OpenGrep default; engine configurable)
    Sast {
        /// Run the additional built-in rules in report-only mode
        #[arg(long)]
        expanded: bool,
    },
    /// Package-trust operations
    Deps {
        #[command(subcommand)]
        action: DepsAction,
    },
    /// AI provenance receipts
    Receipt {
        #[command(subcommand)]
        action: ReceiptAction,
    },
    /// Provenance operations (slsa-verifier / DSSE inspection)
    Provenance {
        #[command(subcommand)]
        action: ProvenanceAction,
    },
    /// Dependency-Track integration
    Dtrack {
        #[command(subcommand)]
        action: DtrackAction,
    },
    /// GUAC supply-chain graph ingestion
    Guac {
        #[command(subcommand)]
        action: GuacAction,
    },
    /// OpenVEX document generation
    Vex {
        #[command(subcommand)]
        action: VexAction,
    },
    /// Push SBOM/attestation files to an OCI registry via ORAS
    Oras {
        #[command(subcommand)]
        action: OrasAction,
    },
    /// Inspect and manage the signer policy (human / ci / ai identities)
    Signers {
        #[command(subcommand)]
        action: SignersAction,
    },
    /// Guidance for provisioning a hardware-backed / remote agent signing key
    AgentKey {
        #[command(subcommand)]
        action: AgentKeyAction,
    },
    /// The five-environment commit-signing model (status / setup / verify)
    Signing {
        #[command(subcommand)]
        action: SigningAction,
    },
    /// The bundled agent skill: install it, print it, or compare the installed
    /// copy against the one compiled into this binary
    Skill {
        #[command(subcommand)]
        action: SkillAction,
    },
    /// Distribution & publishing posture (phase 6). NOT a publish wrapper —
    /// see docs/phase-6.md for why `sscsb publish` was rejected.
    Dist {
        #[command(subcommand)]
        action: DistAction,
    },
    /// Show the pinned external-tool registry and detection status
    Tools {
        #[command(subcommand)]
        action: Option<ToolsAction>,
    },
}

#[derive(Subcommand)]
enum ToolsAction {
    /// Reconcile all supported tools to their reviewed pins, or the named subset
    #[command(alias = "install")]
    Sync { tools: Vec<String> },
    /// Generate reviewable upstream pin candidates without editing current pins
    ProposePins {
        /// Only propose a pin bump for this registered tool
        #[arg(long)]
        tool: Option<String>,
    },
}

#[derive(Subcommand)]
enum DistAction {
    /// Detected publish targets, installed publish workflows, declared claims
    Status,
    /// Run every phase-6 verifier, including the registry probes. A
    /// break-glass preflight before an emergency manual publish.
    Check {
        /// Exit non-zero on a degraded control too, not only on a failure
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Subcommand)]
enum SkillAction {
    /// Write the bundled skill to .claude/skills/sscsb/SKILL.md
    Install {
        /// Print what would be written; touch nothing
        #[arg(long)]
        dry_run: bool,
        /// Replace an existing file that differs from the bundled copy
        #[arg(long)]
        force: bool,
        /// Write somewhere other than the repo's .claude/skills/sscsb/SKILL.md
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Write the bundled skill to stdout, verbatim
    Print,
    /// Compare the installed skill against the copy compiled into this binary.
    /// Exit 0 identical, 1 differs or missing, 2 operational error.
    Check {
        /// Check a file other than the repo's .claude/skills/sscsb/SKILL.md
        #[arg(long)]
        path: Option<PathBuf>,
        /// Output format: text (default) or json
        #[arg(long, default_value = "text")]
        format: String,
    },
}

#[derive(Subcommand)]
enum SigningAction {
    /// Probe all five environments and report each lane's state
    Status,
    /// Converge one environment: programmatic where possible, guided steps otherwise
    Setup {
        /// Environment id: human-local | agent-claude-code | cloud-claude | github-web | codespaces
        env: String,
        /// Preview changes without writing anything
        #[arg(long)]
        dry_run: bool,
        /// Agent commit author name (agent-claude-code only)
        #[arg(long)]
        agent_name: Option<String>,
        /// Agent commit author email — must NOT be a verified email on your GitHub account
        #[arg(long)]
        agent_email: Option<String>,
        /// Record today's date as the attestation for a guided lane (github-web/codespaces/cloud-claude)
        #[arg(long)]
        confirm: bool,
    },
    /// Report card across all five environments (probes + attestation freshness + history)
    Verify,
}

#[derive(Subcommand)]
enum SignersAction {
    /// List configured signers with class, backend, expiry, attestation state
    List,
    /// Add a signer to .sscsb/policy/signers.toml (validated before writing)
    Add {
        #[arg(long)]
        principal: String,
        /// human | ci | ai
        #[arg(long)]
        class: String,
        /// SSH public key line (ssh-ed25519 AAAA... comment)
        #[arg(long = "ssh-key")]
        ssh_key: Option<String>,
        /// GPG fingerprint (for gpg.format=openpgp signers)
        #[arg(long)]
        gpg_fingerprint: Option<String>,
        /// tpm | fido2 | kms | github-app | piv | software
        #[arg(long)]
        backend: Option<String>,
        /// Assert the key is hardware-backed / non-exportable
        #[arg(long)]
        hardware_backed: bool,
        /// Rotation date, YYYY-MM-DD
        #[arg(long)]
        expires: Option<String>,
    },
    /// Classify recent commits as human / ci / agent / unsigned
    Check {
        /// Commit range (e.g. origin/main..HEAD); default: last 20 commits
        range: Option<String>,
        /// Instead of local signature classification, verify commits are
        /// GitHub-'Verified' and committed by this login (server-side signing)
        #[arg(long = "github-app")]
        github_app: Option<String>,
    },
    /// Server-side gate: reject policy changes in base..head not made by a
    /// human trusted BEFORE the push (reads trusted policy from `base`)
    VerifyPolicy {
        /// Trusted pre-push tip (e.g. github.event.before)
        #[arg(long)]
        base: String,
        /// Pushed tip (e.g. github.sha)
        #[arg(long)]
        head: String,
    },
}

#[derive(Subcommand)]
enum AgentKeyAction {
    /// Print setup guidance for a signing backend (github-app | tpm | ...)
    Setup {
        #[arg(long)]
        backend: String,
    },
}

#[derive(Subcommand)]
enum HookEvent {
    PreCommit,
    CommitMsg { message_file: PathBuf },
    PrePush { remote: String, url: String },
}

#[derive(Subcommand)]
enum DepsAction {
    /// Validate packages: registry existence + typosquat heuristics
    Check {
        /// Skip network registry lookups
        #[arg(long)]
        offline: bool,
    },
    /// Approve a package into the baseline (e.g. cargo:serde)
    Approve {
        package: String,
        /// Approve despite a typosquat or nonexistent-on-registry warning
        #[arg(long)]
        force: bool,
        /// Skip the network existence check (typosquat check still runs)
        #[arg(long)]
        offline: bool,
    },
    /// Approve everything currently in the manifests
    Baseline {
        /// Skip network existence checks (typosquat check still runs)
        #[arg(long)]
        offline: bool,
    },
    /// List the approved baseline
    List,
}

#[derive(Subcommand)]
enum ReceiptAction {
    /// Create a receipt for a commit (default HEAD)
    Create {
        #[arg(default_value = "HEAD")]
        commit: String,
        /// Also sign the receipt with cosign keyless (needs OIDC)
        #[arg(long)]
        sign: bool,
    },
    /// Verify a receipt against the repository
    Verify {
        receipt: PathBuf,
        /// Expected cosign certificate identity for the receipt's signature
        /// bundle (default: cosign_identity under [controls.ai-receipts])
        #[arg(long)]
        identity: Option<String>,
        /// OIDC issuer for that identity (default: cosign_issuer, else GitHub)
        #[arg(long)]
        issuer: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProvenanceAction {
    /// Verify an artifact against SLSA provenance (wraps slsa-verifier)
    Verify {
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long)]
        provenance: PathBuf,
        #[arg(long)]
        source_uri: String,
        #[arg(long)]
        source_tag: Option<String>,
        /// Trusted builder id (default: builder_id under
        /// [controls.provenance-verify]). One of the two is required — an
        /// unpinned builder makes "verified" mean far less than it looks.
        #[arg(long)]
        builder_id: Option<String>,
    },
    /// Inspect a DSSE/in-toto provenance file (subjects, builder)
    Inspect { file: PathBuf },
    /// Verify a cosign keyless blob signature bundle
    VerifyBlob {
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        /// Expected certificate identity (e.g. the workflow URL)
        #[arg(long)]
        identity: String,
        #[arg(long, default_value = "https://token.actions.githubusercontent.com")]
        issuer: String,
    },
}

#[derive(Subcommand)]
enum DtrackAction {
    /// Upload the generated SBOM (PUT /api/v1/bom)
    Upload {
        /// SBOM path (default: .sscsb/out/sbom.cdx.json)
        #[arg(long)]
        bom: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum GuacAction {
    /// Ingest .sscsb/out (or a directory) via `guacone collect files`
    Ingest {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum VexAction {
    /// Create an OpenVEX document
    Create {
        #[arg(long)]
        vuln: String,
        /// Product identifier (purl preferred, e.g. pkg:cargo/foo@1.0.0)
        #[arg(long)]
        product: String,
        #[arg(long)]
        status: String,
        #[arg(long)]
        justification: Option<String>,
    },
}

#[derive(Subcommand)]
enum OrasAction {
    Push { reference: String, file: PathBuf },
}

pub fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let cwd = std::env::current_dir()?;
    let no_tools = cli.no_auto_tools;
    match cli.command {
        Command::Init => cmd_init(&cwd, no_tools),
        Command::Status { format } => cmd_status(&cwd, &format),
        Command::Enable { control } => cmd_toggle(&cwd, &control, true),
        Command::Disable { control } => cmd_toggle(&cwd, &control, false),
        Command::Verify {
            controls,
            strict,
            format,
        } => cmd_verify(&cwd, &controls, strict, &format, no_tools),
        Command::Report { format } => cmd_report(&cwd, &format),
        Command::Harden {
            control,
            apply,
            require_reviews,
        } => cmd_harden(&cwd, control.as_deref(), apply, require_reviews),
        Command::Hook { event } => cmd_hook(&cwd, event, no_tools),
        Command::Sbom { format } => cmd_sbom(&cwd, format.as_deref(), no_tools),
        Command::Scan {
            vex,
            grype,
            local,
            submit,
            dry_run,
            strict,
        } => {
            if local {
                // `--local` is a different MODE of `scan`, not an extra option
                // on the vulnerability scan: it runs the control registry, not
                // Trivy/OSV, so `--vex` and `--grype` have nothing to act on.
                // Refusing beats silently ignoring flags a maintainer passed.
                if vex.is_some() || grype {
                    anyhow::bail!(
                        "`--local` produces a signed directory record from the CONTROL registry, \
                         so `--vex` and `--grype` (which shape the Trivy/OSV vulnerability scan) \
                         have nothing to act on. Run them as their own `sscsb scan`."
                    );
                }
                cmd_scan_local(&cwd, submit, dry_run, strict, no_tools)
            } else if submit || dry_run || strict {
                anyhow::bail!(
                    "`--submit`, `--dry-run` and `--strict` only apply to `sscsb scan --local`, \
                     which produces the signed record a submission points at"
                );
            } else {
                cmd_scan(&cwd, vex.as_deref(), grype, no_tools)
            }
        }
        Command::Sast { expanded } => cmd_sast(&cwd, expanded, no_tools),
        Command::Deps { action } => cmd_deps(&cwd, action),
        Command::Receipt { action } => cmd_receipt(&cwd, action),
        Command::Provenance { action } => cmd_provenance(&cwd, action, no_tools),
        Command::Dtrack { action } => cmd_dtrack(&cwd, action),
        Command::Guac { action } => cmd_guac(&cwd, action, no_tools),
        Command::Vex { action } => cmd_vex(&cwd, action),
        Command::Oras { action } => cmd_oras(&cwd, action, no_tools),
        Command::Signers { action } => cmd_signers(&cwd, action),
        Command::AgentKey { action } => cmd_agent_key(action),
        Command::Signing { action } => cmd_signing(&cwd, action),
        Command::Skill { action } => cmd_skill(&cwd, action),
        Command::Dist { action } => cmd_dist(&cwd, action),
        Command::Tools { action: None } => cmd_tools(&cwd),
        Command::Tools {
            action: Some(ToolsAction::Sync { tools: names }),
        } => {
            let ctx = Ctx::discover(&cwd)?;
            let ids: Vec<_> = if names.is_empty() {
                tools::TOOLS.iter().map(|tool| tool.id).collect()
            } else {
                names.iter().map(String::as_str).collect()
            };
            let prepared = tool_bootstrap::prepare(&ctx, no_tools, ids, Mode::Reconcile)?;
            if prepared.failed.is_empty() && prepared.unavailable.is_empty() {
                ok()
            } else {
                fail(2)
            }
        }
        Command::Tools {
            action: Some(ToolsAction::ProposePins { tool }),
        } => {
            crate::tool_pin_proposal::propose(tool.as_deref())?;
            ok()
        }
    }
}

fn cmd_signing(cwd: &std::path::Path, action: SigningAction) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    match action {
        SigningAction::Status => {
            let code = crate::signing_setup::cmd_signing_status(&ctx)?;
            Ok(ExitCode::from(code as u8))
        }
        SigningAction::Setup {
            env,
            dry_run,
            agent_name,
            agent_email,
            confirm,
        } => {
            let code = crate::signing_setup::cmd_signing_setup(
                &ctx,
                &env,
                !dry_run,
                agent_name.as_deref(),
                agent_email.as_deref(),
                confirm,
            )?;
            Ok(ExitCode::from(code as u8))
        }
        SigningAction::Verify => {
            let code = crate::signing_setup::cmd_signing_verify(&ctx)?;
            Ok(ExitCode::from(code as u8))
        }
    }
}

fn ok() -> Result<ExitCode> {
    Ok(ExitCode::SUCCESS)
}

fn fail(code: u8) -> Result<ExitCode> {
    Ok(ExitCode::from(code))
}

fn prepare_command_tools<'a>(
    ctx: &Ctx,
    no_tools: bool,
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let setup = tool_bootstrap::prepare(ctx, no_tools, ids, Mode::Reconcile)?;
    if !setup.failed.is_empty() {
        anyhow::bail!(
            "verified installation failed for {}; no unverified download was used",
            setup.failed.join(", ")
        );
    }
    Ok(())
}

fn prepare_verification_tools(
    ctx: &Ctx,
    cfg: &config::Config,
    named: &[&str],
    no_tools: bool,
) -> Result<()> {
    let engine = sast::engine(cfg);
    let mut ids = Vec::new();
    for control in controls::CONTROLS {
        if !cfg.control_enabled_or_default(control.id)
            || (!named.is_empty() && !named.contains(&control.id))
        {
            continue;
        }
        match control.id {
            "sast" if matches!(engine.as_str(), "opengrep" | "semgrep") => {
                ids.push(engine.as_str())
            }
            "sast" => {}
            "secrets" => ids.extend(
                control
                    .tools
                    .iter()
                    .copied()
                    .filter(|id| cfg.control_opt_bool("secrets", id).unwrap_or(true)),
            ),
            _ => ids.extend(control.tools.iter().copied()),
        }
    }
    prepare_command_tools(ctx, no_tools, ids)
}

fn cmd_init(cwd: &std::path::Path, no_tools: bool) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    let setup = tool_bootstrap::prepare(
        &ctx,
        no_tools,
        tools::TOOLS.iter().map(|t| t.id),
        Mode::Reconcile,
    )?;
    for line in init::bootstrap(cwd)? {
        println!("{line}");
    }
    println!();
    if !setup.failed.is_empty() || !setup.unavailable.is_empty() {
        println!("Repository configured; some tool installations need attention. Next steps:");
    } else {
        println!("Bootstrap complete. Next steps:");
    }
    for step in init::NEXT_STEPS {
        println!("{step}");
    }
    if setup.failed.is_empty() {
        ok()
    } else {
        fail(2)
    }
}

fn cmd_status(cwd: &std::path::Path, format: &str) -> Result<ExitCode> {
    if !matches!(format, "text" | "json") {
        anyhow::bail!("unknown --format `{format}` — expected `text` or `json`");
    }
    let ctx = Ctx::discover(cwd)?;
    tool_bootstrap::use_cached_inventory(Some(&ctx.root));
    if format == "json" {
        println!("{}", machine::status_json(&ctx)?);
        return ok();
    }
    let cfg = ctx.config.as_ref();
    println!(
        "sscsb status — repo: {} (branch: {}, platform: {})",
        ctx.root.display(),
        ctx.current_branch().unwrap_or_else(|_| "?".into()),
        ctx.platform
    );
    println!(
        "config: {}",
        if cfg.is_some() {
            ".sscsb/config.toml"
        } else {
            "MISSING — run `sscsb init`"
        }
    );
    let hook_state = hooks::hook_integrity(&ctx);
    println!("hooks: {}", hook_state.outcome.symbol());
    for m in &hook_state.messages {
        println!("  {m}");
    }
    println!();
    for phase in 1..=6u8 {
        println!("Phase {phase}");
        for def in controls::phase_controls(phase) {
            let enabled = cfg
                .and_then(|c| c.control_enabled(def.id))
                .unwrap_or(def.default_enabled);
            let tools_state: Vec<String> = def
                .tools
                .iter()
                .map(|t| {
                    let present = tools::is_available(t);
                    format!("{t}:{}", if present { "ok" } else { "missing" })
                })
                .collect();
            println!(
                "  [{}] {:<24} {}{}",
                if enabled { "on " } else { "off" },
                def.id,
                def.name,
                if tools_state.is_empty() {
                    String::new()
                } else {
                    format!("  ({})", tools_state.join(", "))
                }
            );
        }
    }
    ok()
}

fn cmd_toggle(cwd: &std::path::Path, control: &str, enabled: bool) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    let config_path = ctx.require_config()?.path.clone();
    config::set_control_enabled(&config_path, control, enabled)?;
    println!(
        "{} `{}` — verify with `sscsb status`",
        if enabled { "enabled" } else { "disabled" },
        control
    );
    ok()
}

fn cmd_verify(
    cwd: &std::path::Path,
    only: &[String],
    strict: bool,
    format: &str,
    no_tools: bool,
) -> Result<ExitCode> {
    // An unknown format is a usage error (exit 2) BEFORE any control runs —
    // same contract as an unknown control id, and deliberately not the lax
    // anything-not-json-is-text fallthrough `report` has.
    if !matches!(format, "text" | "json") {
        anyhow::bail!("unknown --format `{format}` — expected `text` or `json`");
    }
    let ctx = Ctx::discover(cwd)?;
    let cfg = ctx.require_config()?;
    // Before ANY control runs: an id nobody recognises is a usage error (exit
    // 2), not a clean verification of nothing. Placed ahead of the loop so a
    // partially-valid invocation cannot half-run and still report success.
    let named: Vec<&str> = only.iter().map(String::as_str).collect();
    controls::reject_unknown_controls(&named)?;
    prepare_verification_tools(&ctx, cfg, &named, no_tools)?;
    // Collect first, render second: text and JSON must describe the SAME run,
    // and the exit code is computed from the same collected results.
    let results: Vec<controls::VerifyResult> = controls::CONTROLS
        .iter()
        .filter(|def| only.is_empty() || only.iter().any(|o| o == def.id))
        .map(|def| controls::verify_control(&ctx, cfg, def))
        .collect();
    let mut failed = 0u32;
    let mut degraded = 0u32;
    for result in &results {
        match result.outcome {
            Outcome::Fail => failed += 1,
            Outcome::Degraded => degraded += 1,
            _ => {}
        }
    }
    if format == "json" {
        println!("{}", machine::verify_json(&results, strict)?);
    } else {
        for result in &results {
            println!("[{:8}] {}", result.outcome.symbol(), result.control);
            for m in &result.messages {
                println!("           {m}");
            }
        }
        println!();
        println!("verify: {failed} failed, {degraded} degraded");
    }
    if failed > 0 || (strict && degraded > 0) {
        fail(1)
    } else {
        ok()
    }
}

/// `sscsb scan --local` — the local lane.
///
/// # Why this surface, and not `sscsb verify --local`
///
/// The deciding argument is not taxonomy. The directory prints ONE command on
/// every provisional listing, the issue form repeats it, and the peer-pressure
/// nudge sends it to maintainers who have never run this tool. A command that
/// is one word different from the one that exists is worse than an imperfect
/// verb — and the previous round shipped exactly that: the site rendered
/// `sscsb scan --local --submit` while the tool implemented `verify --local`,
/// so the whole lane was unreachable.
///
/// So the string is written down once, in the contract block in
/// `docs/local-scan.md` (line `command`), and both trees are tested against
/// it. `--local` is a MODE of `scan` rather than an option on it: it is
/// rejected together with `--vex`/`--grype` instead of silently ignoring them.
fn cmd_scan_local(
    cwd: &std::path::Path,
    submit: bool,
    dry_run: bool,
    strict: bool,
    no_tools: bool,
) -> Result<ExitCode> {
    if dry_run && !submit {
        anyhow::bail!("`--dry-run` describes what `--submit` would file; pass both");
    }

    let ctx = Ctx::discover(cwd)?;
    prepare_verification_tools(&ctx, ctx.require_config()?, &[], no_tools)?;
    if submit && !dry_run {
        prepare_command_tools(&ctx, no_tools, ["gh"])?;
    }
    let cfg = ctx.require_config()?;
    let home = crate::signing_setup::SigningPaths::real()?.home;

    // Every guard rail runs BEFORE any control does: a maintainer whose key is
    // not in the anchor should learn that in a second, not after a full scan.
    let prepared = local_scan::prepare(&ctx, &home)?;

    let results: Vec<controls::VerifyResult> = controls::CONTROLS
        .iter()
        .map(|def| controls::verify_control(&ctx, cfg, def))
        .collect();
    let mut failed = 0u32;
    let mut degraded = 0u32;
    for result in &results {
        match result.outcome {
            Outcome::Fail => failed += 1,
            Outcome::Degraded => degraded += 1,
            _ => {}
        }
    }

    let signed = local_scan::sign_record(&ctx, cfg, &prepared, &results, &home)?;
    let verified = local_scan::verify_signature(&ctx, &prepared, &signed)?;

    let b = &prepared.block;
    println!("local scan record — {}/{}", b.repo.owner, b.repo.name);
    println!("  commit    {}", b.repo.commit);
    println!(
        "  signer    {} ({})",
        b.signer.principal, b.signer.fingerprint
    );
    println!("  namespace {}", b.namespace);
    println!("  record    {}", local_scan::RECORD_PATH);
    println!("  signature {}", local_scan::SIGNATURE_PATH);
    println!("  verified  {verified}");
    println!();
    println!("verify: {failed} failed, {degraded} degraded");
    println!();
    println!(
        "This record proves that a holder of a key this repository commits as an approved\n\
         signer asserted this result at the commit above. It does NOT prove your CI produced\n\
         it — only the action lane does that. Where a repository scan could observe a control,\n\
         the directory requires an independent record to agree with this one before the row\n\
         counts; where it could not, this record stands on its own. Sources that disagree\n\
         score the control as a gap."
    );
    println!();
    println!(
        "Commit both files — the submission is a POINTER, and the directory reads them from\n\
         your public repository:\n\
         \x20   git add {record} {sig}\n\
         \x20   git commit -m 'chore: publish a signed local scan record'\n\
         \x20   git push",
        record = local_scan::RECORD_PATH,
        sig = local_scan::SIGNATURE_PATH,
    );

    if submit {
        let body = local_scan::submission_body(&prepared, &signed);
        local_scan::check_body_size(&body)?;
        let title = local_scan::submission_title(&prepared.slug);
        if dry_run {
            println!();
            println!(
                "--- would file on {} (label `{}`) ---",
                local_scan::DIRECTORY_REPO,
                local_scan::SUBMISSION_LABEL
            );
            println!("{title}");
            println!("{body}");
            return verify_exit(failed, degraded, strict);
        }
        let rel = std::path::Path::new(local_scan::OUT_DIR).join("scan-local-submission.md");
        let body_path = ctx.root.join(&rel);
        crate::repo_file::write(&ctx.root, &rel, body.as_bytes())
            .context("saving the submission body for manual recovery")?;
        // gh reads the bytes by path; use an identical private copy so
        // checkout changes cannot redirect the body read after validation.
        let scratch = tempfile::tempdir().context("creating private submission scratch")?;
        let private_body = scratch.path().join("body.md");
        std::fs::write(&private_body, body.as_bytes())?;
        let body_arg = private_body
            .to_str()
            .context("submission body path is not UTF-8")?;
        let args = local_scan::submit_args(&title, body_arg);
        let out = exec::run("gh", &args, Some(&ctx.root)).with_context(|| {
            format!(
                "could not run `gh` to file the submission. Install the GitHub CLI and run \
                 `gh auth login`, or open an issue at https://github.com/{}/issues and attach \
                 {}.",
                local_scan::DIRECTORY_REPO,
                body_path.display()
            )
        })?;
        if !out.success() {
            anyhow::bail!(
                "`gh issue create` failed ({}): {}\nThe submission body is at {} — you can file it \
                 by hand at https://github.com/{}/issues.",
                out.termination(),
                out.stderr.trim(),
                body_path.display(),
                local_scan::DIRECTORY_REPO
            );
        }
        println!();
        println!("submitted: {}", out.stdout.trim());
    } else {
        println!();
        println!(
            "Then submit it with `{}` (add --dry-run to preview).",
            local_scan::COMMAND
        );
    }

    verify_exit(failed, degraded, strict)
}

/// Resolve where the skill lives for `install` / `check`.
///
/// With `--path`, the argument is used as given (relative to the working
/// directory) and no repository is required: an operator staging the skill into
/// an arbitrary agent directory should not need a git repo to do it. Without
/// it, the default is repo-root-relative, so the answer does not silently
/// depend on which subdirectory the command was run from.
fn skill_path(cwd: &std::path::Path, over: Option<PathBuf>) -> Result<PathBuf> {
    match over {
        Some(p) => Ok(p),
        None => Ok(Ctx::discover(cwd)?.root.join(crate::skill::SKILL_PATH)),
    }
}

/// `sscsb skill` — the bundled agent skill.
///
/// # What `check` is, and what it is not
///
/// It compares the file on disk against the bytes compiled into this binary.
/// That catches an edit made to the installed copy by something that is not
/// `sscsb` — another agent, a hook, a postinstall script — and a copy left
/// stale by an older version. It cannot catch a tampered `sscsb`: the check,
/// the bytes and the digest all ship in the same artifact. The honest proof of
/// the binary is the release asset's Sigstore identity, verified with tools the
/// verifier obtained independently of us; `docs/skill.md` carries that recipe,
/// and every surface here points at it rather than overstating this one.
fn cmd_skill(cwd: &std::path::Path, action: SkillAction) -> Result<ExitCode> {
    match action {
        // Verbatim bytes and nothing else: this output is piped into `sha256sum`
        // and into files. A banner would corrupt both.
        SkillAction::Print => {
            print!("{}", crate::skill::SKILL_MD);
            ok()
        }
        SkillAction::Install {
            dry_run,
            force,
            path,
        } => {
            let path = skill_path(cwd, path)?;
            let outcome = crate::skill::install(&path, dry_run, force)?;
            for m in &outcome.messages {
                println!("{m}");
            }
            ok()
        }
        SkillAction::Check { path, format } => {
            // An unknown format is a usage error (exit 2) before anything is
            // read — the same contract `verify` and `status` follow, and never
            // a silent fallthrough to text.
            if !matches!(format.as_str(), "text" | "json") {
                anyhow::bail!("unknown --format `{format}` — expected `text` or `json`");
            }
            let path = skill_path(cwd, path)?;
            let report = crate::skill::check(&path)?;
            if format == "json" {
                println!("{}", machine::skill_check_json(&report)?);
            } else {
                println!("skill check — {}", report.state.as_str());
                for m in &report.messages {
                    println!("  {m}");
                }
                println!();
                println!("  bundled sha256  {}", report.bundled_sha256);
                if let Some(on_disk) = &report.on_disk_sha256 {
                    println!("  on-disk sha256  {on_disk}");
                }
                println!();
                println!(
                    "This compares the file on disk against the copy compiled into this binary.\n\
                     It {scope}. To check the binary itself, verify the release artifact against\n\
                     its Sigstore identity — see {doc}.",
                    scope = crate::skill::EMBEDDED_CHECK_SCOPE,
                    doc = crate::skill::VERIFY_DOC,
                );
                // How much the sentence above is worth HERE, measured on this
                // machine rather than asserted from a document. A binary the
                // current user can rewrite is exactly as writable as the file
                // it just compared.
                println!();
                println!("  binary trust    {}", report.binary.trust.as_str());
                for line in report.binary.statement() {
                    println!("  {line}");
                }
            }
            match report.state.exit_code() {
                0 => ok(),
                code => fail(code),
            }
        }
    }
}

/// `verify`'s exit contract, shared by both lanes: FAIL is exit 1, and
/// `--strict` promotes DEGRADED to the same. Producing a record does not
/// launder a failing posture into a success code.
fn verify_exit(failed: u32, degraded: u32, strict: bool) -> Result<ExitCode> {
    if failed > 0 || (strict && degraded > 0) {
        fail(1)
    } else {
        ok()
    }
}

fn cmd_harden(
    cwd: &std::path::Path,
    control: Option<&str>,
    apply: bool,
    require_reviews: bool,
) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    let cfg = ctx.require_config()?;
    let control = control.unwrap_or("branch-protection");
    let result = match control {
        "branch-protection" => {
            crate::harden::harden_branch_protection(&ctx, cfg, apply, require_reviews)
        }
        "socket-firewall-ci" => {
            crate::harden_sfw::harden_socket_firewall_ci(&ctx, cfg, apply, require_reviews)
        }
        other => {
            eprintln!(
                "sscsb error: `harden` does not support control `{other}` yet \
                 (supported: branch-protection, socket-firewall-ci)"
            );
            return fail(2);
        }
    };
    let tag = if result.applied {
        "applied "
    } else {
        "plan    "
    };
    println!("[{tag}] harden {}", result.id);
    for line in &result.lines {
        println!("           {line}");
    }
    if result.ok {
        ok()
    } else {
        fail(1)
    }
}

fn cmd_report(cwd: &std::path::Path, format: &str) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    match format {
        "json" => println!("{}", compliance::render_report_json(&ctx)?),
        _ => println!("{}", compliance::render_report(&ctx)?),
    }
    ok()
}

fn cmd_hook(cwd: &std::path::Path, event: HookEvent, no_tools: bool) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    let code = match event {
        HookEvent::PreCommit => {
            if let Some(cfg) = &ctx.config {
                let mut ids = Vec::new();
                if cfg.control_enabled_or_default("secrets") {
                    ids.extend(
                        ["trufflehog", "gitleaks"]
                            .into_iter()
                            .filter(|id| cfg.control_opt_bool("secrets", id).unwrap_or(true)),
                    );
                }
                let engine = sast::engine(cfg);
                if cfg.control_enabled_or_default("sast")
                    && cfg.control_opt_bool("sast", "pre_commit").unwrap_or(false)
                    && matches!(engine.as_str(), "opengrep" | "semgrep")
                {
                    ids.push(&engine);
                }
                // Respect the hook's explicit fail_open setting rather than hiding
                // an invalid opt-out or an incomplete scanner run.
                tool_bootstrap::prepare(&ctx, no_tools, ids, Mode::MissingOnly)?;
            }
            hooks::hook_pre_commit(&ctx)?
        }
        HookEvent::CommitMsg { message_file } => hooks::hook_commit_msg(&ctx, &message_file)?,
        HookEvent::PrePush { remote: _, url } => {
            let mut stdin = String::new();
            use std::io::Read;
            std::io::stdin().read_to_string(&mut stdin)?;
            hooks::hook_pre_push(&ctx, &url, &stdin)?
        }
    };
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

fn cmd_sbom(cwd: &std::path::Path, format: Option<&str>, no_tools: bool) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    let cfg = ctx.require_config()?;
    prepare_command_tools(&ctx, no_tools, ["syft"])?;
    let path = sbom::generate(&ctx, cfg, format)?;
    println!("SBOM written: {}", path.display());
    ok()
}

fn cmd_scan(
    cwd: &std::path::Path,
    vex: Option<&std::path::Path>,
    grype: bool,
    no_tools: bool,
) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    let cfg = ctx.require_config()?;
    let mut ids = vec!["trivy", "osv-scanner"];
    if grype {
        ids.extend(["grype", "syft"]);
    }
    prepare_command_tools(&ctx, no_tools, ids)?;
    let report = scan::run_scan(&ctx, cfg, vex)?;
    for note in &report.notes {
        println!("note: {note}");
    }
    for s in &report.suppressed {
        println!("suppressed: {s}");
    }
    println!("{} finding(s):", report.findings.len());
    for f in report.findings.iter().take(50) {
        println!("  [{}] {} {} ({})", f.severity, f.id, f.package, f.source);
    }
    if grype {
        let cfg_enabled = cfg.control_enabled_or_default("grype");
        if !cfg_enabled {
            println!("grype: control disabled — `sscsb enable grype` first");
        } else {
            let sbom_path = sbom::generate(&ctx, cfg, None)?;
            let (n, summaries) = sbom::grype_scan(&ctx, &sbom_path)?;
            println!("grype: {n} match(es)");
            for s in summaries {
                println!("  {s}");
            }
        }
    }
    let fail_on = cfg
        .control_opt_str("vuln-scan", "fail_on")
        .unwrap_or_else(|| "high".to_string());
    // A `fail_on` that is not a severity is a configuration error, not the
    // strictest setting — it surfaces here rather than silently gating on
    // everything.
    if scan::breaches_threshold(&report, &fail_on)? {
        println!("threshold breached (fail_on = {fail_on})");
        return fail(1);
    }
    ok()
}

fn cmd_sast(cwd: &std::path::Path, expanded: bool, no_tools: bool) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    let cfg = ctx.require_config()?;
    let engine = sast::engine(cfg);
    if matches!(engine.as_str(), "opengrep" | "semgrep") {
        prepare_command_tools(&ctx, no_tools, [engine.as_str()])?;
    }
    let scan = if expanded {
        println!("expanded SAST (report-only; findings do not block)");
        sast::run_expanded_sast(&ctx, cfg)?
    } else {
        sast::run_sast(&ctx, cfg, &ctx.root)?
    };
    // What the engine could not read is stated before what it found: a scan
    // that skipped part of the tree has not cleared that part of the tree, and
    // "0 finding(s)" alone would say otherwise.
    if !scan.incomplete.is_empty() {
        println!(
            "note: {} part(s) of the tree could not be scanned, and are not covered by this run:",
            scan.incomplete.len()
        );
        for i in scan.incomplete.iter().take(20) {
            println!("  ? {i}");
        }
    }
    println!("{} finding(s)", scan.findings.len());
    for f in scan.findings.iter().take(50) {
        println!("  {}", f.render());
    }
    if expanded && scan.findings.len() > 50 {
        println!(
            "  … {} more finding(s); see the expanded CI SARIF for the full report",
            scan.findings.len() - 50
        );
    }
    if !expanded && scan.blocking().next().is_some() {
        return fail(1);
    }
    ok()
}

fn cmd_deps(cwd: &std::path::Path, action: DepsAction) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    match action {
        DepsAction::Check { offline } => {
            let checks = deps::TrustChecks::from_config(ctx.config.as_ref());
            let (problems, notes) = deps::deps_check(&ctx, checks, offline)?;
            for n in &notes {
                println!("note: {n}");
            }
            for p in &problems {
                println!("PROBLEM: {p}");
            }
            if problems.is_empty() {
                println!("deps check: clean");
                ok()
            } else {
                fail(1)
            }
        }
        DepsAction::Approve {
            package,
            force,
            offline,
        } => {
            let checks = deps::TrustChecks::from_config(ctx.config.as_ref());
            let warnings = deps::approval_warnings(&package, checks, offline);
            if !warnings.is_empty() {
                for w in &warnings {
                    eprintln!("  ✗ {w}");
                }
                if !force {
                    eprintln!(
                        "sscsb: refusing to approve {package} — re-run with --force if this is \
                         genuinely the package you intend."
                    );
                    return fail(1);
                }
                eprintln!("sscsb: --force given; approving {package} despite the warning(s).");
            }
            deps::approve_package(&ctx, &package)?;
            println!("approved {package} → .sscsb/policy/packages.toml");
            let git = deps::approve_git_sources(&ctx, &package)?;
            for (url, rev) in &git.recorded {
                println!("approved {package} from git {url} at commit {rev}");
            }
            if !git.unpinned.is_empty() {
                for desc in &git.unpinned {
                    eprintln!(
                        "  ✗ {package} uses git source {desc}, which does not name one full \
                         commit; it stays blocked until pinned with `rev = \"<40-hex id>\"` \
                         and approved again"
                    );
                }
                return fail(1);
            }
            ok()
        }
        DepsAction::Baseline { offline } => {
            // Baseline blesses what's already present, but it must not silently
            // bless a typosquat/hallucinated name. Clean packages are approved;
            // suspect ones are reported and SKIPPED for a deliberate
            // `sscsb deps approve <pkg> --force`.
            // Source-aware: a `path`/`git` dependency's name is not what
            // resolves its code, so validating it against the public registry
            // would hand back an unrelated same-named package as its verdict.
            let current = deps::current_dep_specs(&ctx)?;
            // Read once: the config does not change between packages, and
            // re-reading it per dependency only invites the two halves of one
            // run to disagree.
            let checks = deps::TrustChecks::from_config(ctx.config.as_ref());
            let mut approved = 0usize;
            let mut skipped = Vec::new();
            for (eco, spec) in current {
                let pkg = format!("{}:{}", eco.label(), spec.name);
                let warnings = deps::approval_warnings_for(&pkg, &spec.source, checks, offline);
                if warnings.is_empty() {
                    deps::approve_package(&ctx, &pkg)?;
                    approved += 1;
                } else {
                    skipped.push((pkg, warnings));
                }
            }
            println!("baselined {approved} package(s) into .sscsb/policy/packages.toml");
            if !skipped.is_empty() {
                eprintln!(
                    "sscsb: {} package(s) NOT baselined (suspect):",
                    skipped.len()
                );
                for (pkg, warnings) in &skipped {
                    for w in warnings {
                        eprintln!("  ✗ {w}");
                    }
                    eprintln!("    approve deliberately with: sscsb deps approve {pkg} --force");
                }
                return fail(1);
            }
            ok()
        }
        DepsAction::List => {
            for pkg in deps::load_approved(&ctx)? {
                println!("{pkg}");
            }
            for src in deps::load_approved_git_sources(&ctx)? {
                println!("{} git {} at commit {}", src.qualified, src.url, src.rev);
            }
            ok()
        }
    }
}

fn cmd_receipt(cwd: &std::path::Path, action: ReceiptAction) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    match action {
        ReceiptAction::Create { commit, sign } => {
            let out_dir = ctx.sscsb_dir().join("out").join("receipts");
            let path = provenance::create_receipt(&ctx, &commit, &out_dir)?;
            println!("receipt written: {}", path.display());
            if sign {
                let bundle = provenance::receipt_bundle_path(&path);
                let log = provenance::cosign_sign_blob(&ctx, &path, &bundle)?;
                println!("signed: {} \n{log}", bundle.display());
            }
            ok()
        }
        ReceiptAction::Verify {
            receipt,
            identity,
            issuer,
        } => {
            println!(
                "{}",
                provenance::verify_receipt(&ctx, &receipt, identity.as_deref(), issuer.as_deref())?
            );
            ok()
        }
    }
}

fn cmd_provenance(
    cwd: &std::path::Path,
    action: ProvenanceAction,
    no_tools: bool,
) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    match action {
        ProvenanceAction::Verify {
            artifact,
            provenance: prov,
            source_uri,
            source_tag,
            builder_id,
        } => {
            prepare_command_tools(&ctx, no_tools, ["slsa-verifier"])?;
            let output = provenance::verify_artifact(
                &ctx,
                &provenance::ProvenanceArgs {
                    artifact: &artifact,
                    provenance: &prov,
                    source_uri: &source_uri,
                    source_tag: source_tag.as_deref(),
                    builder_id: builder_id.as_deref(),
                },
            )?;
            println!("{output}");
            ok()
        }
        ProvenanceAction::VerifyBlob {
            artifact,
            bundle,
            identity,
            issuer,
        } => {
            prepare_command_tools(&ctx, no_tools, ["cosign"])?;
            let output =
                provenance::cosign_verify_blob(&ctx, &artifact, &bundle, &identity, &issuer)?;
            println!("{output}");
            ok()
        }
        ProvenanceAction::Inspect { file } => {
            let text = std::fs::read_to_string(&file)?;
            let s = provenance::inspect_dsse(&text)?;
            println!("statement: {}", s.statement_type);
            println!("predicate: {}", s.predicate_type);
            for (name, digest) in &s.subjects {
                println!("subject:   {name} → {digest}");
            }
            if let Some(b) = &s.builder_id {
                println!("builder:   {b}");
            }
            ok()
        }
    }
}

fn cmd_dtrack(cwd: &std::path::Path, action: DtrackAction) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    let cfg = ctx.require_config()?;
    match action {
        DtrackAction::Upload { bom } => {
            let bom_path = bom.unwrap_or_else(|| sbom::sbom_output_path(&ctx, "cyclonedx-json"));
            anyhow::ensure!(
                bom_path.is_file(),
                "no SBOM at {} — run `sscsb sbom` first",
                bom_path.display()
            );
            println!("{}", observability::dtrack_upload(&ctx, cfg, &bom_path)?);
            ok()
        }
    }
}

fn cmd_guac(cwd: &std::path::Path, action: GuacAction, no_tools: bool) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    prepare_command_tools(&ctx, no_tools, ["guacone"])?;
    match action {
        GuacAction::Ingest { dir } => {
            println!("{}", observability::guac_ingest(&ctx, dir.as_deref())?);
            ok()
        }
    }
}

fn cmd_vex(cwd: &std::path::Path, action: VexAction) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    match action {
        VexAction::Create {
            vuln,
            product,
            status,
            justification,
        } => {
            let path = observability::vex_create(
                &ctx,
                &observability::VexArgs {
                    vuln: &vuln,
                    product: &product,
                    status: &status,
                    justification: justification.as_deref(),
                },
            )?;
            println!("OpenVEX written: {}", path.display());
            ok()
        }
    }
}

fn cmd_oras(cwd: &std::path::Path, action: OrasAction, no_tools: bool) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    prepare_command_tools(&ctx, no_tools, ["oras"])?;
    match action {
        OrasAction::Push { reference, file } => {
            println!("{}", observability::oras_push(&ctx, &reference, &file)?);
            ok()
        }
    }
}

fn cmd_dist(cwd: &std::path::Path, action: DistAction) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    match action {
        DistAction::Status => {
            print!("{}", distribution::render_status(&ctx)?);
            ok()
        }
        DistAction::Check { strict } => {
            let results = distribution::run_check(&ctx)?;
            let mut failed = 0u32;
            let mut degraded = 0u32;
            for result in &results {
                println!("[{:8}] {}", result.outcome.symbol(), result.control);
                for m in &result.messages {
                    println!("           {m}");
                }
                match result.outcome {
                    Outcome::Fail => failed += 1,
                    Outcome::Degraded => degraded += 1,
                    _ => {}
                }
            }
            println!();
            println!("dist check: {failed} failed, {degraded} degraded");
            if failed > 0 || (strict && degraded > 0) {
                fail(1)
            } else {
                ok()
            }
        }
    }
}

fn cmd_signers(cwd: &std::path::Path, action: SignersAction) -> Result<ExitCode> {
    let ctx = Ctx::discover(cwd)?;
    match action {
        SignersAction::List => {
            for line in signers::describe_signers(&ctx)? {
                println!("{line}");
            }
            ok()
        }
        SignersAction::Add {
            principal,
            class,
            ssh_key,
            gpg_fingerprint,
            backend,
            hardware_backed,
            expires,
        } => {
            let cfg = ctx.require_config()?;
            let note = signers::add_signer(
                &ctx,
                cfg,
                &signers::NewSigner {
                    principal,
                    class,
                    ssh_public_key: ssh_key,
                    gpg_fingerprint,
                    backend,
                    hardware_backed,
                    expires,
                },
            )?;
            println!("{note}");
            ok()
        }
        SignersAction::Check { range, github_app } => {
            let cfg = ctx.require_config()?;
            if let Some(committer) = github_app {
                let commits =
                    signers::verify_github_app_commits(&ctx, cfg, &committer, range.as_deref())?;
                let mut bad = 0u32;
                for c in &commits {
                    let ok_flag = c.verified && c.committer_matches;
                    if !ok_flag {
                        bad += 1;
                    }
                    println!(
                        "{:<10} {:<9} committer={} ({})",
                        c.sha,
                        if ok_flag { "verified" } else { "UNVERIFIED" },
                        c.committer,
                        c.reason
                    );
                }
                return if bad > 0 { fail(1) } else { ok() };
            }
            let classes = signers::classify_range(&ctx, cfg, range.as_deref())?;
            if classes.is_empty() {
                println!("no commits to classify");
            }
            for c in &classes {
                println!("{:<10} {:<14} {}", c.sha, c.label, c.detail);
            }
            ok()
        }
        SignersAction::VerifyPolicy { base, head } => {
            let problems = signers::verify_policy_changes(&ctx, &base, &head)?;
            if problems.is_empty() {
                println!("policy gate: no unauthorized policy changes in {base}..{head}");
                return ok();
            }
            for p in &problems {
                eprintln!("REJECT: {p}");
            }
            // A "no trusted parent" note is informational, not a hard reject.
            let only_first_push =
                problems.len() == 1 && problems[0].contains("no trusted parent policy");
            if only_first_push {
                ok()
            } else {
                fail(1)
            }
        }
    }
}

fn cmd_agent_key(action: AgentKeyAction) -> Result<ExitCode> {
    match action {
        AgentKeyAction::Setup { backend } => {
            for line in signers::agent_key_setup_guidance(&backend)? {
                println!("{line}");
            }
            ok()
        }
    }
}

fn cmd_tools(cwd: &std::path::Path) -> Result<ExitCode> {
    let repo = Ctx::discover(cwd).ok();
    tool_bootstrap::use_cached_inventory(repo.as_ref().map(|ctx| ctx.root.as_path()));
    println!("{:<14} {:<10} {:<12} status", "tool", "pin", "found");
    for spec in tools::TOOLS {
        match tools::detect(spec) {
            tools::ToolStatus::Found { version, path } => println!(
                "{:<14} {:<10} {:<12} {}",
                spec.id,
                spec.pinned_version,
                version.unwrap_or_else(|| "?".into()),
                path
            ),
            tools::ToolStatus::Missing => println!(
                "{:<14} {:<10} {:<12} MISSING ({})",
                spec.id, spec.pinned_version, "-", spec.homepage
            ),
        }
    }
    ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn help_lists_core_commands() {
        let help = Cli::command().render_long_help().to_string();
        for cmd in [
            "init",
            "enable",
            "disable",
            "verify",
            "report",
            "status",
            "hook",
            "sbom",
            "scan",
            "sast",
            "deps",
            "receipt",
            "provenance",
            "signers",
            "agent-key",
        ] {
            assert!(help.contains(cmd), "help missing `{cmd}`");
        }
    }
}
