//! SSCS Bootstrapper — an opinionated, modular toolkit that bootstraps
//! software supply chain security across git repositories for solo developers
//! and small teams working in AI-heavy workflows.
//!
//! sscsb ORCHESTRATES best-in-class tools (detect → configure → invoke →
//! parse); it never reimplements scanners, signers, or SBOM engines. The
//! library is exposed so the control surface can be driven directly (and
//! tested in-process); `src/main.rs` is a thin binary over [`cli::run`].
//!
//! Module map:
//! - [`controls`] — the control registry (what exists, phase, defaults, tools)
//! - [`init`] — repository bootstrap (`sscsb init`), idempotent
//! - [`config`] — `.sscsb/config.toml`, generated from the registry
//! - [`tools`] — pinned external-tool registry, detection, degrade messages
//! - [`hooks`] — git hook engine (secrets, signing guard, AI trailers, gates)
//! - [`signers`] — signer-policy classification, agent-signing control, `signers`/`agent-key` CLI
//! - [`audit`] — GitHub Actions workflow auditing (pinning, permissions, more)
//! - [`deps`] — package trust (existence, approval, typosquat heuristics)
//! - [`sbom`] / [`scan`] / [`sast`] — Syft / Trivy+OSV / OpenGrep+Semgrep
//! - [`provenance`] — slsa-verifier, DSSE/in-toto, cosign, AI receipts
//! - [`release_secrets`] — `release-secrets`: can a freshly pushed ref reach release credentials?
//! - [`socket_firewall`] — `socket-firewall-ci`: are committed workflow installs behind `sfw`?
//! - [`local_scan`] — the local lane: a signed, workstation-produced scan record
//! - [`skill`] — the bundled agent skill (`sscsb skill install | print | check`)
//! - [`observability`] — Dependency-Track, GUAC, OpenVEX, ORAS
//! - [`distribution`] — phase 6: publish targets, trusted publishing, maintainer MFA
//! - [`compliance`] — control → SLSA/SSDF/CRA/Badge map and `sscsb report`

pub mod artifacts;
pub mod audit;
pub mod bumblebee;
pub mod cli;
pub mod compliance;
pub mod config;
pub mod context;
pub mod controls;
mod datetime;
pub mod deps;
pub mod distribution;
pub mod exec;
pub mod harden;
pub mod hooks;
mod index_file;
pub mod init;
pub mod local_scan;
pub mod machine;
mod npm_bootstrap;
pub mod observability;
pub mod openssf;
pub mod pinning;
mod pinning_terraform;
pub mod platform;
pub mod provenance;
mod python_bootstrap;
pub mod release_secrets;
mod repo_file;
pub mod sast;
pub mod sbom;
pub mod scan;
pub mod scorecard;
pub mod signers;
pub mod signing_setup;
pub mod skill;
pub mod socket_firewall;
#[cfg(test)]
pub(crate) mod testutil;
pub mod tool_assets;
pub mod tool_bootstrap;
pub mod tool_install;
pub mod tool_pin_proposal;
pub mod tools;
pub mod webhooks;
pub mod workflows;
