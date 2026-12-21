//! `release-secrets`: can a ref somebody just pushed reach release credentials?
//!
//! In the 2026 HashiCorp release-key theft, accounts with write access pushed
//! throwaway branches whose workflows read repository secrets and requested
//! OIDC tokens. Nothing about those branches was protected, so nothing stopped
//! them. Three things decide whether the same path is open here, and this
//! control reads all three from the GitHub API (GET only, names never values):
//!
//! 1. **The release environment.** Every workflow that names it must meet
//!    deployment rules a freshly pushed branch or tag cannot match — the same
//!    stricter reading `trusted-publishing` applies (see
//!    [`crate::distribution::classify_environment`]).
//! 2. **Where the credentials live.** A repository or organization Actions
//!    secret is readable by a workflow on ANY branch. Release credentials
//!    belong in the environment, where its deployment rules guard them. Only
//!    secret NAMES are read, so a name that looks like a release credential is
//!    reported as unverified rather than as a proven leak.
//! 3. **Who can create a release tag.** A `v*` tag rule in the environment is
//!    only as strong as the rule on creating `v*` tags, so an active tag
//!    ruleset must restrict creating, moving and deleting them.
//!    `sscsb harden release-secrets` writes one (dry-run unless `--apply`).

use crate::config::Config;
use crate::context::Ctx;
use crate::controls::{Outcome, VerifyResult};
use crate::distribution::{
    environment_verdict, gh_json, read_environment, ref_glob_matches, workflow_files, GhRead,
};
use crate::exec;
use crate::harden::HardenResult;
use serde_json::{json, Value};

const ID: &str = "release-secrets";

/// Substrings of an Actions secret name that suggest a release credential:
/// signing keys, registry tokens, deploy keys. Matched on the upper-cased name.
const RELEASE_SECRET_HINTS: &[&str] = &[
    "SIGN",
    "GPG",
    "COSIGN",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "PYPI",
    "TWINE",
    "ARTIFACTORY",
    "RELEASE",
    "DEPLOY",
    "PUBLISH",
];

/// A tag name a release workflow fires on, used to ask "does this ruleset
/// cover release tags".
const SAMPLE_RELEASE_TAG: &str = "v1.2.3";

/// The three rule types that together stop a write-access account from
/// creating, re-pointing or deleting a release tag.
const TAG_RULES: &[&str] = &["creation", "update", "deletion"];

fn environment_name(cfg: &Config) -> String {
    cfg.control_opt_str(ID, "environment")
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(|| "release".to_string())
}

/// The workflow files with at least one job that runs in `environment`.
fn workflows_using_environment(ctx: &Ctx, environment: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (path, text) in workflow_files(&ctx.root) {
        let Ok(docs) = crate::audit::parse_workflow_yaml(&text) else {
            continue;
        };
        let names_it = docs.iter().any(|doc| {
            crate::audit::jobs(doc).iter().any(|(_, job)| {
                let env = &job["environment"];
                env.as_str() == Some(environment) || env["name"].as_str() == Some(environment)
            })
        });
        if names_it {
            out.push(path);
        }
    }
    out
}

/// Secret names from one `gh api` list endpoint (`{"secrets":[{"name":..}]}`).
fn secret_names(v: &Value) -> Vec<String> {
    v["secrets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s["name"].as_str())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Names that look like release credentials. Pure, for tests.
pub(crate) fn release_like(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|n| {
            let upper = n.to_ascii_uppercase();
            RELEASE_SECRET_HINTS.iter().any(|h| upper.contains(h))
        })
        .cloned()
        .collect()
}

/// Does an active tag ruleset's body cover release tags, and which of
/// [`TAG_RULES`] does it lack? `None` when it does not cover them at all.
/// Pure, for tests.
pub(crate) fn tag_ruleset_gaps(body: &Value) -> Option<Vec<&'static str>> {
    if body["target"].as_str() != Some("tag") || body["enforcement"].as_str() != Some("active") {
        return None;
    }
    let tag_of = |p: &str| -> Option<String> {
        match p {
            "~ALL" => Some("**".to_string()),
            _ => p.strip_prefix("refs/tags/").map(str::to_string),
        }
    };
    let matches = |list: &Value| {
        list.as_array().is_some_and(|a| {
            a.iter()
                .filter_map(|p| p.as_str())
                .filter_map(tag_of)
                .any(|p| ref_glob_matches(&p, SAMPLE_RELEASE_TAG))
        })
    };
    let cond = &body["conditions"]["ref_name"];
    if !matches(&cond["include"]) || matches(&cond["exclude"]) {
        return None;
    }
    let present: Vec<&str> = body["rules"]
        .as_array()
        .map(|a| a.iter().filter_map(|r| r["type"].as_str()).collect())
        .unwrap_or_default();
    Some(
        TAG_RULES
            .iter()
            .copied()
            .filter(|t| !present.contains(t))
            .collect(),
    )
}

/// The tag rulesets that cover release tags, best first (fewest gaps).
enum TagRulesets {
    Read(Vec<(u64, Value, Vec<&'static str>)>),
    Unavailable(&'static str, String),
}

fn read_tag_rulesets(ctx: &Ctx, slug: &str) -> TagRulesets {
    let api = format!("repos/{slug}/rulesets?includes_parents=true&per_page=100");
    let list = match gh_json(ctx, &api) {
        Ok(v) => v,
        Err(GhRead::NotFound(status)) => {
            return TagRulesets::Unavailable(
                "no-access",
                format!("tag rulesets not read — GitHub answered {status} for `{api}`"),
            )
        }
        Err(GhRead::Failed(reason, why)) => {
            return TagRulesets::Unavailable(reason, format!("tag rulesets {why}"))
        }
    };
    let mut covering = Vec::new();
    for summary in list.as_array().cloned().unwrap_or_default() {
        if summary["target"].as_str() != Some("tag") {
            continue;
        }
        let Some(id) = summary["id"].as_u64() else {
            continue;
        };
        let api = format!("repos/{slug}/rulesets/{id}");
        let body = match gh_json(ctx, &api) {
            Ok(v) => v,
            Err(GhRead::NotFound(status)) => {
                return TagRulesets::Unavailable(
                    "no-access",
                    format!("tag ruleset {id} not read — GitHub answered {status}"),
                )
            }
            Err(GhRead::Failed(reason, why)) => {
                return TagRulesets::Unavailable(reason, format!("tag ruleset {id} {why}"))
            }
        };
        if let Some(gaps) = tag_ruleset_gaps(&body) {
            covering.push((id, body, gaps));
        }
    }
    covering.sort_by_key(|(_, _, gaps)| gaps.len());
    TagRulesets::Read(covering)
}

/// Verify the three halves described in the module docs.
pub fn verify_release_secrets(ctx: &Ctx, cfg: &Config) -> VerifyResult {
    if exec::find_in_path("gh").is_none() {
        return VerifyResult::degraded(
            ID,
            "tool-missing",
            vec![crate::tools::degrade_message("gh", ctx.platform)],
        );
    }
    let Some(slug) = cfg.github_repo().or_else(|| ctx.origin_slug()) else {
        return VerifyResult::degraded(
            ID,
            "no-remote",
            vec![
                "no GitHub repo configured (general.github_repo) and no origin remote — \
                 cannot read environments, secrets or rulesets"
                    .into(),
            ],
        );
    };
    let environment = environment_name(cfg);
    let mut messages = Vec::new();
    let mut outcome = Outcome::Pass;
    // A degrade caused only by reads that could not happen carries the first
    // read's reason; a degrade from a finding (a release-like secret name, a
    // missing tag ruleset) is a verdict about the repository and carries none.
    let mut unread_reason: Option<&'static str> = None;
    let mut finding_degraded = false;

    // 1. The environment, when anything uses it.
    let users = workflows_using_environment(ctx, &environment);
    if users.is_empty() {
        messages.push(format!(
            "no workflow runs a job in the `{environment}` environment — nothing reaches \
             release credentials through it (`sscsb init` installs release.yml with it)"
        ));
    } else {
        let (verdict, reason, line) =
            environment_verdict(&environment, read_environment(ctx, cfg, &environment));
        messages.push(format!("{line} (used by {})", users.join(", ")));
        outcome = outcome.weakest(verdict);
        if reason.is_some() && unread_reason.is_none() {
            unread_reason = reason;
        }
    }

    // 2. Release-like credentials stored where every branch can read them.
    for (scope, api, not_found_means_none) in [
        (
            "repository",
            format!("repos/{slug}/actions/secrets?per_page=100"),
            false,
        ),
        // A user-owned repository has no organization; GitHub answers 404.
        (
            "organization",
            format!("repos/{slug}/actions/organization-secrets?per_page=100"),
            true,
        ),
    ] {
        match gh_json(ctx, &api) {
            Ok(v) => {
                let names = secret_names(&v);
                let flagged = release_like(&names);
                if flagged.is_empty() {
                    messages.push(format!(
                        "{} {scope} secret(s), none named like a release credential ✓",
                        names.len()
                    ));
                } else {
                    finding_degraded = true;
                    outcome = outcome.weakest(Outcome::Degraded);
                    messages.push(format!(
                        "{scope} secret(s) {} look like release credentials — a {scope} secret \
                         is readable by a workflow on ANY branch; move each into the \
                         `{environment}` environment's secrets so only its deployment rules \
                         can reach it (names only were read; unverified, not a proven leak)",
                        flagged
                            .iter()
                            .map(|n| format!("`{n}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            Err(GhRead::NotFound(_)) if not_found_means_none => {}
            Err(GhRead::NotFound(status)) => {
                outcome = outcome.weakest(Outcome::Degraded);
                unread_reason.get_or_insert("no-access");
                messages.push(format!(
                    "{scope} secrets not read — GitHub answered {status} for `{api}` (listing \
                     secret names needs a token with repo admin)"
                ));
            }
            Err(GhRead::Failed(reason, why)) => {
                outcome = outcome.weakest(Outcome::Degraded);
                unread_reason.get_or_insert(reason);
                messages.push(format!("{scope} secrets {why}"));
            }
        }
    }

    // 3. Who can create, move or delete a release tag.
    match read_tag_rulesets(ctx, &slug) {
        TagRulesets::Unavailable(reason, why) => {
            outcome = outcome.weakest(Outcome::Degraded);
            unread_reason.get_or_insert(reason);
            messages.push(why);
        }
        TagRulesets::Read(covering) => match covering.first() {
            None => {
                finding_degraded = true;
                outcome = outcome.weakest(Outcome::Degraded);
                messages.push(
                    "no active tag ruleset covers `v*` release tags — anyone with write access \
                     can create or move a release tag, which satisfies a `v*` deployment rule; \
                     `sscsb harden release-secrets --apply` adds one"
                        .into(),
                );
            }
            Some((id, body, gaps)) if !gaps.is_empty() => {
                finding_degraded = true;
                outcome = outcome.weakest(Outcome::Degraded);
                messages.push(format!(
                    "tag ruleset `{}` ({id}) covers `v*` but does not restrict {} — \
                     `sscsb harden release-secrets --apply` adds the missing rule(s)",
                    body["name"].as_str().unwrap_or("(unnamed)"),
                    gaps.join(", ")
                ));
            }
            Some((id, body, _)) => {
                let bypass = body["bypass_actors"].as_array().map_or(0, |a| a.len());
                messages.push(format!(
                    "tag ruleset `{}` ({id}) restricts creating, moving and deleting `v*` tags, \
                     {bypass} bypass actor(s) ✓",
                    body["name"].as_str().unwrap_or("(unnamed)")
                ));
            }
        },
    }

    match unread_reason {
        Some(reason) if outcome == Outcome::Degraded && !finding_degraded => {
            VerifyResult::degraded(ID, reason, messages)
        }
        _ => VerifyResult::new(ID, outcome, messages),
    }
}

/// The ruleset `sscsb harden release-secrets` creates when none covers
/// release tags. Repository admins bypass it, so the maintainers who cut
/// releases still can; nobody else with write access can create, move or
/// delete a `v*` tag.
pub(crate) fn release_tag_ruleset() -> Value {
    json!({
        "name": "sscsb: release tags",
        "target": "tag",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
        "rules": TAG_RULES.iter().map(|t| json!({"type": t})).collect::<Vec<_>>(),
        // RepositoryRole 5 is the repository admin role.
        "bypass_actors": [
            {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}
        ]
    })
}

/// Add the missing [`TAG_RULES`] to an existing ruleset body. Pure, for tests.
pub(crate) fn with_tag_rules(mut body: Value, gaps: &[&str]) -> Value {
    if let Some(rules) = body.get_mut("rules").and_then(|r| r.as_array_mut()) {
        for gap in gaps {
            rules.push(json!({"type": gap}));
        }
    } else {
        body["rules"] = Value::Array(gaps.iter().map(|g| json!({"type": g})).collect());
    }
    body
}

fn post_ruleset(ctx: &Ctx, slug: &str, body: &Value) -> anyhow::Result<()> {
    let payload = serde_json::to_vec(body)?;
    let out = exec::run_with_stdin(
        "gh",
        &[
            "api",
            "-X",
            "POST",
            &format!("repos/{slug}/rulesets"),
            "--input",
            "-",
        ],
        Some(&ctx.root),
        Some(&payload),
    )?;
    if out.success() {
        Ok(())
    } else {
        anyhow::bail!(
            "{}",
            out.stderr.lines().next().unwrap_or("gh api POST failed")
        )
    }
}

/// `sscsb harden release-secrets`: make sure an active tag ruleset restricts
/// creating, moving and deleting `v*` tags. Dry-run unless `apply`. The
/// environment and the secrets are left to the maintainer: moving a secret
/// needs its value, which sscsb never reads, and the environment's deployment
/// rules decide who can release.
pub fn harden_release_secrets(ctx: &Ctx, cfg: &Config, apply: bool) -> HardenResult {
    let mut lines = Vec::new();
    if exec::find_in_path("gh").is_none() {
        return HardenResult {
            id: ID,
            lines: vec![crate::tools::degrade_message("gh", ctx.platform)],
            applied: false,
            ok: false,
        };
    }
    let Some(slug) = cfg.github_repo().or_else(|| ctx.origin_slug()) else {
        return HardenResult {
            id: ID,
            lines: vec!["no GitHub repo configured and no origin remote".into()],
            applied: false,
            ok: false,
        };
    };
    let mut ok = true;
    let mut applied = false;
    match read_tag_rulesets(ctx, &slug) {
        TagRulesets::Unavailable(_, why) => {
            lines.push(why);
            ok = false;
        }
        TagRulesets::Read(covering) => match covering.into_iter().next() {
            Some((id, body, gaps)) if gaps.is_empty() => {
                lines.push(format!(
                    "tag ruleset `{}` ({id}) already restricts creating, moving and deleting \
                     `v*` tags — nothing to change",
                    body["name"].as_str().unwrap_or("(unnamed)")
                ));
            }
            Some((id, body, gaps)) => {
                lines.push(format!(
                    "tag ruleset `{}` ({id}): add rule(s) {}",
                    body["name"].as_str().unwrap_or("(unnamed)"),
                    gaps.join(", ")
                ));
                if apply {
                    let updated = with_tag_rules(body, &gaps);
                    match crate::harden::put_ruleset(ctx, &slug, id, &updated) {
                        Ok(()) => {
                            applied = true;
                            lines.push(format!("tag ruleset {id}: applied ✓"));
                        }
                        Err(e) => {
                            ok = false;
                            lines.push(format!("tag ruleset {id}: apply FAILED — {e:#}"));
                        }
                    }
                }
            }
            None => {
                lines.push(
                    "create tag ruleset `sscsb: release tags`: refs/tags/v*, restrict \
                     creation, update and deletion; repository admins may bypass so \
                     maintainers can still cut releases"
                        .into(),
                );
                if apply {
                    match post_ruleset(ctx, &slug, &release_tag_ruleset()) {
                        Ok(()) => {
                            applied = true;
                            lines.push("tag ruleset created ✓".into());
                        }
                        Err(e) => {
                            ok = false;
                            lines.push(format!("tag ruleset: create FAILED — {e:#}"));
                        }
                    }
                }
            }
        },
    }
    lines.push(format!(
        "not changed by harden: the `{}` environment's deployment rules (allow only the `v*` \
         release tags) and where release secrets live (move them into that environment) — both \
         are Settings → Environments",
        environment_name(cfg)
    ));
    if !apply {
        lines.push("dry-run — re-run with --apply to write these changes".into());
    }
    HardenResult {
        id: ID,
        lines,
        applied,
        ok,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{env_lock, repo_with_gh_repo};

    #[test]
    fn release_like_names_are_flagged_and_others_are_not() {
        let names: Vec<String> = [
            "NPM_TOKEN",
            "cosign_private_key",
            "PYPI_API_TOKEN",
            "DEPLOY_KEY",
            "CODECOV_TOKEN",
            "SLACK_WEBHOOK",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            release_like(&names),
            vec![
                "NPM_TOKEN",
                "cosign_private_key",
                "PYPI_API_TOKEN",
                "DEPLOY_KEY"
            ]
        );
    }

    #[test]
    fn a_tag_ruleset_covers_release_tags_only_when_active_and_matching() {
        let full = release_tag_ruleset();
        assert_eq!(tag_ruleset_gaps(&full), Some(vec![]));
        let mut partial = full.clone();
        partial["rules"] = json!([{"type": "deletion"}]);
        assert_eq!(tag_ruleset_gaps(&partial), Some(vec!["creation", "update"]));
        let mut all = full.clone();
        all["conditions"]["ref_name"]["include"] = json!(["~ALL"]);
        assert_eq!(tag_ruleset_gaps(&all), Some(vec![]));
        let mut other = full.clone();
        other["conditions"]["ref_name"]["include"] = json!(["refs/tags/docs-*"]);
        assert_eq!(tag_ruleset_gaps(&other), None);
        let mut excluded = full.clone();
        excluded["conditions"]["ref_name"]["exclude"] = json!(["refs/tags/v1.*"]);
        assert_eq!(tag_ruleset_gaps(&excluded), None);
        let mut evaluate = full.clone();
        evaluate["enforcement"] = json!("evaluate");
        assert_eq!(
            tag_ruleset_gaps(&evaluate),
            None,
            "evaluate mode enforces nothing"
        );
        let mut branch = full;
        branch["target"] = json!("branch");
        assert_eq!(tag_ruleset_gaps(&branch), None);
    }

    #[test]
    fn missing_tag_rules_are_added_without_dropping_existing_ones() {
        let body = json!({"rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]});
        let out = with_tag_rules(body, &["creation", "update"]);
        let types: Vec<&str> = out["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["type"].as_str().unwrap())
            .collect();
        assert_eq!(
            types,
            ["deletion", "non_fast_forward", "creation", "update"]
        );
    }

    const RELEASE_YML: &str = "on:\n  push:\n    tags: [\"v*\"]\npermissions: {}\njobs:\n  release:\n    runs-on: ubuntu-latest\n    environment: release\n    steps:\n      - run: echo hi\n";

    /// A `gh` that answers each read from a table and fails anything else,
    /// so a write attempted during verify would surface as a failure.
    fn stub(env: &str, policies: &str, secrets: &str, rulesets: &str, ruleset: &str) -> String {
        format!(
            "#!/bin/sh\n[ \"$2\" = \"-X\" ] && {{ echo \"write: $3\" >&2; exit 1; }}\ncase \"$2\" in\n  *deployment-branch-policies*) cat <<'EOF'\n{policies}\nEOF\n;;\n  */environments/*) cat <<'EOF'\n{env}\nEOF\n;;\n  */actions/organization-secrets*) echo 'gh: Not Found (HTTP 404)' >&2; exit 1;;\n  */actions/secrets*) cat <<'EOF'\n{secrets}\nEOF\n;;\n  */rulesets/*) cat <<'EOF'\n{ruleset}\nEOF\n;;\n  */rulesets*) cat <<'EOF'\n{rulesets}\nEOF\n;;\n  *) echo 'unexpected' >&2; exit 1;;\nesac\n"
        )
    }

    const GOOD_ENV: &str = r#"{"name":"release","protection_rules":[{"type":"branch_policy"}],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}"#;
    const TAG_POLICY: &str = r#"{"total_count":1,"branch_policies":[{"name":"v*","type":"tag"}]}"#;
    const NO_SECRETS: &str = r#"{"total_count":1,"secrets":[{"name":"CODECOV_TOKEN"}]}"#;
    const RULESETS: &str =
        r#"[{"id":9,"name":"sscsb: release tags","target":"tag","enforcement":"active"}]"#;

    fn full_ruleset() -> String {
        let mut body = release_tag_ruleset();
        body["id"] = json!(9);
        body.to_string()
    }

    #[test]
    fn a_tag_gated_environment_with_no_loose_secrets_and_a_tag_ruleset_passes() {
        let lock = env_lock();
        let (d, ctx) = repo_with_gh_repo("acme/demo", "main");
        std::fs::create_dir_all(d.path().join(".github/workflows")).unwrap();
        std::fs::write(d.path().join(".github/workflows/release.yml"), RELEASE_YML).unwrap();
        lock.fake_tool(
            "gh",
            &stub(GOOD_ENV, TAG_POLICY, NO_SECRETS, RULESETS, &full_ruleset()),
        );
        let r = verify_release_secrets(&ctx, ctx.require_config().unwrap());
        let joined = r.messages.join("\n");
        assert_eq!(r.outcome, Outcome::Pass, "{joined}");
        assert!(
            joined.contains("deployment limited to tag `v*`"),
            "{joined}"
        );
        assert!(
            joined.contains("used by .github/workflows/release.yml"),
            "{joined}"
        );
        assert!(
            joined.contains("restricts creating, moving and deleting"),
            "{joined}"
        );
    }

    #[test]
    fn an_open_environment_fails_and_loose_secrets_and_no_ruleset_degrade() {
        let lock = env_lock();
        let (d, ctx) = repo_with_gh_repo("acme/demo", "main");
        std::fs::create_dir_all(d.path().join(".github/workflows")).unwrap();
        std::fs::write(d.path().join(".github/workflows/release.yml"), RELEASE_YML).unwrap();

        // Reviewers but no branch policy: any pushed branch can enter.
        let reviewers_only = r#"{"name":"release","protection_rules":[{"type":"required_reviewers","reviewers":[{"type":"User"}]}]}"#;
        lock.fake_tool(
            "gh",
            &stub(
                reviewers_only,
                TAG_POLICY,
                NO_SECRETS,
                RULESETS,
                &full_ruleset(),
            ),
        );
        let r = verify_release_secrets(&ctx, ctx.require_config().unwrap());
        assert_eq!(r.outcome, Outcome::Fail, "{:?}", r.messages);

        // Tag-gated environment, but an NPM_TOKEN at repo level and no ruleset.
        let loose =
            r#"{"total_count":2,"secrets":[{"name":"NPM_TOKEN"},{"name":"CODECOV_TOKEN"}]}"#;
        lock.fake_tool("gh", &stub(GOOD_ENV, TAG_POLICY, loose, "[]", "{}"));
        let r = verify_release_secrets(&ctx, ctx.require_config().unwrap());
        let joined = r.messages.join("\n");
        assert_eq!(r.outcome, Outcome::Degraded, "{joined}");
        assert_eq!(
            r.degraded_reason, None,
            "a finding about the repository is not an unread surface"
        );
        assert!(joined.contains("`NPM_TOKEN`"), "{joined}");
        assert!(!joined.contains("`CODECOV_TOKEN`"), "{joined}");
        assert!(joined.contains("no active tag ruleset"), "{joined}");
    }

    #[test]
    fn unreadable_secrets_degrade_with_no_access() {
        let lock = env_lock();
        let (_d, ctx) = repo_with_gh_repo("acme/demo", "main");
        // No workflow uses the environment, the secret list is forbidden.
        lock.fake_tool(
            "gh",
            "#!/bin/sh\ncase \"$2\" in\n  */actions/*) echo 'gh: Forbidden (HTTP 403)' >&2; exit 1;;\n  */rulesets/*) echo '{}';;\n  *) echo '[]';;\nesac\n",
        );
        let r = verify_release_secrets(&ctx, ctx.require_config().unwrap());
        let joined = r.messages.join("\n");
        assert_eq!(r.outcome, Outcome::Degraded, "{joined}");
        assert!(joined.contains("no workflow runs a job in the `release` environment"));
        assert!(joined.contains("secrets not read"), "{joined}");
        // The missing tag ruleset is a finding, so the verdict carries no
        // read-failure reason even though one read also failed.
        assert_eq!(r.degraded_reason, None);
    }

    #[test]
    fn harden_plans_a_tag_ruleset_and_creates_it_only_with_apply() {
        let lock = env_lock();
        let (_d, ctx) = repo_with_gh_repo("acme/demo", "main");
        let cfg = ctx.require_config().unwrap();
        let log = _d.path().join("gh.log");
        lock.fake_tool(
            "gh",
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nif [ \"$2\" = \"-X\" ]; then cat > /dev/null; echo '{{\"id\":1}}'; exit 0; fi\necho '[]'\n",
                log.display()
            ),
        );
        let dry = harden_release_secrets(&ctx, cfg, false);
        assert!(dry.ok && !dry.applied, "{:?}", dry.lines);
        assert!(dry.lines.iter().any(|l| l.contains("create tag ruleset")));
        assert!(dry.lines.iter().any(|l| l.contains("dry-run")));
        let calls = std::fs::read_to_string(&log).unwrap();
        assert!(!calls.contains("-X"), "a dry run writes nothing: {calls}");

        let applied = harden_release_secrets(&ctx, cfg, true);
        assert!(applied.ok && applied.applied, "{:?}", applied.lines);
        let calls = std::fs::read_to_string(&log).unwrap();
        assert!(
            calls.contains("-X POST repos/acme/demo/rulesets"),
            "{calls}"
        );
    }
}
