//! `sscsb harden socket-firewall-ci` — the GitHub settings that stop a
//! workflow which installs packages outside Socket Firewall from reaching a
//! protected branch.
//!
//! `sscsb verify socket-firewall-ci` judges what is committed. On its own it
//! stops nothing: anyone who can push can commit `npm ci` without `sfw`. What
//! makes it binding is GitHub refusing the change, and that is four settings,
//! strongest first:
//!
//! 1. **A branch ruleset that requires the gate check.** The gate workflow
//!    (`socket_firewall::GATE_PATH`, written by `sscsb init`) runs the
//!    verifier on every pull request; this ruleset makes its job
//!    (`socket_firewall::GATE_CHECK`) a required status check on the default
//!    branch and every configured protected branch, pinned to the GitHub
//!    Actions app (id 15368) so a commit status posted by any other app or
//!    token cannot satisfy it. No bypass actors. A direct push to the branch
//!    cannot carry a check, so the ruleset also stops direct pushes.
//! 2. **A push ruleset on `.github/workflows/**` and `.github/actions/**`**
//!    (private and internal repositories on GitHub Team or higher only — the
//!    API refuses it elsewhere). Only repository admins may push changes to
//!    those paths at all, on any branch, across the fork network. This closes
//!    the gap a `pull_request` gate leaves: a pull request can edit the gate
//!    itself.
//! 3. **Fork pull-request approval for every outside contributor** (public
//!    repositories). A fork's workflow changes do not run until a maintainer
//!    approves them, so a drive-by edit of the gate is seen before it runs.
//! 4. **An organization required workflow** (organizations only). The ruleset
//!    `workflows` rule runs the gate from a pinned commit that the pull request
//!    cannot edit. It lives at organization scope, which a repository token
//!    cannot and should not write, so it is printed as guidance, never applied.
//!
//! With `--require-reviews`, the gate ruleset also requires one approving
//! code-owner review with stale approvals dismissed — the public-repository
//! substitute for (2) when `.github/` has a CODEOWNERS entry.
//!
//! Like `harden branch-protection`: dry-run unless `--apply`. The planning is
//! pure and unit-tested; the network boundary at the bottom only reads and
//! writes what the plan says.

use crate::config::Config;
use crate::context::Ctx;
use crate::exec;
use crate::harden::HardenResult;
use crate::socket_firewall::{GATE_CHECK, GATE_PATH};
use serde_json::{json, Value};

const ID: &str = "socket-firewall-ci";

/// The GitHub Actions app's integration id. A required status check pinned to
/// it is satisfied only by a check run GitHub Actions itself reported.
pub const ACTIONS_APP_ID: u64 = 15368;

/// The built-in `admin` repository role, for the push ruleset's bypass list.
const ADMIN_ROLE_ID: u64 = 5;

pub const GATE_RULESET: &str = "sscsb: socket-firewall-ci gate";
pub const PATHS_RULESET: &str = "sscsb: workflow paths";

/// The paths the push ruleset reserves for admins.
pub const RESTRICTED_PATHS: &[&str] = &[".github/workflows/**", ".github/actions/**"];

/// The strictest fork pull-request approval policy GitHub offers.
pub const FORK_APPROVAL: &str = "all_external_contributors";

// ───────────────────────────── desired state ────────────────────────────────

/// The branch ruleset that makes the gate a required check.
pub fn gate_ruleset(protected: &[String], require_reviews: bool) -> Value {
    let mut include = vec!["~DEFAULT_BRANCH".to_string()];
    for b in protected {
        let r = format!("refs/heads/{b}");
        if !include.contains(&r) {
            include.push(r);
        }
    }
    let mut rules = vec![json!({
        "type": "required_status_checks",
        "parameters": {
            "strict_required_status_checks_policy": true,
            "do_not_enforce_on_create": false,
            "required_status_checks": [
                { "context": GATE_CHECK, "integration_id": ACTIONS_APP_ID }
            ]
        }
    })];
    if require_reviews {
        rules.push(json!({
            "type": "pull_request",
            "parameters": {
                "required_approving_review_count": 1,
                "require_code_owner_review": true,
                "dismiss_stale_reviews_on_push": true,
                "require_last_push_approval": true,
                "required_review_thread_resolution": false
            }
        }));
    }
    json!({
        "name": GATE_RULESET,
        "target": "branch",
        "enforcement": "active",
        "conditions": { "ref_name": { "include": include, "exclude": [] } },
        "rules": rules,
        "bypass_actors": []
    })
}

/// The push ruleset that reserves workflow and local-action paths for admins.
pub fn paths_ruleset() -> Value {
    json!({
        "name": PATHS_RULESET,
        "target": "push",
        "enforcement": "active",
        "rules": [{
            "type": "file_path_restriction",
            "parameters": { "restricted_file_paths": RESTRICTED_PATHS }
        }],
        "bypass_actors": [{
            "actor_id": ADMIN_ROLE_ID,
            "actor_type": "RepositoryRole",
            "bypass_mode": "always"
        }]
    })
}

/// The organization ruleset `workflows` rule an org admin can add by hand.
/// Printed, never applied.
pub fn org_required_workflow(repository_id: u64, default_branch: &str) -> Value {
    json!({
        "type": "workflows",
        "parameters": {
            "do_not_enforce_on_create": false,
            "workflows": [{
                "repository_id": repository_id,
                "path": GATE_PATH,
                "ref": format!("refs/heads/{default_branch}")
            }]
        }
    })
}

/// Push rulesets exist only for private and internal repositories.
pub fn push_rulesets_apply(visibility: &str) -> bool {
    matches!(visibility, "private" | "internal")
}

// ───────────────────────────── planning ─────────────────────────────────────

/// What to do with one ruleset.
#[derive(Debug, PartialEq)]
pub enum RulesetAction {
    Create,
    Update(u64),
    UpToDate(u64),
}

/// The fields of a ruleset that this command owns, normalised so a GET
/// response and a desired body compare equal when GitHub would treat them as
/// the same ruleset (GET adds `id`, `_links`, `source`, empty `exclude`, …).
fn comparable(body: &Value) -> Value {
    let mut out = crate::harden::writable_ruleset_body(body);
    if let Some(obj) = out.as_object_mut() {
        if obj.get("conditions").is_some_and(Value::is_null) {
            obj.remove("conditions");
        }
        if let Some(bypass) = obj.get_mut("bypass_actors").and_then(Value::as_array_mut) {
            for actor in bypass.iter_mut() {
                if let Some(a) = actor.as_object_mut() {
                    a.retain(|k, _| {
                        matches!(k.as_str(), "actor_id" | "actor_type" | "bypass_mode")
                    });
                }
            }
        }
        if !obj.contains_key("bypass_actors") {
            obj.insert("bypass_actors".into(), json!([]));
        }
    }
    out
}

/// Decide create / update / nothing for `desired`, given the repository's
/// existing rulesets (full bodies) — matched by name, which is what makes a
/// second `--apply` a no-op rather than a duplicate.
pub fn plan_ruleset(existing: &[(u64, Value)], desired: &Value) -> RulesetAction {
    let name = desired.get("name").and_then(Value::as_str);
    match existing
        .iter()
        .find(|(_, body)| body.get("name").and_then(Value::as_str) == name)
    {
        None => RulesetAction::Create,
        Some((id, body)) if comparable(body) == comparable(desired) => RulesetAction::UpToDate(*id),
        Some((id, _)) => RulesetAction::Update(*id),
    }
}

/// Whether the fork-approval policy needs changing.
pub fn fork_approval_change(current: Option<&str>) -> Option<String> {
    match current {
        Some(FORK_APPROVAL) => None,
        Some(other) => Some(format!("fork PR approval: {other} → {FORK_APPROVAL}")),
        None => Some(format!("fork PR approval: (unreadable) → {FORK_APPROVAL}")),
    }
}

/// Facts about the repository the plan depends on.
pub struct RepoFacts {
    pub slug: String,
    pub repository_id: u64,
    pub visibility: String,
    pub owner_is_org: bool,
    pub default_branch: String,
}

/// Every step the command would take, in order, as plan lines plus the
/// writes to make.
pub struct Plan {
    pub lines: Vec<String>,
    pub writes: Vec<Write>,
}

/// One write the plan makes.
#[derive(Debug, PartialEq)]
pub enum Write {
    CreateRuleset(Value),
    UpdateRuleset(u64, Value),
    ForkApproval,
}

pub fn plan(
    facts: &RepoFacts,
    existing: &[(u64, Value)],
    fork_policy: Option<&str>,
    protected: &[String],
    require_reviews: bool,
) -> Plan {
    let mut lines = Vec::new();
    let mut writes = Vec::new();
    let mut ruleset = |desired: Value, what: &str, lines: &mut Vec<String>| {
        let name = desired["name"].as_str().unwrap_or_default().to_string();
        match plan_ruleset(existing, &desired) {
            RulesetAction::Create => {
                lines.push(format!("create ruleset `{name}` — {what}"));
                writes.push(Write::CreateRuleset(desired));
            }
            RulesetAction::Update(id) => {
                lines.push(format!("update ruleset `{name}` (id {id}) — {what}"));
                writes.push(Write::UpdateRuleset(id, desired));
            }
            RulesetAction::UpToDate(id) => {
                lines.push(format!("ruleset `{name}` (id {id}) already as wanted ✓"));
            }
        }
    };

    ruleset(
        gate_ruleset(protected, require_reviews),
        &format!(
            "require check `{GATE_CHECK}` from GitHub Actions on the default branch{}, up to \
             date with the base, no bypass{}",
            if protected.is_empty() {
                String::new()
            } else {
                format!(" and {}", protected.join(", "))
            },
            if require_reviews {
                "; one code-owner approval, stale approvals dismissed"
            } else {
                ""
            }
        ),
        &mut lines,
    );

    if push_rulesets_apply(&facts.visibility) {
        ruleset(
            paths_ruleset(),
            &format!(
                "only repository admins may push changes to {}",
                RESTRICTED_PATHS.join(" and ")
            ),
            &mut lines,
        );
    } else {
        lines.push(format!(
            "push ruleset on {}: not available for a {} repository — GitHub offers push \
             rulesets on private and internal repositories only. A pull request can edit the \
             gate itself; {}",
            RESTRICTED_PATHS.join(" and "),
            facts.visibility,
            if require_reviews {
                "the code-owner review above covers that once `.github/` has a CODEOWNERS entry"
            } else {
                "re-run with --require-reviews and add a CODEOWNERS entry for `.github/` so a \
                 maintainer must approve it"
            }
        ));
    }

    if facts.visibility == "public" {
        match fork_approval_change(fork_policy) {
            Some(change) => {
                lines.push(format!(
                    "{change} — a fork's workflow changes do not run until a maintainer \
                     approves them"
                ));
                writes.push(Write::ForkApproval);
            }
            None => lines.push(format!("fork PR approval already {FORK_APPROVAL} ✓")),
        }
    }

    if facts.owner_is_org {
        lines.push(format!(
            "organization required workflow (not applied — org admin scope): add this rule to \
             an organization ruleset targeting {} so the gate runs from the default branch, \
             where a pull request cannot edit it: {}",
            facts.slug,
            org_required_workflow(facts.repository_id, &facts.default_branch)
        ));
    }
    Plan { lines, writes }
}

// ───────────────────────────── network boundary ─────────────────────────────

/// Run `gh api` and parse the JSON answer. Network boundary.
fn gh_json(ctx: &Ctx, method: &str, path: &str, body: Option<&Value>) -> anyhow::Result<Value> {
    let payload = body.map(serde_json::to_vec).transpose()?;
    let mut args = vec!["api", "-X", method, path];
    if payload.is_some() {
        args.extend(["--input", "-"]);
    }
    let out = exec::run_with_stdin("gh", &args, Some(&ctx.root), payload.as_deref())?;
    if !out.success() {
        anyhow::bail!(
            "{}",
            out.stderr.lines().next().unwrap_or("gh api failed").trim()
        );
    }
    if out.stdout.trim().is_empty() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_str(&out.stdout)?)
}

fn fail(lines: Vec<String>) -> HardenResult {
    HardenResult {
        id: ID,
        lines,
        applied: false,
        ok: false,
    }
}

/// `sscsb harden socket-firewall-ci [--apply] [--require-reviews]`.
/// Network boundary — the plan it prints and applies comes from [`plan`].
pub fn harden_socket_firewall_ci(
    ctx: &Ctx,
    cfg: &Config,
    apply: bool,
    require_reviews: bool,
) -> HardenResult {
    if !cfg.control_enabled_or_default(ID) {
        return fail(vec![format!(
            "control {ID} is disabled in this repository's config — enable it before making its \
             gate a required check"
        )]);
    }
    // A required check that never reports blocks every merge. Refuse to
    // require it until the workflow that reports it is committed.
    let committed = exec::git_raw(&["cat-file", "-e", &format!("HEAD:{GATE_PATH}")], &ctx.root)
        .map(|o| o.success())
        .unwrap_or(false);
    if !committed {
        return fail(vec![format!(
            "{GATE_PATH} is not committed at HEAD — run `sscsb init`, commit the gate, and merge \
             it to the default branch first; requiring a check nothing reports would block \
             every pull request"
        )]);
    }
    if exec::find_in_path("gh").is_none() {
        return fail(vec![crate::tools::degrade_message("gh", ctx.platform)]);
    }
    let Some(slug) = cfg.github_repo().or_else(|| ctx.origin_slug()) else {
        return fail(vec!["no GitHub repo configured and no origin remote".into()]);
    };

    let repo = match gh_json(ctx, "GET", &format!("repos/{slug}"), None) {
        Ok(v) => v,
        Err(e) => return fail(vec![format!("reading repos/{slug} failed — {e:#}")]),
    };
    let facts = RepoFacts {
        slug: slug.clone(),
        repository_id: repo["id"].as_u64().unwrap_or_default(),
        visibility: repo["visibility"].as_str().unwrap_or("public").to_string(),
        owner_is_org: repo["owner"]["type"].as_str() == Some("Organization"),
        default_branch: repo["default_branch"]
            .as_str()
            .unwrap_or("main")
            .to_string(),
    };

    let mut existing = Vec::new();
    match gh_json(
        ctx,
        "GET",
        &format!("repos/{slug}/rulesets?includes_parents=false"),
        None,
    ) {
        Ok(Value::Array(list)) => {
            for rs in list {
                let name = rs["name"].as_str().unwrap_or_default();
                if name != GATE_RULESET && name != PATHS_RULESET {
                    continue;
                }
                let Some(id) = rs["id"].as_u64() else {
                    continue;
                };
                if let Ok(full) = gh_json(ctx, "GET", &format!("repos/{slug}/rulesets/{id}"), None)
                {
                    existing.push((id, full));
                }
            }
        }
        Ok(_) => {}
        Err(e) => return fail(vec![format!("listing rulesets failed — {e:#}")]),
    }
    let fork_policy = if facts.visibility == "public" {
        gh_json(
            ctx,
            "GET",
            &format!("repos/{slug}/actions/permissions/fork-pr-contributor-approval"),
            None,
        )
        .ok()
        .and_then(|v| v["approval_policy"].as_str().map(str::to_string))
    } else {
        None
    };

    let protected = cfg.protected_branches();
    let Plan { mut lines, writes } = plan(
        &facts,
        &existing,
        fork_policy.as_deref(),
        &protected,
        require_reviews,
    );
    let mut ok = true;
    let mut applied = false;
    if apply {
        for w in &writes {
            let result = match w {
                Write::CreateRuleset(body) => {
                    gh_json(ctx, "POST", &format!("repos/{slug}/rulesets"), Some(body)).map(|_| ())
                }
                Write::UpdateRuleset(id, body) => gh_json(
                    ctx,
                    "PUT",
                    &format!("repos/{slug}/rulesets/{id}"),
                    Some(body),
                )
                .map(|_| ()),
                Write::ForkApproval => gh_json(
                    ctx,
                    "PUT",
                    &format!("repos/{slug}/actions/permissions/fork-pr-contributor-approval"),
                    Some(&json!({ "approval_policy": FORK_APPROVAL })),
                )
                .map(|_| ()),
            };
            let what = match w {
                Write::CreateRuleset(b) | Write::UpdateRuleset(_, b) => {
                    format!("ruleset `{}`", b["name"].as_str().unwrap_or_default())
                }
                Write::ForkApproval => "fork PR approval".to_string(),
            };
            match result {
                Ok(()) => {
                    applied = true;
                    lines.push(format!("{what}: applied ✓"));
                }
                Err(e) => {
                    ok = false;
                    let hint = if matches!(w, Write::CreateRuleset(b) if b["target"] == "push") {
                        " (push rulesets need GitHub Team or higher)"
                    } else {
                        ""
                    };
                    lines.push(format!("{what}: apply FAILED — {e:#}{hint}"));
                }
            }
        }
    } else {
        lines.push("dry-run — re-run with --apply to write these changes".into());
    }
    lines.push(
        "not covered by any setting: repository admins can still edit or delete these \
         rulesets, and an install hidden in a step the verifier cannot read (a non-POSIX \
         shell, a script file it does not open) is not judged"
            .into(),
    );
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

    fn facts(visibility: &str, org: bool) -> RepoFacts {
        RepoFacts {
            slug: "acme/widget".into(),
            repository_id: 42,
            visibility: visibility.into(),
            owner_is_org: org,
            default_branch: "main".into(),
        }
    }

    /// What GitHub returns for a ruleset created from `desired`: the same
    /// writable fields plus read-only ones the comparison must ignore.
    fn as_returned(id: u64, desired: &Value) -> (u64, Value) {
        let mut v = desired.clone();
        let o = v.as_object_mut().unwrap();
        o.insert("id".into(), json!(id));
        o.insert("source".into(), json!("acme/widget"));
        o.insert("source_type".into(), json!("Repository"));
        o.insert("_links".into(), json!({ "self": { "href": "x" } }));
        o.insert("current_user_can_bypass".into(), json!("never"));
        (id, v)
    }

    #[test]
    fn the_gate_check_is_pinned_to_github_actions_with_no_bypass() {
        let rs = gate_ruleset(&["main".into(), "release".into()], false);
        assert_eq!(rs["target"], "branch");
        assert_eq!(rs["enforcement"], "active");
        assert_eq!(rs["bypass_actors"], json!([]));
        let check = &rs["rules"][0]["parameters"]["required_status_checks"][0];
        assert_eq!(check["context"], GATE_CHECK);
        assert_eq!(check["integration_id"], ACTIONS_APP_ID);
        assert_eq!(
            rs["rules"][0]["parameters"]["strict_required_status_checks_policy"],
            true
        );
        assert_eq!(
            rs["conditions"]["ref_name"]["include"],
            json!(["~DEFAULT_BRANCH", "refs/heads/main", "refs/heads/release"])
        );
        assert_eq!(rs["rules"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn require_reviews_adds_a_code_owner_review() {
        let rs = gate_ruleset(&[], true);
        let pr = &rs["rules"][1];
        assert_eq!(pr["type"], "pull_request");
        assert_eq!(pr["parameters"]["require_code_owner_review"], true);
        assert_eq!(pr["parameters"]["dismiss_stale_reviews_on_push"], true);
    }

    #[test]
    fn the_push_ruleset_reserves_workflows_and_actions_for_admins() {
        let rs = paths_ruleset();
        assert_eq!(rs["target"], "push");
        assert_eq!(
            rs["rules"][0]["parameters"]["restricted_file_paths"],
            json!([".github/workflows/**", ".github/actions/**"])
        );
        assert_eq!(rs["bypass_actors"][0]["actor_type"], "RepositoryRole");
        assert_eq!(rs["bypass_actors"][0]["actor_id"], ADMIN_ROLE_ID);
    }

    #[test]
    fn a_missing_ruleset_is_created_and_a_matching_one_left_alone() {
        let desired = gate_ruleset(&[], false);
        assert_eq!(plan_ruleset(&[], &desired), RulesetAction::Create);
        let existing = vec![as_returned(7, &desired)];
        assert_eq!(
            plan_ruleset(&existing, &desired),
            RulesetAction::UpToDate(7)
        );
    }

    #[test]
    fn a_weakened_ruleset_is_put_back() {
        let desired = gate_ruleset(&[], false);
        let mut weakened = desired.clone();
        weakened["enforcement"] = json!("evaluate");
        let existing = vec![as_returned(7, &weakened)];
        assert_eq!(plan_ruleset(&existing, &desired), RulesetAction::Update(7));

        let mut bypassed = desired.clone();
        bypassed["bypass_actors"] =
            json!([{ "actor_id": 1, "actor_type": "User", "bypass_mode": "always" }]);
        let existing = vec![as_returned(8, &bypassed)];
        assert_eq!(plan_ruleset(&existing, &desired), RulesetAction::Update(8));
    }

    #[test]
    fn a_differently_named_ruleset_is_not_touched() {
        let desired = gate_ruleset(&[], false);
        let mut other = desired.clone();
        other["name"] = json!("someone else's");
        let existing = vec![as_returned(9, &other)];
        assert_eq!(plan_ruleset(&existing, &desired), RulesetAction::Create);
    }

    #[test]
    fn a_public_repo_gets_the_gate_and_fork_approval_but_no_push_ruleset() {
        let p = plan(
            &facts("public", false),
            &[],
            Some("first_time_contributors"),
            &[],
            false,
        );
        assert_eq!(p.writes.len(), 2);
        assert!(matches!(&p.writes[0], Write::CreateRuleset(b) if b["name"] == GATE_RULESET));
        assert_eq!(p.writes[1], Write::ForkApproval);
        let text = p.lines.join("\n");
        assert!(
            text.contains("not available for a public repository"),
            "{text}"
        );
        assert!(text.contains("--require-reviews"), "{text}");
    }

    #[test]
    fn a_private_repo_gets_the_push_ruleset_and_no_fork_approval() {
        let p = plan(&facts("private", false), &[], None, &[], false);
        assert_eq!(p.writes.len(), 2);
        assert!(matches!(&p.writes[1], Write::CreateRuleset(b) if b["name"] == PATHS_RULESET));
        assert!(!p.writes.contains(&Write::ForkApproval));
    }

    #[test]
    fn an_org_repo_is_told_about_required_workflows_but_nothing_is_written_for_it() {
        let p = plan(&facts("internal", true), &[], None, &[], false);
        let text = p.lines.join("\n");
        assert!(text.contains("not applied — org admin scope"), "{text}");
        assert!(text.contains("\"repository_id\":42"), "{text}");
        assert!(text.contains(GATE_PATH), "{text}");
        assert_eq!(p.writes.len(), 2, "gate + push ruleset only");
    }

    #[test]
    fn a_second_run_with_everything_in_place_writes_nothing() {
        let existing = vec![as_returned(1, &gate_ruleset(&[], false))];
        let p = plan(
            &facts("public", false),
            &existing,
            Some(FORK_APPROVAL),
            &[],
            false,
        );
        assert!(p.writes.is_empty(), "{:?}", p.lines);
    }

    #[test]
    fn push_rulesets_only_for_private_and_internal() {
        assert!(push_rulesets_apply("private"));
        assert!(push_rulesets_apply("internal"));
        assert!(!push_rulesets_apply("public"));
    }

    fn bootstrapped() -> (tempfile::TempDir, Ctx) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        exec::git(&["init", "-b", "main"], root).unwrap();
        exec::git(&["config", "user.name", "SSCSB Test"], root).unwrap();
        exec::git(&["config", "user.email", "sscsb-test@example.com"], root).unwrap();
        exec::git(&["config", "commit.gpgsign", "false"], root).unwrap();
        crate::init::bootstrap(root).expect("bootstrap");
        let ctx = Ctx::discover(root).unwrap();
        (dir, ctx)
    }

    /// ISC: requiring a check that no committed workflow reports would block
    /// every pull request, so the command refuses before touching GitHub.
    #[test]
    fn an_uncommitted_gate_is_refused_before_any_network_call() {
        let (dir, ctx) = bootstrapped();
        assert!(dir.path().join(GATE_PATH).is_file(), "init writes the gate");
        let r = harden_socket_firewall_ci(&ctx, ctx.require_config().unwrap(), true, false);
        assert!(!r.ok && !r.applied);
        assert!(
            r.lines[0].contains("not committed at HEAD"),
            "{:?}",
            r.lines
        );
    }

    /// ISC: a disabled control has no gate to require.
    #[test]
    fn a_disabled_control_is_refused() {
        let (_dir, ctx) = bootstrapped();
        crate::config::set_control_enabled(&ctx.config_path(), ID, false).unwrap();
        let ctx = Ctx::discover(&ctx.root).unwrap();
        let r = harden_socket_firewall_ci(&ctx, ctx.require_config().unwrap(), false, false);
        assert!(!r.ok);
        assert!(r.lines[0].contains("disabled"), "{:?}", r.lines);
    }
}
