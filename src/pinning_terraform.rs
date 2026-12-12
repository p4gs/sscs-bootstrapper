//! Terraform and OpenTofu inputs for `dependency-pinning`.
//!
//! A provider release signed with a stolen registry key reaches a project
//! only when `terraform init` is free to pick a new release: no committed
//! `.terraform.lock.hcl`, a version range in `required_providers`, or
//! `init -upgrade`. Modules are not in the lock file at all, so a module is
//! pinned only by an exact registry version or a git commit.
//!
//! Every finding here is advisory: it makes the control `Degraded`, never
//! `Fail`, so a repository that passed before Terraform was checked does not
//! start failing on upgrade. The reader is a small tokenizer for the parts of
//! HCL these checks need (blocks, string and object attributes, comments,
//! heredocs), not a full HCL parser; anything it cannot read is reported as
//! not assessed rather than as clean.

use crate::audit::{Finding, Severity};

/// The lock file `terraform init` writes beside a root module.
pub(crate) const LOCK_FILE: &str = ".terraform.lock.hcl";

/// `.tf` and `.tofu` sources outside a `.terraform/` working directory,
/// which holds downloaded copies of other people's modules.
pub(crate) fn is_terraform(path: &str) -> bool {
    (path.ends_with(".tf") || path.ends_with(".tofu"))
        && !path.split('/').any(|part| part == ".terraform")
}

/// What one source file says that only matters across files.
#[derive(Default, Debug)]
pub(crate) struct TfFile {
    /// Declares `required_providers`, a `backend` or a `cloud` block.
    pub root_candidate: bool,
    /// Directories (relative to the repository, with a trailing `/`, or `""`
    /// for the root) that this file uses as local module sources.
    pub local_sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    Open,
    Close,
    Eq,
    Comma,
    Newline,
    /// `[` or `(`.
    OpenB,
    /// `]` or `)`.
    CloseB,
    /// Any other punctuation, kept so an expression can be skipped.
    Other,
}

/// Split HCL into tokens. Comments are dropped, a heredoc becomes one
/// `Other`, and a string keeps its raw text (interpolations included).
fn tokenize(text: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\n' => {
                toks.push(Tok::Newline);
                i += 1;
            }
            c if c.is_whitespace() => i += 1,
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if chars.get(i + 1) == Some(&'/') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if chars.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                    if chars[i] == '\n' {
                        toks.push(Tok::Newline);
                    }
                    i += 1;
                }
                if i + 1 >= chars.len() {
                    return Err("unterminated /* comment".into());
                }
                i += 2;
            }
            '"' => {
                let (s, end) = scan_string(&chars, i + 1)?;
                toks.push(Tok::Str(s));
                i = end;
            }
            '<' if chars.get(i + 1) == Some(&'<') => {
                // Heredoc: <<EOF or <<-EOF, body until a line that is the marker.
                let mut j = i + 2;
                if chars.get(j) == Some(&'-') {
                    j += 1;
                }
                let start = j;
                while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                let marker: String = chars[start..j].iter().collect();
                if marker.is_empty() {
                    toks.push(Tok::Other);
                    i += 2;
                    continue;
                }
                // Skip to the end of this line, then to the closing marker.
                while j < chars.len() && chars[j] != '\n' {
                    j += 1;
                }
                let rest: String = chars[j..].iter().collect();
                let mut consumed = None;
                let mut offset = 0;
                for line in rest.split_inclusive('\n') {
                    offset += line.chars().count();
                    if offset > line.chars().count() && line.trim() == marker {
                        consumed = Some(offset);
                        break;
                    }
                }
                let Some(consumed) = consumed else {
                    return Err(format!("unterminated heredoc <<{marker}"));
                };
                toks.push(Tok::Other);
                i = j + consumed;
                toks.push(Tok::Newline);
            }
            '{' => {
                toks.push(Tok::Open);
                i += 1;
            }
            '}' => {
                toks.push(Tok::Close);
                i += 1;
            }
            '=' if chars.get(i + 1) == Some(&'=') => {
                toks.push(Tok::Other);
                i += 2;
            }
            '=' if chars.get(i + 1) == Some(&'>') => {
                toks.push(Tok::Other);
                i += 2;
            }
            '=' => {
                toks.push(Tok::Eq);
                i += 1;
            }
            ',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            '[' | '(' => {
                toks.push(Tok::OpenB);
                i += 1;
            }
            ']' | ')' => {
                toks.push(Tok::CloseB);
                i += 1;
            }
            c if c.is_alphanumeric() || c == '_' || c == '-' || c == '.' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_alphanumeric() || matches!(chars[i], '_' | '-' | '.'))
                {
                    i += 1;
                }
                toks.push(Tok::Word(chars[start..i].iter().collect()));
            }
            _ => {
                toks.push(Tok::Other);
                i += 1;
            }
        }
    }
    Ok(toks)
}

/// A string body starting at `i` (just past the opening quote). Returns the
/// raw text and the index just past the closing quote. Inside `${ }` or
/// `%{ }`, a quote starts a nested string, so `"${f("}")}"` is one string.
fn scan_string(chars: &[char], mut i: usize) -> Result<(String, usize), String> {
    let mut s = String::new();
    let mut depth = 0usize;
    loop {
        let Some(&c) = chars.get(i) else {
            return Err("unterminated string".into());
        };
        match c {
            '\n' if depth == 0 => return Err("unterminated string".into()),
            '\\' => {
                s.push(c);
                if let Some(&next) = chars.get(i + 1) {
                    s.push(next);
                }
                i += 2;
            }
            '$' | '%' if chars.get(i + 1) == Some(&'{') => {
                depth += 1;
                s.push(c);
                s.push('{');
                i += 2;
            }
            '{' if depth > 0 => {
                depth += 1;
                s.push(c);
                i += 1;
            }
            '}' if depth > 0 => {
                depth -= 1;
                s.push(c);
                i += 1;
            }
            '"' if depth > 0 => {
                let (inner, end) = scan_string(chars, i + 1)?;
                s.push('"');
                s.push_str(&inner);
                s.push('"');
                i = end;
            }
            '"' => return Ok((s, i + 1)),
            _ => {
                s.push(c);
                i += 1;
            }
        }
    }
}

#[derive(Debug)]
enum Value {
    Str(String),
    Object(Vec<(String, Value)>),
    Other,
}

#[derive(Debug, Default)]
struct Body {
    attrs: Vec<(String, Value)>,
    blocks: Vec<Block>,
}

#[derive(Debug)]
struct Block {
    kind: String,
    labels: Vec<String>,
    body: Body,
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn skip_separators(&mut self) {
        while matches!(self.peek(), Some(Tok::Newline | Tok::Comma)) {
            self.pos += 1;
        }
    }

    /// A body runs to the matching `}` (or the end, at the top level).
    fn body(&mut self, top: bool) -> Result<Body, String> {
        let mut body = Body::default();
        loop {
            self.skip_separators();
            match self.peek().cloned() {
                None if top => return Ok(body),
                None => return Err("unclosed block".into()),
                Some(Tok::Close) if !top => {
                    self.pos += 1;
                    return Ok(body);
                }
                Some(Tok::Word(name)) => {
                    self.pos += 1;
                    if self.peek() == Some(&Tok::Eq) {
                        self.pos += 1;
                        let value = self.value()?;
                        body.attrs.push((name, value));
                    } else {
                        let mut labels = Vec::new();
                        loop {
                            match self.peek().cloned() {
                                Some(Tok::Str(s)) | Some(Tok::Word(s)) => {
                                    labels.push(s);
                                    self.pos += 1;
                                }
                                Some(Tok::Open) => {
                                    self.pos += 1;
                                    break;
                                }
                                other => {
                                    return Err(format!(
                                        "expected `{{` after `{name}`, found {other:?}"
                                    ))
                                }
                            }
                        }
                        let inner = self.body(false)?;
                        body.blocks.push(Block {
                            kind: name,
                            labels,
                            body: inner,
                        });
                    }
                }
                Some(Tok::Str(name)) if !top => {
                    // A quoted key inside an object.
                    self.pos += 1;
                    if self.peek() == Some(&Tok::Eq) {
                        self.pos += 1;
                        let value = self.value()?;
                        body.attrs.push((name, value));
                    } else {
                        return Err(format!("expected `=` after \"{name}\""));
                    }
                }
                other => return Err(format!("unexpected {other:?}")),
            }
        }
    }

    /// An attribute value. A lone string or `{ ... }` object of attributes
    /// is kept; any other expression is skipped to the end of the attribute.
    fn value(&mut self) -> Result<Value, String> {
        match self.peek().cloned() {
            Some(Tok::Open) => {
                let start = self.pos;
                self.pos += 1;
                if let Ok(inner) = self.body(false) {
                    if inner.blocks.is_empty()
                        && matches!(
                            self.peek(),
                            None | Some(Tok::Newline | Tok::Comma | Tok::Close)
                        )
                    {
                        return Ok(Value::Object(inner.attrs));
                    }
                }
                // A `for` expression or an object used in an expression.
                self.pos = start;
            }
            Some(Tok::Str(s))
                if matches!(
                    self.toks.get(self.pos + 1),
                    None | Some(Tok::Newline | Tok::Comma | Tok::Close)
                ) =>
            {
                self.pos += 1;
                return Ok(Value::Str(s));
            }
            _ => {}
        }
        // Skip an expression: stop at a newline, comma or `}` at depth 0.
        let mut depth = 0i32;
        while let Some(tok) = self.peek() {
            match tok {
                Tok::Newline | Tok::Comma | Tok::Close if depth == 0 => break,
                Tok::Open | Tok::OpenB => depth += 1,
                Tok::Close | Tok::CloseB => depth -= 1,
                _ => {}
            }
            self.pos += 1;
        }
        if depth != 0 {
            return Err("unbalanced brackets".into());
        }
        Ok(Value::Other)
    }
}

fn parse(text: &str) -> Result<Body, String> {
    // A list or call can span lines. Drop newlines inside brackets so the
    // parser can treat a newline at depth 0 as the end of an attribute.
    let mut toks = Vec::new();
    let mut depth = 0i32;
    for tok in tokenize(text)? {
        match tok {
            Tok::OpenB => depth += 1,
            Tok::CloseB => depth -= 1,
            Tok::Newline if depth > 0 => continue,
            _ => {}
        }
        toks.push(tok);
    }
    let mut parser = Parser { toks, pos: 0 };
    parser.body(true)
}

/// `1.2.3`, `= 1.2.3`, `1.2.3-beta.1`: one release, nothing else.
fn is_exact_version(constraint: &str) -> bool {
    let v = constraint.trim();
    let v = v.strip_prefix('=').map(str::trim).unwrap_or(v);
    let (core, pre) = match v.split_once(['-', '+']) {
        Some((core, rest)) => (core, Some(rest)),
        None => (v, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        && pre.is_none_or(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        })
}

fn attr<'a>(attrs: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn str_attr<'a>(attrs: &'a [(String, Value)], name: &str) -> Option<&'a str> {
    match attr(attrs, name) {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

/// The directory a file sits in, with a trailing `/` (or `""` at the root).
pub(crate) fn dir_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "",
    }
}

/// Resolve `./x` or `../x` against `dir`. `None` if it leaves the repository.
fn resolve(dir: &str, source: &str) -> Option<String> {
    let source = source.split("//").next().unwrap_or(source);
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in source.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    Some(if parts.is_empty() {
        String::new()
    } else {
        format!("{}/", parts.join("/"))
    })
}

/// Registry module address: `ns/name/system`, optionally behind a hostname,
/// optionally with a `//subdir`.
fn is_registry_source(source: &str) -> bool {
    if source.contains("::") || source.contains('?') {
        return false;
    }
    let addr = source.split("//").next().unwrap_or(source);
    let parts: Vec<&str> = addr.split('/').collect();
    let ok = |p: &str| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    match parts.as_slice() {
        [ns, name, system] => ok(ns) && ok(name) && ok(system),
        [host, ns, name, system] => {
            host.contains('.')
                && !matches!(*host, "github.com" | "bitbucket.org")
                && ok(ns)
                && ok(name)
                && ok(system)
        }
        _ => false,
    }
}

fn is_git_source(source: &str) -> bool {
    source.starts_with("git::")
        || source.starts_with("github.com/")
        || source.starts_with("bitbucket.org/")
        || source.starts_with("git@")
}

/// The `ref=` query parameter of a git module source.
fn git_ref(source: &str) -> Option<&str> {
    let (_, query) = source.split_once('?')?;
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix("ref="))
        .map(|r| r.split("//").next().unwrap_or(r))
}

fn is_commit(r: &str) -> bool {
    (r.len() == 40 || r.len() == 64) && r.chars().all(|c| c.is_ascii_hexdigit())
}

fn advisory(file: &str, message: String) -> Finding {
    Finding::new(Severity::Warn, file, message)
}

/// Read one `.tf`/`.tofu` file: provider and module pins become advisory
/// findings, and the cross-file facts come back for the lock-file check.
pub(crate) fn scan_file(file: &str, text: &str, findings: &mut Vec<Finding>) -> TfFile {
    let mut out = TfFile::default();
    let body = match parse(text) {
        Ok(body) => body,
        Err(err) => {
            findings.push(advisory(
                file,
                format!("could not read this Terraform file ({err}); its provider and module pins were not assessed"),
            ));
            return out;
        }
    };
    for block in &body.blocks {
        match block.kind.as_str() {
            "terraform" => {
                for inner in &block.body.blocks {
                    match inner.kind.as_str() {
                        "backend" | "cloud" => out.root_candidate = true,
                        "required_providers" => {
                            out.root_candidate = true;
                            for (name, value) in &inner.body.attrs {
                                provider_pin(file, name, value, findings);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "module" => {
                let name = block.labels.first().map(String::as_str).unwrap_or("?");
                module_pin(file, name, &block.body.attrs, &mut out, findings);
            }
            _ => {}
        }
    }
    out
}

fn provider_pin(file: &str, name: &str, value: &Value, findings: &mut Vec<Finding>) {
    let version = match value {
        Value::Object(fields) => match attr(fields, "version") {
            Some(Value::Str(v)) => Some(v.as_str()),
            Some(_) => {
                findings.push(advisory(
                    file,
                    format!("provider `{name}`: version is not a literal string; pin one release, e.g. `version = \"5.31.0\"`"),
                ));
                return;
            }
            None => None,
        },
        // The legacy shorthand `aws = "~> 5.0"` is a version constraint.
        Value::Str(v) => Some(v.as_str()),
        Value::Other => {
            findings.push(advisory(
                file,
                format!("provider `{name}`: requirement could not be read; its version pin was not assessed"),
            ));
            return;
        }
    };
    match version {
        None => findings.push(advisory(
            file,
            format!(
                "provider `{name}` has no version constraint — `terraform init -upgrade` or a \
                 missing lock file takes whatever release is newest; pin one release, e.g. \
                 `version = \"5.31.0\"`"
            ),
        )),
        Some(v) if !is_exact_version(v) => findings.push(advisory(
            file,
            format!(
                "provider `{name}` allows a range (`{v}`) — `terraform init -upgrade` or a \
                 missing lock file can move to a new release; pin one release, e.g. \
                 `version = \"5.31.0\"`"
            ),
        )),
        Some(_) => {}
    }
}

fn module_pin(
    file: &str,
    name: &str,
    attrs: &[(String, Value)],
    out: &mut TfFile,
    findings: &mut Vec<Finding>,
) {
    let Some(source) = str_attr(attrs, "source") else {
        findings.push(advisory(
            file,
            format!("module `{name}`: source could not be read; its pin was not assessed"),
        ));
        return;
    };
    if source.starts_with("./") || source.starts_with("../") {
        if let Some(dir) = resolve(dir_of(file), source) {
            out.local_sources.push(dir);
        }
        return;
    }
    if is_registry_source(source) {
        match attr(attrs, "version") {
            Some(Value::Str(v)) if is_exact_version(v) => {}
            Some(Value::Str(v)) => findings.push(advisory(
                file,
                format!(
                    "module `{name}` (`{source}`) allows a range (`{v}`) — the lock file does not \
                     cover modules, so pin one release, e.g. `version = \"1.2.3\"`"
                ),
            )),
            _ => findings.push(advisory(
                file,
                format!(
                    "module `{name}` (`{source}`) has no exact version — the lock file does not \
                     cover modules, so pin one release, e.g. `version = \"1.2.3\"`"
                ),
            )),
        }
        return;
    }
    if is_git_source(source) {
        match git_ref(source) {
            Some(r) if is_commit(r) => {}
            Some(r) => findings.push(advisory(
                file,
                format!(
                    "module `{name}` is fetched from git at `ref={r}`, a branch or tag that can \
                     move — pin `?ref=` to the full commit SHA"
                ),
            )),
            None => findings.push(advisory(
                file,
                format!(
                    "module `{name}` is fetched from git with no `?ref=` — it takes the default \
                     branch on every init; pin `?ref=` to the full commit SHA"
                ),
            )),
        }
        return;
    }
    findings.push(advisory(
        file,
        format!(
            "module `{name}` is fetched from `{source}`, which Terraform records no version or \
             checksum for — use a registry version or a git commit, or vendor it"
        ),
    ));
}

/// Hash coverage of a committed lock file. One `h1:` hash per provider means
/// the lock was written on one platform, so CI on another OS re-resolves; no
/// `zh:` hash means the registry's signed checksum list was not recorded.
pub(crate) fn lock_notes(path: &str, text: &str) -> Vec<String> {
    let mut notes = Vec::new();
    let mut current: Option<(String, usize, usize)> = None;
    let finish = |entry: Option<(String, usize, usize)>, notes: &mut Vec<String>| {
        if let Some((provider, h1, zh)) = entry {
            if zh == 0 {
                notes.push(format!(
                    "{path}: provider `{provider}` has no `zh:` hashes (the registry's signed \
                     checksums); run `terraform providers lock` to record them"
                ));
            }
            if h1 <= 1 {
                notes.push(format!(
                    "{path}: provider `{provider}` has `h1:` hashes for one platform only; run \
                     `terraform providers lock -platform=linux_amd64 -platform=darwin_arm64` \
                     (and any other OS you run on) so init elsewhere verifies instead of resolving"
                ));
            }
        }
    };
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("provider \"") {
            finish(current.take(), &mut notes);
            let name = rest.split('"').next().unwrap_or(rest).to_string();
            current = Some((name, 0, 0));
        } else if let Some((_, h1, zh)) = current.as_mut() {
            if t.starts_with("\"h1:") {
                *h1 += 1;
            } else if t.starts_with("\"zh:") {
                *zh += 1;
            }
        }
    }
    finish(current.take(), &mut notes);
    notes
}

/// `terraform init` / `tofu init` in a script. `-upgrade` is an advisory
/// finding everywhere; a CI init without `-lockfile=readonly` is a note.
pub(crate) fn audit_init(
    file: &str,
    context: &str,
    script: &str,
    ci: bool,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) {
    let joined = script.replace("\\\n", " ");
    for line in joined.lines() {
        let words: Vec<&str> = line
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')'))
            .filter(|w| !w.is_empty())
            .collect();
        for (i, w) in words.iter().enumerate() {
            let tool = w.rsplit('/').next().unwrap_or(w);
            if tool != "terraform" && tool != "tofu" {
                continue;
            }
            // Global options (`-chdir=dir`) may come before the subcommand.
            let mut j = i + 1;
            while words.get(j).is_some_and(|a| a.starts_with('-')) {
                j += 1;
            }
            if words.get(j) != Some(&"init") {
                continue;
            }
            let args: Vec<&str> = words[j + 1..]
                .iter()
                .take_while(|a| a.starts_with('-'))
                .copied()
                .collect();
            if args
                .iter()
                .any(|a| *a == "-upgrade" || *a == "--upgrade" || *a == "-upgrade=true")
            {
                findings.push(advisory(
                    file,
                    format!(
                        "{context}: `{tool} init -upgrade` ignores the lock file and takes the \
                         newest provider release the constraints allow — drop `-upgrade` and \
                         update providers in a reviewed lock-file change"
                    ),
                ));
            } else if ci
                && !args
                    .iter()
                    .any(|a| *a == "-lockfile=readonly" || *a == "--lockfile=readonly")
            {
                notes.push(format!(
                    "{file}: {context}: `{tool} init` without `-lockfile=readonly` can rewrite \
                     the lock file in CI; add `-lockfile=readonly` so init only verifies \
                     checksums against the committed lock"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(text: &str) -> (Vec<Finding>, TfFile) {
        let mut f = Vec::new();
        let tf = scan_file("infra/main.tf", text, &mut f);
        (f, tf)
    }

    #[test]
    fn exact_versions_are_one_release() {
        for v in ["5.31.0", "= 5.31.0", "=5.31.0", "1.0.0-beta.2"] {
            assert!(is_exact_version(v), "{v}");
        }
        for v in [
            "~> 5.31",
            "~> 5.31.0",
            ">= 5.0",
            "5.31",
            "5.31.0, < 6.0",
            "",
            "latest",
        ] {
            assert!(!is_exact_version(v), "{v}");
        }
    }

    #[test]
    fn provider_ranges_and_missing_versions_are_advisory() {
        let (f, tf) = scan(
            r#"
terraform {
  required_version = ">= 1.6"   # the CLI, not a provider
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = { source = "hashicorp/random", version = "3.6.0" }
    null = {
      source = "hashicorp/null"
    }
    tls = ">= 4.0"
  }
}
"#,
        );
        assert!(tf.root_candidate);
        let msgs: Vec<&str> = f.iter().map(|x| x.message.as_str()).collect();
        assert_eq!(f.len(), 3, "{msgs:?}");
        assert!(f.iter().all(|x| x.severity == Severity::Warn));
        assert!(msgs[0].contains("`aws` allows a range (`~> 5.0`)"));
        assert!(msgs[1].contains("`null` has no version constraint"));
        assert!(msgs[2].contains("`tls` allows a range"));
    }

    #[test]
    fn modules_need_an_exact_version_or_a_commit() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let text = format!(
            r#"
module "vpc" {{
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.8.1"
}}
module "eks" {{
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.0"
}}
module "s3" {{
  source = "app.terraform.io/acme/s3/aws"
}}
module "pinned" {{
  source = "git::https://example.com/net.git//modules/a?ref={sha}"
}}
module "branch" {{
  source = "github.com/acme/net?ref=main"
}}
module "floating" {{
  source = "git::ssh://git@example.com/net.git"
}}
module "zip" {{
  source = "https://example.com/m.zip"
}}
module "local" {{
  source = "../modules/net"
  tags   = {{ for k, v in var.tags : k => "${{v}}" }}
}}
"#
        );
        let mut f = Vec::new();
        let tf = scan_file("envs/prod/main.tf", &text, &mut f);
        let msgs: Vec<&str> = f.iter().map(|x| x.message.as_str()).collect();
        assert_eq!(f.len(), 5, "{msgs:?}");
        assert!(msgs[0].contains("module `eks`") && msgs[0].contains("range"));
        assert!(msgs[1].contains("module `s3`") && msgs[1].contains("no exact version"));
        assert!(msgs[2].contains("module `branch`") && msgs[2].contains("ref=main"));
        assert!(msgs[3].contains("module `floating`") && msgs[3].contains("no `?ref=`"));
        assert!(msgs[4].contains("module `zip`"));
        assert_eq!(tf.local_sources, vec!["envs/modules/net/".to_string()]);
        assert!(!tf.root_candidate);
    }

    #[test]
    fn comments_heredocs_and_interpolations_do_not_confuse_the_reader() {
        let (f, tf) = scan(
            r#"
/* module "x" { source = "a/b/c" } */
// module "y" { source = "a/b/c" }
locals {
  policy = <<-EOT
    { "module": "z" }
  EOT
  name = "${var.prefix}-${lookup(var.m, "k", "}")}"
  list = [
    "a",
    "b",
  ]
}
terraform {
  backend "s3" {}
}
"#,
        );
        assert!(f.is_empty(), "{f:?}");
        assert!(tf.root_candidate);
    }

    #[test]
    fn unreadable_files_are_not_clean() {
        let (f, _) = scan("module \"x\" {\n  source = \"a/b/c\"\n");
        assert_eq!(f.len(), 1);
        assert!(f[0].message.contains("not assessed"));
    }

    #[test]
    fn lock_files_report_single_platform_and_missing_zh_hashes() {
        let full = r#"
provider "registry.terraform.io/hashicorp/aws" {
  version     = "5.31.0"
  constraints = "5.31.0"
  hashes = [
    "h1:aaa=",
    "h1:bbb=",
    "zh:111",
    "zh:222",
  ]
}
"#;
        assert!(lock_notes("x/.terraform.lock.hcl", full).is_empty());
        let thin = r#"
provider "registry.terraform.io/hashicorp/aws" {
  version = "5.31.0"
  hashes = [
    "h1:aaa=",
  ]
}
"#;
        let notes = lock_notes("x/.terraform.lock.hcl", thin);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("no `zh:` hashes"));
        assert!(notes[1].contains("one platform"));
    }

    #[test]
    fn init_upgrade_is_advisory_and_ci_init_wants_readonly() {
        let mut f = Vec::new();
        let mut n = Vec::new();
        audit_init(
            "w.yml",
            "job `plan`",
            "terraform -chdir=infra init -upgrade\nterraform plan\n",
            true,
            &mut f,
            &mut n,
        );
        assert_eq!(f.len(), 1);
        assert!(f[0].message.contains("init -upgrade"));
        assert!(n.is_empty());

        let (mut f, mut n) = (Vec::new(), Vec::new());
        audit_init(
            "w.yml",
            "job",
            "tofu init -input=false",
            true,
            &mut f,
            &mut n,
        );
        assert!(f.is_empty());
        assert_eq!(n.len(), 1);
        assert!(n[0].contains("-lockfile=readonly"));

        let (mut f, mut n) = (Vec::new(), Vec::new());
        audit_init(
            "w.yml",
            "job",
            "cd infra && terraform init \\\n  -input=false \\\n  -lockfile=readonly\n",
            true,
            &mut f,
            &mut n,
        );
        assert!(f.is_empty() && n.is_empty(), "{f:?} {n:?}");

        // A script outside CI gets only the -upgrade check.
        let (mut f, mut n) = (Vec::new(), Vec::new());
        audit_init("s.sh", "script", "terraform init\n", false, &mut f, &mut n);
        assert!(f.is_empty() && n.is_empty());
    }
}
