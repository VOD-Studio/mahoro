//! Deterministic third-party module importer & compiler translating Surge `.sgmodule`,
//! Loon `.plugin`, and Stash YAML overrides into Mahoro kernel-native MITM, rewrite,
//! Map Local, routing rule, host, and script definitions (ADR-017).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Supported third-party module source formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModuleFormat {
    Sgmodule,
    LoonPlugin,
    StashOverride,
}

impl ModuleFormat {
    /// Parses an explicit `format:` override case-insensitively.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sgmodule"
            | "surge"
            | "surge-module"
            | "srmodule"
            | "module"
            | "shadowrocket"
            | "shadowrocket-module" => Ok(Self::Sgmodule),
            "plugin" | "loon" | "loon-plugin" | "lpx" => Ok(Self::LoonPlugin),
            "stash" | "stash-override" | "stoverride" | "yaml" | "yml" => Ok(Self::StashOverride),
            other => Err(format!(
                "unsupported module format {other:?} (expected sgmodule, plugin, or stash)"
            )),
        }
    }

    /// Returns the canonical format identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sgmodule => "sgmodule",
            Self::LoonPlugin => "plugin",
            Self::StashOverride => "stash",
        }
    }

    /// Detects the module format from an optional file path/URL hint and raw content.
    #[must_use]
    pub fn detect(path_hint: Option<&str>, content: &str) -> Self {
        if let Some(hint) = path_hint {
            let clean = hint
                .split(['?', '#'])
                .next()
                .unwrap_or(hint)
                .to_ascii_lowercase();
            if clean.ends_with(".sgmodule")
                || clean.ends_with(".srmodule")
                || clean.ends_with(".module")
            {
                return Self::Sgmodule;
            }
            if clean.ends_with(".plugin") || clean.ends_with(".lpx") {
                return Self::LoonPlugin;
            }
            if clean.ends_with(".stoverride") || clean.ends_with(".yaml") || clean.ends_with(".yml")
            {
                return Self::StashOverride;
            }
        }

        let content = content.strip_prefix('\u{feff}').unwrap_or(content);
        let mut has_ini_section = false;
        let mut has_sg_markers = false;
        let mut has_loon_markers = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                has_ini_section = true;
                let lower = trimmed.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "[url rewrite]" | "[header rewrite]" | "[body rewrite]" | "[map local]"
                ) {
                    has_sg_markers = true;
                } else if lower == "[rewrite]" || lower == "[argument]" {
                    has_loon_markers = true;
                }
            } else if trimmed.contains("%APPEND%") || trimmed.contains("%INSERT%") {
                has_sg_markers = true;
            } else if trimmed.contains("tag=")
                && (trimmed.starts_with("http-request ")
                    || trimmed.starts_with("http-response ")
                    || trimmed.starts_with("cron "))
            {
                has_loon_markers = true;
            }
        }

        if has_sg_markers {
            return Self::Sgmodule;
        }
        if has_loon_markers {
            return Self::LoonPlugin;
        }
        if !has_ini_section {
            // Check whether content looks like YAML (`key: ...`).
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if trimmed.contains(':') && !trimmed.starts_with('[') {
                    return Self::StashOverride;
                }
                break;
            }
        }
        Self::Sgmodule
    }
}

/// Non-fatal diagnostic emitted when a module contains an unsupported section or directive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleWarning {
    pub module: String,
    pub line: usize,
    pub directive: String,
    pub reason: String,
}

/// Native HTTP rewrite rule emitted by a compiled module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledModuleRewrite {
    pub id: String,
    pub name: String,
    pub tag: Option<String>,
    pub pattern: String,
    pub action: String,
    pub target: Option<String>,
    pub header: Option<String>,
    pub header_op: Option<String>,
    pub value: Option<String>,
    pub body_pattern: Option<String>,
    pub replacement: Option<String>,
}

/// Native Map Local rule emitted by a compiled module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledModuleMapLocal {
    pub id: String,
    pub name: String,
    pub tag: Option<String>,
    pub pattern: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub body_base64: Option<String>,
    pub data_url: Option<String>,
}

/// Native script rule emitted by a compiled module.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompiledModuleScript {
    pub name: String,
    pub script_type: String,
    pub enabled: bool,
    pub url_match: String,
    pub cron: Option<String>,
    pub event: Option<String>,
    pub script_path: Option<String>,
    pub code: Option<String>,
    pub argument: String,
    pub timeout_secs: Option<f64>,
    pub requires_body: bool,
    pub max_size: Option<usize>,
    pub binary_body_mode: bool,
    pub compat: Option<String>,
}

/// Deterministic compilation output of a `.sgmodule`, `.plugin`, or Stash YAML override.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompiledModule {
    pub name: String,
    pub description: Option<String>,
    pub format: ModuleFormat,
    pub default_arguments: BTreeMap<String, String>,
    pub resolved_arguments: BTreeMap<String, String>,
    pub mitm_hostname_insert: Vec<String>,
    pub mitm_hostnames: Vec<String>,
    pub force_http_engine_hosts: Vec<String>,
    pub rewrites: Vec<CompiledModuleRewrite>,
    pub map_locals: Vec<CompiledModuleMapLocal>,
    pub scripts: Vec<CompiledModuleScript>,
    pub rules: Vec<String>,
    pub hosts: BTreeMap<String, String>,
    pub warnings: Vec<ModuleWarning>,
}

impl CompiledModule {
    fn new(name: String, format: ModuleFormat) -> Self {
        Self {
            name,
            description: None,
            format,
            default_arguments: BTreeMap::new(),
            resolved_arguments: BTreeMap::new(),
            mitm_hostname_insert: Vec::new(),
            mitm_hostnames: Vec::new(),
            force_http_engine_hosts: Vec::new(),
            rewrites: Vec::new(),
            map_locals: Vec::new(),
            scripts: Vec::new(),
            rules: Vec::new(),
            hosts: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }

    fn warn(&mut self, line: usize, directive: impl Into<String>, reason: impl Into<String>) {
        self.warnings.push(ModuleWarning {
            module: self.name.clone(),
            line,
            directive: directive.into(),
            reason: reason.into(),
        });
    }

    /// Appends a compiled script, deterministically suffixing duplicate names (`#2`, `#3`, ...)
    /// so real-world Surge/Shadowrocket modules that reuse one script name across multiple URL
    /// patterns pass downstream unique-name validation.
    fn push_script(&mut self, mut script: CompiledModuleScript) {
        if self
            .scripts
            .iter()
            .any(|existing| existing.name == script.name)
        {
            let base = script.name.clone();
            let mut suffix = 2usize;
            loop {
                let candidate = format!("{base}#{suffix}");
                if !self
                    .scripts
                    .iter()
                    .any(|existing| existing.name == candidate)
                {
                    script.name = candidate;
                    break;
                }
                suffix += 1;
            }
        }
        self.scripts.push(script);
    }

    /// Renders a human-auditable kernel-native YAML summary for `mahoro module inspect`.
    #[must_use]
    pub fn render_native_yaml(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# module: {}", self.name);
        let _ = writeln!(out, "# format: {}", self.format.as_str());
        if let Some(desc) = &self.description {
            let _ = writeln!(out, "# desc: {desc}");
        }
        if !self.resolved_arguments.is_empty() {
            let _ = writeln!(out, "# arguments:");
            for (k, v) in &self.resolved_arguments {
                let _ = writeln!(out, "#   {k}: {v}");
            }
        }

        if !self.mitm_hostname_insert.is_empty() || !self.mitm_hostnames.is_empty() {
            let _ = writeln!(out, "mitm:");
            let _ = writeln!(out, "  hostname:");
            for h in self
                .mitm_hostname_insert
                .iter()
                .chain(self.mitm_hostnames.iter())
            {
                let _ = writeln!(out, "    - {}", yaml_quote(h));
            }
        }

        if !self.force_http_engine_hosts.is_empty() {
            let _ = writeln!(out, "http-engine:");
            let _ = writeln!(out, "  hostname:");
            for h in &self.force_http_engine_hosts {
                let _ = writeln!(out, "    - {}", yaml_quote(h));
            }
        }

        if !self.rewrites.is_empty() {
            let _ = writeln!(out, "rewrite:");
            for r in &self.rewrites {
                let _ = writeln!(out, "  - id: {}", yaml_quote(&r.id));
                let _ = writeln!(out, "    match: {}", yaml_quote(&r.pattern));
                let _ = writeln!(out, "    action: {}", yaml_quote(&r.action));
                if let Some(target) = &r.target {
                    let _ = writeln!(out, "    target: {}", yaml_quote(target));
                }
                if let Some(header) = &r.header {
                    let _ = writeln!(out, "    header: {}", yaml_quote(header));
                }
                if let Some(op) = &r.header_op {
                    let _ = writeln!(out, "    op: {}", yaml_quote(op));
                }
                if let Some(val) = &r.value {
                    let _ = writeln!(out, "    value: {}", yaml_quote(val));
                }
                if let Some(pat) = &r.body_pattern {
                    let _ = writeln!(out, "    pattern: {}", yaml_quote(pat));
                }
                if let Some(rep) = &r.replacement {
                    let _ = writeln!(out, "    replacement: {}", yaml_quote(rep));
                }
            }
        }

        if !self.map_locals.is_empty() {
            let _ = writeln!(out, "map-local:");
            for m in &self.map_locals {
                let _ = writeln!(out, "  - id: {}", yaml_quote(&m.id));
                let _ = writeln!(out, "    match: {}", yaml_quote(&m.pattern));
                let _ = writeln!(out, "    status: {}", m.status);
                if let Some(ct) = &m.content_type {
                    let _ = writeln!(out, "    content-type: {}", yaml_quote(ct));
                }
                if !m.headers.is_empty() {
                    let _ = writeln!(out, "    headers:");
                    for (k, v) in &m.headers {
                        let _ = writeln!(out, "      {}: {}", yaml_quote(k), yaml_quote(v));
                    }
                }
                if let Some(body) = &m.body {
                    let _ = writeln!(out, "    body: {}", yaml_quote(body));
                }
                if let Some(b64) = &m.body_base64 {
                    let _ = writeln!(out, "    body-base64: {}", yaml_quote(b64));
                }
                if let Some(url) = &m.data_url {
                    let _ = writeln!(out, "    data-url: {}", yaml_quote(url));
                }
            }
        }

        if !self.scripts.is_empty() {
            let _ = writeln!(out, "scripts:");
            for s in &self.scripts {
                let _ = writeln!(out, "  - name: {}", yaml_quote(&s.name));
                let _ = writeln!(out, "    type: {}", yaml_quote(&s.script_type));
                if !s.enabled {
                    let _ = writeln!(out, "    enabled: false");
                }
                if !s.url_match.is_empty() {
                    let _ = writeln!(out, "    match: {}", yaml_quote(&s.url_match));
                }
                if let Some(cron) = &s.cron {
                    let _ = writeln!(out, "    cron: {}", yaml_quote(cron));
                }
                if let Some(ev) = &s.event {
                    let _ = writeln!(out, "    event: {}", yaml_quote(ev));
                }
                if let Some(path) = &s.script_path {
                    let _ = writeln!(out, "    script-path: {}", yaml_quote(path));
                }
                if s.requires_body {
                    let _ = writeln!(out, "    requires-body: true");
                }
                if s.binary_body_mode {
                    let _ = writeln!(out, "    binary-body-mode: true");
                }
                if let Some(ms) = s.max_size {
                    let _ = writeln!(out, "    max-size: {ms}");
                }
                if let Some(t) = s.timeout_secs {
                    let _ = writeln!(out, "    timeout: {t}");
                }
                if !s.argument.is_empty() {
                    let _ = writeln!(out, "    argument: {}", yaml_quote(&s.argument));
                }
            }
        }

        if !self.hosts.is_empty() {
            let _ = writeln!(out, "hosts:");
            for (k, v) in &self.hosts {
                let _ = writeln!(out, "  {}: {}", yaml_quote(k), yaml_quote(v));
            }
        }

        if !self.rules.is_empty() {
            let _ = writeln!(out, "rules:");
            for r in &self.rules {
                let _ = writeln!(out, "  - {}", yaml_quote(r));
            }
        }

        if !self.warnings.is_empty() {
            let _ = writeln!(out, "warnings:");
            for w in &self.warnings {
                let _ = writeln!(out, "  - line {}: [{}] {}", w.line, w.directive, w.reason);
            }
        }

        out
    }
}

/// Base64 of the canonical 43-byte 1x1 transparent GIF (`mahoro_mitm::rewrite::TINY_GIF_1X1`).
const TINY_GIF_BASE64: &str = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

/// Compiles a `.sgmodule`, `.plugin`, or Stash YAML override into a [`CompiledModule`].
pub fn compile_module(
    module_name_hint: &str,
    path_hint: Option<&str>,
    content: &str,
    explicit_format: Option<ModuleFormat>,
    user_arguments: &BTreeMap<String, String>,
) -> Result<CompiledModule, String> {
    if content.trim().is_empty() {
        return Err("module content is empty".to_owned());
    }
    let format = explicit_format.unwrap_or_else(|| ModuleFormat::detect(path_hint, content));
    match format {
        ModuleFormat::Sgmodule => compile_sgmodule(module_name_hint, content, user_arguments),
        ModuleFormat::LoonPlugin => compile_loon_plugin(module_name_hint, content, user_arguments),
        ModuleFormat::StashOverride => {
            compile_stash_override(module_name_hint, content, user_arguments)
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Surge .sgmodule compiler
// ---------------------------------------------------------------------------

fn compile_sgmodule(
    name_hint: &str,
    content: &str,
    user_args: &BTreeMap<String, String>,
) -> Result<CompiledModule, String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut out = CompiledModule::new(name_hint.to_owned(), ModuleFormat::Sgmodule);

    // First pass: extract header metadata (`#!name`, `#!desc`, `#!arguments`).
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("#!")
            && let Some((k, v)) = rest.split_once('=')
        {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "name" if !val.is_empty() => out.name = val.to_owned(),
                "desc" if !val.is_empty() => out.description = Some(val.to_owned()),
                "arguments" => parse_default_arguments(val, &mut out.default_arguments),
                _ => {}
            }
        }
    }
    out.resolved_arguments = merge_arguments(&out.default_arguments, user_args);

    let mut section = String::new();
    let mut rewrite_seq = 0usize;
    let mut map_seq = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }
        // Interpolate `{{{arg}}}` before evaluating comment prefixes or `[Section]` headers
        // because real Surge/Shadowrocket modules toggle directives/sections via argument values
        // such as `# ...` or `[General]`.
        let interpolated = interpolate_args(trimmed, &out.resolved_arguments, true);
        for sub_line in interpolated.lines() {
            let line = sub_line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with(';')
                || line.starts_with("//")
            {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if !matches!(
                    section.as_str(),
                    "general"
                        | "mitm"
                        | "url rewrite"
                        | "header rewrite"
                        | "body rewrite"
                        | "map local"
                        | "rule"
                        | "host"
                        | "script"
                ) {
                    out.warn(
                        line_no,
                        line,
                        format!("unsupported Surge module section [{section}]"),
                    );
                }
                continue;
            }

            match section.as_str() {
                "" => {
                    out.warn(line_no, line, "directive outside any [Section] header");
                }
                "general" => parse_sg_general_line(&mut out, line_no, line),
                "mitm" => parse_mitm_line(&mut out, line_no, line),
                "url rewrite" => {
                    parse_url_rewrite_line(&mut out, line_no, line, &mut rewrite_seq, false)
                }
                "header rewrite" => {
                    parse_header_rewrite_line(&mut out, line_no, line, &mut rewrite_seq)
                }
                "body rewrite" => {
                    parse_body_rewrite_line(&mut out, line_no, line, &mut rewrite_seq)
                }
                "map local" => parse_map_local_line(&mut out, line_no, line, &mut map_seq),
                "rule" => parse_rule_line(&mut out, line_no, line, &mut rewrite_seq),
                "host" => parse_host_line(&mut out, line_no, line),
                "script" => parse_sg_script_line(&mut out, line_no, line),
                _ => {
                    // Already warned on section header.
                }
            }
        }
    }

    Ok(out)
}

fn parse_sg_general_line(out: &mut CompiledModule, line_no: usize, line: &str) {
    let Some((k, v)) = line.split_once('=') else {
        out.warn(line_no, line, "malformed [General] directive");
        return;
    };
    let key = k.trim().to_ascii_lowercase();
    if key == "force-http-engine-hosts" {
        let (_, hosts) = split_mitm_host_directive(v);
        out.force_http_engine_hosts.extend(hosts);
    } else {
        out.warn(
            line_no,
            line,
            format!("unsupported [General] setting {key:?}"),
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Loon .plugin compiler
// ---------------------------------------------------------------------------

fn compile_loon_plugin(
    name_hint: &str,
    content: &str,
    user_args: &BTreeMap<String, String>,
) -> Result<CompiledModule, String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut out = CompiledModule::new(name_hint.to_owned(), ModuleFormat::LoonPlugin);

    // First pass: extract `#!` metadata and `[Argument]` defaults.
    let mut in_argument_section = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("#!") {
            if let Some((k, v)) = rest.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                match key.as_str() {
                    "name" if !val.is_empty() => out.name = val.to_owned(),
                    "desc" if !val.is_empty() => out.description = Some(val.to_owned()),
                    "arguments" => parse_default_arguments(val, &mut out.default_arguments),
                    _ => {}
                }
            }
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_argument_section = trimmed[1..trimmed.len() - 1]
                .trim()
                .eq_ignore_ascii_case("argument");
            continue;
        }
        if in_argument_section
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && let Some((k, v)) = trimmed.split_once('=')
        {
            // Loon `[Argument]` line: `key = switch|input|select, default, ...`
            let parts = split_csv_respecting_quotes(v);
            if parts.len() >= 2 {
                let default_val = unquote(parts[1].trim());
                out.default_arguments
                    .insert(k.trim().to_owned(), default_val);
            }
        }
    }
    out.resolved_arguments = merge_arguments(&out.default_arguments, user_args);

    let mut section = String::new();
    let mut rewrite_seq = 0usize;
    let mut map_seq = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }
        if section == "argument" && !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
            continue;
        }
        let interpolated = interpolate_args(trimmed, &out.resolved_arguments, false);
        for sub_line in interpolated.lines() {
            let line = sub_line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with(';')
                || line.starts_with("//")
            {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if !matches!(
                    section.as_str(),
                    "argument"
                        | "mitm"
                        | "rewrite"
                        | "url rewrite"
                        | "header rewrite"
                        | "body rewrite"
                        | "map local"
                        | "rule"
                        | "host"
                        | "script"
                ) {
                    out.warn(
                        line_no,
                        line,
                        format!("unsupported Loon plugin section [{section}]"),
                    );
                }
                continue;
            }

            if section == "argument" {
                continue;
            }
            match section.as_str() {
                "" => {
                    out.warn(line_no, line, "directive outside any [Section] header");
                }
                "mitm" => parse_mitm_line(&mut out, line_no, line),
                "rewrite" | "url rewrite" => {
                    parse_loon_rewrite_line(&mut out, line_no, line, &mut rewrite_seq, &mut map_seq)
                }
                "header rewrite" => {
                    parse_header_rewrite_line(&mut out, line_no, line, &mut rewrite_seq)
                }
                "body rewrite" => {
                    parse_body_rewrite_line(&mut out, line_no, line, &mut rewrite_seq)
                }
                "map local" => parse_map_local_line(&mut out, line_no, line, &mut map_seq),
                "rule" => parse_rule_line(&mut out, line_no, line, &mut rewrite_seq),
                "host" => parse_host_line(&mut out, line_no, line),
                "script" => parse_loon_script_line(&mut out, line_no, line),
                _ => {}
            }
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// 3. Stash YAML Override compiler
// ---------------------------------------------------------------------------

fn compile_stash_override(
    name_hint: &str,
    content: &str,
    user_args: &BTreeMap<String, String>,
) -> Result<CompiledModule, String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let val: serde_json::Value =
        serde_saphyr::from_str(content).map_err(|e| format!("invalid Stash YAML override: {e}"))?;
    let Some(root) = val.as_object() else {
        return Err("Stash override root must be a YAML mapping".to_owned());
    };

    let name = root
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(name_hint)
        .to_owned();
    let mut out = CompiledModule::new(name, ModuleFormat::StashOverride);
    out.resolved_arguments = user_args.clone();
    if let Some(desc) = root.get("desc").and_then(|v| v.as_str()) {
        out.description = Some(desc.to_owned());
    }

    // Parse script-providers map first so `http.script` and `cron.script` can resolve URLs.
    let mut providers: HashMap<String, String> = HashMap::new();
    if let Some(sp) = root.get("script-providers").and_then(|v| v.as_object()) {
        for (pname, pval) in sp {
            if let Some(url) = pval.get("url").and_then(|v| v.as_str()) {
                providers.insert(pname.clone(), url.to_owned());
            } else {
                out.warn(
                    find_yaml_line(content, pname),
                    format!("script-providers.{pname}"),
                    "script-provider missing `url` field",
                );
            }
        }
    }

    let mut rewrite_seq = 0usize;
    let mut map_seq = 0usize;

    for (key, value) in root {
        match key.as_str() {
            "name" | "desc" | "icon" | "category" | "script-providers" => {}
            "mitm" => parse_stash_mitm(&mut out, content, value),
            "http" => {
                parse_stash_http(
                    &mut out,
                    content,
                    value,
                    &providers,
                    &mut rewrite_seq,
                    &mut map_seq,
                );
            }
            "cron" => parse_stash_cron(&mut out, content, value, &providers),
            "rules" => {
                if let Some(arr) = value.as_array() {
                    for item in arr {
                        if let Some(r) = item.as_str() {
                            let interpolated = interpolate_args(r, &out.resolved_arguments, true);
                            parse_rule_line(
                                &mut out,
                                find_yaml_line(content, r),
                                &interpolated,
                                &mut rewrite_seq,
                            );
                        }
                    }
                }
            }
            "hosts" => {
                if let Some(map) = value.as_object() {
                    for (host, target) in map {
                        if let Some(t) = target.as_str() {
                            out.hosts.insert(host.clone(), t.to_owned());
                        }
                    }
                }
            }
            other => {
                out.warn(
                    find_yaml_line(content, other),
                    other,
                    format!("unsupported Stash override key {other:?}"),
                );
            }
        }
    }

    Ok(out)
}

fn parse_stash_mitm(out: &mut CompiledModule, raw_yaml: &str, value: &serde_json::Value) {
    if let Some(arr) = value.as_array() {
        for item in arr {
            if let Some(host) = item.as_str() {
                let h = host.trim();
                if !h.is_empty() {
                    out.mitm_hostnames.push(h.to_owned());
                }
            }
        }
        return;
    }
    if let Some(obj) = value.as_object() {
        for (k, v) in obj {
            if k == "hostname" || k == "mitm" {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(host) = item.as_str() {
                            let h = host.trim();
                            if !h.is_empty() {
                                out.mitm_hostnames.push(h.to_owned());
                            }
                        }
                    }
                } else if let Some(s) = v.as_str() {
                    let (is_insert, hosts) = split_mitm_host_directive(s);
                    if is_insert {
                        out.mitm_hostname_insert.extend(hosts);
                    } else {
                        out.mitm_hostnames.extend(hosts);
                    }
                }
            } else {
                out.warn(
                    find_yaml_line(raw_yaml, k),
                    format!("mitm.{k}"),
                    format!("unsupported Stash mitm option {k:?}"),
                );
            }
        }
    }
}

fn parse_stash_http(
    out: &mut CompiledModule,
    raw_yaml: &str,
    value: &serde_json::Value,
    providers: &HashMap<String, String>,
    rewrite_seq: &mut usize,
    map_seq: &mut usize,
) {
    let Some(obj) = value.as_object() else {
        out.warn(
            find_yaml_line(raw_yaml, "http:"),
            "http",
            "`http` must be a mapping",
        );
        return;
    };
    for (k, v) in obj {
        match k.as_str() {
            "mitm" => parse_stash_mitm(out, raw_yaml, v),
            "force-http-engine" => {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(h) = item.as_str() {
                            let h = h.trim();
                            if !h.is_empty() {
                                out.force_http_engine_hosts.push(h.to_owned());
                            }
                        }
                    }
                }
            }
            "rewrite" => {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(line) = item.as_str() {
                            let line_no = find_yaml_line(raw_yaml, line);
                            let line = interpolate_args(line, &out.resolved_arguments, true);
                            parse_stash_rewrite_line(out, line_no, &line, rewrite_seq, map_seq);
                        }
                    }
                }
            }
            "script" => {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        parse_stash_script_obj(out, raw_yaml, item, providers);
                    }
                }
            }
            other => {
                out.warn(
                    find_yaml_line(raw_yaml, other),
                    format!("http.{other}"),
                    format!("unsupported Stash http option {other:?}"),
                );
            }
        }
    }
}

fn parse_stash_rewrite_line(
    out: &mut CompiledModule,
    line_no: usize,
    line: &str,
    rewrite_seq: &mut usize,
    map_seq: &mut usize,
) {
    let tokens = split_whitespace_respecting_quotes(line);
    if tokens.len() >= 3
        && matches!(
            tokens[1].to_ascii_lowercase().as_str(),
            "header-add" | "header-replace" | "header-replace-regex" | "header-del"
        )
    {
        parse_header_rewrite_line(out, line_no, line, rewrite_seq);
    } else if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("data") {
        parse_map_local_line(out, line_no, line, map_seq);
    } else {
        parse_url_rewrite_line(out, line_no, line, rewrite_seq, true);
    }
}

fn parse_stash_script_obj(
    out: &mut CompiledModule,
    raw_yaml: &str,
    item: &serde_json::Value,
    providers: &HashMap<String, String>,
) {
    let Some(obj) = item.as_object() else {
        return;
    };
    let name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_owned();
    let line_no = find_yaml_line(raw_yaml, &name);
    if name.is_empty() {
        out.warn(line_no, "http.script", "Stash script entry missing `name`");
        return;
    }
    let raw_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("request")
        .trim()
        .to_ascii_lowercase();
    let script_type = match raw_type.as_str() {
        "request" | "http-request" => "http-request".to_owned(),
        "response" | "http-response" => "http-response".to_owned(),
        "cron" => "cron".to_owned(),
        "event" => "event".to_owned(),
        other => {
            out.warn(
                line_no,
                format!("http.script.{name}"),
                format!("unsupported Stash script type {other:?}"),
            );
            return;
        }
    };
    let url_match = obj
        .get("match")
        .and_then(|v| v.as_str())
        .map(|s| interpolate_args(s, &out.resolved_arguments, true))
        .unwrap_or_default();
    let script_path = obj
        .get("script-path")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .or_else(|| providers.get(&name).cloned());
    let code = obj.get("code").and_then(|v| v.as_str()).map(str::to_owned);
    if script_path.is_none() && code.is_none() {
        out.warn(
            line_no,
            format!("http.script.{name}"),
            "script has neither `script-path` nor matching `script-providers` entry",
        );
        return;
    }
    let argument = obj
        .get("argument")
        .and_then(|v| v.as_str())
        .map(|s| interpolate_args(s, &out.resolved_arguments, true))
        .unwrap_or_default();

    out.push_script(CompiledModuleScript {
        name: scoped_script_name(&out.name, &name),
        script_type,
        enabled: obj.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
        url_match,
        cron: obj.get("cron").and_then(|v| v.as_str()).map(str::to_owned),
        event: obj.get("event").and_then(|v| v.as_str()).map(str::to_owned),
        script_path,
        code,
        argument,
        timeout_secs: obj.get("timeout").and_then(|v| v.as_f64()),
        requires_body: obj
            .get("require-body")
            .or_else(|| obj.get("requires-body"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        max_size: obj
            .get("max-size")
            .and_then(|v| v.as_i64())
            .filter(|&n| n > 0)
            .and_then(|n| usize::try_from(n).ok()),
        binary_body_mode: obj
            .get("binary-mode")
            .or_else(|| obj.get("binary-body-mode"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        compat: None,
    });
}

fn parse_stash_cron(
    out: &mut CompiledModule,
    raw_yaml: &str,
    value: &serde_json::Value,
    providers: &HashMap<String, String>,
) {
    let Some(scripts) = value.get("script").and_then(|v| v.as_array()) else {
        return;
    };
    for item in scripts {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_owned();
        let line_no = find_yaml_line(raw_yaml, &name);
        let Some(cron) = obj.get("cron").and_then(|v| v.as_str()) else {
            out.warn(
                line_no,
                format!("cron.{name}"),
                "cron script missing `cron`",
            );
            continue;
        };
        let script_path = obj
            .get("script-path")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| providers.get(&name).cloned());
        if script_path.is_none() {
            out.warn(
                line_no,
                format!("cron.{name}"),
                "cron script missing `script-path` or `script-providers` entry",
            );
            continue;
        }
        out.push_script(CompiledModuleScript {
            name: scoped_script_name(&out.name, &name),
            script_type: "cron".to_owned(),
            enabled: obj.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
            url_match: String::new(),
            cron: Some(cron.to_owned()),
            event: None,
            script_path,
            code: None,
            argument: obj
                .get("argument")
                .and_then(|v| v.as_str())
                .map(|s| interpolate_args(s, &out.resolved_arguments, true))
                .unwrap_or_default(),
            timeout_secs: obj.get("timeout").and_then(|v| v.as_f64()),
            requires_body: false,
            max_size: None,
            binary_body_mode: false,
            compat: None,
        });
    }
}

// ---------------------------------------------------------------------------
// Shared directive parsers (MITM, Rewrite, Map Local, Rule, Host, Script)
// ---------------------------------------------------------------------------

fn parse_mitm_line(out: &mut CompiledModule, line_no: usize, line: &str) {
    let Some((k, v)) = line.split_once('=') else {
        out.warn(line_no, line, "malformed [MITM] directive");
        return;
    };
    let key = k.trim().to_ascii_lowercase();
    if key == "hostname" {
        let (is_insert, hosts) = split_mitm_host_directive(v);
        if is_insert {
            out.mitm_hostname_insert.extend(hosts);
        } else {
            out.mitm_hostnames.extend(hosts);
        }
    } else {
        out.warn(
            line_no,
            line,
            format!(
                "unsupported [MITM] directive {key:?} (only `hostname` is merged from modules)"
            ),
        );
    }
}

fn split_mitm_host_directive(raw: &str) -> (bool, Vec<String>) {
    let mut trimmed = raw.trim();
    let mut is_insert = false;
    if let Some(rest) = trimmed.strip_prefix("%APPEND%") {
        trimmed = rest.trim();
    } else if let Some(rest) = trimmed.strip_prefix("%INSERT%") {
        trimmed = rest.trim();
        is_insert = true;
    }
    let hosts = trimmed
        .split(',')
        .map(|s| s.split('#').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty() && *s != "%APPEND%" && *s != "%INSERT%")
        .map(str::to_owned)
        .collect();
    (is_insert, hosts)
}

fn is_reject_action(tok: &str) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "reject"
            | "reject-200"
            | "reject-img"
            | "reject-tinygif"
            | "reject-dict"
            | "reject-array"
            | "reject-no-drop"
            | "reject-drop"
    )
}

fn is_redirect_or_header_action(tok: &str) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "301" | "302" | "307" | "308" | "header"
    )
}

fn parse_url_rewrite_line(
    out: &mut CompiledModule,
    line_no: usize,
    line: &str,
    seq: &mut usize,
    allow_loon_order: bool,
) {
    let tokens = split_whitespace_respecting_quotes(line);
    if tokens.len() < 2 {
        out.warn(line_no, line, "malformed URL rewrite rule");
        return;
    }
    let pattern = unquote(&tokens[0]);
    // 2-token form: `<regex> reject-tinygif`
    if tokens.len() == 2 && is_reject_action(&tokens[1]) {
        *seq += 1;
        out.rewrites.push(CompiledModuleRewrite {
            id: format!("mod:{}:rw-{seq}", slug(&out.name)),
            name: format!("{} rewrite #{seq}", out.name),
            tag: Some(out.name.clone()),
            pattern,
            action: tokens[1].to_ascii_lowercase(),
            target: None,
            header: None,
            header_op: None,
            value: None,
            body_pattern: None,
            replacement: None,
        });
        return;
    }
    if tokens.len() >= 3 {
        // Surge form: `<regex> <target-or-_> <action>`
        if is_reject_action(&tokens[2]) {
            *seq += 1;
            out.rewrites.push(CompiledModuleRewrite {
                id: format!("mod:{}:rw-{seq}", slug(&out.name)),
                name: format!("{} rewrite #{seq}", out.name),
                tag: Some(out.name.clone()),
                pattern,
                action: tokens[2].to_ascii_lowercase(),
                target: None,
                header: None,
                header_op: None,
                value: None,
                body_pattern: None,
                replacement: None,
            });
            return;
        }
        if is_redirect_or_header_action(&tokens[2]) {
            *seq += 1;
            out.rewrites.push(CompiledModuleRewrite {
                id: format!("mod:{}:rw-{seq}", slug(&out.name)),
                name: format!("{} rewrite #{seq}", out.name),
                tag: Some(out.name.clone()),
                pattern,
                action: tokens[2].to_ascii_lowercase(),
                target: Some(unquote(&tokens[1])),
                header: None,
                header_op: None,
                value: None,
                body_pattern: None,
                replacement: None,
            });
            return;
        }
        // Loon form: `<regex> <action> <target>`
        if allow_loon_order && is_redirect_or_header_action(&tokens[1]) {
            *seq += 1;
            out.rewrites.push(CompiledModuleRewrite {
                id: format!("mod:{}:rw-{seq}", slug(&out.name)),
                name: format!("{} rewrite #{seq}", out.name),
                tag: Some(out.name.clone()),
                pattern,
                action: tokens[1].to_ascii_lowercase(),
                target: Some(unquote(&tokens[2])),
                header: None,
                header_op: None,
                value: None,
                body_pattern: None,
                replacement: None,
            });
            return;
        }
    }
    out.warn(line_no, line, "unsupported URL rewrite action or syntax");
}

fn parse_loon_rewrite_line(
    out: &mut CompiledModule,
    line_no: usize,
    line: &str,
    rewrite_seq: &mut usize,
    map_seq: &mut usize,
) {
    let tokens = split_whitespace_respecting_quotes(line);
    if tokens.len() < 2 {
        out.warn(line_no, line, "malformed Loon [Rewrite] directive");
        return;
    }
    let second = tokens[1].to_ascii_lowercase();
    match second.as_str() {
        "response-body" | "request-body" => {
            // Loon syntax: `<regex> response-body <pat> response-body <rep>` OR `<regex> response-body <pat> <rep>`
            let (body_pat, rep) = if tokens.len() >= 5 && tokens[3].eq_ignore_ascii_case(&second) {
                (tokens[2].clone(), tokens[4].clone())
            } else if tokens.len() >= 4 {
                (tokens[2].clone(), tokens[3].clone())
            } else {
                out.warn(line_no, line, "malformed Loon body rewrite rule");
                return;
            };
            *rewrite_seq += 1;
            out.rewrites.push(CompiledModuleRewrite {
                id: format!("mod:{}:rw-{rewrite_seq}", slug(&out.name)),
                name: format!("{} body rewrite #{rewrite_seq}", out.name),
                tag: Some(out.name.clone()),
                pattern: unquote(&tokens[0]),
                action: second,
                target: None,
                header: None,
                header_op: None,
                value: None,
                body_pattern: Some(body_pat),
                replacement: Some(rep),
            });
        }
        "mock-response-body" => {
            parse_map_local_line(out, line_no, line, map_seq);
        }
        _ => parse_url_rewrite_line(out, line_no, line, rewrite_seq, true),
    }
}

fn parse_header_rewrite_line(
    out: &mut CompiledModule,
    line_no: usize,
    line: &str,
    seq: &mut usize,
) {
    let tokens = split_whitespace_respecting_quotes(line);
    if tokens.len() < 3 {
        out.warn(line_no, line, "malformed [Header Rewrite] directive");
        return;
    }
    let (action, offset) = match tokens[0].to_ascii_lowercase().as_str() {
        "http-request" => ("request-header", 1usize),
        "http-response" => ("response-header", 1usize),
        _ => ("request-header", 0usize),
    };
    if tokens.len() < offset + 3 {
        out.warn(line_no, line, "incomplete [Header Rewrite] directive");
        return;
    }
    let pattern = unquote(&tokens[offset]);
    let op_raw = tokens[offset + 1].to_ascii_lowercase();
    let header_name = unquote(&tokens[offset + 2]);

    let (header_op, value, body_pattern, replacement) = match op_raw.as_str() {
        "header-add" if tokens.len() >= offset + 4 => {
            ("add", Some(tokens[offset + 3..].join(" ")), None, None)
        }
        "header-replace" if tokens.len() >= offset + 4 => {
            ("set", Some(tokens[offset + 3..].join(" ")), None, None)
        }
        "header-del" => ("del", None, None, None),
        "header-replace-regex" if tokens.len() >= offset + 5 => (
            "replace",
            None,
            Some(tokens[offset + 3].clone()),
            Some(tokens[offset + 4].clone()),
        ),
        _ => {
            out.warn(
                line_no,
                line,
                format!("unsupported header rewrite operator {op_raw:?}"),
            );
            return;
        }
    };

    *seq += 1;
    out.rewrites.push(CompiledModuleRewrite {
        id: format!("mod:{}:rw-{seq}", slug(&out.name)),
        name: format!("{} header rewrite #{seq}", out.name),
        tag: Some(out.name.clone()),
        pattern,
        action: action.to_owned(),
        target: None,
        header: Some(header_name),
        header_op: Some(header_op.to_owned()),
        value,
        body_pattern,
        replacement,
    });
}

fn parse_body_rewrite_line(out: &mut CompiledModule, line_no: usize, line: &str, seq: &mut usize) {
    let tokens = split_whitespace_respecting_quotes(line);
    if tokens.len() < 3 {
        out.warn(line_no, line, "malformed [Body Rewrite] directive");
        return;
    }
    match tokens[0].to_ascii_lowercase().as_str() {
        "http-request-jq" | "http-response-jq" => {
            let action = if tokens[0].eq_ignore_ascii_case("http-request-jq") {
                "request-body-jq"
            } else {
                "response-body-jq"
            };
            let expr = if tokens.len() == 3 {
                unquote(&tokens[2])
            } else {
                unquote(&tokens[2..].join(" "))
            };
            if let Err(err) = mahoro_mitm::jq::CompiledJq::compile(&expr) {
                out.warn(
                    line_no,
                    line,
                    format!("unsupported [Body Rewrite] jq filter: {err}"),
                );
                return;
            }
            *seq += 1;
            out.rewrites.push(CompiledModuleRewrite {
                id: format!("mod:{}:rw-{seq}", slug(&out.name)),
                name: format!("{} body jq rewrite #{seq}", out.name),
                tag: Some(out.name.clone()),
                pattern: unquote(&tokens[1]),
                action: action.to_owned(),
                target: None,
                header: None,
                header_op: None,
                value: None,
                body_pattern: Some(expr),
                replacement: None,
            });
        }
        "http-request" | "http-response" => {
            if tokens.len() < 4 {
                out.warn(line_no, line, "malformed [Body Rewrite] directive");
                return;
            }
            let action = if tokens[0].eq_ignore_ascii_case("http-request") {
                "request-body"
            } else {
                "response-body"
            };
            *seq += 1;
            out.rewrites.push(CompiledModuleRewrite {
                id: format!("mod:{}:rw-{seq}", slug(&out.name)),
                name: format!("{} body rewrite #{seq}", out.name),
                tag: Some(out.name.clone()),
                pattern: unquote(&tokens[1]),
                action: action.to_owned(),
                target: None,
                header: None,
                header_op: None,
                value: None,
                body_pattern: Some(tokens[2].clone()),
                replacement: Some(tokens[3].clone()),
            });
        }
        other => {
            out.warn(
                line_no,
                line,
                format!("unsupported [Body Rewrite] mode {other:?}"),
            );
        }
    }
}

fn parse_map_local_line(out: &mut CompiledModule, line_no: usize, line: &str, seq: &mut usize) {
    let Some((raw_pattern, rest)) = take_first_token(line) else {
        out.warn(line_no, line, "malformed [Map Local] directive");
        return;
    };
    let mut rest = rest.trim();
    if rest.is_empty() {
        out.warn(line_no, line, "malformed [Map Local] directive");
        return;
    }
    // Strip optional Loon/Stash prefix verb (`mock-response-body` or bare `data`) before `key=val`.
    if let Some((lead, after)) = take_first_token(rest)
        && !lead.contains('=')
        && (lead.eq_ignore_ascii_case("mock-response-body") || lead.eq_ignore_ascii_case("data"))
    {
        rest = after.trim();
    }

    let pattern = unquote(raw_pattern);
    let attrs = parse_map_local_attrs(rest);

    let data_type = attrs
        .get("data-type")
        .map_or_else(|| "text".to_owned(), |v| v.to_ascii_lowercase());
    let data = attrs.get("data").cloned();
    let status = attrs
        .get("status-code")
        .or_else(|| attrs.get("status"))
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(200);
    let mut content_type = attrs.get("content-type").cloned();
    let mut headers = BTreeMap::new();
    if let Some(header_val) = attrs.get("header") {
        for pair in header_val.split('|') {
            if let Some((hk, hv)) = pair.split_once(':') {
                let hname = hk.trim();
                if hname.eq_ignore_ascii_case("content-type") {
                    content_type = Some(hv.trim().to_owned());
                } else if !hname.is_empty() {
                    headers.insert(hname.to_owned(), hv.trim().to_owned());
                }
            }
        }
    }

    let (body, body_base64, data_url) = match data_type.as_str() {
        "tiny-gif" => {
            if content_type.is_none() {
                content_type = Some("image/gif".to_owned());
            }
            (None, Some(TINY_GIF_BASE64.to_owned()), None)
        }
        "base64" => (None, data, None),
        "file" | "url" => (None, None, data),
        _ => match data {
            Some(ref d) if d.starts_with("http://") || d.starts_with("https://") => {
                (None, None, Some(d.clone()))
            }
            other => (other, None, None),
        },
    };
    if body.is_none() && body_base64.is_none() && data_url.is_none() {
        out.warn(line_no, line, "[Map Local] rule missing `data` payload");
        return;
    }

    *seq += 1;
    out.map_locals.push(CompiledModuleMapLocal {
        id: format!("mod:{}:ml-{seq}", slug(&out.name)),
        name: format!("{} map-local #{seq}", out.name),
        tag: Some(out.name.clone()),
        pattern,
        status,
        content_type,
        headers,
        body,
        body_base64,
        data_url,
    });
}

/// Standard Clash/Mihomo routing rule types supported directly by `mahoro-rules`.
const SUPPORTED_RULE_KINDS: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "IP-CIDR",
    "IP-CIDR6",
    "SRC-IP-CIDR",
    "IP-ASN",
    "SRC-IP-ASN",
    "IP-SUFFIX",
    "SRC-IP-SUFFIX",
    "GEOIP",
    "SRC-GEOIP",
    "DST-PORT",
    "SRC-PORT",
    "IN-PORT",
    "IN-NAME",
    "IN-USER",
    "IN-TYPE",
    "DSCP",
    "UID",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX",
    "PROCESS-NAME-WILDCARD",
    "PROCESS-PATH-WILDCARD",
    "REMATCH-NAME",
    "RULE-SET",
    "NETWORK",
    "AND",
    "OR",
    "NOT",
    "MATCH",
];

fn normalize_rule_payload(kind: &str, payload: &str) -> String {
    let trimmed = payload.trim();
    if matches!(kind, "DST-PORT" | "SRC-PORT" | "IN-PORT") {
        trimmed.replace(['\u{2013}', '\u{2014}', '\u{ff0d}'], "-")
    } else {
        trimmed.to_owned()
    }
}

fn is_surge_only_rule_flag(flag: &str) -> bool {
    let lower = flag.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "pre-matching" | "extended-matching" | "force-remote-dns"
    ) || lower.starts_with("update-interval=")
        || lower.starts_with("notification-text=")
        || lower.starts_with("notification-interval=")
}

fn normalize_l4_rule_target(target: &str) -> String {
    let trimmed = target.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("REJECT-") && upper != "REJECT-DROP" {
        "REJECT".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_rule_line(out: &mut CompiledModule, line_no: usize, line: &str, rewrite_seq: &mut usize) {
    let trimmed = line.trim();
    let fields = split_rule_top_level(trimmed);
    if fields.len() < 2 {
        out.warn(line_no, trimmed, "malformed [Rule] entry");
        return;
    }

    let raw_kind = fields[0].trim().to_ascii_uppercase();

    // Translate L7 `URL-REGEX,<pattern>,<reject-action>` rules into native HTTP rewrite rules.
    if raw_kind == "URL-REGEX" {
        if fields.len() < 3 {
            out.warn(line_no, trimmed, "malformed URL-REGEX [Rule] entry");
            return;
        }
        let pattern = unquote(fields[1]);
        let action = fields[2].trim().to_ascii_lowercase();
        if !is_reject_action(&action) {
            out.warn(
                line_no,
                trimmed,
                format!(
                    "unsupported non-reject URL-REGEX rule target {:?}",
                    fields[2]
                ),
            );
            return;
        }
        *rewrite_seq += 1;
        out.rewrites.push(CompiledModuleRewrite {
            id: format!("mod:{}:rw-{rewrite_seq}", slug(&out.name)),
            name: format!("{} url-regex rule #{rewrite_seq}", out.name),
            tag: Some(out.name.clone()),
            pattern,
            action,
            target: None,
            header: None,
            header_op: None,
            value: None,
            body_pattern: None,
            replacement: None,
        });
        return;
    }

    // Handle `MATCH,<target>` separately (no payload).
    if raw_kind == "MATCH" {
        let target = normalize_l4_rule_target(fields[1]);
        out.rules.push(format!("MATCH,{target}"));
        return;
    }

    if fields.len() < 3 {
        out.warn(line_no, trimmed, "malformed [Rule] entry");
        return;
    }

    // Native logic accepts both ((a),(b)) and (a),(b). The action follows
    // the entire group, not necessarily the first comma-delimited clause.
    if matches!(raw_kind.as_str(), "AND" | "OR" | "NOT") {
        let parts = without_logic_flags(&fields[1..]);
        let Some((target, clauses)) = parts.split_last() else {
            out.warn(line_no, trimmed, "missing logic rule target");
            return;
        };
        match normalize_logic_payload(&raw_kind, clauses) {
            Ok(payload) => {
                let target = normalize_l4_rule_target(target);
                out.rules.push(format!("{raw_kind},{payload},{target}"));
            }
            Err(reason) => out.warn(line_no, trimmed, reason),
        }
        return;
    }

    let payload = fields[1];
    let target = normalize_l4_rule_target(fields[2]);

    // Translate Surge `PROTOCOL` rules (`UDP`/`TCP` -> `NETWORK`, `QUIC` -> `AND(UDP,443)`).
    if raw_kind == "PROTOCOL" {
        match payload.to_ascii_uppercase().as_str() {
            "UDP" | "TCP" => {
                out.rules
                    .push(format!("NETWORK,{},{target}", payload.to_ascii_uppercase()));
            }
            "QUIC" => {
                out.rules
                    .push(format!("AND,((NETWORK,UDP),(DST-PORT,443)),{target}"));
            }
            other => {
                out.warn(
                    line_no,
                    trimmed,
                    format!("unsupported PROTOCOL rule value {other:?}"),
                );
            }
        }
        return;
    }

    // Translate Surge `DEST-PORT` alias to `DST-PORT`.
    let kind = if raw_kind == "DEST-PORT" {
        "DST-PORT"
    } else {
        raw_kind.as_str()
    };

    if !SUPPORTED_RULE_KINDS.contains(&kind) {
        out.warn(
            line_no,
            trimmed,
            format!("unsupported routing rule type {kind:?}"),
        );
        return;
    }

    let norm_payload = normalize_rule_payload(kind, payload);
    let mut normalized = format!("{kind},{norm_payload},{target}");
    for flag in fields[3..]
        .iter()
        .filter(|f| !f.is_empty() && !is_surge_only_rule_flag(f))
    {
        normalized.push(',');
        normalized.push_str(flag);
    }
    out.rules.push(normalized);
}

fn without_logic_flags<'a>(mut fields: &'a [&'a str]) -> &'a [&'a str] {
    while let Some((last, rest)) = fields.split_last()
        && (last.is_empty() || is_surge_only_rule_flag(last))
    {
        fields = rest;
    }
    fields
}

fn normalize_logic_payload(parent_kind: &str, clauses: &[&str]) -> Result<String, String> {
    // Unwrap only a pair enclosing the whole group. A single (DOMAIN,x)
    // is already one complete child, including in NOT rules.
    let inner_clauses;
    let raw_clauses = if let [single] = clauses
        && let Some(inner) = single.strip_prefix('(').and_then(|s| s.strip_suffix(')'))
        && inner.trim_start().starts_with('(')
    {
        inner_clauses = split_rule_top_level(inner);
        &inner_clauses[..]
    } else {
        clauses
    };
    if raw_clauses.is_empty() {
        return Err(format!("empty {parent_kind} rule payload"));
    }

    let mut normalized_clauses: Vec<String> = Vec::with_capacity(raw_clauses.len());
    for clause in raw_clauses {
        let clause_trim = clause.trim();
        let body = clause_trim
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or_else(|| format!("malformed {parent_kind} child clause {clause_trim:?}"))?
            .trim();
        let sub_fields = split_rule_top_level(body);
        if sub_fields.len() < 2 {
            return Err(format!(
                "malformed {parent_kind} child clause {clause_trim:?}"
            ));
        }
        let raw_sub_kind = sub_fields[0].trim().to_ascii_uppercase();
        if raw_sub_kind == "PROTOCOL" {
            match sub_fields[1].trim().to_ascii_uppercase().as_str() {
                "UDP" | "TCP" => {
                    normalized_clauses.push(format!(
                        "(NETWORK,{})",
                        sub_fields[1].trim().to_ascii_uppercase()
                    ));
                }
                "QUIC" => {
                    if parent_kind == "AND" {
                        normalized_clauses.push("(NETWORK,UDP)".to_owned());
                        normalized_clauses.push("(DST-PORT,443)".to_owned());
                    } else {
                        normalized_clauses.push("(AND,((NETWORK,UDP),(DST-PORT,443)))".to_owned());
                    }
                }
                other => {
                    return Err(format!("unsupported PROTOCOL predicate {other:?}"));
                }
            }
            continue;
        }
        let sub_kind = if raw_sub_kind == "DEST-PORT" {
            "DST-PORT"
        } else {
            raw_sub_kind.as_str()
        };
        if matches!(sub_kind, "AND" | "OR" | "NOT") {
            let nested = normalize_logic_payload(sub_kind, without_logic_flags(&sub_fields[1..]))?;
            normalized_clauses.push(format!("({sub_kind},{nested})"));
            continue;
        }
        if !SUPPORTED_RULE_KINDS.contains(&sub_kind) || sub_kind == "MATCH" {
            return Err(format!(
                "unsupported {parent_kind} predicate type {sub_kind:?}"
            ));
        }
        let norm_sub_payload = normalize_rule_payload(sub_kind, sub_fields[1]);
        let mut rebuilt = format!("({sub_kind},{norm_sub_payload}");
        for flag in sub_fields[2..]
            .iter()
            .filter(|f| !f.is_empty() && !is_surge_only_rule_flag(f))
        {
            rebuilt.push(',');
            rebuilt.push_str(flag);
        }
        rebuilt.push(')');
        normalized_clauses.push(rebuilt);
    }

    Ok(format!("({})", normalized_clauses.join(",")))
}

fn split_rule_top_level(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut paren_depth = 0usize;
    let mut quote = None;
    let mut escape = false;
    for (idx, ch) in input.char_indices() {
        if escape {
            escape = false;
        } else if let Some(q) = quote {
            if ch == '\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '"' | '\'' => quote = Some(ch),
                '(' => paren_depth += 1,
                ')' => paren_depth = paren_depth.saturating_sub(1),
                ',' if paren_depth == 0 => {
                    out.push(input[start..idx].trim());
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    if start != 0 || !input.trim().is_empty() {
        out.push(input[start..].trim());
    }
    out
}

fn parse_host_line(out: &mut CompiledModule, line_no: usize, line: &str) {
    let Some((host, target)) = line.split_once('=') else {
        out.warn(line_no, line, "malformed [Host] directive");
        return;
    };
    let host = host.trim();
    let target = target.trim();
    if host.is_empty() || target.is_empty() {
        out.warn(line_no, line, "empty host or target in [Host]");
        return;
    }
    if target.starts_with("server:") || target.starts_with("script:") {
        out.warn(
            line_no,
            line,
            format!("unsupported [Host] target {target:?}"),
        );
        return;
    }
    out.hosts.insert(host.to_owned(), target.to_owned());
}

fn starts_with_loon_script_trigger(line: &str) -> bool {
    let Some((first, _)) = take_first_token(line) else {
        return false;
    };
    matches!(
        first.to_ascii_lowercase().as_str(),
        "http-request" | "http-response" | "cron" | "network-changed"
    )
}

fn parse_sg_script_line(out: &mut CompiledModule, line_no: usize, line: &str) {
    // Support legacy Surge v3 / Loon-style `[Script]` directives without `name =` prefix
    // (e.g. `http-response ^https://... requires-body=1,script-path=...`).
    if starts_with_loon_script_trigger(line) {
        parse_loon_script_line(out, line_no, line);
        return;
    }
    let Some((raw_name, rhs)) = line.split_once('=') else {
        out.warn(line_no, line, "malformed Surge [Script] directive");
        return;
    };
    let name = raw_name.trim();
    if name.is_empty() {
        out.warn(line_no, line, "empty script name in [Script]");
        return;
    }
    let attrs = parse_script_attrs(rhs);
    let raw_type = attrs
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let script_type = match raw_type.as_str() {
        "http-request" | "http-response" | "cron" | "event" => raw_type,
        other => {
            out.warn(
                line_no,
                line,
                format!("unsupported Surge script type {other:?}"),
            );
            return;
        }
    };
    let Some(script_path) = attrs.get("script-path").cloned() else {
        out.warn(line_no, line, "Surge [Script] missing `script-path`");
        return;
    };
    let enabled = attrs
        .get("enabled")
        .or_else(|| attrs.get("enable"))
        .is_none_or(|v| parse_bool(v));
    let event = if script_type == "event" {
        attrs
            .get("event-name")
            .cloned()
            .or_else(|| Some("network-changed".to_owned()))
    } else {
        None
    };

    out.push_script(CompiledModuleScript {
        name: scoped_script_name(&out.name, name),
        script_type,
        enabled,
        url_match: attrs.get("pattern").cloned().unwrap_or_default(),
        cron: attrs
            .get("cronexp")
            .or_else(|| attrs.get("cronexpr"))
            .cloned(),
        event,
        script_path: Some(script_path),
        code: None,
        argument: attrs.get("argument").cloned().unwrap_or_default(),
        timeout_secs: attrs.get("timeout").and_then(|s| s.parse::<f64>().ok()),
        requires_body: attrs
            .get("requires-body")
            .or_else(|| attrs.get("require-body"))
            .is_some_and(|v| parse_bool(v)),
        max_size: attrs
            .get("max-size")
            .and_then(|s| parse_positive_max_size(s)),
        binary_body_mode: attrs
            .get("binary-body-mode")
            .or_else(|| attrs.get("binary-mode"))
            .is_some_and(|v| parse_bool(v)),
        compat: None,
    });
}

fn parse_loon_script_line(out: &mut CompiledModule, line_no: usize, line: &str) {
    // Loon / legacy Surge v3 [Script] format:
    //   http-request ^https://... script-path=https://..., requires-body=true, tag=Name
    //   http-response ^https://... requires-body=1, script-path=https://...
    //   cron "0 8 * * *" script-path=https://..., tag=Name
    //   network-changed script-path=https://..., tag=Name
    let Some((raw_trigger, after_trigger)) = take_first_token(line) else {
        out.warn(line_no, line, "Loon [Script] missing script type");
        return;
    };
    let head_kind = raw_trigger.to_ascii_lowercase();
    let (script_type, url_match, cron, event, tail) = match head_kind.as_str() {
        "http-request" | "http-response" => {
            let Some((raw_pat, rest)) = take_first_token(after_trigger) else {
                out.warn(line_no, line, "Loon [Script] missing URL pattern");
                return;
            };
            (head_kind, unquote(raw_pat), None, None, rest.trim())
        }
        "cron" => {
            let Some((raw_cron, rest)) = take_first_token(after_trigger) else {
                out.warn(line_no, line, "Loon [Script] missing cron expression");
                return;
            };
            (
                "cron".to_owned(),
                String::new(),
                Some(unquote(raw_cron)),
                None,
                rest.trim(),
            )
        }
        "network-changed" => (
            "event".to_owned(),
            String::new(),
            None,
            Some("network-changed".to_owned()),
            after_trigger.trim(),
        ),
        _ => {
            // Fallback: Surge-style `name = type=...` occasionally appears in Loon plugins.
            if line.contains('=') && line.contains("type=") {
                parse_sg_script_line(out, line_no, line);
                return;
            }
            out.warn(
                line_no,
                line,
                format!("unsupported Loon script trigger {head_kind:?}"),
            );
            return;
        }
    };

    let attrs = parse_script_attrs(tail);
    let Some(script_path) = attrs.get("script-path").cloned() else {
        out.warn(line_no, line, "Loon [Script] missing `script-path`");
        return;
    };

    let raw_name = attrs
        .get("tag")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| {
            script_path
                .rsplit('/')
                .next()
                .unwrap_or("script")
                .trim_end_matches(".js")
                .to_owned()
        });
    let enabled = attrs
        .get("enable")
        .or_else(|| attrs.get("enabled"))
        .is_none_or(|v| parse_bool(v));

    out.push_script(CompiledModuleScript {
        name: scoped_script_name(&out.name, &raw_name),
        script_type,
        enabled,
        url_match,
        cron,
        event,
        script_path: Some(script_path),
        code: None,
        argument: attrs.get("argument").cloned().unwrap_or_default(),
        timeout_secs: attrs.get("timeout").and_then(|s| s.parse::<f64>().ok()),
        requires_body: attrs
            .get("requires-body")
            .or_else(|| attrs.get("require-body"))
            .is_some_and(|v| parse_bool(v)),
        max_size: attrs
            .get("max-size")
            .and_then(|s| parse_positive_max_size(s)),
        binary_body_mode: attrs
            .get("binary-body-mode")
            .or_else(|| attrs.get("binary-mode"))
            .is_some_and(|v| parse_bool(v)),
        compat: None,
    });
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

const KNOWN_SCRIPT_ATTR_KEYS: &[&str] = &[
    "type",
    "pattern",
    "script-path",
    "requires-body",
    "require-body",
    "max-size",
    "timeout",
    "binary-body-mode",
    "binary-mode",
    "argument",
    "cronexp",
    "cronexpr",
    "wake-system",
    "debug",
    "enabled",
    "enable",
    "event-name",
    "ability",
    "script-update-interval",
    "tag",
    "img-url",
    "engine",
    "size",
    "body-required",
    "control-api",
];

const KNOWN_MAP_LOCAL_ATTR_KEYS: &[&str] = &[
    "data-type",
    "data",
    "status-code",
    "status",
    "content-type",
    "header",
    "should-reject",
    "mock-response-body",
];

/// Checks whether `rest` starts (after optional whitespace) with `<key>\s*=` for a key in `known`.
fn starts_with_known_attr(rest: &str, known: &[&str]) -> bool {
    let trimmed = rest.trim_start();
    let Some((raw_key, _)) = trimmed.split_once('=') else {
        return false;
    };
    let key = raw_key.trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    known.iter().any(|k| k.eq_ignore_ascii_case(key))
}

/// Parses comma-separated `[Script]` attributes (`key=value, ...`), respecting outer quotes
/// AND boundary lookahead on known attribute keys so JSON values with unescaped inner quotes
/// (e.g. `argument="{"a":1,"b":2}"`) or unquoted values containing `"` or `{1,3}` stay intact.
fn parse_script_attrs(raw: &str) -> BTreeMap<String, String> {
    parse_boundary_attrs(raw, KNOWN_SCRIPT_ATTR_KEYS, ',')
}

/// Parses whitespace-separated `[Map Local]` attributes (`key=value ...`), preserving unescaped
/// JSON quotes and spaces inside `data="{...}"` and `header="..."`.
fn parse_map_local_attrs(raw: &str) -> BTreeMap<String, String> {
    parse_boundary_attrs(raw, KNOWN_MAP_LOCAL_ATTR_KEYS, ' ')
}

fn parse_boundary_attrs(raw: &str, known_keys: &[&str], sep: char) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len()
            && (bytes[i].is_ascii_whitespace() || (sep == ',' && bytes[i] == b','))
        {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !(sep == ',' && bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        let key = raw[key_start..i].trim().to_ascii_lowercase();
        i += 1; // consume '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val_start = i;
        let val_end = if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
            let q = bytes[i];
            let mut j = i + 1;
            let mut closing = None;
            let mut escaped = false;
            while j < bytes.len() {
                let b = bytes[j];
                if escaped {
                    escaped = false;
                    j += 1;
                    continue;
                }
                if b == b'\\' {
                    escaped = true;
                    j += 1;
                    continue;
                }
                if b == q {
                    let after = &raw[j + 1..];
                    let after_trim = after.trim_start();
                    let at_boundary = if after_trim.is_empty() {
                        true
                    } else if sep == ',' {
                        after_trim
                            .strip_prefix(',')
                            .is_some_and(|tail| starts_with_known_attr(tail, known_keys))
                    } else {
                        after.starts_with(char::is_whitespace)
                            && starts_with_known_attr(after, known_keys)
                    };
                    if at_boundary {
                        closing = Some(j + 1);
                        break;
                    }
                }
                j += 1;
            }
            if let Some(end_pos) = closing {
                i = end_pos;
                end_pos
            } else {
                // Fallback when closing quote is missing: scan to next known attribute boundary.
                let end_pos = scan_unquoted_attr_end(raw, val_start, known_keys, sep);
                i = end_pos;
                end_pos
            }
        } else {
            let end_pos = scan_unquoted_attr_end(raw, val_start, known_keys, sep);
            i = end_pos;
            end_pos
        };

        if !key.is_empty() {
            let val = unquote(raw[val_start..val_end].trim());
            out.insert(key, val);
        }

        // Advance past separator if sitting on one.
        if sep == ',' {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b',' {
                i += 1;
            }
        }
    }

    out
}

fn scan_unquoted_attr_end(raw: &str, start: usize, known_keys: &[&str], sep: char) -> usize {
    let bytes = raw.as_bytes();
    let mut j = start;
    while j < bytes.len() {
        if sep == ',' {
            if bytes[j] == b',' && starts_with_known_attr(&raw[j + 1..], known_keys) {
                return j;
            }
        } else if bytes[j].is_ascii_whitespace()
            && starts_with_known_attr(&raw[j + 1..], known_keys)
        {
            return j;
        }
        j += 1;
    }
    bytes.len()
}

/// Splits off the first whitespace-delimited token (respecting outer quotes) and the remaining slice.
fn take_first_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let mut quote: Option<char> = None;
    let mut escape = false;
    for (idx, ch) in trimmed.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if ch == '\\' && quote.is_some() {
            escape = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            c if c.is_whitespace() => {
                return Some((&trimmed[..idx], &trimmed[idx..]));
            }
            _ => {}
        }
    }
    Some((trimmed, ""))
}

fn parse_positive_max_size(raw: &str) -> Option<usize> {
    let parsed = raw.trim().parse::<i64>().ok()?;
    if parsed <= 0 {
        None
    } else {
        usize::try_from(parsed).ok()
    }
}

fn parse_default_arguments(raw: &str, out: &mut BTreeMap<String, String>) {
    for item in split_csv_respecting_quotes(raw) {
        if let Some((k, v)) = item.split_once(':') {
            let key = k.trim();
            if !key.is_empty() {
                out.insert(key.to_owned(), unquote(v.trim()));
            }
        }
    }
}

fn merge_arguments(
    defaults: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = defaults.clone();
    for (k, v) in overrides {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

fn interpolate_args(line: &str, args: &BTreeMap<String, String>, triple_only: bool) -> String {
    let mut out = line.to_owned();
    for (k, v) in args {
        let triple = format!("{{{{{{{k}}}}}}}");
        if out.contains(&triple) {
            out = out.replace(&triple, v);
        }
        if !triple_only {
            let single = format!("{{{k}}}");
            if out.contains(&single) {
                out = out.replace(&single, v);
            }
        }
    }
    out
}

fn split_csv_respecting_quotes(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut bracket_depth = 0usize;
    let mut escape = false;

    for ch in input.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && quote.is_some() {
            cur.push(ch);
            escape = true;
            continue;
        }
        if let Some(q) = quote {
            cur.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            '[' | '{' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' | '}' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if bracket_depth == 0 => {
                let item = cur.trim();
                if !item.is_empty() {
                    out.push(item.to_owned());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let item = cur.trim();
    if !item.is_empty() {
        out.push(item.to_owned());
    }
    out
}

fn split_whitespace_respecting_quotes(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;

    for ch in input.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && quote.is_some() {
            cur.push(ch);
            escape = true;
            continue;
        }
        if let Some(q) = quote {
            cur.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unquote(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].replace("\\\"", "\"")
    } else if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("\\'", "'")
    } else {
        s.to_owned()
    }
}

fn parse_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn fnv1a_48_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:012x}", hash & 0xffff_ffff_ffff)
}

fn slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let stem = out.trim_matches('-');
    if name.is_ascii() && !stem.is_empty() {
        stem.to_owned()
    } else {
        let suffix = fnv1a_48_hex(name);
        if stem.is_empty() {
            format!("m-{suffix}")
        } else {
            format!("{stem}-{suffix}")
        }
    }
}

fn scoped_script_name(module_name: &str, script_name: &str) -> String {
    let s = slug(module_name);
    if s.is_empty() {
        script_name.to_owned()
    } else {
        format!("{s}/{script_name}")
    }
}

fn find_yaml_line(raw_yaml: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 1;
    }
    for (idx, line) in raw_yaml.lines().enumerate() {
        if line.contains(needle) {
            return idx + 1;
        }
    }
    1
}

fn yaml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}
