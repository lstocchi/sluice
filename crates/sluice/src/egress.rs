//! The egress allowlist and the gvproxy configuration that enforces it.
//!
//! The policy comes from the agent's `egress` entries. Sluice never passes
//! a user string to gvproxy as a regex: every entry is validated as a DNS
//! name, escaped, and anchored. An unanchored `api.anthropic.com` would
//! also match `api.anthropic.com.evil.net`; an unescaped `.` would match
//! any byte.
//!
//! The configuration deliberately contains an empty NAT table and no
//! gateway virtual IPs, so the guest cannot reach the host's loopback
//! (D5). Stock gvproxy replaces empty maps with its defaults; honoring an
//! explicit empty table is part of the #687 build sluice requires, and
//! the supervisor verifies the filter endpoint before it starts a VM.

use anyhow::{Result, bail};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;

/// One validated egress entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pattern {
    /// The user-facing entry, normalized to lower case.
    source: String,
    /// The anchored, escaped expression handed to gvproxy.
    regex: String,
}

impl Pattern {
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn regex(&self) -> &str {
        &self.regex
    }
}

/// The parsed policy for one agent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Policy {
    /// No filter at all: no entries, or an explicit `*`. Documented as
    /// meaning the agent has unrestricted egress.
    Disabled,
    /// Only these expressions are allowed; everything else gets NXDOMAIN.
    Allowlist(Vec<Pattern>),
}

impl Policy {
    /// Parses the agent's `egress` list.
    ///
    /// A leading `*.` matches subdomains only: `*.example.com` does not
    /// include `example.com` itself, mirroring TLS wildcard semantics.
    pub fn parse(entries: &[String]) -> Result<Self> {
        if entries.is_empty() {
            return Ok(Self::Disabled);
        }
        if entries.iter().any(|entry| entry.trim() == "*") {
            if entries.len() != 1 {
                bail!("`*` disables egress filtering and cannot be combined with other entries");
            }
            return Ok(Self::Disabled);
        }
        let mut patterns: Vec<Pattern> = Vec::with_capacity(entries.len());
        for entry in entries {
            let pattern = parse_entry(entry)?;
            if patterns
                .iter()
                .any(|existing| existing.source == pattern.source)
            {
                bail!("duplicate egress entry: {entry}");
            }
            patterns.push(pattern);
        }
        Ok(Self::Allowlist(patterns))
    }

    #[must_use]
    pub fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    #[must_use]
    pub fn patterns(&self) -> &[Pattern] {
        match self {
            Self::Disabled => &[],
            Self::Allowlist(patterns) => patterns,
        }
    }
}

/// Validates one domain for the runtime allowlist (`sluice egress add`).
///
/// The #687 REST API takes plain names and includes subdomains
/// automatically, so a `*.` prefix is refused rather than silently
/// stripped, and `*` (which would disable the filter) stays a decision
/// made in the agent's config.
pub fn runtime_entry(entry: &str) -> Result<String> {
    let source = normalize_entry(entry)?;
    if source == "*" {
        bail!(
            "`*` disables egress filtering and belongs in the agent's `egress` list, \
             not a runtime entry"
        );
    }
    if let Some(rest) = source.strip_prefix("*.") {
        bail!(
            "runtime entries are plain domains and include their subdomains; \
             use {rest:?} without the `*.` prefix"
        );
    }
    validate_domain(&source)?;
    Ok(source)
}

/// Trims and lower-cases one entry, refusing the spellings that
/// [`validate_domain`] would otherwise diagnose differently. Config and
/// runtime entries share this so they accept exactly the same names.
fn normalize_entry(entry: &str) -> Result<String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        bail!("egress entry is empty");
    }
    if trimmed.chars().any(char::is_whitespace) {
        bail!("egress entry contains whitespace: {entry:?}");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn parse_entry(entry: &str) -> Result<Pattern> {
    let source = normalize_entry(entry)?;
    if source == "*" {
        bail!("`*` must be the only egress entry");
    }
    if let Some(suffix) = source.strip_prefix("*.") {
        validate_domain(suffix)?;
        let label = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
        return Ok(Pattern {
            source: source.clone(),
            regex: format!(r"^({label}\.)+{}$", escape_regex(suffix)),
        });
    }
    if source.contains('*') {
        bail!("a wildcard is only allowed as a leading `*.`: {entry:?}");
    }
    validate_domain(&source)?;
    let regex = format!(r"^{}$", escape_regex(&source));
    Ok(Pattern { source, regex })
}

fn validate_domain(domain: &str) -> Result<()> {
    if domain.is_empty() {
        bail!("egress entry has an empty domain");
    }
    if domain.len() > 253 {
        bail!("domain is longer than 253 bytes: {domain}");
    }
    if !domain.contains('.') {
        bail!("egress entry must be a fully qualified domain name: {domain}");
    }
    if domain.parse::<IpAddr>().is_ok() {
        bail!(
            "egress entry is an IP address, not a name; only TLS SNI names are matched: {domain}"
        );
    }
    if !domain.is_ascii() {
        bail!("egress entry must be ASCII (use punycode): {domain}");
    }
    for label in domain.split('.') {
        if label.is_empty() {
            bail!("domain has an empty label: {domain}");
        }
        if label.len() > 63 {
            bail!("domain label is longer than 63 bytes: {domain}");
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            bail!("domain label has an invalid character: {domain}");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("domain label starts or ends with '-': {domain}");
        }
    }
    Ok(())
}

/// Escapes every regex metacharacter. For a valid domain only `.` and `-`
/// occur, but escaping defensively keeps this safe if validation changes.
fn escape_regex(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() * 2);
    for c in value.chars() {
        if matches!(
            c,
            '.' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' | '\\' | '*'
        ) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// The paths one sandbox's gvproxy instance uses.
#[derive(Clone, Debug)]
pub struct GvproxyPaths {
    pub qemu_socket: std::path::PathBuf,
    pub services_socket: std::path::PathBuf,
}

/// Renders the gvproxy YAML configuration.
///
/// The caller writes it beside the sandbox and passes it with
/// `gvproxy -config <path>`. The empty `nat` and `gatewayVirtualIPs` are
/// intentional (see the module docs).
pub fn render_config(paths: &GvproxyPaths, policy: &Policy) -> String {
    let mut out = String::new();
    out.push_str("log-level: \"info\"\n");
    let _ = writeln!(
        out,
        "services: {}",
        yaml_string(&unix_url(&paths.services_socket))
    );
    out.push_str("interfaces:\n");
    let _ = writeln!(
        out,
        "  qemu: {}",
        yaml_string(&unix_url(&paths.qemu_socket))
    );
    out.push_str("stack:\n");
    out.push_str("  mtu: 65536\n");
    out.push_str("  nat: {}\n");
    out.push_str("  gatewayVirtualIPs: []\n");
    if let Policy::Allowlist(patterns) = policy {
        out.push_str("  outboundAllow:\n");
        for pattern in patterns {
            let _ = writeln!(out, "    - {}", yaml_string(pattern.regex()));
        }
    }
    out
}

/// A gvproxy endpoint URL for a filesystem path: `unix:///C:/...` on
/// Windows, `unix:///tmp/...` elsewhere.
#[must_use]
pub fn unix_url(path: &Path) -> String {
    // Extended-length Windows paths (`\\?\C:\...`, `\\?\UNC\...`) are not
    // valid inside a `unix://` URL: Go's listener, used by gvproxy, rejects
    // the `?` component. Strip the prefix before converting the separators.
    let raw = path.to_string_lossy();
    let raw = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.into_owned()
    };
    let text = raw.replace('\\', "/");
    // Strip at most one leading slash: absolute Unix and drive-letter paths
    // lose it, while a UNC path keeps one so `//server/share` becomes
    // `unix:////server/share/...` instead of a rootless `/server/share`.
    // Win32 `bind(AF_UNIX)` does not support network shares anyway, so a
    // home on a UNC path still fails at startup; this only keeps the URL
    // well-shaped.
    let text = text.strip_prefix('/').unwrap_or(&text);
    format!("unix:///{text}")
}

/// JSON string escaping is valid YAML for a double-quoted scalar.
fn yaml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn entries(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn an_exact_domain_is_escaped_and_anchored() {
        let policy = Policy::parse(&entries(&["api.anthropic.com"])).unwrap();
        let patterns = policy.patterns();
        assert_eq!(patterns.len(), 1);
        assert_eq!(patterns[0].regex(), r"^api\.anthropic\.com$");
    }

    #[test]
    fn uppercase_is_normalized() {
        let policy = Policy::parse(&entries(&["API.Anthropic.COM"])).unwrap();
        assert_eq!(policy.patterns()[0].source(), "api.anthropic.com");
    }

    #[test]
    fn a_leading_wildcard_becomes_a_subdomain_pattern() {
        let policy = Policy::parse(&entries(&["*.example.com"])).unwrap();
        let regex = policy.patterns()[0].regex();
        assert!(regex.starts_with("^([a-z0-9]"), "{regex}");
        assert!(regex.ends_with(r"example\.com$"), "{regex}");
        assert!(regex.contains(r"\.com$"), "{regex}");
    }

    #[test]
    fn anchors_close_the_suffix_attack() {
        // The escaped dot plus the trailing anchor is what stops
        // `api.anthropic.com.evil.net` from matching.
        let policy = Policy::parse(&entries(&["api.anthropic.com"])).unwrap();
        let regex = policy.patterns()[0].regex();
        assert!(regex.starts_with('^'));
        assert!(regex.ends_with('$'));
        assert!(regex.contains(r"\."), "{regex}");
        assert!(!regex.contains(".*"), "{regex}");
    }

    #[test]
    fn no_entries_or_star_disables_the_filter() {
        assert!(Policy::parse(&[]).unwrap().is_disabled());
        assert!(Policy::parse(&entries(&["*"])).unwrap().is_disabled());
        let error = Policy::parse(&entries(&["*", "api.anthropic.com"]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot be combined"), "{error}");
    }

    #[test]
    fn malformed_entries_are_refused() {
        for entry in [
            "",
            " ",
            "api anthropic.com",
            "api..anthropic.com",
            ".anthropic.com",
            "anthropic.com.",
            "-api.anthropic.com",
            "api-.anthropic.com",
            "*.anthropic",
            "*api.anthropic.com",
            "api.*.anthropic.com",
            "127.0.0.1",
            "https://api.anthropic.com",
            "démo.example.com",
            "example.com/evil",
        ] {
            assert!(
                Policy::parse(&entries(&[entry])).is_err(),
                "should reject {entry:?}"
            );
        }
    }

    #[test]
    fn duplicates_are_refused_after_normalization() {
        let error = Policy::parse(&entries(&["api.anthropic.com", "API.anthropic.com"]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("duplicate"), "{error}");
    }

    #[test]
    fn runtime_entries_are_plain_normalized_domains() {
        assert_eq!(
            runtime_entry(" API.Anthropic.COM ").unwrap(),
            "api.anthropic.com"
        );
        let wildcard = runtime_entry("*.example.com").unwrap_err().to_string();
        assert!(wildcard.contains("without the `*.`"), "{wildcard}");
        let star = runtime_entry("*").unwrap_err().to_string();
        assert!(star.contains("agent's `egress` list"), "{star}");
        for entry in [
            "",
            "127.0.0.1",
            "api..anthropic.com",
            "api.anthropic.com/evil",
        ] {
            assert!(runtime_entry(entry).is_err(), "should reject {entry:?}");
        }
    }

    #[test]
    fn config_and_runtime_entries_agree_on_malformed_names() {
        // The two entry points differ in what they mean (`*.` and `*`),
        // but they must accept and refuse the same plain spellings: a
        // trailing dot or embedded whitespace is refused by both.
        for entry in [
            "",
            " ",
            "api anthropic.com",
            "api.anthropic.com.",
            "api..anthropic.com",
            ".anthropic.com",
            "https://api.anthropic.com",
        ] {
            assert!(
                Policy::parse(&entries(&[entry])).is_err(),
                "the config accepted {entry:?}"
            );
            assert!(
                runtime_entry(entry).is_err(),
                "a runtime entry accepted {entry:?}"
            );
        }
    }

    #[test]
    fn a_long_label_is_refused() {
        let long = format!("{}.example.com", "a".repeat(64));
        assert!(Policy::parse(&entries(&[long.as_str()])).is_err());
    }

    #[test]
    fn the_config_removes_loopback_nat_and_lists_patterns() {
        let paths = GvproxyPaths {
            qemu_socket: PathBuf::from("/state/qemu.sock"),
            services_socket: PathBuf::from("/state/services.sock"),
        };
        let policy = Policy::parse(&entries(&["api.anthropic.com", "*.github.com"])).unwrap();
        let config = render_config(&paths, &policy);
        assert!(
            config.contains(r#"services: "unix:///state/services.sock""#),
            "{config}"
        );
        assert!(
            config.contains(r#"qemu: "unix:///state/qemu.sock""#),
            "{config}"
        );
        assert!(config.contains("  nat: {}"), "{config}");
        assert!(config.contains("  gatewayVirtualIPs: []"), "{config}");
        assert!(config.contains("  outboundAllow:"), "{config}");
        assert!(config.contains(r#""^api\\.anthropic\\.com$""#), "{config}");
        assert!(config.contains(r#""^([a-z0-9]"#), "{config}");
        assert_eq!(config.matches("outboundAllow").count(), 1);
    }

    #[test]
    fn a_disabled_policy_omits_the_filter_section() {
        let paths = GvproxyPaths {
            qemu_socket: PathBuf::from("/state/qemu.sock"),
            services_socket: PathBuf::from("/state/services.sock"),
        };
        let config = render_config(&paths, &Policy::Disabled);
        assert!(!config.contains("outboundAllow"), "{config}");
        assert!(config.contains("  nat: {}"), "{config}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_become_unix_urls() {
        assert_eq!(
            unix_url(Path::new(r"C:\Users\me\qemu.sock")),
            "unix:///C:/Users/me/qemu.sock"
        );
    }

    #[test]
    fn extended_length_windows_paths_lose_their_prefix() {
        assert_eq!(
            unix_url(Path::new(r"\\?\C:\state\qemu.sock")),
            "unix:///C:/state/qemu.sock"
        );
        assert_eq!(
            unix_url(Path::new(r"\\?\UNC\server\share\qemu.sock")),
            "unix:////server/share/qemu.sock"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_paths_keep_their_leading_slash_in_the_url() {
        assert_eq!(
            unix_url(Path::new("/tmp/qemu.sock")),
            "unix:///tmp/qemu.sock"
        );
    }
}
