//! `$XDG_CONFIG_HOME/sluice/config.toml`: the agent registry and the
//! supervisor defaults.
//!
//! Agents are configuration, not code: a user can add one or pin a
//! different image without a sluice release.

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;

use crate::paths::SluiceHome;
use crate::util::atomic_write;

/// The configuration written on first use. Kept as text so the comments
/// survive; the parsed form is validated on every load.
pub const DEFAULT_CONFIG: &str = r#"# sluice configuration.
#
# Agents are registry entries, not code: add an image, the command to run in
# the mapped target, and the domains the agent may reach. Sluice derives the
# gvproxy allowlist from `egress`, so keep it minimal.

[defaults]
# freeze_host_timeout_ms = 30000
# freeze_guest_deadline_ms = 45000
# snapshot_retries = 1
# sync_timeout_ms = 120000

# Resources are per sandbox: --cpu, --mem and --size (or the built-in
# defaults) decide each sandbox's Resources, recorded in sandbox.toml.

[agents.claude-code]
image = "ghcr.io/rh-dev/sluice/claude-code:1"
command = ["claude"]
egress = ["api.anthropic.com", "statsig.anthropic.com", "sentry.io"]
credentials = { file = "~/.claude/.credentials.json", guest = "/run/sluice/claude/.credentials.json" }

[agents.opencode]
image = "ghcr.io/rh-dev/sluice/opencode:1"
command = ["opencode"]
egress = ["api.openai.com", "api.anthropic.com", "github.com"]
"#;

/// The parsed configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Config {
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentConfig>,
}

/// Supervisor defaults shared by every sandbox. CPU, memory and disk size
/// are per sandbox and live in `sandbox.toml`, not here.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Defaults {
    /// How long the supervisor waits for a snapshot before it thaws and
    /// blocks publication.
    #[serde(default = "default_host_timeout_ms")]
    pub freeze_host_timeout_ms: u64,
    /// The guest's own unfreeze deadline. It is always longer than the
    /// host timeout, so the host normally thaws first.
    #[serde(default = "default_guest_deadline_ms")]
    pub freeze_guest_deadline_ms: u64,
    /// Retries for `Unstable`, `FreezeLost` and `Concurrent`.
    #[serde(default = "default_snapshot_retries")]
    pub snapshot_retries: u8,
    /// How long the supervisor waits for the guest to apply one sync bundle.
    #[serde(default = "default_sync_timeout_ms")]
    pub sync_timeout_ms: u64,
}

const fn default_host_timeout_ms() -> u64 {
    30_000
}

const fn default_guest_deadline_ms() -> u64 {
    45_000
}

const fn default_snapshot_retries() -> u8 {
    1
}

const fn default_sync_timeout_ms() -> u64 {
    120_000
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            freeze_host_timeout_ms: default_host_timeout_ms(),
            freeze_guest_deadline_ms: default_guest_deadline_ms(),
            snapshot_retries: default_snapshot_retries(),
            sync_timeout_ms: default_sync_timeout_ms(),
        }
    }
}

/// One configured agent.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AgentConfig {
    /// The OCI image reference, including a tag or digest.
    pub image: String,
    /// The command to run in the mapped working directory.
    pub command: Vec<String>,
    /// Domains the guest may reach over HTTPS/443. An empty list leaves
    /// the outbound filter off; `["*"]` does too.
    #[serde(default)]
    pub egress: Vec<String>,
    /// A credential file copied to a guest tmpfs at boot.
    #[serde(default)]
    pub credentials: Option<Credentials>,
}

/// A host credential file and the guest tmpfs path it is written to.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Credentials {
    /// Host path; a leading `~` expands to the user's home.
    pub file: String,
    /// Absolute guest path, conventionally under `/run/sluice/`.
    pub guest: String,
}

impl Config {
    /// Loads the config, writing [`DEFAULT_CONFIG`] on first use.
    pub fn load(home: &SluiceHome) -> Result<Self> {
        let path = home.config_path();
        if !path.exists() {
            home.ensure_layout()?;
            atomic_write(&path, DEFAULT_CONFIG.as_bytes()).with_context(|| {
                format!("cannot write the default config to {}", path.display())
            })?;
        }
        let text =
            fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
        let config = Self::parse(&text)
            .with_context(|| format!("invalid configuration in {}", path.display()))?;
        Ok(config)
    }

    /// Parses and validates a config document.
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Checks cross-field constraints the TOML types cannot express.
    pub fn validate(&self) -> Result<()> {
        if self.defaults.freeze_guest_deadline_ms <= self.defaults.freeze_host_timeout_ms {
            bail!(
                "defaults.freeze_guest_deadline_ms ({}) must be greater than defaults.freeze_host_timeout_ms ({}): the host must thaw before the guest watchdog",
                self.defaults.freeze_guest_deadline_ms,
                self.defaults.freeze_host_timeout_ms
            );
        }
        if self.defaults.snapshot_retries > 3 {
            bail!("defaults.snapshot_retries must be 3 or less");
        }
        if self.defaults.sync_timeout_ms == 0 {
            bail!("defaults.sync_timeout_ms must be at least 1");
        }
        for (id, agent) in &self.agents {
            validate_agent_id(id)?;
            if agent.image.trim().is_empty() {
                bail!("agents.{id}.image cannot be empty");
            }
            if agent
                .command
                .first()
                .is_none_or(|program| program.trim().is_empty())
            {
                bail!("agents.{id}.command must start with a program");
            }
            // Validate through the same parser that builds the gvproxy policy,
            // so an invalid rule is rejected when the config is loaded rather
            // than only when `preflight` happens to run.
            crate::egress::Policy::parse(&agent.egress)
                .with_context(|| format!("agents.{id}.egress"))?;
            if let Some(credentials) = &agent.credentials {
                if credentials.file.trim().is_empty() {
                    bail!("agents.{id}.credentials.file cannot be empty");
                }
                if !credentials.guest.starts_with('/') {
                    bail!("agents.{id}.credentials.guest must be an absolute guest path");
                }
            }
        }
        Ok(())
    }

    /// Resolves an agent id or returns an error naming the known agents.
    pub fn agent(&self, id: &str) -> Result<&AgentConfig> {
        self.agents.get(id).with_context(|| {
            let known = self.agents.keys().cloned().collect::<Vec<_>>().join(", ");
            format!("unknown agent '{id}' (known agents: {known})")
        })
    }

    /// Applies `--agent-tag` to an image reference, replacing its tag.
    pub fn tagged_image(image: &str, agent_tag: Option<&str>) -> Result<String> {
        let Some(tag) = agent_tag else {
            return Ok(image.to_owned());
        };
        validate_tag(tag)?;
        if image.contains('@') {
            bail!("cannot apply --agent-tag {tag} to a digest-pinned image: {image}");
        }
        let last_slash = image.rfind('/').map_or(0, |index| index + 1);
        match image[last_slash..].rfind(':') {
            Some(offset) => {
                let colon = last_slash + offset;
                Ok(format!("{}{tag}", &image[..=colon]))
            }
            None => Ok(format!("{image}:{tag}")),
        }
    }
}

/// The tag part of an image reference, or `latest` when it has none.
#[must_use]
pub fn image_tag(image: &str) -> &str {
    if let Some((_, digest)) = image.split_once('@') {
        return digest;
    }
    let last_slash = image.rfind('/').map_or(0, |index| index + 1);
    match image[last_slash..].rfind(':') {
        Some(offset) => &image[last_slash + offset + 1..],
        None => "latest",
    }
}

/// The file name of the cached root disk for an agent and image.
///
/// Both parts are sanitized: [`Config::validate`] already constrains agent
/// ids, but `cache_name` joins the result onto `images_dir()`, so it must
/// stay one path component even when called with input that skipped
/// validation.
pub fn cache_name(agent: &str, image: &str) -> String {
    let tag = image_tag(image);
    format!(
        "{}-{}.img",
        sanitize_component(agent),
        sanitize_component(tag)
    )
}

/// An agent registry id is used as part of a cache file name, so it must
/// be a single safe component. The set matches sandbox names.
fn validate_agent_id(id: &str) -> Result<()> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && !id.ends_with('.')
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        bail!(
            "agents.{id}: agent id must be 1-64 letters, digits, '-', '_' or '.', \
             start with a letter or digit, and not end with '.'"
        );
    }
    Ok(())
}

fn sanitize_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        "latest".to_owned()
    } else {
        out
    }
}

fn validate_tag(tag: &str) -> Result<()> {
    if tag.is_empty()
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || tag.starts_with('.')
        || tag.starts_with('-')
    {
        bail!("invalid image tag '{tag}'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn the_default_config_is_valid() {
        let config = Config::parse(DEFAULT_CONFIG).unwrap();
        assert!(config.agents.contains_key("claude-code"));
        assert!(config.agents.contains_key("opencode"));
        let claude = &config.agents["claude-code"];
        assert_eq!(claude.command, ["claude"]);
        assert!(claude.credentials.is_some());
    }

    #[test]
    fn unknown_agents_list_the_known_ones() {
        let config = Config::parse(DEFAULT_CONFIG).unwrap();
        let error = config.agent("nope").unwrap_err().to_string();
        assert!(error.contains("unknown agent 'nope'"), "{error}");
        assert!(error.contains("claude-code"), "{error}");
    }

    #[test]
    fn tags_replace_the_image_tag() {
        assert_eq!(
            Config::tagged_image("ghcr.io/rh-dev/sluice/claude-code:1", Some("2")).unwrap(),
            "ghcr.io/rh-dev/sluice/claude-code:2"
        );
        assert_eq!(
            Config::tagged_image("ghcr.io/rh-dev/sluice/claude-code", Some("2")).unwrap(),
            "ghcr.io/rh-dev/sluice/claude-code:2"
        );
        // A registry port is not a tag.
        assert_eq!(
            Config::tagged_image("localhost:5000/claude", Some("3")).unwrap(),
            "localhost:5000/claude:3"
        );
        assert!(Config::tagged_image("ghcr.io/x/y@sha256:abc", Some("2")).is_err());
        assert!(Config::tagged_image("ghcr.io/x/y:1", Some("../bad")).is_err());
    }

    #[test]
    fn tags_and_cache_names_are_stable() {
        assert_eq!(image_tag("ghcr.io/x/y"), "latest");
        assert_eq!(image_tag("ghcr.io/x/y:1"), "1");
        assert_eq!(image_tag("localhost:5000/x/y:2"), "2");
        assert_eq!(
            cache_name("claude-code", "ghcr.io/x/y:1"),
            "claude-code-1.img"
        );
        assert_eq!(
            cache_name("claude-code", "ghcr.io/x/y"),
            "claude-code-latest.img"
        );
        assert_eq!(
            cache_name("claude-code", "ghcr.io/x/y:sha256-abc"),
            "claude-code-sha256-abc.img"
        );
    }

    #[test]
    fn agent_ids_that_could_escape_the_cache_directory_are_rejected() {
        for id in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            r"a\b",
            ".hidden",
            "trailing.",
        ] {
            let text =
                format!("[agents.\"{id}\"]\nimage = \"example.invalid/x:1\"\ncommand = [\"x\"]\n");
            assert!(Config::parse(&text).is_err(), "{id:?}");
        }
        let text = "[agents.\"claude-code\"]\nimage = \"example.invalid/x:1\"\ncommand = [\"x\"]\n";
        assert!(Config::parse(text).is_ok());
    }

    #[test]
    fn cache_names_stay_one_component_for_any_input() {
        for agent in ["../evil", "a/b", r"a\b", ".."] {
            let name = cache_name(agent, "ghcr.io/x/y:1");
            assert!(!name.contains('/') && !name.contains('\\'), "{name}");
            assert_eq!(Path::new(&name).components().count(), 1, "{name}");
        }
    }

    #[test]
    fn invalid_defaults_are_rejected() {
        let bad_timeouts = r"
[defaults]
freeze_host_timeout_ms = 2000
freeze_guest_deadline_ms = 1000
";
        assert!(Config::parse(bad_timeouts).is_err());

        let bad_retries = r"
[defaults]
snapshot_retries = 4
";
        assert!(Config::parse(bad_retries).is_err());
    }
}
