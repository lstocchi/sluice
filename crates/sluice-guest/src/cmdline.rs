//! The kernel command line: how the supervisor tells the guest where the
//! work disk is, which sandbox this is, and whether this is a recovery boot.
//!
//! Keys are `sluice.`-prefixed; an unknown `sluice.*` key is an error so a
//! typo in the VMM child cannot silently run the agent without a work
//! disk. Other kernel arguments are ignored.

use anyhow::{Context as _, Result, bail};
use sluice_proto::GuestMode;

/// The default ext4 volume label the guest looks for (D6).
pub const DEFAULT_WORK_LABEL: &str = "sluice-work";

/// The parsed guest configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestConfig {
    /// The sandbox label, echoed in the channel handshake.
    pub sandbox: String,
    /// The vsock port the supervisor listens on.
    pub vsock_port: u32,
    pub mode: GuestMode,
    /// ext4 volume label of the work disk.
    pub work_label: String,
    /// Optional ext4 UUID as 32 lower-case hex digits, from the create
    /// result. Preferred over the label when present.
    pub work_uuid: Option<String>,
}

impl GuestConfig {
    /// Parses `/proc/cmdline`.
    pub fn parse(cmdline: &str) -> Result<Self> {
        let mut sandbox = None;
        let mut vsock_port = None;
        let mut mode = None;
        let mut work_label = None;
        let mut work_uuid = None;
        for token in cmdline.split_whitespace() {
            let Some(value) = token.strip_prefix("sluice.") else {
                continue;
            };
            let (key, value) = value
                .split_once('=')
                .with_context(|| format!("sluice kernel argument has no value: {token}"))?;
            let value = value.to_owned();
            let slot = match key {
                "sandbox" => &mut sandbox,
                "vsock_port" => &mut vsock_port,
                "mode" => &mut mode,
                "work_label" => &mut work_label,
                "work_uuid" => &mut work_uuid,
                other => bail!("unknown sluice kernel argument: sluice.{other}"),
            };
            if slot.replace(value).is_some() {
                bail!("sluice.{key} is given more than once");
            }
        }

        let sandbox = sandbox.context("sluice.sandbox is missing from the kernel command line")?;
        validate_sandbox(&sandbox)?;
        let port =
            vsock_port.context("sluice.vsock_port is missing from the kernel command line")?;
        let vsock_port = port
            .parse::<u32>()
            .with_context(|| format!("invalid sluice.vsock_port: {port:?}"))?;
        if vsock_port == 0 {
            bail!("sluice.vsock_port must be between 1 and 4294967295");
        }
        let mode = match mode.as_deref() {
            None | Some("run") => GuestMode::Run,
            Some("recover") => GuestMode::Recover,
            Some(other) => bail!("sluice.mode must be run or recover, not {other:?}"),
        };
        let work_label = work_label.unwrap_or_else(|| DEFAULT_WORK_LABEL.to_owned());
        if work_label.is_empty() || work_label.len() > 16 || work_label.contains('\0') {
            bail!("sluice.work_label must be 1 to 16 bytes, got {work_label:?}");
        }
        let work_uuid = work_uuid.map(|uuid| normalize_uuid(&uuid)).transpose()?;

        Ok(Self {
            sandbox,
            vsock_port,
            mode,
            work_label,
            work_uuid,
        })
    }
}

fn validate_sandbox(sandbox: &str) -> Result<()> {
    if sandbox.is_empty()
        || sandbox.len() > 80
        || !sandbox
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("sluice.sandbox is not a safe label: {sandbox:?}");
    }
    Ok(())
}

fn normalize_uuid(uuid: &str) -> Result<String> {
    let compact = uuid.replace('-', "").to_ascii_lowercase();
    if compact.len() != 32 || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("sluice.work_uuid must be 32 hex digits: {uuid:?}");
    }
    Ok(compact)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_boot_needs_a_sandbox_and_a_port() {
        let config = GuestConfig::parse(
            "console=hvc0 root=/dev/vda ro sluice.sandbox=demo-3f9a1c sluice.vsock_port=1025",
        )
        .unwrap();
        assert_eq!(config.sandbox, "demo-3f9a1c");
        assert_eq!(config.vsock_port, 1025);
        assert_eq!(config.mode, GuestMode::Run);
        assert_eq!(config.work_label, DEFAULT_WORK_LABEL);
        assert_eq!(config.work_uuid, None);
    }

    #[test]
    fn recover_and_uuid_are_parsed() {
        let config = GuestConfig::parse(
            "sluice.sandbox=demo-3f9a1c sluice.vsock_port=7 sluice.mode=recover \
             sluice.work_uuid=00112233-4455-6677-8899-AABBCCDDEEFF",
        )
        .unwrap();
        assert_eq!(config.mode, GuestMode::Recover);
        assert_eq!(
            config.work_uuid.as_deref(),
            Some("00112233445566778899aabbccddeeff")
        );
    }

    #[test]
    fn missing_or_malformed_arguments_are_errors() {
        for cmdline in [
            "sluice.vsock_port=1",
            "sluice.sandbox=demo",
            "sluice.sandbox=demo sluice.vsock_port=0",
            "sluice.sandbox=demo sluice.vsock_port=nope",
            "sluice.sandbox=demo sluice.vsock_port=1 sluice.mode=panic",
            "sluice.sandbox=demo sluice.vsock_port=1 sluice.mode",
            "sluice.sandbox=demo sluice.vsock_port=1 sluice.sandbox=other",
            "sluice.sandbox=demo sluice.vsock_port=1 sluice.typo=1",
            "sluice.sandbox=demo sluice.vsock_port=1 sluice.work_uuid=xyz",
            "sluice.sandbox=bad/name sluice.vsock_port=1",
        ] {
            assert!(
                GuestConfig::parse(cmdline).is_err(),
                "should reject: {cmdline}"
            );
        }
    }

    #[test]
    fn a_label_longer_than_ext4_allows_is_refused() {
        let error = GuestConfig::parse(
            "sluice.sandbox=demo sluice.vsock_port=1 sluice.work_label=0123456789abcdefg",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("16 bytes"), "{error}");
    }
}
