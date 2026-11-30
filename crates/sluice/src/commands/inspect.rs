//! `sluice inspect`: the mapping table and where the work comes back out.
//!
//! Read-only: it reads `sandbox.toml`, the ext4kit refs through git, and
//! pings the supervisor for live state. Nothing inside the VM is touched.

use anyhow::Result;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::context::Context;
use crate::repo;
use crate::util::format_mib;

/// Renders one sandbox in detail.
pub fn run(ctx: &Context, name: &str) -> Result<String> {
    let sandbox = ctx.store.load(name)?;
    let probe = ctx.supervisor.probe(&sandbox);
    let mut out = String::new();
    writeln!(
        out,
        "{}  ({}, {}, label {})",
        sandbox.name, sandbox.agent, probe.vm, sandbox.label
    )?;
    for folder in &sandbox.folders {
        let refs = match repo::refs_for_label(Path::new(&folder.repo), &sandbox.label) {
            Ok(refs) => refs,
            Err(error) => {
                writeln!(
                    out,
                    "  {} → {} → repo {} (refs unavailable: {error})",
                    folder.host, folder.target, folder.repo
                )?;
                continue;
            }
        };
        let base = short_ref(&refs, "base");
        let head = short_ref(&refs, "head");
        writeln!(
            out,
            "  {} → {} → repo {} (refs/ext4kit/{}: base {}, {})",
            folder.host,
            folder.target,
            folder.repo,
            sandbox.label,
            base.as_deref().unwrap_or("none yet"),
            head.map_or_else(|| "no head yet".to_owned(), |sha| format!("head {sha}")),
        )?;
    }
    writeln!(
        out,
        "  resources: {} vCPU, {}, work.img {}",
        sandbox.resources.cpu,
        format_mib(u64::from(sandbox.resources.mem_mib)),
        format_mib(u64::from(sandbox.resources.size_mib))
    )?;
    // `metadata.len()` is the logical size, not the allocated size: the
    // work disk is sparse, so this echoes the configured size and does not
    // measure blocks on disk.
    match fs::metadata(ctx.home.work_image(name)) {
        Ok(metadata) => writeln!(
            out,
            "  work.img logical size: {}",
            format_mib(metadata.len() / (1024 * 1024))
        )?,
        Err(_) => writeln!(out, "  work.img logical size: missing")?,
    }
    writeln!(out, "  image: {}", sandbox.image)?;
    writeln!(out, "  agent state: {}", probe.agent.label())?;
    if !sandbox.secrets.env.is_empty() {
        let keys: Vec<&str> = sandbox
            .secrets
            .env
            .iter()
            .map(|secret| secret.key.as_str())
            .collect();
        writeln!(
            out,
            "  env: {} (values in the secret store)",
            keys.join(", ")
        )?;
    }
    for credentials in &sandbox.secrets.credentials {
        writeln!(
            out,
            "  credentials: {} → {}",
            credentials.host, credentials.guest
        )?;
    }
    write!(out, "  state: {}", ctx.home.sandbox_dir(name).display())?;
    Ok(out)
}

fn short_ref(refs: &[(String, String)], kind: &str) -> Option<String> {
    refs.iter()
        .find(|(name, _)| name.rsplit('/').next() == Some(kind))
        .map(|(_, object)| object.chars().take(12).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::fixture_with_sandbox;

    #[test]
    fn inspect_shows_the_mapping_and_refs() {
        let fixture = fixture_with_sandbox("demo");
        let text = run(&fixture.ctx, "demo").unwrap();
        assert!(text.contains("demo  (test, stopped, label demo-"), "{text}");
        assert!(text.contains("→ /work/src"), "{text}");
        assert!(text.contains("refs/ext4kit/demo-"), "{text}");
        assert!(text.contains("agent state: not-started"), "{text}");
        assert!(text.contains("state:"), "{text}");
    }

    #[test]
    fn a_missing_sandbox_is_reported() {
        let fixture = fixture_with_sandbox("demo");
        let error = run(&fixture.ctx, "other").unwrap_err().to_string();
        assert!(error.contains("no sandbox named 'other'"), "{error}");
    }
}
