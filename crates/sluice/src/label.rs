//! Sandbox labels: `<sanitized-name>-<6 hex>`.
//!
//! The suffix makes every sandbox incarnation unique. ext4kit refuses a
//! label whose `refs/ext4kit/<label>` already exists in a repository, so
//! without the suffix `sluice rm demo && sluice new demo` could never work:
//! `rm` leaves the old refs behind by design.

use anyhow::{Result, bail};
use std::fmt::Write as _;

/// Bytes of randomness in a label suffix (six hex characters).
pub const SUFFIX_BYTES: usize = 3;

/// Longest sanitized name, leaving room for the suffix in path and ref
/// components.
const MAX_SANITIZED: usize = 48;

/// Lower-cases a name and makes it safe as a git ref component and a
/// directory name. Invalid characters become `-`, runs collapse, and the
/// result is trimmed of leading/trailing separators.
pub fn sanitize(name: &str) -> Result<String> {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for c in name.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '_' || c == '.' {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches(|c: char| c == '-' || c == '.');
    let mut sanitized = trimmed.to_owned();
    if sanitized.len() > MAX_SANITIZED {
        sanitized.truncate(MAX_SANITIZED);
        while sanitized.ends_with('-') || sanitized.ends_with('.') {
            sanitized.pop();
        }
    }
    if sanitized.is_empty() {
        bail!("'{name}' has no characters usable in a label");
    }
    Ok(sanitized)
}

/// Generates a label, asking `suffix` for fresh bytes and `taken` whether
/// a candidate already exists (in any sandbox or in any repository's
/// refs). `taken` itself can fail — a repository whose refs cannot be read
/// must not be mistaken for a clean one. Gives up after a bounded number
/// of attempts instead of looping forever on a broken source of
/// randomness.
pub fn generate(
    name: &str,
    mut suffix: impl FnMut() -> Result<[u8; SUFFIX_BYTES]>,
    mut taken: impl FnMut(&str) -> Result<bool>,
) -> Result<String> {
    let base = sanitize(name)?;
    for _ in 0..64 {
        let mut candidate = String::with_capacity(base.len() + 1 + SUFFIX_BYTES * 2);
        candidate.push_str(&base);
        candidate.push('-');
        for byte in suffix()? {
            // Writing into a String cannot fail.
            let _ = write!(candidate, "{byte:02x}");
        }
        if !taken(&candidate)? {
            return Ok(candidate);
        }
    }
    bail!("could not find an unused label for '{name}' after 64 attempts")
}

/// Fresh suffix bytes from the OS.
pub fn system_suffix() -> Result<[u8; SUFFIX_BYTES]> {
    let mut bytes = [0u8; SUFFIX_BYTES];
    getrandom::fill(&mut bytes)
        .map_err(|error| anyhow::anyhow!("cannot read random bytes for a label: {error}"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizing_lower_cases_and_is_ref_safe() {
        assert_eq!(sanitize("Demo").unwrap(), "demo");
        assert_eq!(sanitize("My Project!").unwrap(), "my-project");
        assert_eq!(sanitize("--a//b..").unwrap(), "a-b");
        assert_eq!(sanitize("a_b.c").unwrap(), "a_b.c");
        assert!(sanitize("!!!").is_err());
        assert!(sanitize("").is_err());
    }

    #[test]
    fn long_names_are_truncated_below_the_component_limit() {
        let name = "A".repeat(200);
        let sanitized = sanitize(&name).unwrap();
        assert_eq!(sanitized.len(), MAX_SANITIZED);
    }

    #[test]
    fn generation_appends_six_hex_digits() {
        let label = generate("Demo", || Ok([0x00, 0x3f, 0x9a]), |_| Ok(false)).unwrap();
        assert_eq!(label, "demo-003f9a");
    }

    #[test]
    fn taken_labels_are_skipped() {
        let labels = std::cell::RefCell::new(Vec::new());
        let label = generate(
            "demo",
            || {
                let mut labels = labels.borrow_mut();
                let next = u8::try_from(labels.len()).unwrap();
                labels.push(next);
                Ok([0, 0, next])
            },
            |candidate| Ok(candidate.ends_with("000000") || candidate.ends_with("000001")),
        )
        .unwrap();
        assert_eq!(label, "demo-000002");
    }

    #[test]
    fn exhausting_the_attempts_is_an_error() {
        let error = generate("demo", || Ok([0, 0, 0]), |_| Ok(true)).unwrap_err();
        assert!(error.to_string().contains("64 attempts"), "{error}");
    }

    #[test]
    fn a_failing_predicate_surfaces_its_error() {
        let error = generate(
            "demo",
            || Ok([0, 0, 0]),
            |_| Err(anyhow::anyhow!("cannot list refs")),
        )
        .unwrap_err();
        assert!(error.to_string().contains("cannot list refs"), "{error}");
    }
}
