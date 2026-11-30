//! `sluice logs`: the supervisor's files, with an optional tail.

use anyhow::{Context as _, Result};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::PathBuf;
use std::time::Duration;

use crate::context::Context;

/// Reads the selected logs and renders them with file headers.
pub fn run(ctx: &Context, name: &str, egress: bool) -> Result<String> {
    ctx.store.load(name)?;
    let mut out = String::new();
    let mut found = false;
    for (label, path) in selected(ctx, name, egress) {
        match fs::read(&path) {
            Ok(bytes) if !bytes.is_empty() => {
                found = true;
                let _ = writeln!(out, "== {label} ==");
                out.push_str(&String::from_utf8_lossy(&bytes));
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", path.display()));
            }
        }
    }
    if found {
        Ok(out)
    } else {
        Ok(format!("no logs for '{name}' yet\n"))
    }
}

/// Prints appended bytes until the process is interrupted.
pub fn follow(ctx: &Context, name: &str, egress: bool) -> Result<()> {
    ctx.store.load(name)?;
    let files = selected(ctx, name, egress);
    let mut offsets: Vec<u64> = vec![0; files.len()];
    let mut started: Vec<bool> = vec![false; files.len()];
    loop {
        for (index, (label, path)) in files.iter().enumerate() {
            let Ok(metadata) = fs::metadata(path) else {
                continue;
            };
            // A truncated (or rotated in place) log restarts from zero
            // instead of waiting for it to grow past the old offset.
            if metadata.len() < offsets[index] {
                offsets[index] = 0;
                started[index] = false;
            }
            if metadata.len() <= offsets[index] {
                continue;
            }
            let Ok(mut file) = fs::File::open(path) else {
                continue;
            };
            file.seek(SeekFrom::Start(offsets[index]))?;
            let mut buffer = Vec::new();
            file.read_to_end(&mut buffer)?;
            // `read_to_end` can pass the length `metadata` reported if the
            // writer appended in between; advance by what was actually
            // read so the next iteration does not repeat it.
            offsets[index] += buffer.len() as u64;
            let mut stdout = std::io::stdout().lock();
            if !started[index] {
                started[index] = true;
                let _ = writeln!(stdout, "== {label} ==");
            }
            stdout.write_all(&buffer)?;
            stdout.flush()?;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn selected(ctx: &Context, name: &str, egress: bool) -> Vec<(&'static str, PathBuf)> {
    if egress {
        vec![("egress.log", ctx.home.egress_log(name))]
    } else {
        vec![
            ("console.log", ctx.home.console_log(name)),
            ("agent.log", ctx.home.agent_log(name)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::fixture_with_sandbox;

    #[test]
    fn logs_are_rendered_with_headers_and_missing_files_are_skipped() {
        let fixture = fixture_with_sandbox("demo");
        fs::create_dir_all(fixture.home.logs_dir("demo")).unwrap();
        fs::write(fixture.home.console_log("demo"), b"boot\n").unwrap();
        fs::write(fixture.home.agent_log("demo"), b"working\n").unwrap();
        let text = run(&fixture.ctx, "demo", false).unwrap();
        assert!(text.contains("== console.log =="), "{text}");
        assert!(text.contains("boot"), "{text}");
        assert!(text.contains("== agent.log =="), "{text}");
        assert!(text.contains("working"), "{text}");

        let text = run(&fixture.ctx, "demo", true).unwrap();
        assert_eq!(text, "no logs for 'demo' yet\n");
    }

    #[test]
    fn a_missing_sandbox_is_reported() {
        let fixture = fixture_with_sandbox("demo");
        let error = run(&fixture.ctx, "other", false).unwrap_err().to_string();
        assert!(error.contains("no sandbox named 'other'"), "{error}");
    }

    #[test]
    fn egress_selects_the_egress_log() {
        let fixture = fixture_with_sandbox("demo");
        fs::create_dir_all(fixture.home.logs_dir("demo")).unwrap();
        fs::write(
            fixture.home.egress_log("demo"),
            b"allow api.anthropic.com\n",
        )
        .unwrap();
        let text = run(&fixture.ctx, "demo", true).unwrap();
        assert!(text.contains("== egress.log =="), "{text}");
        assert!(text.contains("allow api.anthropic.com"), "{text}");
    }
}
