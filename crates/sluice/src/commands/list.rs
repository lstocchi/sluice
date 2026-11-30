//! `sluice list`: every sandbox, with the live state a probe can supply.

use anyhow::Result;
use std::fmt::Write as _;

use crate::context::Context;

/// Renders the table. Empty state prints one line rather than a header.
pub fn run(ctx: &Context) -> Result<String> {
    let sandboxes = ctx.store.list()?;
    if sandboxes.is_empty() {
        return Ok("no sandboxes\n".to_owned());
    }
    let mut rows = Vec::with_capacity(sandboxes.len());
    for sandbox in &sandboxes {
        let probe = ctx.supervisor.probe(sandbox);
        rows.push([
            sandbox.name.clone(),
            sandbox.agent.clone(),
            probe.vm.to_string(),
            probe.agent.label(),
            sandbox.label.clone(),
            sandbox.folders.len().to_string(),
        ]);
    }
    let headers = ["NAME", "AGENT", "VM", "STATE", "LABEL", "MAPPINGS"];
    let mut widths = headers.map(str::len);
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.len());
        }
    }
    let mut out = String::new();
    push_row(&mut out, &headers.map(str::to_owned), &widths);
    for row in &rows {
        push_row(&mut out, row, &widths);
    }
    Ok(out)
}

fn push_row(out: &mut String, cells: &[String; 6], widths: &[usize; 6]) {
    for (index, (cell, width)) in cells.iter().zip(widths).enumerate() {
        if index > 0 {
            out.push_str("  ");
        }
        if index + 1 == cells.len() {
            out.push_str(cell);
        } else {
            let _ = write!(out, "{cell:<width$}");
        }
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::fixture;

    #[test]
    fn an_empty_state_lists_nothing() {
        let fixture = fixture();
        assert_eq!(run(&fixture.ctx).unwrap(), "no sandboxes\n");
    }

    #[test]
    fn a_sandbox_gets_one_row_per_sandbox() {
        let fixture = crate::test_support::fixture_with_sandbox("demo");
        let text = run(&fixture.ctx).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("NAME"), "{text}");
        assert!(lines[1].contains("demo"), "{text}");
        assert!(lines[1].contains("stopped"), "{text}");
        assert!(lines[1].contains("not-started"), "{text}");
    }
}
