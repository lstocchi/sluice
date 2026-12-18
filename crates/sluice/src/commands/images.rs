//! `sluice images`: the cached root disks that `new` copies.
//!
//! Pulling goes through ext4kit's library image import (`api::create`
//! with a base image), which uses an image already present in a local
//! Podman or Docker engine and otherwise fetches it anonymously from its
//! OCI registry; no container engine and no `ext4kit` binary are required.
//! The cache is keyed by agent and image tag; a sandbox never shares a
//! root disk with another.

use anyhow::{Context as _, Result, bail};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::config::{Config, cache_name, image_tag};
use crate::context::Context;
use crate::util::format_mib;

/// One cached root disk, as `images list` shows it.
struct Cached {
    agent: String,
    tag: String,
    file: String,
    mib: u64,
}

/// The flags of `sluice images pull`.
#[derive(Clone, Debug, Default)]
pub struct PullOptions {
    pub agent: String,
    pub tag: Option<String>,
    pub force: bool,
}

/// Renders the cache: one row per configured agent whose image is present,
/// then any `.img` files sluice did not expect.
pub fn list(ctx: &Context) -> Result<String> {
    let mut known: Vec<Cached> = Vec::new();
    let mut known_files: Vec<String> = Vec::new();
    for (agent, config) in &ctx.config.agents {
        let tag = image_tag(&config.image).to_owned();
        let file = cache_name(agent, &config.image);
        let path = ctx.home.images_dir().join(&file);
        if let Ok(metadata) = fs::metadata(&path) {
            known_files.push(file.clone());
            known.push(Cached {
                agent: agent.clone(),
                tag,
                file,
                mib: metadata.len() / (1024 * 1024),
            });
        }
    }
    let mut extra: Vec<(String, u64)> = Vec::new();
    if let Ok(entries) = fs::read_dir(ctx.home.images_dir()) {
        for entry in entries {
            let entry = entry
                .with_context(|| format!("cannot read {}", ctx.home.images_dir().display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_image = entry
                .path()
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("img"));
            if !is_image || known_files.iter().any(|known| known == &name) {
                continue;
            }
            let mib = entry
                .metadata()
                .map_or(0, |metadata| metadata.len() / (1024 * 1024));
            extra.push((name, mib));
        }
    }
    extra.sort();

    if known.is_empty() && extra.is_empty() {
        return Ok("no cached images; run `sluice images pull <agent>`\n".to_owned());
    }
    let mut out = String::new();
    if !known.is_empty() {
        known.sort_by(|a, b| a.agent.cmp(&b.agent).then(a.tag.cmp(&b.tag)));
        let agent_width = known
            .iter()
            .map(|row| row.agent.len())
            .max()
            .unwrap_or(0)
            .max("AGENT".len());
        let tag_width = known
            .iter()
            .map(|row| row.tag.len())
            .max()
            .unwrap_or(0)
            .max("TAG".len());
        let file_width = known
            .iter()
            .map(|row| row.file.len())
            .max()
            .unwrap_or(0)
            .max("FILE".len());
        writeln!(
            out,
            "{:<agent_width$}  {:<tag_width$}  {:<file_width$}  SIZE",
            "AGENT", "TAG", "FILE"
        )?;
        for row in &known {
            writeln!(
                out,
                "{:<agent_width$}  {:<tag_width$}  {:<file_width$}  {}",
                row.agent,
                row.tag,
                row.file,
                format_mib(row.mib)
            )?;
        }
    }
    if !extra.is_empty() {
        if !known.is_empty() {
            out.push('\n');
        }
        out.push_str("other images in the cache:\n");
        for (file, mib) in extra {
            writeln!(out, "  {file}  {}", format_mib(mib))?;
        }
    }
    Ok(out)
}

/// Pulls one agent image tag into the cache.
pub fn pull(ctx: &Context, options: &PullOptions) -> Result<String> {
    let agent = ctx.config.agent(&options.agent)?;
    let image = Config::tagged_image(&agent.image, options.tag.as_deref())?;
    let file = cache_name(&options.agent, &image);
    let cached = ctx.home.images_dir().join(&file);
    if cached.is_file() && !options.force {
        bail!(
            "{} is already cached at {}; pass --force to re-import it",
            image,
            cached.display()
        );
    }

    ctx.images.check()?;
    fs::create_dir_all(ctx.home.images_dir())
        .with_context(|| format!("cannot create {}", ctx.home.images_dir().display()))?;
    let partial = partial_path(&ctx.home.images_dir(), &file);
    remove_if_exists(&partial)?;
    if let Err(error) = ctx.images.pull(&image, &partial) {
        let _ = fs::remove_file(&partial);
        return Err(error);
    }
    if cached.exists() {
        fs::remove_file(&cached).with_context(|| format!("cannot replace {}", cached.display()))?;
    }
    fs::rename(&partial, &cached).with_context(|| {
        format!(
            "cannot move the imported image from {} to {}",
            partial.display(),
            cached.display()
        )
    })?;
    let mib = fs::metadata(&cached).map_or(0, |metadata| metadata.len() / (1024 * 1024));
    Ok(format!(
        "pulled {image} into {} ({})\n",
        cached.display(),
        format_mib(mib)
    ))
}

fn partial_path(dir: &Path, file: &str) -> std::path::PathBuf {
    dir.join(format!(".{file}.partial"))
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("cannot remove {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::fixture;

    #[test]
    fn list_shows_configured_agents_and_extra_images() {
        let fixture = fixture();
        let text = list(&fixture.ctx).unwrap();
        assert!(text.contains("AGENT"), "{text}");
        assert!(text.contains("test"), "{text}");
        assert!(text.contains("test-1.img"), "{text}");

        fs::write(fixture.home.images_dir().join("mystery.img"), b"x").unwrap();
        let text = list(&fixture.ctx).unwrap();
        assert!(text.contains("other images in the cache"), "{text}");
        assert!(text.contains("mystery.img"), "{text}");
    }

    #[test]
    fn an_empty_cache_says_how_to_fill_it() {
        let fixture = fixture();
        fs::remove_file(fixture.home.images_dir().join("test-1.img")).unwrap();
        assert_eq!(
            list(&fixture.ctx).unwrap(),
            "no cached images; run `sluice images pull <agent>`\n"
        );
    }

    #[test]
    fn pull_writes_the_cache_atomically() {
        let fixture = fixture();
        let cached = fixture.home.images_dir().join("test-1.img");
        fs::remove_file(&cached).unwrap();
        let options = PullOptions {
            agent: "test".to_owned(),
            ..PullOptions::default()
        };
        let text = pull(&fixture.ctx, &options).unwrap();
        assert!(text.contains("pulled example.invalid/test:1"), "{text}");
        assert_eq!(fs::read(&cached).unwrap(), b"fake root image");
        assert_eq!(
            fixture.images.calls(),
            vec![(
                "example.invalid/test:1".to_owned(),
                fixture.home.images_dir().join(".test-1.img.partial")
            )]
        );
        assert!(
            !fixture
                .home
                .images_dir()
                .join(".test-1.img.partial")
                .exists()
        );
    }

    #[test]
    fn an_existing_image_is_kept_without_force() {
        let fixture = fixture();
        let options = PullOptions {
            agent: "test".to_owned(),
            ..PullOptions::default()
        };
        let error = pull(&fixture.ctx, &options).unwrap_err().to_string();
        assert!(error.contains("--force"), "{error}");
        assert_eq!(fixture.images.calls(), Vec::new());
    }

    #[test]
    fn force_replaces_the_image() {
        let fixture = fixture();
        let options = PullOptions {
            agent: "test".to_owned(),
            force: true,
            ..PullOptions::default()
        };
        pull(&fixture.ctx, &options).unwrap();
        assert_eq!(
            fixture.images.calls().len(),
            1,
            "the fake should have been asked"
        );
    }

    #[test]
    fn a_failed_pull_leaves_no_partial_file() {
        let mut fixture = fixture();
        fs::remove_file(fixture.home.images_dir().join("test-1.img")).unwrap();
        fixture.ctx.images = Box::new(crate::ext4kit::FakeImagePuller::failing("registry down"));
        let options = PullOptions {
            agent: "test".to_owned(),
            ..PullOptions::default()
        };
        let error = pull(&fixture.ctx, &options).unwrap_err().to_string();
        assert!(error.contains("registry down"), "{error}");
        assert!(
            !fixture
                .home
                .images_dir()
                .join(".test-1.img.partial")
                .exists()
        );
    }

    #[test]
    fn tags_select_another_cache_entry() {
        let fixture = fixture();
        let options = PullOptions {
            agent: "test".to_owned(),
            tag: Some("2".to_owned()),
            ..PullOptions::default()
        };
        pull(&fixture.ctx, &options).unwrap();
        assert!(fixture.home.images_dir().join("test-2.img").is_file());
        assert_eq!(fixture.images.calls()[0].0, "example.invalid/test:2");
    }
}
