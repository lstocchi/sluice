//! Sparse copies of the cached root disk.
//!
//! Each sandbox gets its own root disk so agent writes never leak between
//! sandboxes. The cached image is mostly holes, so `new` copies it
//! hole-preserving: a block clone where the filesystem offers one (not yet
//! wired), `FSCTL_SET_SPARSE` plus seek-over-zeroes on Windows, and a
//! `set_len` hole plus seek-over-zeroes elsewhere.

use anyhow::{Context as _, Result, bail};
use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

/// The copy chunk size. Large enough that the zero scan is cheap, small
/// enough that a copy never holds a noticeable amount of memory.
const CHUNK: usize = 1024 * 1024;

/// Copies `src` to `dst`, leaving all-zero chunks as holes. Returns the
/// number of bytes in the resulting file.
pub fn sparse_copy(src: &Path, dst: &Path) -> Result<u64> {
    let metadata = fs::metadata(src).with_context(|| format!("cannot read {}", src.display()))?;
    if !metadata.is_file() {
        bail!("root image is not a file: {}", src.display());
    }
    if dst.exists() {
        bail!("destination already exists: {}", dst.display());
    }
    let total = metadata.len();

    let mut input = File::open(src).with_context(|| format!("cannot open {}", src.display()))?;
    let mut output =
        File::create(dst).with_context(|| format!("cannot create {}", dst.display()))?;
    #[cfg(windows)]
    mark_sparse(&output).with_context(|| format!("cannot mark {} sparse", dst.display()))?;
    // Setting the length first creates the hole, on both NTFS sparse files
    // and POSIX filesystems. Non-zero chunks are then written at offsets.
    output
        .set_len(total)
        .with_context(|| format!("cannot size {}", dst.display()))?;

    let mut buffer = vec![0u8; CHUNK];
    let mut offset = 0u64;
    loop {
        let read = read_chunk(&mut input, &mut buffer)?;
        if read == 0 {
            break;
        }
        if buffer[..read].iter().any(|&byte| byte != 0) {
            output
                .seek(SeekFrom::Start(offset))
                .with_context(|| format!("cannot seek {}", dst.display()))?;
            output
                .write_all(&buffer[..read])
                .with_context(|| format!("cannot write {}", dst.display()))?;
        }
        offset += read as u64;
    }
    // The last read can leave the file shorter than the source only when
    // the source changed under us; restoring the length keeps the image
    // attachable. Trailing zeroes stay a hole.
    output
        .set_len(total)
        .with_context(|| format!("cannot size {}", dst.display()))?;
    output
        .flush()
        .with_context(|| format!("cannot flush {}", dst.display()))?;
    Ok(total)
}

/// Reads up to `buffer.len()` bytes, retrying short reads so a chunk is
/// classified as a whole.
fn read_chunk(input: &mut File, buffer: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error).context("cannot read the root image"),
        }
    }
    Ok(filled)
}

/// Marks an open file as sparse, so `set_len` allocates a hole rather than
/// zero-filled clusters.
#[cfg(windows)]
#[allow(unsafe_code)]
fn mark_sparse(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    let mut returned = 0u32;
    // SAFETY: `file` owns a valid handle for the duration of the call; the
    // pointers are null because FSCTL_SET_SPARSE takes no input buffer,
    // and `returned` is a live out-parameter.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle().cast(),
            FSCTL_SET_SPARSE,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn write_sample(path: &Path, len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        data[0] = b'h';
        data[len / 2] = b'i';
        let tail = len - 16;
        data[tail..].copy_from_slice(b"0123456789abcdef");
        let mut file = File::create(path).unwrap();
        file.write_all(&data).unwrap();
        data
    }

    #[test]
    fn sparse_copy_preserves_every_byte() {
        let temp = TempDir::new().unwrap();
        let src = temp.path().join("root.img");
        let dst = temp.path().join("copy.img");
        let data = write_sample(&src, CHUNK * 3 + 4321);
        assert_eq!(sparse_copy(&src, &dst).unwrap(), data.len() as u64);
        assert_eq!(fs::read(&dst).unwrap(), data);
    }

    #[cfg(unix)]
    #[test]
    fn zeros_become_holes_on_unix() {
        use std::os::unix::fs::MetadataExt as _;
        let temp = TempDir::new().unwrap();
        let src = temp.path().join("root.img");
        let dst = temp.path().join("copy.img");
        write_sample(&src, CHUNK * 4);
        sparse_copy(&src, &dst).unwrap();
        let metadata = fs::metadata(&dst).unwrap();
        // A fully allocated 4 MiB file would use 8192 blocks; the two
        // non-zero chunks take a small fraction of that.
        assert!(
            metadata.blocks() * 512 < metadata.len() / 2,
            "copy is not sparse: {} blocks for {} bytes",
            metadata.blocks(),
            metadata.len()
        );
    }

    #[test]
    fn an_existing_destination_is_refused() {
        let temp = TempDir::new().unwrap();
        let src = temp.path().join("root.img");
        let dst = temp.path().join("copy.img");
        write_sample(&src, 1024);
        fs::write(&dst, b"keep me").unwrap();
        assert!(sparse_copy(&src, &dst).is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"keep me");
    }

    #[test]
    fn a_missing_source_is_reported() {
        let temp = TempDir::new().unwrap();
        let error = sparse_copy(&temp.path().join("missing.img"), &temp.path().join("x"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot read"), "{error}");
    }
}
