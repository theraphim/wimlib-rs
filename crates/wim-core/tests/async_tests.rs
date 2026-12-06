#![cfg(feature = "async")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT_RANGES, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, ETAG, LOCATION, RANGE,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use sha1::{Digest, Sha1};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use wim_core::header::{
    SOLID_RESOURCE_MAGIC_NUMBER, WIM_HDR_FLAG_COMPRESS_LZMS, WIM_HDR_FLAG_COMPRESSION,
    WIM_HDR_FLAG_RP_FIX, WIM_HEADER_SIZE, WIM_MAGIC, WIM_RESHDR_FLAG_METADATA,
    WIM_RESHDR_FLAG_SOLID, WIM_VERSION_DEFAULT, WIM_VERSION_SOLID,
};
use wim_core::metadata::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_SPARSE_FILE,
};
use wim_core::reparse::{IO_REPARSE_TAG_SYMLINK, LinkReparseTarget, encode_link_reparse_data};
use wim_core::{
    ApplyOptions, ApplyPhase, ApplyProgress, ApplyStats, AsyncApplyOptions, AsyncHttpRangeOptions,
    AsyncHttpRangeSource, AsyncReadAt, AsyncWimArchive, AsyncWriteAt, BlobRef, BoxFuture,
    MemoryApplySink, MemoryWriteAt, TokioFileSource, TokioFileWriter, WimError,
    apply_to_sink_async,
};

#[cfg(unix)]
use wim_core::{WimArchive, apply_image, apply_image_async};

const SOLID_TEST_CHUNK_SIZE: usize = 131_072;

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

/// RAII temporary directory under `std::env::temp_dir()` removed automatically on drop.
struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Deterministic payload mixing SplitMix64 pseudo-random bytes with repeating spans so LZMS
/// yields ~75-85 KiB compressed chunks per 128 KiB block (exceeding 64 KiB `direct_read_threshold`).
fn deterministic_mixed_payload(len: usize, mut state: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut pos = 0usize;
    while pos < len {
        let block_end = (pos + 4096).min(len);
        let rand_end = (pos + 3072).min(block_end);
        while pos < rand_end {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let take = (rand_end - pos).min(8);
            out[pos..pos + take].copy_from_slice(&bytes[..take]);
            pos += take;
        }
        while pos < block_end {
            out[pos] = 0x5A;
            pos += 1;
        }
    }
    out
}

fn sparse_test_payload() -> Vec<u8> {
    let mut payload = vec![0u8; 64 * 1024];
    payload[..8192].fill(b'A');
    payload[56 * 1024..].fill(b'Z');
    payload
}

struct SynthBlob {
    data: Vec<u8>,
    hash: [u8; 20],
}

fn push_blob(blobs: &mut Vec<SynthBlob>, data: Vec<u8>) -> [u8; 20] {
    if data.is_empty() {
        return [0u8; 20];
    }
    let hash: [u8; 20] = Sha1::digest(&data).into();
    if !blobs.iter().any(|b| b.hash == hash) {
        blobs.push(SynthBlob { data, hash });
    }
    hash
}

fn encode_reshdr(size_in_wim: u64, flags: u8, offset_in_wim: u64, uncompressed_size: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    let packed = (size_in_wim & 0x00FF_FFFF_FFFF_FFFF) | ((flags as u64) << 56);
    out[0..8].copy_from_slice(&packed.to_le_bytes());
    out[8..16].copy_from_slice(&offset_in_wim.to_le_bytes());
    out[16..24].copy_from_slice(&uncompressed_size.to_le_bytes());
    out
}

fn encode_utf16_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

struct SynthDentry<'a> {
    name: &'a str,
    attributes: u32,
    subdir_offset: u64,
    main_hash: [u8; 20],
    reparse_tag: u32,
    hard_link_group_id: u64,
    extra_streams: &'a [(&'a str, [u8; 20])],
}

fn append_dentry(buf: &mut Vec<u8>, entry: &SynthDentry<'_>) {
    let name_bytes = encode_utf16_bytes(entry.name);
    let name_nbytes = name_bytes.len();
    let name_field_len = if name_nbytes == 0 { 0 } else { name_nbytes + 2 };
    let raw_len = 102 + name_field_len;
    let aligned_len = (raw_len + 7) & !7;

    let start = buf.len();
    buf.resize(start + aligned_len, 0);
    let d = &mut buf[start..start + aligned_len];
    d[0x00..0x08].copy_from_slice(&(aligned_len as u64).to_le_bytes());
    d[0x08..0x0C].copy_from_slice(&entry.attributes.to_le_bytes());
    d[0x0C..0x10].copy_from_slice(&(-1i32).to_le_bytes());
    d[0x10..0x18].copy_from_slice(&entry.subdir_offset.to_le_bytes());
    let ts = 132_000_000_000_000_000u64;
    d[0x28..0x30].copy_from_slice(&ts.to_le_bytes());
    d[0x30..0x38].copy_from_slice(&ts.to_le_bytes());
    d[0x38..0x40].copy_from_slice(&ts.to_le_bytes());
    d[0x40..0x54].copy_from_slice(&entry.main_hash);
    if (entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        d[0x58..0x5C].copy_from_slice(&entry.reparse_tag.to_le_bytes());
    } else {
        d[0x58..0x60].copy_from_slice(&entry.hard_link_group_id.to_le_bytes());
    }
    d[0x60..0x62].copy_from_slice(&(entry.extra_streams.len() as u16).to_le_bytes());
    d[0x64..0x66].copy_from_slice(&(name_nbytes as u16).to_le_bytes());
    if name_nbytes > 0 {
        d[102..102 + name_nbytes].copy_from_slice(&name_bytes);
    }

    for &(sname, shash) in entry.extra_streams {
        let sbytes = encode_utf16_bytes(sname);
        let snbytes = sbytes.len();
        let sraw = 38 + snbytes + if snbytes > 0 { 2 } else { 0 };
        let saligned = (sraw + 7) & !7;
        let sstart = buf.len();
        buf.resize(sstart + saligned, 0);
        let s = &mut buf[sstart..sstart + saligned];
        s[0x00..0x08].copy_from_slice(&(saligned as u64).to_le_bytes());
        s[0x10..0x24].copy_from_slice(&shash);
        s[0x24..0x26].copy_from_slice(&(snbytes as u16).to_le_bytes());
        if snbytes > 0 {
            s[38..38 + snbytes].copy_from_slice(&sbytes);
        }
    }
}

/// Builds a self-contained WIM or solid ESD in memory (cross-platform, zero external tools needed).
///
/// Contains:
/// - `a_sub/` directory with `large.bin` (128 KiB), `sparse.bin` (64 KiB sparse attr), and
///   `target.txt` (with an alternate named stream `ads`)
/// - `empty_dir/` empty directory
/// - `empty.txt` (0-byte file)
/// - `z_hardlink.txt` (hard link sharing inode with `a_sub/target.txt`)
/// - `rel_link` (`a_sub/target.txt`) and `abs_link` (`\??\C:\a_sub\target.txt` for `rpfix`)
/// - When `solid_chunks > 0`, also adds `a_sub/solid_bulk.bin` inside a `WIM_VERSION_SOLID`
///   multi-chunk solid resource (`131072`-byte chunks).
fn build_synthetic_wim_bytes(solid_chunks: usize) -> Vec<u8> {
    let target_data = b"synthetic-wim-target-payload-0123456789".to_vec();
    let ads_data = b"synthetic-named-stream-ads-payload".to_vec();
    let sparse_data = sparse_test_payload();
    let large_data = deterministic_mixed_payload(128 * 1024, 0xCAFE_BABE_1234_5678);

    let rel_rp = encode_link_reparse_data(
        IO_REPARSE_TAG_SYMLINK,
        &LinkReparseTarget {
            substitute_name: "a_sub\\target.txt".encode_utf16().collect(),
            print_name: "a_sub\\target.txt".encode_utf16().collect(),
            is_relative: true,
        },
    )
    .unwrap();
    let abs_rp = encode_link_reparse_data(
        IO_REPARSE_TAG_SYMLINK,
        &LinkReparseTarget {
            substitute_name: "\\??\\C:\\a_sub\\target.txt".encode_utf16().collect(),
            print_name: "C:\\a_sub\\target.txt".encode_utf16().collect(),
            is_relative: false,
        },
    )
    .unwrap();

    let mut non_solid_blobs = Vec::new();
    let target_hash = push_blob(&mut non_solid_blobs, target_data);
    let ads_hash = push_blob(&mut non_solid_blobs, ads_data);
    let sparse_hash = push_blob(&mut non_solid_blobs, sparse_data);
    let large_hash = push_blob(&mut non_solid_blobs, large_data);
    let rel_hash = push_blob(&mut non_solid_blobs, rel_rp);
    let abs_hash = push_blob(&mut non_solid_blobs, abs_rp);

    let solid_bulk_data = if solid_chunks > 0 {
        Some(deterministic_mixed_payload(
            solid_chunks * SOLID_TEST_CHUNK_SIZE,
            0xDEAD_BEEF_F00D_1234,
        ))
    } else {
        None
    };
    let solid_bulk_hash = solid_bulk_data
        .as_ref()
        .map(|d| -> [u8; 20] { Sha1::digest(d).into() });

    // Build directory entries in two passes so subdir offsets are exact.
    let mut a_sub_children = Vec::new();
    let large_d = SynthDentry {
        name: "large.bin",
        attributes: FILE_ATTRIBUTE_ARCHIVE,
        subdir_offset: 0,
        main_hash: large_hash,
        reparse_tag: 0,
        hard_link_group_id: 2,
        extra_streams: &[],
    };
    append_dentry(&mut a_sub_children, &large_d);

    if let Some(shash) = solid_bulk_hash {
        append_dentry(
            &mut a_sub_children,
            &SynthDentry {
                name: "solid_bulk.bin",
                attributes: FILE_ATTRIBUTE_ARCHIVE,
                subdir_offset: 0,
                main_hash: shash,
                reparse_tag: 0,
                hard_link_group_id: 3,
                extra_streams: &[],
            },
        );
    }

    append_dentry(
        &mut a_sub_children,
        &SynthDentry {
            name: "sparse.bin",
            attributes: FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_SPARSE_FILE,
            subdir_offset: 0,
            main_hash: sparse_hash,
            reparse_tag: 0,
            hard_link_group_id: 4,
            extra_streams: &[],
        },
    );
    let ads_list = [("ads", ads_hash)];
    append_dentry(
        &mut a_sub_children,
        &SynthDentry {
            name: "target.txt",
            attributes: FILE_ATTRIBUTE_ARCHIVE,
            subdir_offset: 0,
            main_hash: target_hash,
            reparse_tag: 0,
            hard_link_group_id: 10,
            extra_streams: &ads_list,
        },
    );
    a_sub_children.extend_from_slice(&0u64.to_le_bytes());

    let empty_dir_children = 0u64.to_le_bytes();

    // Measure root children size with placeholder offsets, then rewrite exact offsets.
    let measure_root_children = |a_sub_off: u64, empty_dir_off: u64| -> Vec<u8> {
        let mut buf = Vec::new();
        for item in [
            SynthDentry {
                name: "a_sub",
                attributes: FILE_ATTRIBUTE_DIRECTORY,
                subdir_offset: a_sub_off,
                main_hash: [0u8; 20],
                reparse_tag: 0,
                hard_link_group_id: 0,
                extra_streams: &[],
            },
            SynthDentry {
                name: "abs_link",
                attributes: FILE_ATTRIBUTE_REPARSE_POINT,
                subdir_offset: 0,
                main_hash: abs_hash,
                reparse_tag: IO_REPARSE_TAG_SYMLINK,
                hard_link_group_id: 0,
                extra_streams: &[],
            },
            SynthDentry {
                name: "empty.txt",
                attributes: FILE_ATTRIBUTE_ARCHIVE,
                subdir_offset: 0,
                main_hash: [0u8; 20],
                reparse_tag: 0,
                hard_link_group_id: 5,
                extra_streams: &[],
            },
            SynthDentry {
                name: "empty_dir",
                attributes: FILE_ATTRIBUTE_DIRECTORY,
                subdir_offset: empty_dir_off,
                main_hash: [0u8; 20],
                reparse_tag: 0,
                hard_link_group_id: 0,
                extra_streams: &[],
            },
            SynthDentry {
                name: "rel_link",
                attributes: FILE_ATTRIBUTE_REPARSE_POINT,
                subdir_offset: 0,
                main_hash: rel_hash,
                reparse_tag: IO_REPARSE_TAG_SYMLINK,
                hard_link_group_id: 0,
                extra_streams: &[],
            },
            SynthDentry {
                name: "z_hardlink.txt",
                attributes: FILE_ATTRIBUTE_ARCHIVE,
                subdir_offset: 0,
                main_hash: target_hash,
                reparse_tag: 0,
                hard_link_group_id: 10,
                extra_streams: &[],
            },
        ] {
            append_dentry(&mut buf, &item);
        }
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf
    };

    let root_off = 8u64; // empty 8-byte security table
    let mut root_dentry = Vec::new();
    append_dentry(
        &mut root_dentry,
        &SynthDentry {
            name: "",
            attributes: FILE_ATTRIBUTE_DIRECTORY,
            subdir_offset: 0,
            main_hash: [0u8; 20],
            reparse_tag: 0,
            hard_link_group_id: 0,
            extra_streams: &[],
        },
    );
    root_dentry.extend_from_slice(&0u64.to_le_bytes());
    let root_children_off = root_off + root_dentry.len() as u64;
    let probe_root_children = measure_root_children(0, 0);
    let a_sub_off = root_children_off + probe_root_children.len() as u64;
    let empty_dir_off = a_sub_off + a_sub_children.len() as u64;

    let mut meta_bytes = Vec::new();
    meta_bytes.extend_from_slice(&0u64.to_le_bytes()); // empty SecurityTable
    let mut fixed_root = Vec::new();
    append_dentry(
        &mut fixed_root,
        &SynthDentry {
            name: "",
            attributes: FILE_ATTRIBUTE_DIRECTORY,
            subdir_offset: root_children_off,
            main_hash: [0u8; 20],
            reparse_tag: 0,
            hard_link_group_id: 0,
            extra_streams: &[],
        },
    );
    fixed_root.extend_from_slice(&0u64.to_le_bytes());
    meta_bytes.extend_from_slice(&fixed_root);
    meta_bytes.extend_from_slice(&measure_root_children(a_sub_off, empty_dir_off));
    meta_bytes.extend_from_slice(&a_sub_children);
    meta_bytes.extend_from_slice(&empty_dir_children);
    let meta_hash: [u8; 20] = Sha1::digest(&meta_bytes).into();

    // Assemble file image starting after the 208-byte header.
    let mut image = vec![0u8; WIM_HEADER_SIZE];
    let mut bt_bytes = Vec::new();

    let push_bt_entry = |bt: &mut Vec<u8>, reshdr: [u8; 24], refcnt: u32, hash: [u8; 20]| {
        bt.extend_from_slice(&reshdr);
        bt.extend_from_slice(&1u16.to_le_bytes()); // part_number = 1
        bt.extend_from_slice(&refcnt.to_le_bytes());
        bt.extend_from_slice(&hash);
    };

    for b in &non_solid_blobs {
        let off = image.len() as u64;
        let sz = b.data.len() as u64;
        image.extend_from_slice(&b.data);
        let refcnt = if b.hash == target_hash { 2 } else { 1 };
        push_bt_entry(&mut bt_bytes, encode_reshdr(sz, 0, off, sz), refcnt, b.hash);
    }

    if let (Some(sdata), Some(shash)) = (solid_bulk_data.as_ref(), solid_bulk_hash) {
        let sres_off = image.len() as u64;
        let total_solid_u = sdata.len() as u64;
        let chunk_sz = SOLID_TEST_CHUNK_SIZE as u32;
        let num_chunks = total_solid_u.div_ceil(chunk_sz as u64) as usize;
        // 16B alt_chunk_table_header_disk + 4B*num_chunks + payload
        image.extend_from_slice(&total_solid_u.to_le_bytes());
        image.extend_from_slice(&chunk_sz.to_le_bytes());
        image.extend_from_slice(&3u32.to_le_bytes()); // CompressionType::Lzms
        for i in 0..num_chunks {
            let rem = (total_solid_u as usize) - i * SOLID_TEST_CHUNK_SIZE;
            let csize = rem.min(SOLID_TEST_CHUNK_SIZE) as u32;
            image.extend_from_slice(&csize.to_le_bytes());
        }
        image.extend_from_slice(sdata);
        let sres_disk_size = image.len() as u64 - sres_off;

        push_bt_entry(
            &mut bt_bytes,
            encode_reshdr(
                sres_disk_size,
                WIM_RESHDR_FLAG_SOLID,
                sres_off,
                SOLID_RESOURCE_MAGIC_NUMBER,
            ),
            1,
            [0u8; 20],
        );
        push_bt_entry(
            &mut bt_bytes,
            encode_reshdr(total_solid_u, WIM_RESHDR_FLAG_SOLID, 0, 0),
            1,
            shash,
        );
    }

    let meta_off = image.len() as u64;
    let meta_sz = meta_bytes.len() as u64;
    image.extend_from_slice(&meta_bytes);
    push_bt_entry(
        &mut bt_bytes,
        encode_reshdr(meta_sz, WIM_RESHDR_FLAG_METADATA, meta_off, meta_sz),
        1,
        meta_hash,
    );

    let bt_off = image.len() as u64;
    let bt_sz = bt_bytes.len() as u64;
    image.extend_from_slice(&bt_bytes);

    let xml_str = "<WIM><IMAGE INDEX=\"1\"><NAME>synth</NAME></IMAGE></WIM>";
    let xml_bytes = encode_utf16_bytes(xml_str);
    let xml_off = image.len() as u64;
    let xml_sz = xml_bytes.len() as u64;
    image.extend_from_slice(&xml_bytes);

    let (version, flags, hdr_chunk) = if solid_chunks > 0 {
        (
            WIM_VERSION_SOLID,
            WIM_HDR_FLAG_RP_FIX | WIM_HDR_FLAG_COMPRESSION | WIM_HDR_FLAG_COMPRESS_LZMS,
            SOLID_TEST_CHUNK_SIZE as u32,
        )
    } else {
        (WIM_VERSION_DEFAULT, WIM_HDR_FLAG_RP_FIX, 0u32)
    };

    image[0..8].copy_from_slice(WIM_MAGIC);
    image[0x08..0x0C].copy_from_slice(&(WIM_HEADER_SIZE as u32).to_le_bytes());
    image[0x0C..0x10].copy_from_slice(&version.to_le_bytes());
    image[0x10..0x14].copy_from_slice(&flags.to_le_bytes());
    image[0x14..0x18].copy_from_slice(&hdr_chunk.to_le_bytes());
    image[0x28..0x2A].copy_from_slice(&1u16.to_le_bytes());
    image[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes());
    image[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
    image[0x30..0x48].copy_from_slice(&encode_reshdr(bt_sz, 0, bt_off, bt_sz));
    image[0x48..0x60].copy_from_slice(&encode_reshdr(xml_sz, 0, xml_off, xml_sz));
    image[0x78..0x7C].copy_from_slice(&1u32.to_le_bytes());

    image
}

#[cfg(unix)]
fn wimlib_imagex_available() -> bool {
    std::process::Command::new("wimlib-imagex")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(unix)]
fn capture_unix_test_archive(tmp: &Path, solid: bool) -> Option<PathBuf> {
    if !wimlib_imagex_available() {
        return None;
    }

    let src_dir = tmp.join(if solid { "src_solid" } else { "src_wim" });
    let sub_dir = src_dir.join("a_sub");
    let empty_dir = src_dir.join("empty_dir");
    std::fs::create_dir_all(&sub_dir).unwrap();
    std::fs::create_dir_all(&empty_dir).unwrap();
    let src_canon = std::fs::canonicalize(&src_dir).unwrap();

    std::fs::write(src_canon.join("empty.txt"), b"").unwrap();
    let target_file = src_canon.join("a_sub/target.txt");
    std::fs::write(&target_file, b"unix-captured-target-payload").unwrap();
    std::fs::write(src_canon.join("a_sub/sparse.bin"), sparse_test_payload()).unwrap();
    std::fs::hard_link(&target_file, src_canon.join("z_hardlink.txt")).unwrap();

    if solid {
        for idx in 0..4u64 {
            let chunk = deterministic_mixed_payload(524_288, 0x1111_2222_3333_4444 + idx);
            std::fs::write(src_canon.join(format!("a_sub/bulk_{idx}.bin")), &chunk).unwrap();
        }
    }

    std::os::unix::fs::symlink("a_sub/target.txt", src_canon.join("rel_link")).unwrap();
    std::os::unix::fs::symlink(
        src_canon.join("a_sub/target.txt"),
        src_canon.join("abs_link"),
    )
    .unwrap();

    let out_file = tmp.join(if solid { "captured.esd" } else { "captured.wim" });
    let mut cmd = std::process::Command::new("wimlib-imagex");
    cmd.args([
        "capture",
        src_canon.to_str().unwrap(),
        out_file.to_str().unwrap(),
        "async-test",
        "--rpfix",
        "--quiet",
    ]);
    if solid {
        cmd.args(["--solid", "--solid-chunk-size=131072"]);
    }
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "wimlib-imagex capture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(out_file)
}

/// Loads or constructs a multi-chunk solid WIM/ESD (~16 chunks of 131072 bytes) for HTTP/2 & pipeline tests.
fn prepare_solid_test_archive_bytes(tmp: &Path) -> (Bytes, Option<PathBuf>) {
    #[cfg(unix)]
    if let Some(esd_path) = capture_unix_test_archive(tmp, true) {
        let bytes = Bytes::from(std::fs::read(&esd_path).unwrap());
        return (bytes, Some(esd_path));
    }
    let _ = tmp;
    let boot_esd = Path::new(
        "/home/stingray/.gemini/antigravity-cli/brain/7435e211-8d1f-4d47-b73f-3d7a2f05a99f/scratch/boot-solid.esd",
    );
    if boot_esd.exists() {
        let bytes = Bytes::from(std::fs::read(boot_esd).unwrap());
        return (bytes, Some(boot_esd.to_path_buf()));
    }
    (Bytes::from(build_synthetic_wim_bytes(16)), None)
}

/// Async source wrapper injecting bounded per-read latency for deterministic mid-flight cancel tests.
struct PacedAsyncSource {
    inner: Arc<dyn AsyncReadAt>,
    delay: Duration,
}

impl AsyncReadAt for PacedAsyncSource {
    fn read_range_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, wim_core::Result<Bytes>> {
        Box::pin(async move {
            if self.delay > Duration::ZERO && len > 16 {
                tokio::time::sleep(self.delay).await;
            }
            self.inner.read_range_at(offset, len).await
        })
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn preferred_prefetch(&self) -> usize {
        self.inner.preferred_prefetch()
    }
}

struct InFlightGuard {
    cur: Arc<AtomicUsize>,
}

impl InFlightGuard {
    fn enter(cur: &Arc<AtomicUsize>, max: &AtomicUsize) -> Self {
        let now = cur.fetch_add(1, Ordering::AcqRel) + 1;
        max.fetch_max(now, Ordering::AcqRel);
        Self {
            cur: Arc::clone(cur),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.cur.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone)]
struct PrimaryServerState {
    data: Bytes,
    secondary_port: u16,
    in_flight_cur: Arc<AtomicUsize>,
    in_flight_max: Arc<AtomicUsize>,
    drift_requests: Arc<AtomicUsize>,
}

#[derive(Clone)]
struct SecondaryServerState {
    data: Bytes,
    hits: Arc<AtomicUsize>,
    saw_auth: Arc<AtomicBool>,
}

fn empty_body() -> Full<Bytes> {
    Full::new(Bytes::new())
}

fn parse_range_header(val: &str) -> Option<(u64, u64)> {
    let spec = val.strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    let start = a.parse::<u64>().ok()?;
    let end = b.parse::<u64>().ok()?;
    Some((start, end))
}

fn serve_range_response(data: &Bytes, start: u64, end_req: u64, etag: &str) -> Response<Full<Bytes>> {
    let total = data.len() as u64;
    if start >= total {
        return Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(CONTENT_LENGTH, "0")
            .body(empty_body())
            .unwrap();
    }
    let end = end_req.min(total - 1);
    let slice = data.slice(start as usize..=end as usize);
    let len = slice.len();
    Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(ACCEPT_RANGES, "bytes")
        .header(ETAG, HeaderValue::from_str(etag).unwrap())
        .header(CONTENT_RANGE, format!("bytes {start}-{end}/{total}"))
        .header(CONTENT_LENGTH, len.to_string())
        .body(Full::new(slice))
        .unwrap()
}

async fn handle_primary_request(
    req: Request<Incoming>,
    state: PrimaryServerState,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let auth_ok = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some("Bearer test-token");
    let range_hdr = req
        .headers()
        .get(RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_range_header);

    // Drain any incoming body cleanly before responding.
    let _ = req.into_body().collect().await;

    if path == "/redirect.wim" {
        return Ok(Response::builder()
            .status(StatusCode::FOUND)
            .header(LOCATION, "/protected.wim")
            .header(CONTENT_LENGTH, "0")
            .body(empty_body())
            .unwrap());
    }

    if path == "/cross-origin.wim" {
        let target = format!("http://127.0.0.1:{}/target.wim", state.secondary_port);
        return Ok(Response::builder()
            .status(StatusCode::FOUND)
            .header(LOCATION, target)
            .header(CONTENT_LENGTH, "0")
            .body(empty_body())
            .unwrap());
    }

    if path == "/drift.wim" {
        let req_num = state.drift_requests.fetch_add(1, Ordering::Relaxed);
        let etag = if req_num == 0 {
            "\"drift-v1\""
        } else {
            "\"drift-v2\""
        };
        if method == Method::HEAD {
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(ACCEPT_RANGES, "bytes")
                .header(ETAG, HeaderValue::from_str(etag).unwrap())
                .header(CONTENT_LENGTH, state.data.len().to_string())
                .body(empty_body())
                .unwrap());
        }
        if let Some((start, end_req)) = range_hdr {
            return Ok(serve_range_response(&state.data, start, end_req, etag));
        }
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(ETAG, HeaderValue::from_str(etag).unwrap())
            .header(CONTENT_LENGTH, state.data.len().to_string())
            .body(Full::new(state.data.clone()))
            .unwrap());
    }

    if path != "/protected.wim" {
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(CONTENT_LENGTH, "0")
            .body(empty_body())
            .unwrap());
    }

    if !auth_ok {
        return Ok(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(CONTENT_LENGTH, "0")
            .body(empty_body())
            .unwrap());
    }

    if method == Method::HEAD {
        return Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(CONTENT_LENGTH, "0")
            .body(empty_body())
            .unwrap());
    }

    if method == Method::GET {
        if let Some((start, end_req)) = range_hdr {
            let _guard = InFlightGuard::enter(&state.in_flight_cur, &state.in_flight_max);
            tokio::time::sleep(Duration::from_millis(15)).await;
            return Ok(serve_range_response(&state.data, start, end_req, "\"wim-v1\""));
        }
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(ACCEPT_RANGES, "bytes")
            .header(ETAG, "\"wim-v1\"")
            .header(CONTENT_LENGTH, state.data.len().to_string())
            .body(Full::new(state.data.clone()))
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(CONTENT_LENGTH, "0")
        .body(empty_body())
        .unwrap())
}

async fn handle_secondary_request(
    req: Request<Incoming>,
    state: SecondaryServerState,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    state.hits.fetch_add(1, Ordering::Relaxed);
    if req.headers().contains_key(AUTHORIZATION) {
        state.saw_auth.store(true, Ordering::Relaxed);
        let _ = req.into_body().collect().await;
        return Ok(Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(CONTENT_LENGTH, "0")
            .body(empty_body())
            .unwrap());
    }
    let method = req.method().clone();
    let range_hdr = req
        .headers()
        .get(RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_range_header);
    let _ = req.into_body().collect().await;

    if method == Method::HEAD {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(ACCEPT_RANGES, "bytes")
            .header(ETAG, "\"target-v1\"")
            .header(CONTENT_LENGTH, state.data.len().to_string())
            .body(empty_body())
            .unwrap());
    }
    if let Some((start, end_req)) = range_hdr {
        return Ok(serve_range_response(&state.data, start, end_req, "\"target-v1\""));
    }
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, state.data.len().to_string())
        .body(Full::new(state.data))
        .unwrap())
}

struct ServerHandle {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl ServerHandle {
    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

async fn spawn_http_server<S, F, Fut>(state: S, handler: F) -> (u16, ServerHandle)
where
    S: Clone + Send + Sync + 'static,
    F: Fn(Request<Incoming>, S) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = std::result::Result<Response<Full<Bytes>>, hyper::Error>>
        + Send
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cancel = CancellationToken::new();
    let cancel_loop = cancel.clone();

    let task = tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = cancel_loop.cancelled() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let st = state.clone();
                    let h = handler.clone();
                    let conn_cancel = cancel_loop.clone();
                    conns.push(tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| h(req, st.clone()));
                        let builder = AutoServerBuilder::new(TokioExecutor::new());
                        let conn = builder.serve_connection(io, svc);
                        tokio::select! {
                            _ = conn_cancel.cancelled() => {}
                            _ = conn => {}
                        }
                    }));
                }
            }
        }
        for c in conns {
            c.abort();
        }
    });

    (port, ServerHandle { cancel, task })
}

#[cfg(unix)]
fn collect_unix_tree(root: &Path) -> std::collections::BTreeMap<String, (String, Vec<u8>, u64)> {
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;

    let mut out = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel_prefix)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.insert(rel, ("symlink".into(), target.into_bytes(), meta.ino()));
            } else if meta.is_dir() {
                out.insert(rel.clone(), ("dir".into(), Vec::new(), meta.ino()));
                stack.push((path, rel));
            } else {
                let data = std::fs::read(&path).unwrap();
                out.insert(rel, ("file".into(), data, meta.ino()));
            }
        }
    }
    out
}

#[cfg(unix)]
fn assert_unix_trees_equivalent(
    local_root: &Path,
    async_root: &Path,
    local_stats: &ApplyStats,
    async_stats: &ApplyStats,
) {
    assert_eq!(async_stats.dirs_created, local_stats.dirs_created);
    assert_eq!(async_stats.files_extracted, local_stats.files_extracted);
    assert_eq!(async_stats.empty_files_created, local_stats.empty_files_created);
    assert_eq!(async_stats.hard_links_created, local_stats.hard_links_created);
    assert_eq!(async_stats.symlinks_created, local_stats.symlinks_created);
    assert_eq!(
        async_stats.uncompressed_bytes_written,
        local_stats.uncompressed_bytes_written
    );

    let local_canon = std::fs::canonicalize(local_root).unwrap();
    let async_canon = std::fs::canonicalize(async_root).unwrap();
    let local_tree = collect_unix_tree(local_root);
    let async_tree = collect_unix_tree(async_root);
    assert_eq!(local_tree.len(), async_tree.len());

    let local_prefix = local_canon.to_string_lossy();
    let async_prefix = async_canon.to_string_lossy();

    for (rel, (lkind, lbytes, _)) in &local_tree {
        let (akind, abytes, _) = async_tree
            .get(rel)
            .unwrap_or_else(|| panic!("missing {rel} in async tree"));
        assert_eq!(lkind, akind, "kind mismatch for {rel}");
        if lkind == "symlink" {
            let ltarget = String::from_utf8_lossy(lbytes);
            let atarget = String::from_utf8_lossy(abytes);
            let lnorm = ltarget.strip_prefix(local_prefix.as_ref()).unwrap_or(&ltarget);
            let anorm = atarget.strip_prefix(async_prefix.as_ref()).unwrap_or(&atarget);
            assert_eq!(lnorm, anorm, "symlink target mismatch for {rel}");
        } else {
            assert_eq!(lbytes, abytes, "content mismatch for {rel}");
        }
    }

    if let (Some((_, _, l_t)), Some((_, _, l_h))) =
        (local_tree.get("a_sub/target.txt"), local_tree.get("z_hardlink.txt"))
    {
        assert_eq!(l_t, l_h);
    }
    if let (Some((_, _, a_t)), Some((_, _, a_h))) =
        (async_tree.get("a_sub/target.txt"), async_tree.get("z_hardlink.txt"))
    {
        assert_eq!(a_t, a_h);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn milestone8_async_http2_range_prefetch_and_verify() {
    let tmp = TestTempDir::new("wimrs_m8_http2");
    let (esd_data, local_esd_path) = prepare_solid_test_archive_bytes(tmp.path());

    let sec_hits = Arc::new(AtomicUsize::new(0));
    let sec_saw_auth = Arc::new(AtomicBool::new(false));
    let (port2, srv2) = spawn_http_server(
        SecondaryServerState {
            data: esd_data.clone(),
            hits: Arc::clone(&sec_hits),
            saw_auth: Arc::clone(&sec_saw_auth),
        },
        handle_secondary_request,
    )
    .await;

    let in_flight_cur = Arc::new(AtomicUsize::new(0));
    let in_flight_max = Arc::new(AtomicUsize::new(0));
    let drift_requests = Arc::new(AtomicUsize::new(0));
    let (port1, srv1) = spawn_http_server(
        PrimaryServerState {
            data: esd_data.clone(),
            secondary_port: port2,
            in_flight_cur: Arc::clone(&in_flight_cur),
            in_flight_max: Arc::clone(&in_flight_max),
            drift_requests: Arc::clone(&drift_requests),
        },
        handle_primary_request,
    )
    .await;

    // 1. HTTP/2 prior-knowledge Range source through 302 redirect + HEAD 405 fallback + concurrent prefetch.
    let h2_opts = AsyncHttpRangeOptions {
        block_size: 64 * 1024,
        max_cached_blocks: 4,
        direct_read_threshold: 64 * 1024,
        http2_prior_knowledge: true,
        prefetch_concurrency: 6,
        headers: vec![("Authorization".into(), "Bearer test-token".into())],
        ..Default::default()
    };
    let url_redirect = format!("http://127.0.0.1:{port1}/redirect.wim");
    let http_h2 = Arc::new(AsyncHttpRangeSource::open_with(&url_redirect, h2_opts).await.unwrap());
    assert_eq!(http_h2.len(), esd_data.len() as u64);

    let archive_h2 = AsyncWimArchive::open(Arc::clone(&http_h2) as Arc<dyn AsyncReadAt>)
        .await
        .unwrap();
    let vstats_h2 = archive_h2.verify(4).await.unwrap();
    assert!(vstats_h2.total_blobs > 0);
    assert!(
        http_h2.http2_responses() > 0,
        "expected HTTP/2 responses, got {}",
        http_h2.http2_responses()
    );
    assert!(
        in_flight_max.load(Ordering::Relaxed) > 1,
        "expected concurrent HTTP/2 range prefetching (max in-flight = {})",
        in_flight_max.load(Ordering::Relaxed)
    );

    // 2. HTTP/1.1 mode over the same hyper auto::Builder server.
    let h1_opts = AsyncHttpRangeOptions {
        block_size: 64 * 1024,
        max_cached_blocks: 4,
        direct_read_threshold: 64 * 1024,
        http2_prior_knowledge: false,
        prefetch_concurrency: 6,
        headers: vec![("Authorization".into(), "Bearer test-token".into())],
        ..Default::default()
    };
    let http_h1 = Arc::new(AsyncHttpRangeSource::open_with(&url_redirect, h1_opts).await.unwrap());
    let archive_h1 = AsyncWimArchive::open(Arc::clone(&http_h1) as Arc<dyn AsyncReadAt>)
        .await
        .unwrap();
    let vstats_h1 = archive_h1.verify(4).await.unwrap();
    assert_eq!(http_h1.http2_responses(), 0);
    assert_eq!(vstats_h1.total_blobs, vstats_h2.total_blobs);
    assert_eq!(
        vstats_h1.uncompressed_bytes_verified,
        vstats_h2.uncompressed_bytes_verified
    );

    // 3. Cross-origin 302 redirect strips Authorization header before contacting secondary server.
    let cross_url = format!("http://127.0.0.1:{port1}/cross-origin.wim");
    let cross_opts = AsyncHttpRangeOptions {
        block_size: 64 * 1024,
        max_cached_blocks: 4,
        direct_read_threshold: 64 * 1024,
        http2_prior_knowledge: true,
        prefetch_concurrency: 4,
        headers: vec![("Authorization".into(), "Bearer test-token".into())],
        ..Default::default()
    };
    let cross_src = Arc::new(
        AsyncHttpRangeSource::open_with(&cross_url, cross_opts)
            .await
            .unwrap(),
    );
    let cross_archive = AsyncWimArchive::open(cross_src).await.unwrap();
    let cross_xml = cross_archive.read_xml().await.unwrap();
    assert_eq!(cross_xml.images.len(), cross_archive.header.image_count as usize);
    assert!(sec_hits.load(Ordering::Relaxed) > 0);
    assert!(
        !sec_saw_auth.load(Ordering::Relaxed),
        "Authorization header leaked across cross-origin redirect"
    );

    // 4. ETag mismatch mid-stream is rejected fatally.
    let drift_url = format!("http://127.0.0.1:{port1}/drift.wim");
    let drift_opts = AsyncHttpRangeOptions {
        block_size: 64 * 1024,
        max_cached_blocks: 0,
        direct_read_threshold: 64 * 1024,
        http2_prior_knowledge: false,
        max_retries: 2,
        ..Default::default()
    };
    let drift_src = AsyncHttpRangeSource::open_with(&drift_url, drift_opts)
        .await
        .unwrap();
    let drift_err = drift_src.read_range_at(0, 64).await.unwrap_err();
    assert!(
        matches!(&drift_err, WimError::Apply(msg) if msg.contains("ETag")),
        "expected ETag drift error, got {drift_err:?}"
    );

    // 5. Unix disk apply over HTTP/2 matches local disk extraction.
    #[cfg(unix)]
    {
        let async_out = tmp.path().join("async_out");
        let async_stats = apply_image_async(&archive_h2, 1, &async_out, AsyncApplyOptions::default())
            .await
            .unwrap();

        let local_archive = match local_esd_path.as_deref() {
            Some(p) => WimArchive::open_file(p).unwrap(),
            None => WimArchive::open(Arc::new(esd_data.to_vec())).unwrap(),
        };
        let local_out = tmp.path().join("local_out");
        let local_stats =
            apply_image(&local_archive, 1, &local_out, &ApplyOptions::default()).unwrap();

        assert_unix_trees_equivalent(&local_out, &async_out, &local_stats, &async_stats);
    }
    #[cfg(not(unix))]
    let _ = local_esd_path;

    srv1.shutdown().await;
    srv2.shutdown().await;
}

async fn verify_async_writers(tmp: &Path) {
    // 1. MemoryWriteAt: out-of-order writes, zero-fill gap, set_len grow/shrink, flush, overflow.
    let mem = MemoryWriteAt::with_capacity(32);
    mem.write_all_at(10, Bytes::from_static(b"WORLD"))
        .await
        .unwrap();
    mem.write_all_at(0, Bytes::from_static(b"HELLO"))
        .await
        .unwrap();
    mem.write_all_at(0, Bytes::new()).await.unwrap();
    assert_eq!(mem.snapshot(), b"HELLO\0\0\0\0\0WORLD");
    mem.set_len(18).await.unwrap();
    assert_eq!(mem.snapshot(), b"HELLO\0\0\0\0\0WORLD\0\0\0");
    mem.set_len(12).await.unwrap();
    mem.flush().await.unwrap();
    assert_eq!(mem.into_bytes(), b"HELLO\0\0\0\0\0WO");
    assert!(
        mem.write_all_at(u64::MAX, Bytes::from_static(b"x"))
            .await
            .is_err()
    );

    // 2. TokioFileWriter: create, out-of-order writes, gap, set_len grow/shrink, flush, open_rw.
    let fpath = tmp.join("writer_test.bin");
    let fw = TokioFileWriter::create(&fpath).await.unwrap();
    fw.write_all_at(10, Bytes::from_static(b"WORLD"))
        .await
        .unwrap();
    fw.write_all_at(0, Bytes::from_static(b"HELLO"))
        .await
        .unwrap();
    fw.write_all_at(0, Bytes::new()).await.unwrap();
    fw.set_len(20).await.unwrap();
    fw.flush().await.unwrap();
    assert_eq!(
        std::fs::read(&fpath).unwrap(),
        b"HELLO\0\0\0\0\0WORLD\0\0\0\0\0"
    );
    fw.set_len(12).await.unwrap();
    fw.flush().await.unwrap();
    drop(fw);

    let fw2 = TokioFileWriter::open_rw(&fpath).await.unwrap();
    fw2.write_all_at(5, Bytes::from_static(b"-----"))
        .await
        .unwrap();
    fw2.flush().await.unwrap();
    drop(fw2);
    assert_eq!(std::fs::read(&fpath).unwrap(), b"HELLO-----WO");
}

fn assert_sink_matches_stats(sink: &MemoryApplySink, stats: &ApplyStats) {
    let dirs = sink.dirs();
    let files = sink.files();
    let symlinks = sink.symlinks();
    let hard_links = sink.hard_links();

    assert_eq!(dirs.len() as u64, stats.dirs_created);
    assert_eq!(
        files.len() as u64,
        stats.files_extracted + stats.empty_files_created
    );
    assert_eq!(hard_links.len() as u64, stats.hard_links_created);
    assert_eq!(symlinks.len() as u64, stats.symlinks_created);
    assert_eq!(
        sink.named_streams().len() as u64,
        stats.named_streams_extracted
    );

    let mut total_bytes: u64 = files.values().map(|v| v.len() as u64).sum();
    for target in hard_links.values() {
        if let Some(data) = files.get(target) {
            total_bytes += data.len() as u64;
        }
    }
    assert_eq!(total_bytes, stats.uncompressed_bytes_written);
}

async fn extract_blob_via_duplex(archive: &AsyncWimArchive, blob: BlobRef, expected: &[u8]) {
    let (mut duplex_w, mut duplex_r) = tokio::io::duplex(4096);
    let reader_task = tokio::spawn(async move {
        let mut collected = Vec::new();
        duplex_r.read_to_end(&mut collected).await.unwrap();
        collected
    });
    let written = archive
        .extract_blob_to_writer(blob, &mut duplex_w, true)
        .await
        .unwrap();
    drop(duplex_w);
    let collected = reader_task.await.unwrap();
    assert_eq!(written, expected.len() as u64);
    assert_eq!(collected, expected);
}

async fn verify_synthetic_and_captured_sinks(tmp: &Path) {
    // Pure-Rust synthetic WIM (dirs, sparse file, regular + ADS, empty, hard link, rel/abs symlinks).
    let synth_bytes = build_synthetic_wim_bytes(0);
    let synth_archive = AsyncWimArchive::open(Arc::new(synth_bytes)).await.unwrap();

    let sink_rpfix = MemoryApplySink::new();
    let stats_rpfix = apply_to_sink_async(
        &synth_archive,
        1,
        &sink_rpfix,
        AsyncApplyOptions {
            apply: ApplyOptions {
                rpfix: Some(true),
                ..Default::default()
            },
            sink_rpfix_root: Some(b"/opt/root".to_vec()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_sink_matches_stats(&sink_rpfix, &stats_rpfix);

    let dirs = sink_rpfix.dirs();
    assert!(dirs.contains_key("a_sub"));
    assert!(dirs.contains_key("empty_dir"));

    let files = sink_rpfix.files();
    assert_eq!(files.get("empty.txt").map(Vec::as_slice), Some(&[][..]));
    assert_eq!(
        files.get("a_sub/target.txt").map(Vec::as_slice),
        Some(b"synthetic-wim-target-payload-0123456789".as_slice())
    );
    assert_eq!(
        files.get("a_sub/sparse.bin").map(Vec::as_slice),
        Some(sparse_test_payload().as_slice())
    );
    let sparse_entry = &sink_rpfix.file_entries()["a_sub/sparse.bin"];
    assert_ne!(sparse_entry.attributes & FILE_ATTRIBUTE_SPARSE_FILE, 0);
    assert_eq!(
        sink_rpfix
            .named_streams()
            .get(&("a_sub/target.txt".into(), "ads".into()))
            .map(Vec::as_slice),
        Some(b"synthetic-named-stream-ads-payload".as_slice())
    );
    assert_eq!(
        sink_rpfix.hard_links().get("z_hardlink.txt").map(String::as_str),
        Some("a_sub/target.txt")
    );
    assert_eq!(
        sink_rpfix.symlinks().get("rel_link"),
        Some(&("a_sub/target.txt".to_string(), false))
    );
    assert_eq!(
        sink_rpfix.symlinks().get("abs_link"),
        Some(&("/opt/root/a_sub/target.txt".to_string(), false))
    );

    // Verify rpfix=Some(false) disables sink_rpfix_root rewriting.
    let sink_norpfix = MemoryApplySink::new();
    apply_to_sink_async(
        &synth_archive,
        1,
        &sink_norpfix,
        AsyncApplyOptions {
            apply: ApplyOptions {
                rpfix: Some(false),
                ..Default::default()
            },
            sink_rpfix_root: Some(b"/opt/root".to_vec()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        sink_norpfix.symlinks().get("abs_link"),
        Some(&("/a_sub/target.txt".to_string(), false))
    );
    assert_eq!(
        sink_norpfix.symlinks().get("rel_link"),
        Some(&("a_sub/target.txt".to_string(), false))
    );

    // Path extraction tests (forward/backslash, case-insensitive, empty, errors).
    let mut buf_slash = Vec::new();
    let n1 = synth_archive
        .extract_path_to_writer(1, "/a_sub/target.txt", &mut buf_slash, true)
        .await
        .unwrap();
    assert_eq!(n1, 39);
    assert_eq!(buf_slash, b"synthetic-wim-target-payload-0123456789");

    let mut buf_backslash = Vec::new();
    let n2 = synth_archive
        .extract_path_to_writer(1, "\\A_SUB\\TARGET.TXT", &mut buf_backslash, true)
        .await
        .unwrap();
    assert_eq!(n2, n1);
    assert_eq!(buf_backslash, buf_slash);

    let mut buf_empty = Vec::new();
    let n_empty = synth_archive
        .extract_path_to_writer(1, "\\empty.txt", &mut buf_empty, true)
        .await
        .unwrap();
    assert_eq!(n_empty, 0);
    assert!(buf_empty.is_empty());

    let mut scratch = Vec::new();
    assert!(matches!(
        synth_archive
            .extract_path_to_writer(1, "/a_sub/does_not_exist.txt", &mut scratch, true)
            .await,
        Err(WimError::InvalidPath(_))
    ));
    assert!(matches!(
        synth_archive
            .extract_path_to_writer(1, "/a_sub", &mut scratch, true)
            .await,
        Err(WimError::Apply(_))
    ));
    assert!(matches!(
        synth_archive
            .extract_path_to_writer(1, "/a_sub/../empty.txt", &mut scratch, true)
            .await,
        Err(WimError::InvalidPath(_))
    ));

    // Blob extraction to Vec<u8> and tokio::io::duplex(4096) proving streaming backpressure.
    let expected_large = deterministic_mixed_payload(128 * 1024, 0xCAFE_BABE_1234_5678);
    let large_hash: [u8; 20] = Sha1::digest(&expected_large).into();
    let large_ref = synth_archive.blob_table.lookup_by_hash(&large_hash).unwrap();
    assert!(matches!(large_ref, BlobRef::NonSolid(_)));

    let mut vec_out = Vec::new();
    let written_vec = synth_archive
        .extract_blob_to_writer(large_ref, &mut vec_out, true)
        .await
        .unwrap();
    assert_eq!(written_vec, expected_large.len() as u64);
    assert_eq!(vec_out, expected_large);

    extract_blob_via_duplex(&synth_archive, large_ref, &expected_large).await;

    // Also test solid blob extraction through tokio::io::duplex(4096).
    let solid_bytes = build_synthetic_wim_bytes(2);
    let solid_archive = AsyncWimArchive::open(Arc::new(solid_bytes)).await.unwrap();
    let expected_solid = deterministic_mixed_payload(2 * SOLID_TEST_CHUNK_SIZE, 0xDEAD_BEEF_F00D_1234);
    let solid_hash: [u8; 20] = Sha1::digest(&expected_solid).into();
    let solid_ref = solid_archive.blob_table.lookup_by_hash(&solid_hash).unwrap();
    assert!(matches!(solid_ref, BlobRef::Solid { .. }));

    extract_blob_via_duplex(&solid_archive, solid_ref, &expected_solid).await;

    // Unix: also test wimlib-imagex captured non-solid WIM into MemoryApplySink.
    #[cfg(unix)]
    if let Some(wim_path) = capture_unix_test_archive(tmp, false) {
        let cap_archive = AsyncWimArchive::open_file(&wim_path).await.unwrap();
        let cap_sink_rp = MemoryApplySink::new();
        let cap_stats = apply_to_sink_async(
            &cap_archive,
            1,
            &cap_sink_rp,
            AsyncApplyOptions {
                apply: ApplyOptions {
                    rpfix: Some(true),
                    ..Default::default()
                },
                sink_rpfix_root: Some(b"/opt/root".to_vec()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_sink_matches_stats(&cap_sink_rp, &cap_stats);
        assert_eq!(
            cap_sink_rp.symlinks().get("abs_link"),
            Some(&("/opt/root/a_sub/target.txt".to_string(), false))
        );
        assert_eq!(
            cap_sink_rp.symlinks().get("rel_link"),
            Some(&("a_sub/target.txt".to_string(), false))
        );
        assert_eq!(
            cap_sink_rp.hard_links().get("z_hardlink.txt").map(String::as_str),
            Some("a_sub/target.txt")
        );

        let cap_sink_norp = MemoryApplySink::new();
        apply_to_sink_async(
            &cap_archive,
            1,
            &cap_sink_norp,
            AsyncApplyOptions {
                apply: ApplyOptions {
                    rpfix: Some(false),
                    ..Default::default()
                },
                sink_rpfix_root: Some(b"/opt/root".to_vec()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            cap_sink_norp.symlinks().get("abs_link"),
            Some(&("/a_sub/target.txt".to_string(), false))
        );
    }
    #[cfg(not(unix))]
    let _ = tmp;
}

async fn verify_real_wim_against_memory_sink(wim_path: &Path) {
    let archive = AsyncWimArchive::open_file(wim_path).await.unwrap();
    let sink = MemoryApplySink::new();
    let sink_stats = apply_to_sink_async(&archive, 1, &sink, AsyncApplyOptions::default())
        .await
        .unwrap();
    assert_sink_matches_stats(&sink, &sink_stats);

    let xml = archive.read_xml().await.unwrap();
    if let Some(img) = xml.images.first() {
        if let Some(dir_count) = img.dir_count {
            assert!(
                sink_stats.dirs_created > 0 && sink_stats.dirs_created <= dir_count,
                "dirs_created {} vs XML dir_count {dir_count}",
                sink_stats.dirs_created
            );
        }
        if let Some(file_count) = img.file_count {
            let accounted = sink_stats.files_extracted
                + sink_stats.empty_files_created
                + sink_stats.hard_links_created
                + sink_stats.symlinks_created
                + sink_stats.reparse_points_set
                + sink_stats.warnings.case_conflicts_skipped
                + sink_stats.warnings.invalid_names_skipped
                + sink_stats.warnings.symlink_failures;
            assert!(
                accounted >= file_count,
                "accounted entries {accounted} < XML FILECOUNT {file_count} (stats={sink_stats:?})"
            );
        }
        if let Some(total_bytes) = img.total_bytes {
            assert!(
                sink_stats.uncompressed_bytes_written <= total_bytes,
                "written bytes {} exceeded XML total_bytes {total_bytes}",
                sink_stats.uncompressed_bytes_written
            );
        }
    }

    // Also verify cross-check against ApplyPlan with MemoryApplySink features and (on Unix) disk apply.
    let meta = archive.read_image_metadata(1).await.unwrap();
    let sync_archive = archive.to_sync_archive();
    let _ = &sync_archive;
    let plan = wim_core::apply::ApplyPlan::build_from_parts(
        archive.header.flags,
        &archive.blob_table,
        &meta,
        wim_core::AsyncApplySink::supported_features(&sink),
        &ApplyOptions::default(),
    )
    .unwrap();
    assert_eq!(sink.dirs().len(), plan.dir_plan_idxs.len());

    #[cfg(unix)]
    if wim_path.file_name().and_then(|n| n.to_str()) == Some("longpaths.wim") {
        let tmp = TestTempDir::new("wimrs_m8_longpaths");
        let local_sync = WimArchive::open_file(wim_path).unwrap();
        let disk_stats = apply_image(&local_sync, 1, tmp.path(), &ApplyOptions::default()).unwrap();
        assert_eq!(sink_stats.dirs_created, disk_stats.dirs_created);
        assert_eq!(sink_stats.files_extracted, disk_stats.files_extracted);
        assert_eq!(sink_stats.hard_links_created, disk_stats.hard_links_created);
        assert_eq!(
            sink_stats.uncompressed_bytes_written,
            disk_stats.uncompressed_bytes_written
        );
    }
}

async fn run_apply_sink_and_writers_suite(include_boot_wim: bool) {
    let tmp = TestTempDir::new("wimrs_m8_sink");
    verify_async_writers(tmp.path()).await;
    verify_synthetic_and_captured_sinks(tmp.path()).await;

    let longpaths = Path::new("/home/stingray/dev/sgu/wimlib/tests/wims/longpaths.wim");
    if longpaths.exists() {
        verify_real_wim_against_memory_sink(longpaths).await;
    }

    if include_boot_wim {
        let boot_wim = Path::new("/data/unsorted/sgu/tftpboot/Boot/boot.10.x86_64.default.wim");
        if boot_wim.exists() {
            verify_real_wim_against_memory_sink(boot_wim).await;
        }
    }
}

#[tokio::test]
async fn milestone8_async_apply_sink_and_writers() {
    run_apply_sink_and_writers_suite(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn milestone8_async_apply_sink_and_writers_multithread() {
    run_apply_sink_and_writers_suite(true).await;
}

fn assert_progress_sequence_and_totals(
    events: &[ApplyProgress],
    final_watch: &ApplyProgress,
    stats: &ApplyStats,
) {
    let phases: Vec<ApplyPhase> = events.iter().map(|e| e.phase).collect();
    assert_eq!(phases.first().copied(), Some(ApplyPhase::ReadingMetadata));
    assert!(phases.contains(&ApplyPhase::Planning), "phases={phases:?}");
    assert!(phases.contains(&ApplyPhase::CreatingTree), "phases={phases:?}");
    assert!(phases.contains(&ApplyPhase::ExtractingData), "phases={phases:?}");
    assert!(phases.contains(&ApplyPhase::ApplyingMetadata), "phases={phases:?}");
    assert_eq!(phases.last().copied(), Some(ApplyPhase::Done));

    assert_eq!(final_watch.phase, ApplyPhase::Done);
    assert_eq!(final_watch.dirs_created, stats.dirs_created);
    assert_eq!(final_watch.dirs_created, final_watch.dirs_total);
    assert_eq!(final_watch.tree_items_created, final_watch.tree_items_total);
    assert_eq!(final_watch.metadata_applied, final_watch.metadata_total);
    assert_eq!(final_watch.files_extracted, final_watch.files_total);
    assert_eq!(final_watch.bytes_written, stats.uncompressed_bytes_written);
    assert_eq!(final_watch.bytes_written, final_watch.bytes_total);
    assert_eq!(final_watch.unique_bytes_read, stats.unique_blob_bytes);
    assert_eq!(
        final_watch.unique_bytes_read,
        final_watch.unique_bytes_total
    );
}

fn spawn_progress_collectors() -> (
    watch::Sender<ApplyProgress>,
    mpsc::Sender<ApplyProgress>,
    JoinHandle<Vec<ApplyProgress>>,
    JoinHandle<Vec<ApplyProgress>>,
) {
    let (watch_tx, mut watch_rx) = watch::channel(ApplyProgress::initial());
    let (mpsc_tx, mut mpsc_rx) = mpsc::channel(256);

    let watch_seen = tokio::spawn(async move {
        let mut observed = Vec::new();
        while watch_rx.changed().await.is_ok() {
            let snap = watch_rx.borrow().clone();
            let done = snap.phase == ApplyPhase::Done;
            observed.push(snap);
            if done {
                break;
            }
        }
        observed
    });
    let mpsc_collector = tokio::spawn(async move {
        let mut events = Vec::new();
        while let Some(ev) = mpsc_rx.recv().await {
            events.push(ev);
        }
        events
    });

    (watch_tx, mpsc_tx, watch_seen, mpsc_collector)
}

fn spawn_cancel_on_extracting(
    cancel: CancellationToken,
) -> (watch::Sender<ApplyProgress>, JoinHandle<()>) {
    let (watch_tx, mut watch_rx) = watch::channel(ApplyProgress::initial());
    let watcher = tokio::spawn(async move {
        while watch_rx.changed().await.is_ok() {
            let phase = watch_rx.borrow().phase;
            if matches!(phase, ApplyPhase::CreatingTree | ApplyPhase::ExtractingData) {
                cancel.cancel();
                break;
            }
        }
    });
    (watch_tx, watcher)
}

async fn run_progress_watch_mpsc_and_cancel_suite() {
    let tmp = TestTempDir::new("wimrs_m8_progress");
    let (esd_data, esd_path) = prepare_solid_test_archive_bytes(tmp.path());

    let raw_src: Arc<dyn AsyncReadAt> = match esd_path.as_deref() {
        Some(p) => Arc::new(TokioFileSource::open(p).await.unwrap()),
        None => Arc::new(esd_data.clone()),
    };
    let archive = AsyncWimArchive::open(Arc::clone(&raw_src))
        .await
        .unwrap();

    // 1. apply_to_sink_async: watch + mpsc progress transitions and final snapshot verification.
    {
        let (watch_tx, mpsc_tx, watch_seen, mpsc_collector) = spawn_progress_collectors();
        let sink = MemoryApplySink::new();
        let stats = tokio::time::timeout(
            Duration::from_secs(15),
            apply_to_sink_async(
                &archive,
                1,
                &sink,
                AsyncApplyOptions {
                    apply: ApplyOptions {
                        progress_interval: Duration::from_millis(1),
                        ..Default::default()
                    },
                    progress_watch: Some(watch_tx),
                    progress_tx: Some(mpsc_tx),
                    ..Default::default()
                },
            ),
        )
        .await
        .expect("apply_to_sink_async timed out")
        .unwrap();

        let events = mpsc_collector.await.unwrap();
        let watched = watch_seen.await.unwrap();
        let final_watch = watched.last().expect("watch received updates");
        assert_progress_sequence_and_totals(&events, final_watch, &stats);
    }

    // 2. apply_to_sink_async: pre-cancelled CancellationToken returns WimError::Cancelled immediately.
    {
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let sink = MemoryApplySink::new();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            apply_to_sink_async(
                &archive,
                1,
                &sink,
                AsyncApplyOptions {
                    cancel: Some(pre_cancel),
                    ..Default::default()
                },
            ),
        )
        .await
        .expect("pre-cancelled apply_to_sink_async timed out");
        assert!(matches!(res, Err(WimError::Cancelled)), "got {res:?}");
    }

    // 3. apply_to_sink_async: mid-flight CancellationToken triggered by progress watcher.
    {
        let paced_src: Arc<dyn AsyncReadAt> = Arc::new(PacedAsyncSource {
            inner: Arc::clone(&raw_src),
            delay: Duration::from_millis(10),
        });
        let paced_archive = AsyncWimArchive::open(paced_src).await.unwrap();
        let cancel = CancellationToken::new();
        let (watch_tx, watcher) = spawn_cancel_on_extracting(cancel.clone());

        let sink = MemoryApplySink::new();
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            apply_to_sink_async(
                &paced_archive,
                1,
                &sink,
                AsyncApplyOptions {
                    apply: ApplyOptions {
                        progress_interval: Duration::from_millis(1),
                        ..Default::default()
                    },
                    progress_watch: Some(watch_tx),
                    cancel: Some(cancel),
                    ..Default::default()
                },
            ),
        )
        .await
        .expect("mid-flight cancelled apply_to_sink_async timed out");
        let _ = watcher.await;
        assert!(matches!(res, Err(WimError::Cancelled)), "got {res:?}");
    }

    // 4. Unix disk apply_image_async: watch + mpsc + pre-cancel + mid-flight cancel (exercises AsyncToSyncReadAt).
    #[cfg(unix)]
    {
        let out_ok = tmp.path().join("disk_ok");
        let (watch_tx, mpsc_tx, watch_seen, mpsc_collector) = spawn_progress_collectors();
        let stats = tokio::time::timeout(
            Duration::from_secs(15),
            apply_image_async(
                &archive,
                1,
                &out_ok,
                AsyncApplyOptions {
                    apply: ApplyOptions {
                        progress_interval: Duration::from_millis(1),
                        ..Default::default()
                    },
                    progress_watch: Some(watch_tx),
                    progress_tx: Some(mpsc_tx),
                    ..Default::default()
                },
            ),
        )
        .await
        .expect("apply_image_async timed out")
        .unwrap();

        let events = mpsc_collector.await.unwrap();
        let watched = watch_seen.await.unwrap();
        let final_watch = watched.last().expect("watch received disk updates");
        assert_progress_sequence_and_totals(&events, final_watch, &stats);
        assert!(final_watch.tree_items_total >= final_watch.dirs_total);
        assert!(final_watch.metadata_total >= final_watch.dirs_total);

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let res_pre = tokio::time::timeout(
            Duration::from_secs(5),
            apply_image_async(
                &archive,
                1,
                tmp.path().join("disk_pre_cancel"),
                AsyncApplyOptions {
                    cancel: Some(pre_cancel),
                    ..Default::default()
                },
            ),
        )
        .await
        .expect("pre-cancelled apply_image_async timed out");
        assert!(matches!(res_pre, Err(WimError::Cancelled)), "got {res_pre:?}");

        let paced_src: Arc<dyn AsyncReadAt> = Arc::new(PacedAsyncSource {
            inner: Arc::clone(&raw_src),
            delay: Duration::from_millis(10),
        });
        let paced_archive = AsyncWimArchive::open(paced_src).await.unwrap();
        let cancel = CancellationToken::new();
        let (watch_tx2, watcher) = spawn_cancel_on_extracting(cancel.clone());

        let res_mid = tokio::time::timeout(
            Duration::from_secs(10),
            apply_image_async(
                &paced_archive,
                1,
                tmp.path().join("disk_mid_cancel"),
                AsyncApplyOptions {
                    apply: ApplyOptions {
                        progress_interval: Duration::from_millis(1),
                        ..Default::default()
                    },
                    progress_watch: Some(watch_tx2),
                    cancel: Some(cancel),
                    ..Default::default()
                },
            ),
        )
        .await
        .expect("mid-flight cancelled apply_image_async timed out");
        let _ = watcher.await;
        assert!(matches!(res_mid, Err(WimError::Cancelled)), "got {res_mid:?}");
    }
}

#[tokio::test]
async fn milestone8_async_progress_watch_mpsc_and_cancel() {
    run_progress_watch_mpsc_and_cancel_suite().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn milestone8_async_progress_watch_mpsc_and_cancel_multithread() {
    run_progress_watch_mpsc_and_cancel_suite().await;
}
