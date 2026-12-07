use std::collections::{BTreeMap, HashSet};
use std::io::{BufWriter, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use tokio_util::sync::CancellationToken;
use wim_core::metadata::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
    FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY, FILE_ATTRIBUTE_VIRTUAL, utf16_to_display,
};
use wim_core::reparse::{
    IO_REPARSE_TAG_APPEXECLINK, IO_REPARSE_TAG_DEDUP, IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_WOF,
};
use wim_core::{
    ApplyOptions, ApplyPhase, ApplyProgress, AsyncApplyOptions, AsyncHttpRangeOptions,
    AsyncHttpRangeSource, AsyncReadAt, AsyncWimArchive, Inode, StreamEntry, WIM_VERSION_DEFAULT,
    WIM_VERSION_SOLID, WindowsArch, apply_image_async,
};

#[derive(Args, Clone, Debug)]
struct SourceArgs {
    /// Local path or http:// / https:// URL to the .wim / .esd file
    source: String,
    /// Extra HTTP header (`Key: Value`, repeatable) when source is an HTTP(S) URL
    #[arg(long = "header", value_name = "KEY:VALUE")]
    headers: Vec<String>,
    /// Skip TLS certificate verification for https:// URLs
    #[arg(long)]
    insecure: bool,
    /// Use HTTP/2 prior knowledge (h2c / h2-only) for HTTP(S) URLs
    #[arg(long)]
    http2_prior_knowledge: bool,
    /// Concurrent solid chunk prefetches for HTTP(S) URLs
    #[arg(long, default_value_t = 4)]
    prefetch: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ProgressMode {
    Auto,
    Bar,
    Json,
    None,
}

#[derive(Parser)]
#[command(name = "wimrs", about = "Pure-Rust WIM/ESD inspector and verifier")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Display WIM/ESD header, XML image metadata, solid resources, and blob summary
    Info {
        #[command(flatten)]
        src: SourceArgs,
    },
    /// Decompress and SHA-1 verify every blob in the WIM/ESD file
    Verify {
        #[command(flatten)]
        src: SourceArgs,
        /// Worker threads (0 = all available logical CPUs)
        #[arg(long, default_value_t = 0)]
        threads: usize,
    },
    /// List directory entries or metadata statistics for an image in the WIM/ESD file
    Dir {
        #[command(flatten)]
        src: SourceArgs,
        /// 1-based image index or image name
        #[arg(default_value = "1")]
        image: String,
        /// Print detailed entry metadata matching `wimlib-imagex dir --detailed`
        #[arg(long)]
        detailed: bool,
        /// Print metadata summary statistics instead of listing paths
        #[arg(long)]
        stats: bool,
    },
    /// Extract an image from a WIM/ESD file to a target directory
    Apply {
        #[command(flatten)]
        src: SourceArgs,
        /// 1-based image index or image name
        image: String,
        /// Destination directory (created if absent)
        target_dir: PathBuf,
        /// Worker threads (0 = all available logical CPUs)
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Force fixing absolute symlink/junction targets to destination root
        #[arg(long, conflicts_with = "norpfix")]
        rpfix: bool,
        /// Disable fixing absolute symlink/junction targets
        #[arg(long)]
        norpfix: bool,
        /// Do not restore ACLs / security descriptors or Linux security xattrs
        #[arg(long, conflicts_with = "strict_acls")]
        no_acls: bool,
        /// Fail if ACLs, security descriptors, or POSIX ownership cannot be restored
        #[arg(long)]
        strict_acls: bool,
        /// Fail if symbolic links or reparse points cannot be created
        #[arg(long)]
        strict_symlinks: bool,
        /// Do not restore or clear DOS 8.3 short names on NTFS targets
        #[arg(long, conflicts_with = "strict_short_names")]
        no_short_names: bool,
        /// Fail if DOS 8.3 short names cannot be restored
        #[arg(long)]
        strict_short_names: bool,
        /// Fail if file/directory timestamps cannot be restored
        #[arg(long)]
        strict_timestamps: bool,
        /// Restore POSIX ownership/mode/device metadata (`TAG_WIMLIB_UNIX_DATA`)
        #[arg(long)]
        unix_data: bool,
        /// Skip uncompressed SHA-1 digest verification during extraction
        #[arg(long)]
        no_verify: bool,
        /// Do not restore timestamps
        #[arg(long)]
        no_timestamps: bool,
        /// Progress reporting mode on stderr
        #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
        progress: ProgressMode,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Info { src } => cmd_info(&src).await,
        Command::Verify { src, threads } => cmd_verify(&src, threads).await,
        Command::Dir {
            src,
            image,
            detailed,
            stats,
        } => cmd_dir(&src, &image, detailed, stats).await,
        Command::Apply {
            src,
            image,
            target_dir,
            threads,
            rpfix,
            norpfix,
            no_acls,
            strict_acls,
            strict_symlinks,
            no_short_names,
            strict_short_names,
            strict_timestamps,
            unix_data,
            no_verify,
            no_timestamps,
            progress,
        } => {
            let apply_opts = ApplyOptions {
                threads,
                verify_hashes: !no_verify,
                rpfix: if rpfix {
                    Some(true)
                } else if norpfix {
                    Some(false)
                } else {
                    None
                },
                no_acls,
                strict_acls,
                strict_symlinks,
                no_short_names,
                strict_short_names,
                strict_timestamps,
                unix_data,
                preserve_timestamps: !no_timestamps,
                max_solid_in_flight: None,
                progress: None,
                progress_interval: Duration::from_millis(100),
            };
            cmd_apply(&src, &image, &target_dir, apply_opts, progress).await
        }
    }
}

async fn open_archive(src: &SourceArgs) -> Result<(AsyncWimArchive, Option<Arc<AsyncHttpRangeSource>>)> {
    if src.source.starts_with("http://") || src.source.starts_with("https://") {
        let mut parsed_headers = Vec::with_capacity(src.headers.len());
        for raw in &src.headers {
            let Some((k, v)) = raw.split_once(':') else {
                anyhow::bail!("invalid --header \"{raw}\": expected KEY:VALUE");
            };
            parsed_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
        let opts = AsyncHttpRangeOptions {
            headers: parsed_headers,
            insecure_skip_verify: src.insecure,
            http2_prior_knowledge: src.http2_prior_knowledge,
            prefetch_concurrency: src.prefetch.max(1),
            ..Default::default()
        };
        let http = Arc::new(AsyncHttpRangeSource::open_with(&src.source, opts).await?);
        let archive = AsyncWimArchive::open(Arc::clone(&http) as Arc<dyn AsyncReadAt>).await?;
        Ok((archive, Some(http)))
    } else {
        Ok((AsyncWimArchive::open_file(&src.source).await?, None))
    }
}

async fn cmd_info(src: &SourceArgs) -> Result<()> {
    let (archive, _http) = open_archive(src).await?;
    let xml = archive.read_xml().await?;
    let hdr = &archive.header;
    let bt = &archive.blob_table;

    let version_str = match hdr.version {
        WIM_VERSION_DEFAULT => "default (0x00010d00)",
        WIM_VERSION_SOLID => "solid/ESD (0x00000e00)",
        _ => "other",
    };

    let mut non_solid_usize = 0u64;
    let mut metadata_count = 0usize;
    for b in &bt.non_solid_blobs {
        non_solid_usize += b.spec.uncompressed_size;
        if b.is_metadata {
            metadata_count += 1;
        }
    }

    let mut solid_blobs = 0usize;
    let mut solid_usize = 0u64;
    let mut solid_csize = 0u64;
    for r in &bt.solid_resources {
        solid_blobs += r.blobs.len();
        solid_csize += r.spec.size_in_wim;
        solid_usize += r.blobs.iter().map(|b| b.size).sum::<u64>();
    }

    println!("File: {}", src.source);
    println!(
        "Size: {} bytes ({:.2} MiB)",
        archive.source_len(),
        mib(archive.source_len())
    );
    println!("Version: {version_str}");
    println!("Pipable: {}", hdr.is_pipable);
    println!(
        "Header compression: {} (chunk_size={} bytes, flags=0x{:08x})",
        hdr.compression_type, hdr.chunk_size, hdr.flags
    );
    println!(
        "Part: {}/{}  Images: {}  Boot index: {}",
        hdr.part_number, hdr.total_parts, hdr.image_count, hdr.boot_idx
    );
    println!(
        "Blob table entries: {} on disk ({} duplicate hashes skipped)",
        bt.total_blob_entries_on_disk, bt.duplicate_blobs_skipped
    );
    println!(
        "Non-solid blobs: {} ({} metadata, {} data), {:.2} MiB uncompressed",
        bt.non_solid_blobs.len(),
        metadata_count,
        bt.non_solid_blobs.len() - metadata_count,
        mib(non_solid_usize)
    );
    println!(
        "Solid resources: {} ({} blobs, {:.2} MiB compressed -> {:.2} MiB referenced)",
        bt.solid_resources.len(),
        solid_blobs,
        mib(solid_csize),
        mib(solid_usize)
    );
    for r in &bt.solid_resources {
        println!(
            "  Solid #{}: {} chunk={} chunks={} csize={:.2} MiB usize={:.2} MiB blobs={}",
            r.id,
            r.spec.compression_type,
            r.spec.chunk_size,
            r.spec.num_chunks(),
            mib(r.spec.size_in_wim),
            mib(r.spec.uncompressed_size),
            r.blobs.len()
        );
    }

    for img in &xml.images {
        println!();
        println!("Image {}:", img.index);
        if let Some(name) = &img.name {
            println!("  Name:               {name}");
        }
        if let Some(desc) = &img.description {
            println!("  Description:        {desc}");
        }
        if let Some(d) = img.dir_count {
            println!("  Directories:        {d}");
        }
        if let Some(f) = img.file_count {
            println!("  Files:              {f}");
        }
        if let Some(tb) = img.total_bytes {
            println!("  Total Bytes:        {tb} ({:.2} MiB)", mib(tb));
        }
        if let Some(hb) = img.hard_link_bytes {
            println!("  Hard Link Bytes:    {hb} ({:.2} MiB)", mib(hb));
        }
        if let Some(ct) = img.creation_time {
            println!("  Creation Time:      {}", format_filetime_utc(ct));
        }
        if let Some(mt) = img.last_modification_time {
            println!("  Last Modified:      {}", format_filetime_utc(mt));
        }
        if let Some(win) = &img.windows {
            if let Some(arch) = win.arch {
                println!("  Architecture:       {} ({arch})", WindowsArch(arch).name());
            }
            if let Some(prod) = &win.product_name {
                println!("  Product Name:       {prod}");
            }
            if let Some(ed) = &win.edition_id {
                println!("  Edition ID:         {ed}");
            }
            if let Some(ver) = &win.version {
                println!(
                    "  Version:            {}.{}.{}.{}.{}",
                    ver.major, ver.minor, ver.build, ver.sp_build, ver.sp_level
                );
            }
            if !win.languages.is_empty() {
                println!(
                    "  Languages:          {} (default: {})",
                    win.languages.join(", "),
                    win.default_language.as_deref().unwrap_or("-")
                );
            }
        }
    }

    Ok(())
}

async fn cmd_verify(src: &SourceArgs, threads: usize) -> Result<()> {
    let eff_threads = if threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        threads
    };

    let t_open = Instant::now();
    let (archive, http) = open_archive(src).await?;
    let open_time = t_open.elapsed();

    let stats = archive.verify(eff_threads).await?;

    let wall_s = stats.wall_time.as_secs_f64();
    let umib = mib(stats.uncompressed_bytes_verified);
    let cmib = mib(stats.compressed_bytes_read);
    let u_rate = if wall_s > 0.0 { umib / wall_s } else { 0.0 };
    let c_rate = if wall_s > 0.0 { cmib / wall_s } else { 0.0 };

    println!("Verified {} (threads={eff_threads})", src.source);
    println!(
        "Blobs: {} total ({} metadata, {} non-solid, {} solid)",
        stats.total_blobs, stats.metadata_blobs, stats.non_solid_blobs, stats.solid_blobs
    );
    println!(
        "Chunks: {} solid decoded, {} non-solid decoded, {} stored uncompressed",
        stats.solid_chunks, stats.non_solid_chunks, stats.uncompressed_chunks
    );
    println!(
        "Bytes: {cmib:.2} MiB compressed read -> {umib:.2} MiB uncompressed verified"
    );
    println!(
        "Time: open={:.3}s verify_wall={:.3}s (read={:.3}s, decompress_cpu={:.3}s, sha1={:.3}s)",
        open_time.as_secs_f64(),
        wall_s,
        stats.read_time.as_secs_f64(),
        stats.decompress_time.as_secs_f64(),
        stats.hash_time.as_secs_f64()
    );
    println!(
        "Throughput: {u_rate:.1} MiB/s uncompressed, {c_rate:.1} MiB/s compressed"
    );
    if let Some(http) = http {
        print_http_stats(&http);
    }

    Ok(())
}

async fn cmd_dir(src: &SourceArgs, image_spec: &str, detailed: bool, stats: bool) -> Result<()> {
    let t0 = Instant::now();
    let (archive, _http) = open_archive(src).await?;
    let image_idx = archive.resolve_image_index(image_spec).await?;
    let meta = archive.read_image_metadata(image_idx).await?;
    let parse_elapsed = t0.elapsed();

    if stats {
        print_dir_stats(&archive, &meta, image_idx, parse_elapsed)?;
        return Ok(());
    }

    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(256 * 1024, stdout.lock());
    meta.walk_preorder(|full_path, _depth, dentry, inode| {
        if !detailed {
            let _ = writeln!(out, "{full_path}");
        } else {
            let _ = write_detailed_dentry(&mut out, &archive, &meta, full_path, &dentry.short_name, inode);
        }
    });
    out.flush()?;
    Ok(())
}

fn print_dir_stats(
    archive: &AsyncWimArchive,
    meta: &wim_core::ImageMetadata,
    image_idx: u32,
    parse_elapsed: std::time::Duration,
) -> Result<()> {
    let mut dirs = 0u64;
    let mut files = 0u64;
    let mut short_names = 0u64;
    let mut total_dentries = 0u64;
    meta.walk_preorder(|_path, _depth, dentry, inode| {
        total_dentries += 1;
        if inode.is_directory() {
            dirs += 1;
        } else {
            files += 1;
        }
        if !dentry.short_name.is_empty() {
            short_names += 1;
        }
    });

    let mut hard_linked_inodes = 0u64;
    let mut hard_linked_aliases = 0u64;
    let mut hard_linked_bytes = 0u64;
    let mut reparse_by_tag: BTreeMap<u32, u64> = BTreeMap::new();
    let mut named_streams = 0u64;
    let mut xattr_inodes = 0u64;
    let mut total_xattrs = 0u64;
    let mut object_id_inodes = 0u64;
    let mut unix_data_inodes = 0u64;
    let mut unresolved_hashes = 0u64;
    let mut used_sec_ids: HashSet<u32> = HashSet::new();

    for inode in &meta.inodes {
        if let Some(id) = inode.security_id {
            used_sec_ids.insert(id);
        }
        if inode.nlink > 1 {
            hard_linked_inodes += 1;
            hard_linked_aliases += inode.nlink as u64;
            if let Some(s) = inode.unnamed_data_stream()
                && s.hash != [0u8; 20]
                && let Some(sz) = archive.blob_table.blob_uncompressed_size(&s.hash)
            {
                hard_linked_bytes += sz * ((inode.nlink - 1) as u64);
            }
        }
        if inode.is_reparse_point() {
            *reparse_by_tag.entry(inode.reparse_tag).or_insert(0) += 1;
        }
        named_streams += inode.named_data_streams().count() as u64;

        let xattrs = inode.xattrs()?;
        if !xattrs.is_empty() {
            xattr_inodes += 1;
            total_xattrs += xattrs.len() as u64;
        }
        if inode.object_id().is_some() {
            object_id_inodes += 1;
        }
        if inode.unix_data().is_some() {
            unix_data_inodes += 1;
        }

        for s in &inode.streams {
            if s.hash != [0u8; 20]
                && matches!(
                    s.stream_type,
                    wim_core::StreamType::Data
                        | wim_core::StreamType::ReparsePoint
                        | wim_core::StreamType::EfsRpcRawData
                )
                && archive.blob_table.lookup_by_hash(&s.hash).is_none()
            {
                unresolved_hashes += 1;
            }
        }
    }

    let sec_non_empty = meta
        .security_table
        .descriptors
        .iter()
        .filter(|d| d.is_some())
        .count();

    println!("Metadata Stats (image #{image_idx}, parsed in {:.3}s):", parse_elapsed.as_secs_f64());
    println!(
        "  Dentries:           {total_dentries} ({dirs} dirs, {files} non-dirs, {short_names} with 8.3 short name)"
    );
    println!("  Unique inodes:      {}", meta.inodes.len());
    println!(
        "  Hard links:         {hard_linked_inodes} groups, {hard_linked_aliases} aliases, {hard_linked_bytes} extra bytes"
    );
    println!(
        "  Security table:     {} entries ({sec_non_empty} non-empty, {} referenced)",
        meta.security_table.descriptors.len(),
        used_sec_ids.len()
    );
    println!("  Named ADS streams:  {named_streams}");
    println!("  Extended attrs:     {total_xattrs} EAs across {xattr_inodes} inodes");
    println!("  Object IDs:         {object_id_inodes}");
    println!("  UNIX data items:    {unix_data_inodes}");
    println!("  Unresolved hashes:  {unresolved_hashes}");
    if !reparse_by_tag.is_empty() {
        println!("  Reparse points:");
        for (tag, cnt) in reparse_by_tag {
            let label = match tag {
                IO_REPARSE_TAG_MOUNT_POINT => "MOUNT_POINT",
                IO_REPARSE_TAG_SYMLINK => "SYMLINK",
                IO_REPARSE_TAG_DEDUP => "DEDUP",
                IO_REPARSE_TAG_WOF => "WOF",
                IO_REPARSE_TAG_APPEXECLINK => "APPEXECLINK",
                _ => "OTHER",
            };
            println!("    0x{tag:08x} ({label}): {cnt}");
        }
    }

    Ok(())
}

fn write_detailed_dentry(
    out: &mut dyn Write,
    archive: &AsyncWimArchive,
    meta: &wim_core::ImageMetadata,
    full_path: &str,
    short_name: &[u16],
    inode: &Inode,
) -> std::io::Result<()> {
    writeln!(
        out,
        "----------------------------------------------------------------------------"
    )?;
    writeln!(out, "Full Path           = \"{full_path}\"")?;
    writeln!(
        out,
        "Short Name          = \"{}\"",
        utf16_to_display(short_name)
    )?;
    writeln!(out, "Attributes          = 0x{:08x}", inode.attributes)?;
    for &(flag, name) in FILE_ATTR_FLAGS {
        if (inode.attributes & flag) != 0 {
            writeln!(out, "    FILE_ATTRIBUTE_{name} is set")?;
        }
    }
    if let Some(sd) = meta.security_table.get(inode.security_id) {
        write!(out, "Security Descriptor = ")?;
        write_hex(out, sd)?;
        writeln!(out)?;
    }

    writeln!(
        out,
        "Creation Time       = {}",
        format_filetime_utc(inode.creation_time)
    )?;
    writeln!(
        out,
        "Last Write Time     = {}",
        format_filetime_utc(inode.last_write_time)
    )?;
    writeln!(
        out,
        "Last Access Time    = {}",
        format_filetime_utc(inode.last_access_time)
    )?;

    if inode.is_reparse_point() {
        writeln!(out, "Reparse Tag         = 0x{:x}", inode.reparse_tag)?;
    }
    writeln!(out, "Link Group ID       = 0x{:016x}", inode.ino)?;
    writeln!(out, "Link Count          = {}", inode.nlink)?;

    if let Some(u) = inode.unix_data()
        && u.mode != 0
    {
        writeln!(
            out,
            "UNIX Data           = uid:{} gid:{} mode:0{:o} rdev:0x{:x}",
            u.uid, u.gid, u.mode, u.rdev
        )?;
    }
    if let Some(obj) = inode.object_id() {
        write_guid(out, "Object ID", &obj.object_id)?;
        write_guid(out, "Birth Volume ID", &obj.birth_volume_id)?;
        write_guid(out, "Birth Object ID", &obj.birth_object_id)?;
        write_guid(out, "Domain ID", &obj.domain_id)?;
    }

    let empty_stream = StreamEntry {
        name: None,
        hash: [0u8; 20],
        stream_type: wim_core::StreamType::Data,
    };
    let default = inode.default_stream().unwrap_or(&empty_stream);
    if inode.is_encrypted() {
        writeln!(out, "\tRaw encrypted data stream:")?;
    } else if inode.is_reparse_point() {
        writeln!(out, "\tReparse point stream:")?;
    } else {
        writeln!(out, "\tUnnamed data stream:")?;
    }
    write_stream_details(out, archive, default)?;

    for named in inode.named_data_streams() {
        let name = named.name.as_deref().map(utf16_to_display).unwrap_or_default();
        writeln!(out, "\tNamed data stream \"{name}\":")?;
        write_stream_details(out, archive, named)?;
    }

    Ok(())
}

fn write_stream_details(
    out: &mut dyn Write,
    archive: &AsyncWimArchive,
    stream: &StreamEntry,
) -> std::io::Result<()> {
    write!(out, "Hash              = 0x")?;
    write_hex(out, &stream.hash)?;
    writeln!(out)?;

    if stream.hash == [0u8; 20] {
        writeln!(out, "Uncompressed size = 0 bytes")?;
        return Ok(());
    }

    match archive.blob_table.lookup_by_hash(&stream.hash) {
        Some(wim_core::BlobRef::NonSolid(idx)) => {
            let b = &archive.blob_table.non_solid_blobs[idx];
            writeln!(
                out,
                "Uncompressed size = {} bytes",
                b.spec.uncompressed_size
            )?;
        }
        Some(wim_core::BlobRef::Solid {
            resource_id,
            blob_idx,
        }) => {
            let r = &archive.blob_table.solid_resources[resource_id];
            let b = &r.blobs[blob_idx];
            writeln!(out, "Uncompressed size = {} bytes", b.size)?;
        }
        None => {
            writeln!(out, "Uncompressed size = 0 bytes (MISSING)")?;
        }
    }
    Ok(())
}

fn write_guid(out: &mut dyn Write, label: &str, guid: &[u8; 16]) -> std::io::Result<()> {
    if guid == &[0u8; 16] {
        return Ok(());
    }
    write!(out, "{label:<20}= 0x")?;
    write_hex(out, guid)?;
    writeln!(out)
}

fn write_hex(out: &mut dyn Write, bytes: &[u8]) -> std::io::Result<()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 128];
    for chunk in bytes.chunks(64) {
        for (i, &b) in chunk.iter().enumerate() {
            buf[i * 2] = HEX[(b >> 4) as usize];
            buf[i * 2 + 1] = HEX[(b & 0x0F) as usize];
        }
        out.write_all(&buf[..chunk.len() * 2])?;
    }
    Ok(())
}

const FILE_ATTR_FLAGS: &[(u32, &str)] = &[
    (FILE_ATTRIBUTE_READONLY, "READONLY"),
    (FILE_ATTRIBUTE_HIDDEN, "HIDDEN"),
    (FILE_ATTRIBUTE_SYSTEM, "SYSTEM"),
    (FILE_ATTRIBUTE_DIRECTORY, "DIRECTORY"),
    (FILE_ATTRIBUTE_ARCHIVE, "ARCHIVE"),
    (FILE_ATTRIBUTE_DEVICE, "DEVICE"),
    (FILE_ATTRIBUTE_NORMAL, "NORMAL"),
    (FILE_ATTRIBUTE_TEMPORARY, "TEMPORARY"),
    (FILE_ATTRIBUTE_SPARSE_FILE, "SPARSE_FILE"),
    (FILE_ATTRIBUTE_REPARSE_POINT, "REPARSE_POINT"),
    (FILE_ATTRIBUTE_COMPRESSED, "COMPRESSED"),
    (FILE_ATTRIBUTE_OFFLINE, "OFFLINE"),
    (FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, "NOT_CONTENT_INDEXED"),
    (FILE_ATTRIBUTE_ENCRYPTED, "ENCRYPTED"),
    (FILE_ATTRIBUTE_VIRTUAL, "VIRTUAL"),
];

fn format_filetime_utc(ft: u64) -> String {
    const EPOCH_DISTANCE_SECS: i64 = 11_644_473_600;
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    let secs = (ft / 10_000_000) as i64 - EPOCH_DISTANCE_SECS;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let wday = days.rem_euclid(7) as usize;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }

    format!(
        "{} {} {:02} {:02}:{:02}:{:02} {} UTC",
        DAYS[wday],
        MONTHS[(m - 1) as usize],
        d,
        hour,
        min,
        sec,
        y
    )
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn ratio_percent(done: u64, total: u64) -> f64 {
    if total > 0 {
        (done.min(total) as f64 * 100.0) / total as f64
    } else {
        0.0
    }
}

fn progress_percent(p: &ApplyProgress) -> f64 {
    match p.phase {
        ApplyPhase::ReadingMetadata | ApplyPhase::Planning => 0.0,
        ApplyPhase::CreatingTree => {
            if p.tree_items_total > 0 {
                ratio_percent(p.tree_items_created, p.tree_items_total)
            } else {
                ratio_percent(p.dirs_created, p.dirs_total)
            }
        }
        ApplyPhase::ExtractingData => {
            if p.bytes_total > 0 {
                ratio_percent(p.bytes_written, p.bytes_total)
            } else {
                ratio_percent(p.files_extracted, p.files_total)
            }
        }
        ApplyPhase::ApplyingMetadata => ratio_percent(p.metadata_applied, p.metadata_total),
        ApplyPhase::Done => 100.0,
    }
}

fn print_http_stats(http: &AsyncHttpRangeSource) {
    let hs = http.stats();
    println!(
        "HTTP: requests={}, http2={}, fetched={:.2} MiB, cache_hits={}, cache_misses={}, retries={}",
        hs.http_requests,
        http.http2_responses(),
        mib(hs.http_bytes_fetched),
        hs.cache_hits,
        hs.cache_misses,
        hs.retries
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BarMode {
    Spinner,
    TreeBar,
    BytesBar,
    FilesBar,
    MetadataBar,
}

fn make_style(template: &str) -> ProgressStyle {
    ProgressStyle::with_template(template)
        .unwrap_or_else(|_| ProgressStyle::default_spinner())
        .tick_chars("-\\|/")
        .progress_chars("=>-")
}

fn spinner_style() -> ProgressStyle {
    make_style("{spinner:.cyan} [{elapsed_precise}] {msg}")
}

fn switch_to_spinner(
    pb: &ProgressBar,
    last_mode: &mut Option<BarMode>,
    last_phase: Option<ApplyPhase>,
    phase: ApplyPhase,
    msg: &'static str,
) {
    if *last_mode != Some(BarMode::Spinner) {
        // Set spinner template before clearing length so intermediate draws stay well-formed.
        pb.set_style(spinner_style());
        pb.set_message(msg);
        pb.unset_length();
        *last_mode = Some(BarMode::Spinner);
    } else if last_phase != Some(phase) {
        pb.set_message(msg);
    }
}

fn switch_to_bar(
    pb: &ProgressBar,
    last_mode: &mut Option<BarMode>,
    mode: BarMode,
    bar_style: ProgressStyle,
    len: u64,
    pos: u64,
    msg: impl Into<std::borrow::Cow<'static, str>>,
) {
    // Transition via spinner template so length/position/message never draw mismatched units.
    pb.set_style(spinner_style());
    pb.set_message(msg);
    pb.set_position(pos);
    pb.set_style(bar_style);
    pb.reset_eta();
    pb.set_length(len);
    *last_mode = Some(mode);
}

struct CountBarSpec {
    mode: BarMode,
    template: &'static str,
    len: u64,
    pos: u64,
    msg: &'static str,
}

fn update_count_bar(
    pb: &ProgressBar,
    last_mode: &mut Option<BarMode>,
    phase_changed: bool,
    spec: CountBarSpec,
) {
    if *last_mode != Some(spec.mode) {
        switch_to_bar(
            pb,
            last_mode,
            spec.mode,
            make_style(spec.template),
            spec.len,
            spec.pos,
            spec.msg,
        );
    } else {
        pb.set_length(spec.len);
        pb.set_position(spec.pos);
        if phase_changed {
            pb.set_message(spec.msg);
        }
    }
}

fn update_progress_bar(
    pb: &ProgressBar,
    last_phase: &mut Option<ApplyPhase>,
    last_mode: &mut Option<BarMode>,
    p: &ApplyProgress,
) {
    let prev_phase = *last_phase;
    let phase_changed = prev_phase != Some(p.phase);
    match p.phase {
        ApplyPhase::ReadingMetadata => {
            switch_to_spinner(pb, last_mode, prev_phase, p.phase, "reading metadata");
        }
        ApplyPhase::Planning => {
            switch_to_spinner(pb, last_mode, prev_phase, p.phase, "planning extraction");
        }
        ApplyPhase::CreatingTree => {
            let (pos, total) = if p.tree_items_total > 0 {
                (p.tree_items_created, p.tree_items_total)
            } else {
                (p.dirs_created, p.dirs_total)
            };
            if total > 0 {
                update_count_bar(
                    pb,
                    last_mode,
                    phase_changed,
                    CountBarSpec {
                        mode: BarMode::TreeBar,
                        template: "{spinner:.cyan} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {pos}/{len} {msg}",
                        len: total,
                        pos,
                        msg: "[1/3] creating tree",
                    },
                );
            } else {
                switch_to_spinner(pb, last_mode, prev_phase, p.phase, "[1/3] creating tree");
            }
        }
        ApplyPhase::ExtractingData => {
            if p.bytes_total > 0 {
                let msg = format!(
                    "[2/3] extracting (files {}/{})",
                    p.files_extracted, p.files_total
                );
                if *last_mode != Some(BarMode::BytesBar) {
                    switch_to_bar(
                        pb,
                        last_mode,
                        BarMode::BytesBar,
                        make_style(
                            "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({binary_bytes_per_sec}, ETA {eta}) {msg}",
                        ),
                        p.bytes_total,
                        p.bytes_written,
                        msg,
                    );
                } else {
                    pb.set_position(p.bytes_written);
                    pb.set_message(msg);
                }
            } else if p.files_total > 0 {
                update_count_bar(
                    pb,
                    last_mode,
                    phase_changed,
                    CountBarSpec {
                        mode: BarMode::FilesBar,
                        template: "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {pos}/{len} {msg}",
                        len: p.files_total,
                        pos: p.files_extracted,
                        msg: "[2/3] extracting",
                    },
                );
            } else {
                switch_to_spinner(pb, last_mode, prev_phase, p.phase, "[2/3] extracting");
            }
        }
        ApplyPhase::ApplyingMetadata => {
            if p.metadata_total > 0 {
                update_count_bar(
                    pb,
                    last_mode,
                    phase_changed,
                    CountBarSpec {
                        mode: BarMode::MetadataBar,
                        template: "{spinner:.cyan} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {pos}/{len} {msg}",
                        len: p.metadata_total,
                        pos: p.metadata_applied,
                        msg: "[3/3] applying metadata",
                    },
                );
            } else {
                switch_to_spinner(pb, last_mode, prev_phase, p.phase, "[3/3] applying metadata");
            }
        }
        ApplyPhase::Done => {}
    }
    *last_phase = Some(p.phase);
}

fn write_json_progress(p: &ApplyProgress, start: Instant) {
    let pct = progress_percent(p);
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let rate = if elapsed_ms > 0 {
        mib(p.bytes_written) / (elapsed_ms as f64 / 1000.0)
    } else {
        0.0
    };
    let mut err = std::io::stderr().lock();
    let _ = writeln!(
        err,
        "{{\"phase\":\"{}\",\"percent\":{:.2},\"dirs_created\":{},\"dirs_total\":{},\"tree_items_created\":{},\"tree_items_total\":{},\"files_extracted\":{},\"files_total\":{},\"bytes_written\":{},\"bytes_total\":{},\"unique_bytes_read\":{},\"unique_bytes_total\":{},\"metadata_applied\":{},\"metadata_total\":{},\"elapsed_ms\":{},\"mib_per_sec\":{:.2}}}",
        p.phase.as_str(),
        pct,
        p.dirs_created,
        p.dirs_total,
        p.tree_items_created,
        p.tree_items_total,
        p.files_extracted,
        p.files_total,
        p.bytes_written,
        p.bytes_total,
        p.unique_bytes_read,
        p.unique_bytes_total,
        p.metadata_applied,
        p.metadata_total,
        elapsed_ms,
        rate
    );
}

async fn cmd_apply(
    src: &SourceArgs,
    image_spec: &str,
    target_dir: &std::path::Path,
    options: ApplyOptions,
    progress: ProgressMode,
) -> Result<()> {
    options.validate()?;
    let verify_hashes = options.verify_hashes;
    let eff_threads = if options.threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        options.threads
    };

    let t_total = Instant::now();
    let t_open = Instant::now();
    let (archive, http) = open_archive(src).await?;
    let open_time = t_open.elapsed();
    let idx = archive.resolve_image_index(image_spec).await?;
    let xml = archive.read_xml().await.ok();
    let image_name = xml
        .as_ref()
        .and_then(|x| x.images.iter().find(|i| i.index == idx))
        .and_then(|i| i.name.as_deref())
        .unwrap_or("-");

    let effective_mode = match progress {
        ProgressMode::Auto => {
            if std::io::stderr().is_terminal() {
                ProgressMode::Bar
            } else {
                ProgressMode::None
            }
        }
        other => other,
    };

    let cancel = CancellationToken::new();
    let cancel_clone = cancel.clone();
    let ctrl_c_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel_clone.cancel();
        }
    });

    let mut async_opts = AsyncApplyOptions {
        apply: options,
        cancel: Some(cancel),
        ..Default::default()
    };

    let progress_task = match effective_mode {
        ProgressMode::None | ProgressMode::Auto => None,
        ProgressMode::Bar => {
            let (watch_tx, mut watch_rx) = tokio::sync::watch::channel(ApplyProgress::initial());
            async_opts.progress_watch = Some(watch_tx);
            Some(tokio::spawn(async move {
                let pb = ProgressBar::new_spinner();
                pb.set_draw_target(ProgressDrawTarget::stderr_with_hz(15));
                pb.set_style(spinner_style());
                pb.set_message("reading metadata");
                pb.enable_steady_tick(Duration::from_millis(100));

                let mut last_phase: Option<ApplyPhase> = None;
                let mut last_mode = Some(BarMode::Spinner);

                while watch_rx.changed().await.is_ok() {
                    let p = watch_rx.borrow_and_update().clone();
                    update_progress_bar(&pb, &mut last_phase, &mut last_mode, &p);
                }

                let final_phase = watch_rx.borrow().phase;
                if last_phase == Some(ApplyPhase::Done) || final_phase == ApplyPhase::Done {
                    pb.finish_and_clear();
                } else {
                    pb.abandon();
                    if !pb.is_hidden() {
                        eprintln!();
                    }
                }
            }))
        }
        ProgressMode::Json => {
            let (mpsc_tx, mut mpsc_rx) = tokio::sync::mpsc::channel::<ApplyProgress>(256);
            async_opts.progress_tx = Some(mpsc_tx);
            let t_prog = Instant::now();
            Some(tokio::spawn(async move {
                while let Some(p) = mpsc_rx.recv().await {
                    write_json_progress(&p, t_prog);
                }
            }))
        }
    };

    let res = apply_image_async(&archive, idx, target_dir, async_opts).await;
    ctrl_c_task.abort();
    if let Some(handle) = progress_task {
        let _ = handle.await;
    }
    let stats = res?;
    let total_wall = t_total.elapsed();
    let apply_wall = stats.create_tree_time + stats.extract_time + stats.metadata_apply_time;
    let total_mib = mib(stats.uncompressed_bytes_written);
    let rate = if apply_wall.as_secs_f64() > 0.0 {
        total_mib / apply_wall.as_secs_f64()
    } else {
        0.0
    };

    println!(
        "Applied {} image #{} ({image_name}) -> {} (threads={eff_threads})",
        src.source,
        stats.image_index,
        target_dir.display()
    );
    println!(
        "Objects: {} dirs, {} data files ({} empty), {} hard links, {} symlinks, {} reparse points, {} named ADS",
        stats.dirs_created,
        stats.files_extracted,
        stats.empty_files_created,
        stats.hard_links_created,
        stats.symlinks_created,
        stats.reparse_points_set,
        stats.named_streams_extracted
    );
    println!(
        "Bytes: {:.2} MiB written ({:.2} MiB unique blobs), verify_hashes={}",
        total_mib,
        mib(stats.unique_blob_bytes),
        verify_hashes
    );
    println!(
        "Time: total={:.3}s (open={:.3}s, meta={:.3}s, plan={:.3}s, tree={:.3}s, extract={:.3}s, meta_apply={:.3}s)  Throughput: {:.1} MiB/s",
        total_wall.as_secs_f64(),
        open_time.as_secs_f64(),
        stats.metadata_time.as_secs_f64(),
        stats.plan_time.as_secs_f64(),
        stats.create_tree_time.as_secs_f64(),
        stats.extract_time.as_secs_f64(),
        stats.metadata_apply_time.as_secs_f64(),
        rate
    );
    if let Some(http) = http {
        print_http_stats(&http);
    }

    let w = &stats.warnings;
    let mut warn_parts = Vec::new();
    if w.invalid_names_skipped > 0 {
        warn_parts.push(format!("invalid_names_skipped={}", w.invalid_names_skipped));
    }
    if w.case_conflicts_skipped > 0 {
        warn_parts.push(format!("case_conflicts_skipped={}", w.case_conflicts_skipped));
    }
    if w.security_descriptors_ignored > 0 {
        warn_parts.push(format!("sd_ignored={}", w.security_descriptors_ignored));
    }
    if w.security_descriptors_degraded > 0 {
        warn_parts.push(format!("sd_degraded={}", w.security_descriptors_degraded));
    }
    if w.named_streams_ignored > 0 {
        warn_parts.push(format!("ads_ignored={}", w.named_streams_ignored));
    }
    if w.dos_attributes_ignored > 0 {
        warn_parts.push(format!("dos_attrs_ignored={}", w.dos_attributes_ignored));
    }
    if w.short_names_ignored > 0 {
        warn_parts.push(format!("short_names_ignored={}", w.short_names_ignored));
    }
    if w.short_name_failures > 0 {
        warn_parts.push(format!("short_name_failures={}", w.short_name_failures));
    }
    if w.other_reparse_points_ignored > 0 {
        warn_parts.push(format!("other_rp_ignored={}", w.other_reparse_points_ignored));
    }
    if w.symlink_failures > 0 {
        warn_parts.push(format!("symlink_failures={}", w.symlink_failures));
    }
    if w.xattrs_ignored > 0 {
        warn_parts.push(format!("xattrs_ignored={}", w.xattrs_ignored));
    }
    if w.object_ids_ignored > 0 {
        warn_parts.push(format!("object_ids_ignored={}", w.object_ids_ignored));
    }
    if w.efs_ignored > 0 {
        warn_parts.push(format!("efs_ignored={}", w.efs_ignored));
    }
    if w.sparse_files_ignored > 0 {
        warn_parts.push(format!("sparse_ignored={}", w.sparse_files_ignored));
    }
    if w.compressed_files_ignored > 0 {
        warn_parts.push(format!("compressed_ignored={}", w.compressed_files_ignored));
    }
    if !warn_parts.is_empty() {
        println!("Notes: {}", warn_parts.join(", "));
    }
    Ok(())
}
