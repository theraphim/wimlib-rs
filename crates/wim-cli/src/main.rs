use std::collections::{BTreeMap, HashSet};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;

use anyhow::Result;
use clap::{Parser, Subcommand};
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
    Inode, StreamEntry, WIM_VERSION_DEFAULT, WIM_VERSION_SOLID, WimArchive, WindowsArch,
    verify_archive,
};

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
        /// Path to the .wim / .esd file
        file: PathBuf,
    },
    /// Decompress and SHA-1 verify every blob in the WIM/ESD file
    Verify {
        /// Path to the .wim / .esd file
        file: PathBuf,
        /// Worker threads (0 = all available logical CPUs)
        #[arg(long, default_value_t = 0)]
        threads: usize,
    },
    /// List directory entries or metadata statistics for an image in the WIM/ESD file
    Dir {
        /// Path to the .wim / .esd file
        file: PathBuf,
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
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Info { file } => cmd_info(&file),
        Command::Verify { file, threads } => cmd_verify(&file, threads),
        Command::Dir {
            file,
            image,
            detailed,
            stats,
        } => cmd_dir(&file, &image, detailed, stats),
    }
}

fn cmd_info(file: &std::path::Path) -> Result<()> {
    let archive = WimArchive::open_file(file)?;
    let xml = archive.read_xml()?;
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

    println!("File: {}", file.display());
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

fn cmd_verify(file: &std::path::Path, threads: usize) -> Result<()> {
    let eff_threads = if threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        threads
    };

    let t_open = Instant::now();
    let archive = WimArchive::open_file(file)?;
    let open_time = t_open.elapsed();

    let stats = verify_archive(&archive, eff_threads)?;

    let wall_s = stats.wall_time.as_secs_f64();
    let umib = mib(stats.uncompressed_bytes_verified);
    let cmib = mib(stats.compressed_bytes_read);
    let u_rate = if wall_s > 0.0 { umib / wall_s } else { 0.0 };
    let c_rate = if wall_s > 0.0 { cmib / wall_s } else { 0.0 };

    println!("Verified {} (threads={eff_threads})", file.display());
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

    Ok(())
}

fn cmd_dir(file: &std::path::Path, image_spec: &str, detailed: bool, stats: bool) -> Result<()> {
    let t0 = Instant::now();
    let archive = WimArchive::open_file(file)?;
    let image_idx = archive.resolve_image_index(image_spec)?;
    let meta = archive.read_image_metadata(image_idx)?;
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
    archive: &WimArchive,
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
    archive: &WimArchive,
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
    archive: &WimArchive,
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
