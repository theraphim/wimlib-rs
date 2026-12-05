use std::path::PathBuf;
use std::time::Instant;

use anyhow::Result;
use clap::{Parser, Subcommand};
use wim_core::{WIM_VERSION_DEFAULT, WIM_VERSION_SOLID, WimArchive, verify_archive};

#[derive(Parser)]
#[command(name = "wimrs", about = "Pure-Rust WIM/ESD inspector and verifier")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Display WIM/ESD header, solid resource, and blob summary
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
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Info { file } => cmd_info(&file),
        Command::Verify { file, threads } => cmd_verify(&file, threads),
    }
}

fn cmd_info(file: &std::path::Path) -> Result<()> {
    let archive = WimArchive::open_file(file)?;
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

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}
