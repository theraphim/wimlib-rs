use std::collections::HashSet;

use crate::codec::CompressionType;
use crate::error::{Result, WimError};
use crate::header::{
    ResourceHeader, SOLID_RESOURCE_MAGIC_NUMBER, WIM_RESHDR_FLAG_COMPRESSED,
    WIM_RESHDR_FLAG_METADATA, WIM_RESHDR_FLAG_SOLID, WIM_VERSION_DEFAULT, WimHeader,
};
use crate::resource::{ResourceSpec, read_resource_to_vec};
use crate::source::ReadAt;

pub const BLOB_DESCRIPTOR_DISK_SIZE: usize = 50;
pub const ALT_CHUNK_TABLE_HEADER_SIZE: usize = 16;

/// A solid compressed resource container (`alt_chunk_table_header_disk` + WIM span).
#[derive(Debug, Clone)]
pub struct SolidResource {
    pub id: usize,
    pub spec: ResourceSpec,
    pub blobs: Vec<SolidBlobEntry>,
}

/// A blob located at `[offset_in_res, offset_in_res + size)` inside a `SolidResource`.
#[derive(Debug, Clone)]
pub struct SolidBlobEntry {
    pub offset_in_res: u64,
    pub size: u64,
    pub hash: [u8; 20],
    pub refcnt: u32,
}

/// A standalone non-solid blob (file data or image metadata resource).
#[derive(Debug, Clone)]
pub struct NonSolidBlobEntry {
    pub spec: ResourceSpec,
    pub hash: [u8; 20],
    pub refcnt: u32,
    pub is_metadata: bool,
}

/// Parsed WIM/ESD blob inventory grouped into solid resources and standalone non-solid blobs.
#[derive(Debug)]
pub struct BlobTable {
    pub solid_resources: Vec<SolidResource>,
    pub non_solid_blobs: Vec<NonSolidBlobEntry>,
    pub total_blob_entries_on_disk: usize,
    pub duplicate_blobs_skipped: usize,
}

impl BlobTable {
    /// Reads and parses the archive's blob table from `source` according to `hdr`.
    pub fn read_from(source: &dyn ReadAt, hdr: &WimHeader) -> Result<Self> {
        if hdr.blob_table_reshdr.is_zero() || hdr.blob_table_reshdr.uncompressed_size == 0 {
            return Ok(Self {
                solid_resources: Vec::new(),
                non_solid_blobs: Vec::new(),
                total_blob_entries_on_disk: 0,
                duplicate_blobs_skipped: 0,
            });
        }

        let spec = ResourceSpec::from_non_solid(
            &hdr.blob_table_reshdr,
            hdr.compression_type,
            hdr.chunk_size,
            hdr.is_pipable,
        )?;
        let raw = read_resource_to_vec(source, &spec)?;
        Self::parse(&raw, source, hdr)
    }

    fn parse(raw: &[u8], source: &dyn ReadAt, hdr: &WimHeader) -> Result<Self> {
        if raw.len() % BLOB_DESCRIPTOR_DISK_SIZE != 0 {
            return Err(WimError::InvalidBlobTable(
                "blob table size is not a multiple of 50 bytes",
            ));
        }
        let num_entries = raw.len() / BLOB_DESCRIPTOR_DISK_SIZE;

        let mut solid_resources: Vec<SolidResource> = Vec::new();
        let mut non_solid_blobs: Vec<NonSolidBlobEntry> = Vec::new();
        let mut seen_hashes: HashSet<[u8; 20]> = HashSet::with_capacity(num_entries);
        let mut duplicate_blobs_skipped = 0usize;
        let mut metadata_count = 0u32;

        let mut i = 0usize;
        while i < num_entries {
            let entry_slice = &raw[i * BLOB_DESCRIPTOR_DISK_SIZE..(i + 1) * BLOB_DESCRIPTOR_DISK_SIZE];
            let mut reshdr = ResourceHeader::parse(entry_slice[0..24].try_into().unwrap());
            if hdr.version == WIM_VERSION_DEFAULT {
                reshdr.flags &= !WIM_RESHDR_FLAG_SOLID;
            }

            if reshdr.is_solid() {
                // Collect the entire maximal contiguous run of SOLID entries.
                let run_start = i;
                let mut run_end = i + 1;
                while run_end < num_entries {
                    let next = &raw[run_end * BLOB_DESCRIPTOR_DISK_SIZE..(run_end + 1) * BLOB_DESCRIPTOR_DISK_SIZE];
                    let mut next_hdr = ResourceHeader::parse(next[0..24].try_into().unwrap());
                    if hdr.version == WIM_VERSION_DEFAULT {
                        next_hdr.flags &= !WIM_RESHDR_FLAG_SOLID;
                    }
                    if !next_hdr.is_solid() {
                        break;
                    }
                    run_end += 1;
                }

                // Pass 1: locate all solid resource containers in this run and read their 16B headers.
                let run_first_res_idx = solid_resources.len();
                for idx in run_start..run_end {
                    let s = &raw[idx * BLOB_DESCRIPTOR_DISK_SIZE..(idx + 1) * BLOB_DESCRIPTOR_DISK_SIZE];
                    let r = ResourceHeader::parse(s[0..24].try_into().unwrap());
                    if r.uncompressed_size == SOLID_RESOURCE_MAGIC_NUMBER {
                        let spec = load_solid_resource_spec(source, &r, hdr.is_pipable)?;
                        let id = solid_resources.len();
                        solid_resources.push(SolidResource {
                            id,
                            spec,
                            blobs: Vec::new(),
                        });
                    }
                }
                if solid_resources.len() == run_first_res_idx {
                    return Err(WimError::InvalidBlobTable(
                        "solid run has no solid resource container entry",
                    ));
                }

                // Pass 2: assign every solid blob entry in this run to its owning solid resource.
                for idx in run_start..run_end {
                    let s = &raw[idx * BLOB_DESCRIPTOR_DISK_SIZE..(idx + 1) * BLOB_DESCRIPTOR_DISK_SIZE];
                    let r = ResourceHeader::parse(s[0..24].try_into().unwrap());
                    if r.uncompressed_size == SOLID_RESOURCE_MAGIC_NUMBER {
                        continue;
                    }
                    let part_number = u16::from_le_bytes(s[24..26].try_into().unwrap());
                    let refcnt = u32::from_le_bytes(s[26..30].try_into().unwrap());
                    let hash: [u8; 20] = s[30..50].try_into().unwrap();
                    let blob_size = r.size_in_wim;

                    if (r.flags & WIM_RESHDR_FLAG_METADATA) != 0 {
                        return Err(WimError::InvalidBlobTable(
                            "image metadata in solid resources is unsupported",
                        ));
                    }
                    if hash == [0u8; 20] || blob_size == 0 || part_number != hdr.part_number {
                        continue;
                    }
                    if !seen_hashes.insert(hash) {
                        duplicate_blobs_skipped += 1;
                        continue;
                    }

                    let (res_idx, offset_in_res) = assign_blob_to_solid_run(
                        r.offset_in_wim,
                        blob_size,
                        &solid_resources[run_first_res_idx..],
                    )?;
                    solid_resources[run_first_res_idx + res_idx]
                        .blobs
                        .push(SolidBlobEntry {
                            offset_in_res,
                            size: blob_size,
                            hash,
                            refcnt,
                        });
                }

                i = run_end;
                continue;
            }

            // Non-solid entry.
            i += 1;
            let part_number = u16::from_le_bytes(entry_slice[24..26].try_into().unwrap());
            let refcnt = u32::from_le_bytes(entry_slice[26..30].try_into().unwrap());
            let hash: [u8; 20] = entry_slice[30..50].try_into().unwrap();

            if (reshdr.flags & WIM_RESHDR_FLAG_COMPRESSED) == 0
                && reshdr.size_in_wim != reshdr.uncompressed_size
            {
                return Err(WimError::InvalidBlobTable(
                    "uncompressed resource has size_in_wim != uncompressed_size",
                ));
            }
            if hash == [0u8; 20] || reshdr.uncompressed_size == 0 || part_number != hdr.part_number
            {
                continue;
            }

            let is_metadata = (reshdr.flags & WIM_RESHDR_FLAG_METADATA) != 0;
            if is_metadata {
                if refcnt == 0 {
                    continue;
                }
                if refcnt != 1 {
                    return Err(WimError::InvalidBlobTable(
                        "metadata resource has refcnt != 1",
                    ));
                }
                if hdr.part_number != 1 || metadata_count >= hdr.image_count {
                    continue;
                }
                metadata_count += 1;
            } else if !seen_hashes.insert(hash) {
                duplicate_blobs_skipped += 1;
                continue;
            }

            let spec = ResourceSpec::from_non_solid(
                &reshdr,
                hdr.compression_type,
                hdr.chunk_size,
                hdr.is_pipable,
            )?;
            non_solid_blobs.push(NonSolidBlobEntry {
                spec,
                hash,
                refcnt,
                is_metadata,
            });
        }

        // Drop empty solid resource placeholders (if any had no referenced blobs) and sort blobs
        // within each solid resource by `offset_in_res` for single-pass sequential streaming.
        for res in &mut solid_resources {
            res.blobs.sort_unstable_by_key(|b| (b.offset_in_res, b.size));
        }

        Ok(Self {
            solid_resources,
            non_solid_blobs,
            total_blob_entries_on_disk: num_entries,
            duplicate_blobs_skipped,
        })
    }
}

fn load_solid_resource_spec(
    source: &dyn ReadAt,
    reshdr: &ResourceHeader,
    is_pipable: bool,
) -> Result<ResourceSpec> {
    if is_pipable {
        return Err(WimError::InvalidBlobTable(
            "solid resources are unsupported in pipable WIMs",
        ));
    }
    let mut alt_hdr = [0u8; ALT_CHUNK_TABLE_HEADER_SIZE];
    source.read_exact_at(reshdr.offset_in_wim, &mut alt_hdr)?;
    let res_usize = u64::from_le_bytes(alt_hdr[0..8].try_into().unwrap());
    let chunk_size = u32::from_le_bytes(alt_hdr[8..12].try_into().unwrap());
    let compression_raw = u32::from_le_bytes(alt_hdr[12..16].try_into().unwrap());
    let compression_type = CompressionType::try_from(compression_raw)?;
    if !compression_type.is_valid_chunk_size(chunk_size) {
        return Err(WimError::InvalidResource(
            "invalid chunk_size in solid resource header",
        ));
    }

    Ok(ResourceSpec {
        offset_in_wim: reshdr.offset_in_wim,
        size_in_wim: reshdr.size_in_wim,
        uncompressed_size: res_usize,
        compression_type,
        chunk_size,
        is_solid: true,
        is_pipable: false,
    })
}

fn assign_blob_to_solid_run(
    mut logical_offset: u64,
    size: u64,
    run_resources: &[SolidResource],
) -> Result<(usize, u64)> {
    for (idx, res) in run_resources.iter().enumerate() {
        let res_usize = res.spec.uncompressed_size;
        if let Some(end) = logical_offset.checked_add(size)
            && end <= res_usize
        {
            return Ok((idx, logical_offset));
        }
        if logical_offset < res_usize {
            return Err(WimError::InvalidBlobTable(
                "solid blob crosses solid resource boundary",
            ));
        }
        logical_offset -= res_usize;
    }
    Err(WimError::InvalidBlobTable(
        "solid blob offset exceeds solid run capacity",
    ))
}
