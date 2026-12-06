use std::collections::{HashMap, HashSet};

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

/// O(1) lookup handle pointing to a deduplicated data blob inside `BlobTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobRef {
    NonSolid(usize),
    Solid { resource_id: usize, blob_idx: usize },
}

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
#[derive(Debug, Clone)]
pub struct BlobTable {
    pub solid_resources: Vec<SolidResource>,
    pub non_solid_blobs: Vec<NonSolidBlobEntry>,
    pub metadata_blob_indices: Vec<usize>,
    pub hash_index: HashMap<[u8; 20], BlobRef>,
    pub total_blob_entries_on_disk: usize,
    pub duplicate_blobs_skipped: usize,
}

impl BlobTable {
    /// Looks up a non-metadata blob by SHA-1 digest.
    pub fn lookup_by_hash(&self, hash: &[u8; 20]) -> Option<BlobRef> {
        self.hash_index.get(hash).copied()
    }

    /// Returns the uncompressed size of a non-metadata blob given its SHA-1 digest.
    pub fn blob_uncompressed_size(&self, hash: &[u8; 20]) -> Option<u64> {
        match self.lookup_by_hash(hash)? {
            BlobRef::NonSolid(idx) => Some(self.non_solid_blobs[idx].spec.uncompressed_size),
            BlobRef::Solid {
                resource_id,
                blob_idx,
            } => Some(self.solid_resources[resource_id].blobs[blob_idx].size),
        }
    }

    /// Reads and parses the archive's blob table from `source` according to `hdr`.
    pub fn read_from(source: &dyn ReadAt, hdr: &WimHeader) -> Result<Self> {
        if hdr.blob_table_reshdr.is_zero() || hdr.blob_table_reshdr.uncompressed_size == 0 {
            return Ok(Self {
                solid_resources: Vec::new(),
                non_solid_blobs: Vec::new(),
                metadata_blob_indices: Vec::new(),
                hash_index: HashMap::new(),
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

    /// Collects archive byte offsets of solid resource containers referenced by `raw`.
    #[cfg_attr(not(feature = "async"), allow(dead_code))]
    pub(crate) fn collect_solid_resource_offsets(raw: &[u8], hdr: &WimHeader) -> Result<Vec<u64>> {
        if !raw.len().is_multiple_of(BLOB_DESCRIPTOR_DISK_SIZE) {
            return Err(WimError::InvalidBlobTable(
                "blob table size is not a multiple of 50 bytes",
            ));
        }
        let num_entries = raw.len() / BLOB_DESCRIPTOR_DISK_SIZE;
        let mut offsets = Vec::new();
        let mut i = 0usize;
        while i < num_entries {
            let entry_slice = &raw[i * BLOB_DESCRIPTOR_DISK_SIZE..(i + 1) * BLOB_DESCRIPTOR_DISK_SIZE];
            let mut reshdr = ResourceHeader::parse(entry_slice[0..24].try_into().unwrap());
            if hdr.version == WIM_VERSION_DEFAULT {
                reshdr.flags &= !WIM_RESHDR_FLAG_SOLID;
            }
            if reshdr.is_solid() {
                if hdr.is_pipable {
                    return Err(WimError::InvalidBlobTable(
                        "solid resources are unsupported in pipable WIMs",
                    ));
                }
                if reshdr.uncompressed_size == SOLID_RESOURCE_MAGIC_NUMBER {
                    offsets.push(reshdr.offset_in_wim);
                }
            }
            i += 1;
        }
        Ok(offsets)
    }

    fn parse(raw: &[u8], source: &dyn ReadAt, hdr: &WimHeader) -> Result<Self> {
        Self::parse_with(raw, hdr, |offset| {
            let mut alt_hdr = [0u8; ALT_CHUNK_TABLE_HEADER_SIZE];
            source.read_exact_at(offset, &mut alt_hdr)?;
            Ok(alt_hdr)
        })
    }

    pub(crate) fn parse_with<F>(raw: &[u8], hdr: &WimHeader, mut load_alt_hdr: F) -> Result<Self>
    where
        F: FnMut(u64) -> Result<[u8; ALT_CHUNK_TABLE_HEADER_SIZE]>,
    {
        if !raw.len().is_multiple_of(BLOB_DESCRIPTOR_DISK_SIZE) {
            return Err(WimError::InvalidBlobTable(
                "blob table size is not a multiple of 50 bytes",
            ));
        }
        let num_entries = raw.len() / BLOB_DESCRIPTOR_DISK_SIZE;

        let mut solid_resources: Vec<SolidResource> = Vec::new();
        let mut non_solid_blobs: Vec<NonSolidBlobEntry> = Vec::new();
        let mut metadata_blob_indices: Vec<usize> = Vec::new();
        let mut seen_hashes: HashSet<[u8; 20]> = HashSet::with_capacity(num_entries);
        let mut duplicate_blobs_skipped = 0usize;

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
                        if hdr.is_pipable {
                            return Err(WimError::InvalidBlobTable(
                                "solid resources are unsupported in pipable WIMs",
                            ));
                        }
                        let alt_hdr = load_alt_hdr(r.offset_in_wim)?;
                        let spec = parse_solid_resource_spec(&alt_hdr, &r)?;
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
                if hdr.part_number != 1 || metadata_blob_indices.len() >= hdr.image_count as usize {
                    continue;
                }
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
            let idx = non_solid_blobs.len();
            non_solid_blobs.push(NonSolidBlobEntry {
                spec,
                hash,
                refcnt,
                is_metadata,
            });
            if is_metadata {
                metadata_blob_indices.push(idx);
            }
        }

        // Sort blobs within each solid resource by `offset_in_res` before building `hash_index`
        // so `Solid { resource_id, blob_idx }` indices remain exact.
        for res in &mut solid_resources {
            res.blobs.sort_unstable_by_key(|b| (b.offset_in_res, b.size));
        }

        let mut hash_index = HashMap::with_capacity(seen_hashes.len());
        for (idx, b) in non_solid_blobs.iter().enumerate() {
            if !b.is_metadata {
                hash_index.insert(b.hash, BlobRef::NonSolid(idx));
            }
        }
        for res in &solid_resources {
            for (blob_idx, b) in res.blobs.iter().enumerate() {
                hash_index.insert(
                    b.hash,
                    BlobRef::Solid {
                        resource_id: res.id,
                        blob_idx,
                    },
                );
            }
        }

        Ok(Self {
            solid_resources,
            non_solid_blobs,
            metadata_blob_indices,
            hash_index,
            total_blob_entries_on_disk: num_entries,
            duplicate_blobs_skipped,
        })
    }
}

fn parse_solid_resource_spec(
    alt_hdr: &[u8; ALT_CHUNK_TABLE_HEADER_SIZE],
    reshdr: &ResourceHeader,
) -> Result<ResourceSpec> {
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
