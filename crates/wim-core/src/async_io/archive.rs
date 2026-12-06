use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Arc;

use futures_util::stream::{StreamExt, TryStreamExt};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::WimArchive;
use crate::blob_table::{ALT_CHUNK_TABLE_HEADER_SIZE, BlobRef, BlobTable};
use crate::error::{Result, WimError};
use crate::header::{PWM_MAGIC, WIM_HEADER_SIZE, WIM_MAGIC, WimHeader};
use crate::metadata::{ImageMetadata, eq_utf16_ci};
use crate::resource::ResourceSpec;
use crate::source::ReadAt;
use crate::verify::{VerifyStats, verify_archive};
use crate::xml::WimXml;

use super::http::{AsyncHttpRangeOptions, AsyncHttpRangeSource};
use super::resource::{
    read_resource_to_vec_async, stream_non_solid_resource_async, stream_solid_resource_async,
};
use super::source::{AsyncReadAt, AsyncToSyncReadAt, TokioFileSource};

/// Asynchronous WIM/ESD archive backed by any [`AsyncReadAt`] source (Tokio file, HTTP/2 Range, memory).
pub struct AsyncWimArchive {
    source: Arc<dyn AsyncReadAt>,
    runtime: tokio::runtime::Handle,
    pub header: WimHeader,
    pub blob_table: BlobTable,
}

impl AsyncWimArchive {
    /// Opens a local WIM/ESD archive via [`TokioFileSource`].
    pub async fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        let source = Arc::new(TokioFileSource::open(path).await?);
        Self::open(source).await
    }

    /// Opens a remote WIM/ESD archive over HTTP/HTTPS `Range` requests (HTTP/2 + HTTP/1.1).
    pub async fn open_http(url: &str) -> Result<Self> {
        Self::open_http_with(url, AsyncHttpRangeOptions::default()).await
    }

    /// Opens a remote WIM/ESD archive over HTTP/HTTPS `Range` requests with custom options.
    pub async fn open_http_with(url: &str, options: AsyncHttpRangeOptions) -> Result<Self> {
        let source = Arc::new(AsyncHttpRangeSource::open_with(url, options).await?);
        Self::open(source).await
    }

    /// Opens a WIM/ESD archive from any [`AsyncReadAt`] source, parsing its header and blob table.
    pub async fn open(source: Arc<dyn AsyncReadAt>) -> Result<Self> {
        let runtime = tokio::runtime::Handle::current();
        let total_len = source.len();
        if total_len < WIM_HEADER_SIZE as u64 {
            return Err(WimError::UnexpectedEof);
        }

        let hdr_bytes = source.read_range_at(0, WIM_HEADER_SIZE).await?;
        let mut buf: [u8; WIM_HEADER_SIZE] = hdr_bytes
            .as_ref()
            .try_into()
            .map_err(|_| WimError::UnexpectedEof)?;

        let magic = &buf[0..8];
        let is_pipable = if magic == WIM_MAGIC {
            false
        } else if magic == PWM_MAGIC {
            if total_len >= (WIM_HEADER_SIZE as u64) * 2 {
                let tail = source
                    .read_range_at(total_len - WIM_HEADER_SIZE as u64, WIM_HEADER_SIZE)
                    .await?;
                buf = tail
                    .as_ref()
                    .try_into()
                    .map_err(|_| WimError::UnexpectedEof)?;
                if &buf[0..8] != PWM_MAGIC {
                    return Err(WimError::InvalidMagic);
                }
            }
            true
        } else {
            return Err(WimError::InvalidMagic);
        };

        let header = WimHeader::parse(&buf, is_pipable)?;
        let blob_table = if header.blob_table_reshdr.is_zero()
            || header.blob_table_reshdr.uncompressed_size == 0
        {
            BlobTable {
                solid_resources: Vec::new(),
                non_solid_blobs: Vec::new(),
                metadata_blob_indices: Vec::new(),
                hash_index: HashMap::new(),
                total_blob_entries_on_disk: 0,
                duplicate_blobs_skipped: 0,
            }
        } else {
            let bt_spec = ResourceSpec::from_non_solid(
                &header.blob_table_reshdr,
                header.compression_type,
                header.chunk_size,
                header.is_pipable,
            )?;
            let raw = read_resource_to_vec_async(&source, &bt_spec).await?;
            let offsets = BlobTable::collect_solid_resource_offsets(&raw, &header)?;
            let mut seen = HashSet::with_capacity(offsets.len());
            let mut unique_offsets = Vec::with_capacity(offsets.len());
            for off in offsets {
                if seen.insert(off) {
                    unique_offsets.push(off);
                }
            }

            let hdr_pairs: Vec<(u64, [u8; ALT_CHUNK_TABLE_HEADER_SIZE])> =
                futures_util::stream::iter(unique_offsets.into_iter().map(|off| {
                    let src = Arc::clone(&source);
                    async move {
                        let bytes = src.read_range_at(off, ALT_CHUNK_TABLE_HEADER_SIZE).await?;
                        let arr: [u8; ALT_CHUNK_TABLE_HEADER_SIZE] = bytes
                            .as_ref()
                            .try_into()
                            .map_err(|_| WimError::UnexpectedEof)?;
                        Ok::<_, WimError>((off, arr))
                    }
                }))
                .buffer_unordered(16)
                .try_collect()
                .await?;

            let hdr_map: HashMap<u64, [u8; ALT_CHUNK_TABLE_HEADER_SIZE]> =
                hdr_pairs.into_iter().collect();
            BlobTable::parse_with(&raw, &header, |off| {
                hdr_map
                    .get(&off)
                    .copied()
                    .ok_or(WimError::InvalidBlobTable("missing solid resource header"))
            })?
        };

        Ok(Self {
            source,
            runtime,
            header,
            blob_table,
        })
    }

    pub fn source(&self) -> &Arc<dyn AsyncReadAt> {
        &self.source
    }

    pub fn source_len(&self) -> u64 {
        self.source.len()
    }

    /// Reads and parses the archive's UTF-16LE XML metadata block.
    pub async fn read_xml(&self) -> Result<WimXml> {
        if self.header.xml_data_reshdr.is_zero()
            || self.header.xml_data_reshdr.uncompressed_size == 0
        {
            return Ok(WimXml::default());
        }
        let spec = ResourceSpec::from_non_solid(
            &self.header.xml_data_reshdr,
            self.header.compression_type,
            self.header.chunk_size,
            self.header.is_pipable,
        )?;
        let raw = read_resource_to_vec_async(&self.source, &spec).await?;
        WimXml::parse_utf16le(&raw)
    }

    /// Resolves a 1-based image index string or image name against the archive XML.
    pub async fn resolve_image_index(&self, image_spec: &str) -> Result<u32> {
        if let Ok(idx) = image_spec.parse::<u32>() {
            if idx >= 1 && idx <= self.header.image_count {
                return Ok(idx);
            }
            return Err(WimError::ImageNotFound(idx));
        }
        let xml = self.read_xml().await?;
        for img in &xml.images {
            if img.name.as_deref() == Some(image_spec) {
                return Ok(img.index);
            }
        }
        Err(WimError::ImageNotFound(0))
    }

    /// Decompresses, SHA-1 verifies, and parses the metadata resource for 1-based `image_index`.
    pub async fn read_image_metadata(&self, image_index: u32) -> Result<ImageMetadata> {
        if image_index == 0 || image_index > self.header.image_count {
            return Err(WimError::ImageNotFound(image_index));
        }
        let &blob_idx = self
            .blob_table
            .metadata_blob_indices
            .get((image_index - 1) as usize)
            .ok_or(WimError::ImageNotFound(image_index))?;
        let blob = &self.blob_table.non_solid_blobs[blob_idx];
        let expected_hash = blob.hash;
        let raw = read_resource_to_vec_async(&self.source, &blob.spec).await?;

        tokio::task::spawn_blocking(move || {
            let actual_digest: [u8; 20] = Sha1::digest(&raw).into();
            if actual_digest != expected_hash {
                return Err(WimError::HashMismatch {
                    expected: expected_hash,
                    actual: actual_digest,
                    context: format!("metadata resource for image {image_index}"),
                });
            }
            ImageMetadata::parse(&raw)
        })
        .await
        .map_err(|e| WimError::Io(io::Error::other(format!("metadata parse task failed: {e}"))))?
    }

    /// Builds a synchronous [`WimArchive`] sharing this archive's parsed metadata and source.
    pub fn to_sync_archive(&self) -> WimArchive {
        let adapter: Arc<dyn ReadAt> = Arc::new(AsyncToSyncReadAt::new(
            Arc::clone(&self.source),
            self.runtime.clone(),
        ));
        WimArchive::from_parts(adapter, self.header.clone(), self.blob_table.clone())
    }

    /// Verifies every blob in the archive against its SHA-1 digest, pipelining Range reads.
    pub async fn verify(&self, threads: usize) -> Result<VerifyStats> {
        let sync_archive = self.to_sync_archive();
        tokio::task::spawn_blocking(move || verify_archive(&sync_archive, threads))
            .await
            .map_err(|e| WimError::Io(io::Error::other(format!("verify task failed: {e}"))))?
    }

    /// Streams a single deduplicated blob (`NonSolid` or `Solid`) into `writer`, optionally verifying SHA-1.
    pub async fn extract_blob_to_writer<W: AsyncWrite + Unpin + Send>(
        &self,
        blob: BlobRef,
        writer: &mut W,
        verify_hash: bool,
    ) -> Result<u64> {
        match blob {
            BlobRef::NonSolid(idx) => {
                let entry = self
                    .blob_table
                    .non_solid_blobs
                    .get(idx)
                    .ok_or_else(|| WimError::InvalidBlobTable("non-solid blob index out of bounds"))?;
                if entry.spec.uncompressed_size == 0 {
                    writer.flush().await?;
                    return Ok(0);
                }

                struct NonSolidState<'a, W> {
                    writer: &'a mut W,
                    hasher: Option<Sha1>,
                    written: u64,
                }

                let mut state = NonSolidState {
                    writer,
                    hasher: verify_hash.then(Sha1::new),
                    written: 0,
                };

                stream_non_solid_resource_async(
                    &self.source,
                    &entry.spec,
                    &mut state,
                    |st, _off, chunk| {
                        Box::pin(async move {
                            if let Some(h) = &mut st.hasher {
                                h.update(chunk);
                            }
                            st.writer.write_all(chunk).await?;
                            st.written += chunk.len() as u64;
                            Ok(())
                        })
                    },
                )
                .await?;

                if let Some(h) = state.hasher {
                    let actual: [u8; 20] = h.finalize().into();
                    if actual != entry.hash {
                        return Err(WimError::HashMismatch {
                            expected: entry.hash,
                            actual,
                            context: format!("non-solid blob #{idx}"),
                        });
                    }
                }
                if state.written != entry.spec.uncompressed_size {
                    return Err(WimError::UnexpectedEof);
                }
                state.writer.flush().await?;
                Ok(state.written)
            }
            BlobRef::Solid {
                resource_id,
                blob_idx,
            } => {
                let sres = self
                    .blob_table
                    .solid_resources
                    .get(resource_id)
                    .ok_or_else(|| {
                        WimError::InvalidBlobTable("solid resource index out of bounds")
                    })?;
                let entry = sres
                    .blobs
                    .get(blob_idx)
                    .ok_or_else(|| WimError::InvalidBlobTable("solid blob index out of bounds"))?;
                if entry.size == 0 {
                    writer.flush().await?;
                    return Ok(0);
                }

                let num_chunks = sres.spec.num_chunks() as usize;
                if num_chunks == 0 {
                    return Err(WimError::InvalidChunk("empty solid resource"));
                }
                let cs = sres.spec.chunk_size as u64;
                let first = (entry.offset_in_res / cs) as usize;
                let last = ((entry.offset_in_res + entry.size - 1) / cs) as usize;
                if last >= num_chunks {
                    return Err(WimError::InvalidChunk("solid blob extends past resource chunks"));
                }
                let mut needed = vec![false; num_chunks];
                for slot in &mut needed[first..=last] {
                    *slot = true;
                }

                struct SolidState<'a, W> {
                    writer: &'a mut W,
                    hasher: Option<Sha1>,
                    blob_start: u64,
                    blob_end: u64,
                    written: u64,
                }

                let mut state = SolidState {
                    writer,
                    hasher: verify_hash.then(Sha1::new),
                    blob_start: entry.offset_in_res,
                    blob_end: entry.offset_in_res + entry.size,
                    written: 0,
                };

                stream_solid_resource_async(
                    &self.source,
                    &sres.spec,
                    0,
                    self.source.preferred_prefetch(),
                    Some(8),
                    Some(&needed),
                    None,
                    &mut state,
                    |st, _chunk_idx, chunk_start, chunk_data| {
                        Box::pin(async move {
                            let chunk_end = chunk_start + chunk_data.len() as u64;
                            let overlap_start = chunk_start.max(st.blob_start);
                            let overlap_end = chunk_end.min(st.blob_end);
                            if overlap_start < overlap_end {
                                let s = (overlap_start - chunk_start) as usize;
                                let e = (overlap_end - chunk_start) as usize;
                                let slice = &chunk_data[s..e];
                                if let Some(h) = &mut st.hasher {
                                    h.update(slice);
                                }
                                st.writer.write_all(slice).await?;
                                st.written += slice.len() as u64;
                            }
                            Ok(())
                        })
                    },
                )
                .await?;

                if let Some(h) = state.hasher {
                    let actual: [u8; 20] = h.finalize().into();
                    if actual != entry.hash {
                        return Err(WimError::HashMismatch {
                            expected: entry.hash,
                            actual,
                            context: format!("solid resource #{resource_id} blob #{blob_idx}"),
                        });
                    }
                }
                if state.written != entry.size {
                    return Err(WimError::UnexpectedEof);
                }
                state.writer.flush().await?;
                Ok(state.written)
            }
        }
    }

    /// Streams the unnamed data stream of `path` inside `image_index` directly into `writer`.
    pub async fn extract_path_to_writer<W: AsyncWrite + Unpin + Send>(
        &self,
        image_index: u32,
        path: &str,
        writer: &mut W,
        verify_hash: bool,
    ) -> Result<u64> {
        let metadata = self.read_image_metadata(image_index).await?;
        let mut cur_idx = metadata
            .root
            .ok_or_else(|| WimError::InvalidPath("image has no root directory".into()))?;

        for comp in path.split(['/', '\\']) {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                return Err(WimError::InvalidPath(format!(
                    "parent directory traversal is not allowed in \"{path}\""
                )));
            }
            let comp_u16: Vec<u16> = comp.encode_utf16().collect();
            let child = metadata.dentries[cur_idx]
                .children
                .iter()
                .copied()
                .find(|&cidx| eq_utf16_ci(&metadata.dentries[cidx].name, &comp_u16))
                .ok_or_else(|| {
                    WimError::InvalidPath(format!(
                        "path \"{path}\" not found in image {image_index}"
                    ))
                })?;
            cur_idx = child;
        }

        let inode_idx = metadata.dentries[cur_idx].inode_idx;
        let inode = &metadata.inodes[inode_idx];
        if inode.is_directory() {
            return Err(WimError::Apply(format!(
                "path \"{path}\" in image {image_index} is a directory"
            )));
        }

        match inode.unnamed_data_stream() {
            Some(st) if st.hash != [0u8; 20] => {
                let blob = self.blob_table.lookup_by_hash(&st.hash).ok_or_else(|| {
                    WimError::BlobNotFound {
                        hash: st.hash,
                        context: format!("path \"{path}\" in image {image_index}"),
                    }
                })?;
                self.extract_blob_to_writer(blob, writer, verify_hash).await
            }
            _ => {
                writer.flush().await?;
                Ok(0)
            }
        }
    }
}
