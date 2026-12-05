use crate::codec::CompressionType;
use crate::error::{Result, WimError};
use crate::source::ReadAt;

pub const WIM_HEADER_SIZE: usize = 208;
pub const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
pub const PWM_MAGIC: &[u8; 8] = b"WLPWM\0\0\0";

pub const WIM_VERSION_DEFAULT: u32 = 0x0001_0D00;
pub const WIM_VERSION_SOLID: u32 = 0x0000_0E00;

pub const WIM_HDR_FLAG_COMPRESSION: u32 = 0x0000_0002;
pub const WIM_HDR_FLAG_READONLY: u32 = 0x0000_0004;
pub const WIM_HDR_FLAG_SPANNED: u32 = 0x0000_0008;
pub const WIM_HDR_FLAG_RESOURCE_ONLY: u32 = 0x0000_0010;
pub const WIM_HDR_FLAG_METADATA_ONLY: u32 = 0x0000_0020;
pub const WIM_HDR_FLAG_WRITE_IN_PROGRESS: u32 = 0x0000_0040;
pub const WIM_HDR_FLAG_RP_FIX: u32 = 0x0000_0080;
pub const WIM_HDR_FLAG_COMPRESS_XPRESS: u32 = 0x0002_0000;
pub const WIM_HDR_FLAG_COMPRESS_LZX: u32 = 0x0004_0000;
pub const WIM_HDR_FLAG_COMPRESS_LZMS: u32 = 0x0008_0000;
pub const WIM_HDR_FLAG_COMPRESS_XPRESS_2: u32 = 0x0020_0000;

pub const WIM_RESHDR_FLAG_FREE: u8 = 0x01;
pub const WIM_RESHDR_FLAG_METADATA: u8 = 0x02;
pub const WIM_RESHDR_FLAG_COMPRESSED: u8 = 0x04;
pub const WIM_RESHDR_FLAG_SPANNED: u8 = 0x08;
pub const WIM_RESHDR_FLAG_SOLID: u8 = 0x10;

pub const SOLID_RESOURCE_MAGIC_NUMBER: u64 = 0x1_0000_0000;
pub const MAX_IMAGES: u32 = 65_535;

/// Parsed 24-byte `wim_reshdr_disk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceHeader {
    pub size_in_wim: u64,
    pub flags: u8,
    pub offset_in_wim: u64,
    pub uncompressed_size: u64,
}

impl ResourceHeader {
    /// Parses a 24-byte packed `wim_reshdr_disk`.
    pub fn parse(buf: &[u8; 24]) -> Self {
        let size_and_flags = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let size_in_wim = size_and_flags & 0x00FF_FFFF_FFFF_FFFF;
        let flags = (size_and_flags >> 56) as u8;
        let offset_in_wim = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let uncompressed_size = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        Self {
            size_in_wim,
            flags,
            offset_in_wim,
            uncompressed_size,
        }
    }

    pub fn is_zero(&self) -> bool {
        self.size_in_wim == 0 && self.offset_in_wim == 0 && self.uncompressed_size == 0
    }

    pub fn is_compressed(&self) -> bool {
        (self.flags & WIM_RESHDR_FLAG_COMPRESSED) != 0
    }

    pub fn is_solid(&self) -> bool {
        (self.flags & WIM_RESHDR_FLAG_SOLID) != 0
    }

    pub fn is_metadata(&self) -> bool {
        (self.flags & WIM_RESHDR_FLAG_METADATA) != 0
    }
}

/// Parsed 208-byte `wim_header_disk`.
#[derive(Debug, Clone)]
pub struct WimHeader {
    pub is_pipable: bool,
    pub version: u32,
    pub flags: u32,
    pub compression_type: CompressionType,
    pub chunk_size: u32,
    pub guid: [u8; 16],
    pub part_number: u16,
    pub total_parts: u16,
    pub image_count: u32,
    pub blob_table_reshdr: ResourceHeader,
    pub xml_data_reshdr: ResourceHeader,
    pub boot_metadata_reshdr: ResourceHeader,
    pub boot_idx: u32,
    pub integrity_table_reshdr: ResourceHeader,
}

impl WimHeader {
    /// Reads and validates the WIM header from `source` (reloading trailing header for seekable pipable WIMs).
    pub fn read_from(source: &dyn ReadAt) -> Result<Self> {
        let mut buf = [0u8; WIM_HEADER_SIZE];
        source.read_exact_at(0, &mut buf)?;
        let magic = &buf[0..8];
        let is_pipable = if magic == WIM_MAGIC {
            false
        } else if magic == PWM_MAGIC {
            // Pipable WIMs written to a file store the final header with updated offsets at EOF - 208.
            if source.len() >= (WIM_HEADER_SIZE as u64) * 2 {
                source.read_exact_at(source.len() - WIM_HEADER_SIZE as u64, &mut buf)?;
                if &buf[0..8] != PWM_MAGIC {
                    return Err(WimError::InvalidMagic);
                }
            }
            true
        } else {
            return Err(WimError::InvalidMagic);
        };

        Self::parse(&buf, is_pipable)
    }

    /// Parses a 208-byte raw WIM header buffer.
    pub fn parse(buf: &[u8; WIM_HEADER_SIZE], is_pipable: bool) -> Result<Self> {
        let magic = &buf[0..8];
        if magic != WIM_MAGIC && magic != PWM_MAGIC {
            return Err(WimError::InvalidMagic);
        }

        let hdr_size = le32(buf, 0x08);
        if hdr_size as usize != WIM_HEADER_SIZE {
            return Err(WimError::InvalidHeader("unexpected header size"));
        }

        let version = le32(buf, 0x0C);
        if version != WIM_VERSION_DEFAULT && version != WIM_VERSION_SOLID {
            return Err(WimError::UnsupportedVersion(version));
        }

        let flags = le32(buf, 0x10);
        let chunk_size = le32(buf, 0x14);
        let guid: [u8; 16] = buf[0x18..0x28].try_into().unwrap();
        let part_number = le16(buf, 0x28);
        let total_parts = le16(buf, 0x2A);
        let image_count = le32(buf, 0x2C);

        if total_parts == 0 || part_number == 0 || part_number > total_parts {
            return Err(WimError::InvalidHeader("invalid split-WIM part numbers"));
        }
        if image_count > MAX_IMAGES {
            return Err(WimError::InvalidHeader("image_count exceeds MAX_IMAGES"));
        }

        let compression_type = if (flags & WIM_HDR_FLAG_COMPRESSION) != 0 {
            if (flags & WIM_HDR_FLAG_COMPRESS_LZX) != 0 {
                CompressionType::Lzx
            } else if (flags & (WIM_HDR_FLAG_COMPRESS_XPRESS | WIM_HDR_FLAG_COMPRESS_XPRESS_2)) != 0
            {
                CompressionType::Xpress
            } else if (flags & WIM_HDR_FLAG_COMPRESS_LZMS) != 0 {
                CompressionType::Lzms
            } else {
                return Err(WimError::InvalidHeader("compression flag set without codec flag"));
            }
        } else {
            CompressionType::None
        };

        if !compression_type.is_valid_chunk_size(chunk_size) {
            return Err(WimError::InvalidHeader("invalid chunk_size for compression type"));
        }

        let blob_table_reshdr = ResourceHeader::parse(buf[0x30..0x48].try_into().unwrap());
        let xml_data_reshdr = ResourceHeader::parse(buf[0x48..0x60].try_into().unwrap());
        let boot_metadata_reshdr = ResourceHeader::parse(buf[0x60..0x78].try_into().unwrap());
        let boot_idx = le32(buf, 0x78);
        let integrity_table_reshdr = ResourceHeader::parse(buf[0x7C..0x94].try_into().unwrap());

        Ok(Self {
            is_pipable,
            version,
            flags,
            compression_type,
            chunk_size,
            guid,
            part_number,
            total_parts,
            image_count,
            blob_table_reshdr,
            xml_data_reshdr,
            boot_metadata_reshdr,
            boot_idx,
            integrity_table_reshdr,
        })
    }
}

fn le16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

fn le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}
