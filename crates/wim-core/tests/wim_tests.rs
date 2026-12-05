use std::path::Path;
use std::sync::Arc;

use wim_core::header::{
    ResourceHeader, WIM_HDR_FLAG_COMPRESS_LZX, WIM_HDR_FLAG_COMPRESSION, WIM_HEADER_SIZE,
    WIM_MAGIC, WIM_VERSION_DEFAULT, WIM_VERSION_SOLID, WimHeader,
};
use wim_core::{CompressionType, WimArchive, WimError, verify_archive};

#[test]
fn resource_header_unpacks_56bit_size_and_flags() {
    let mut raw = [0u8; 24];
    let size: u64 = 0x0012_3456_789A_BCDE;
    let flags: u8 = 0x16;
    raw[0..8].copy_from_slice(&((size) | ((flags as u64) << 56)).to_le_bytes());
    raw[8..16].copy_from_slice(&0x0000_0001_0000_1000u64.to_le_bytes());
    raw[16..24].copy_from_slice(&0x0000_0002_0000_0000u64.to_le_bytes());

    let parsed = ResourceHeader::parse(&raw);
    assert_eq!(parsed.size_in_wim, size);
    assert_eq!(parsed.flags, flags);
    assert_eq!(parsed.offset_in_wim, 0x0000_0001_0000_1000);
    assert_eq!(parsed.uncompressed_size, 0x0000_0002_0000_0000);
    assert!(parsed.is_compressed());
    assert!(parsed.is_solid());
    assert!(parsed.is_metadata());
}

#[test]
fn header_parse_validates_fields() {
    let mut buf = [0u8; WIM_HEADER_SIZE];
    buf[0..8].copy_from_slice(WIM_MAGIC);
    buf[0x08..0x0C].copy_from_slice(&(WIM_HEADER_SIZE as u32).to_le_bytes());
    buf[0x0C..0x10].copy_from_slice(&WIM_VERSION_DEFAULT.to_le_bytes());
    buf[0x10..0x14].copy_from_slice(&(WIM_HDR_FLAG_COMPRESSION | WIM_HDR_FLAG_COMPRESS_LZX).to_le_bytes());
    buf[0x14..0x18].copy_from_slice(&32_768u32.to_le_bytes());
    buf[0x28..0x2A].copy_from_slice(&1u16.to_le_bytes());
    buf[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes());
    buf[0x2C..0x30].copy_from_slice(&2u32.to_le_bytes());
    buf[0x78..0x7C].copy_from_slice(&1u32.to_le_bytes());

    let hdr = WimHeader::parse(&buf, false).unwrap();
    assert_eq!(hdr.compression_type, CompressionType::Lzx);
    assert_eq!(hdr.chunk_size, 32_768);
    assert_eq!(hdr.image_count, 2);
    assert_eq!(hdr.boot_idx, 1);

    // Invalid magic
    let mut bad = buf;
    bad[0] = b'X';
    assert!(matches!(WimHeader::parse(&bad, false), Err(WimError::InvalidMagic)));

    // Solid version accepted
    let mut solid = buf;
    solid[0x0C..0x10].copy_from_slice(&WIM_VERSION_SOLID.to_le_bytes());
    assert!(WimHeader::parse(&solid, false).is_ok());

    // Empty header archive opens cleanly from in-memory bytes
    let archive = WimArchive::open(Arc::new(buf.to_vec())).unwrap();
    let stats = verify_archive(&archive, 2).unwrap();
    assert_eq!(stats.total_blobs, 0);
}

#[test]
fn wimlib_fixture_wims_verify_and_corrupted_fail() {
    let fixture_dir = Path::new("/home/stingray/dev/sgu/wimlib/tests/wims");
    if !fixture_dir.exists() {
        return;
    }

    for name in [
        "empty_dacl.wim",
        "longpaths.wim",
        "duplicate_names.wim",
        "dotdot.wim",
        "cyclic.wim",
        "linux_xattrs_old.wim",
    ] {
        let path = fixture_dir.join(name);
        let archive = WimArchive::open_file(&path).unwrap_or_else(|e| panic!("open {name}: {e}"));
        let s1 = verify_archive(&archive, 1).unwrap_or_else(|e| panic!("verify 1t {name}: {e}"));
        let s2 = verify_archive(&archive, 2).unwrap_or_else(|e| panic!("verify 2t {name}: {e}"));
        assert_eq!(s1.total_blobs, s2.total_blobs, "{name}");
        assert_eq!(
            s1.uncompressed_bytes_verified, s2.uncompressed_bytes_verified,
            "{name}"
        );
    }

    for bad in ["corrupted_file_1.wim", "corrupted_file_2.wim"] {
        let path = fixture_dir.join(bad);
        let res = WimArchive::open_file(&path).and_then(|a| verify_archive(&a, 1));
        assert!(res.is_err(), "{bad} unexpectedly verified without error");
    }
}
