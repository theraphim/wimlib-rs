use std::path::Path;
use std::sync::Arc;

use wim_core::header::{
    ResourceHeader, WIM_HDR_FLAG_COMPRESS_LZX, WIM_HDR_FLAG_COMPRESSION, WIM_HEADER_SIZE,
    WIM_MAGIC, WIM_VERSION_DEFAULT, WIM_VERSION_SOLID, WimHeader,
};
use wim_core::reparse::{
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK, complete_reparse_point,
    parse_link_reparse_data,
};
use wim_core::security::SecurityTable;
use wim_core::tagged_items::parse_xattrs;
use wim_core::{CompressionType, WimArchive, WimError, WimXml, verify_archive};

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

    let mut bad = buf;
    bad[0] = b'X';
    assert!(matches!(WimHeader::parse(&bad, false), Err(WimError::InvalidMagic)));

    let mut solid = buf;
    solid[0x0C..0x10].copy_from_slice(&WIM_VERSION_SOLID.to_le_bytes());
    assert!(WimHeader::parse(&solid, false).is_ok());

    let archive = WimArchive::open(Arc::new(buf.to_vec())).unwrap();
    let stats = verify_archive(&archive, 2).unwrap();
    assert_eq!(stats.total_blobs, 0);
}

#[test]
fn security_table_empty_and_non_empty() {
    // Empty table: total_length == 0 advances root_offset to 8.
    let empty = [0u8; 8];
    let (sec, root_off) = SecurityTable::parse(&empty).unwrap();
    assert_eq!(root_off, 8);
    assert!(sec.descriptors.is_empty());

    // Two entries: [3 bytes, 0 bytes (absent)] -> header 8 + 16 + 3 = 27 -> aligned 32.
    let mut raw = Vec::new();
    raw.extend_from_slice(&27u32.to_le_bytes());
    raw.extend_from_slice(&2u32.to_le_bytes());
    raw.extend_from_slice(&3u64.to_le_bytes());
    raw.extend_from_slice(&0u64.to_le_bytes());
    raw.extend_from_slice(&[0x01, 0x00, 0x04]);
    raw.resize(32, 0);

    let (sec2, root2) = SecurityTable::parse(&raw).unwrap();
    assert_eq!(root2, 32);
    assert_eq!(sec2.descriptors.len(), 2);
    assert_eq!(sec2.get(Some(0)), Some([0x01, 0x00, 0x04].as_slice()));
    assert_eq!(sec2.get(Some(1)), None);
    assert_eq!(sec2.get(None), None);
}

#[test]
fn xattrs_parse_packed_entries() {
    // Two back-to-back entries with NO padding between them.
    let mut data = Vec::new();
    // Entry 1: name="$CI.HINT", value=[1,2,3], flags=0x80
    data.extend_from_slice(&3u16.to_le_bytes());
    data.push(8);
    data.push(0x80);
    data.extend_from_slice(b"$CI.HINT\0");
    data.extend_from_slice(&[1, 2, 3]);
    // Entry 2: name="A", value=[], flags=0
    data.extend_from_slice(&0u16.to_le_bytes());
    data.push(1);
    data.push(0);
    data.extend_from_slice(b"A\0");

    let entries = parse_xattrs(&data).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, b"$CI.HINT");
    assert_eq!(entries[0].value, [1, 2, 3]);
    assert_eq!(entries[0].flags, 0x80);
    assert_eq!(entries[1].name, b"A");
    assert!(entries[1].value.is_empty());
}

#[test]
fn reparse_header_reconstruction_and_links() {
    // Microsoft tag (high bit set): rpdatalen == blob.len().
    let mut mp_blob = Vec::new();
    let sub: Vec<u16> = "\\??\\C:\\Target".encode_utf16().collect();
    let prt: Vec<u16> = "C:\\Target".encode_utf16().collect();
    let sub_len = (sub.len() * 2) as u16;
    let prt_len = (prt.len() * 2) as u16;
    mp_blob.extend_from_slice(&0u16.to_le_bytes());
    mp_blob.extend_from_slice(&sub_len.to_le_bytes());
    mp_blob.extend_from_slice(&sub_len.to_le_bytes());
    mp_blob.extend_from_slice(&prt_len.to_le_bytes());
    for u in &sub {
        mp_blob.extend_from_slice(&u.to_le_bytes());
    }
    for u in &prt {
        mp_blob.extend_from_slice(&u.to_le_bytes());
    }

    let full = complete_reparse_point(IO_REPARSE_TAG_MOUNT_POINT, 0, &mp_blob).unwrap();
    assert_eq!(u32::from_le_bytes(full[0..4].try_into().unwrap()), IO_REPARSE_TAG_MOUNT_POINT);
    assert_eq!(u16::from_le_bytes(full[4..6].try_into().unwrap()) as usize, mp_blob.len());
    let link = parse_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &mp_blob).unwrap();
    assert_eq!(link.substitute_name, sub);
    assert_eq!(link.print_name, prt);
    assert!(!link.is_relative);

    // Non-Microsoft tag (high bit clear): includes 16B GUID so rpdatalen == blob.len() - 16.
    let non_ms_blob = vec![0xABu8; 24];
    let full_non_ms = complete_reparse_point(0x0000_0042, 7, &non_ms_blob).unwrap();
    assert_eq!(u16::from_le_bytes(full_non_ms[4..6].try_into().unwrap()), 8);
    assert_eq!(u16::from_le_bytes(full_non_ms[6..8].try_into().unwrap()), 7);

    // Relative symlink flag check.
    let mut sym_blob = vec![0u8; 12];
    sym_blob[8..12].copy_from_slice(&1u32.to_le_bytes());
    let sym = parse_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &sym_blob).unwrap();
    assert!(sym.is_relative);
}

#[test]
fn xml_parse_and_encrypted_esd_rejection() {
    let xml_str = "\u{FEFF}<WIM><TOTALBYTES>1234</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>Windows 11</NAME><DIRCOUNT>10</DIRCOUNT><FILECOUNT>20</FILECOUNT><CREATIONTIME><HIGHPART>0x01DB0000</HIGHPART><LOWPART>0x12345678</LOWPART></CREATIONTIME><WINDOWS><ARCH>9</ARCH><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26300</BUILD><SPBUILD>9725</SPBUILD><SPLEVEL>0</SPLEVEL><BRANCH>ge_release</BRANCH></VERSION><LANGUAGES><LANGUAGE>en-US</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE></WIM>";
    let utf16: Vec<u8> = xml_str.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let parsed = WimXml::parse_utf16le(&utf16).unwrap();
    assert_eq!(parsed.total_bytes, Some(1234));
    assert_eq!(parsed.images.len(), 1);
    assert_eq!(parsed.images[0].name.as_deref(), Some("Windows 11"));
    assert_eq!(parsed.images[0].creation_time, Some(0x01DB_0000_1234_5678));
    let win = parsed.images[0].windows.as_ref().unwrap();
    assert_eq!(win.arch, Some(9));
    let ver = win.version.as_ref().unwrap();
    assert_eq!(ver.build, 26300);
    assert_eq!(ver.branch.as_deref(), Some("ge_release"));

    let enc = "<WIM><ESD><ENCRYPTED/></ESD></WIM>";
    assert!(matches!(WimXml::parse_str(enc), Err(WimError::EncryptedEsd)));
}

#[test]
fn wimlib_fixture_wims_verify_and_parse_metadata() {
    let fixture_dir = Path::new("/home/stingray/dev/sgu/wimlib/tests/wims");
    if !fixture_dir.exists() {
        return;
    }

    for name in [
        "empty_dacl.wim",
        "longpaths.wim",
        "duplicate_names.wim",
        "dotdot.wim",
        "linux_xattrs_old.wim",
    ] {
        let path = fixture_dir.join(name);
        let archive = WimArchive::open_file(&path).unwrap_or_else(|e| panic!("open {name}: {e}"));
        let s1 = verify_archive(&archive, 1).unwrap_or_else(|e| panic!("verify 1t {name}: {e}"));
        let s2 = verify_archive(&archive, 2).unwrap_or_else(|e| panic!("verify 2t {name}: {e}"));
        assert_eq!(s1.total_blobs, s2.total_blobs, "{name}");
        assert_eq!(s1.uncompressed_bytes_verified, s2.uncompressed_bytes_verified, "{name}");

        let xml = archive.read_xml().unwrap_or_else(|e| panic!("xml {name}: {e}"));
        assert_eq!(xml.images.len(), archive.header.image_count as usize, "{name}");
        for idx in 1..=archive.header.image_count {
            let meta = archive
                .read_image_metadata(idx)
                .unwrap_or_else(|e| panic!("meta {name}#{idx}: {e}"));
            assert!(meta.root.is_some(), "{name}#{idx} missing root");
        }
    }

    // `cyclic.wim` has valid compressed blobs, so verify succeeds, while metadata tree hits cycle limit.
    let cyclic = WimArchive::open_file(fixture_dir.join("cyclic.wim")).unwrap();
    verify_archive(&cyclic, 1).unwrap();
    assert!(matches!(
        cyclic.read_image_metadata(1),
        Err(WimError::InvalidMetadata(_))
    ));

    for bad in ["corrupted_file_1.wim", "corrupted_file_2.wim"] {
        let path = fixture_dir.join(bad);
        let res = WimArchive::open_file(&path).and_then(|a| verify_archive(&a, 1));
        assert!(res.is_err(), "{bad} unexpectedly verified without error");
    }
}
