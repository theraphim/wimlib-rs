use std::path::Path;
use std::sync::Arc;

use wim_core::header::{
    ResourceHeader, WIM_HDR_FLAG_COMPRESS_LZX, WIM_HDR_FLAG_COMPRESSION, WIM_HEADER_SIZE,
    WIM_MAGIC, WIM_VERSION_DEFAULT, WIM_VERSION_SOLID, WimHeader,
};
use wim_core::reparse::{
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK, LinkReparseTarget, complete_reparse_point,
    encode_link_reparse_data, fix_windows_link_reparse_data, parse_link_reparse_data,
    reparse_link_to_posix_target,
};
use wim_core::resource::{
    ResourceSpec, read_resource_to_vec, stream_non_solid_resource_with, stream_solid_resource,
    stream_solid_resource_filtered,
};
use wim_core::security::SecurityTable;
use wim_core::tagged_items::{parse_old_linux_xattrs, parse_xattrs};
use wim_core::{
    ApplyOptions, CompressionType, Dentry, ImageMetadata, Inode, MsCompressDecompressor,
    WimArchive, WimError, WimXml, filetime_to_unix_timespec, is_valid_dentry_component_unix,
    is_valid_dentry_component_windows, verify_archive,
};
use wim_core::apply::{ApplyPlan, SupportedFeatures, write_sparse_chunks};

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

#[test]
fn milestone1_apply_helpers_and_filtered_streams() {
    // 1. Old Linux xattrs parser & real fixture validation.
    let mut old_raw = Vec::new();
    old_raw.extend_from_slice(&8u16.to_le_bytes()); // name_len
    old_raw.extend_from_slice(&0u16.to_le_bytes()); // reserved
    old_raw.extend_from_slice(&3u32.to_le_bytes()); // value_len
    old_raw.extend_from_slice(b"user.foo");
    old_raw.extend_from_slice(b"bar");
    old_raw.push(0); // align 8+8+3=19 -> 20
    let old_parsed = parse_old_linux_xattrs(&old_raw).unwrap();
    assert_eq!(old_parsed.len(), 1);
    assert_eq!(old_parsed[0].name, b"user.foo");
    assert_eq!(old_parsed[0].value, b"bar");

    let fixture_old = Path::new("/home/stingray/dev/sgu/wimlib/tests/wims/linux_xattrs_old.wim");
    if fixture_old.exists() {
        let wim = WimArchive::open_file(fixture_old).unwrap();
        let meta = wim.read_image_metadata(1).unwrap();
        let mut total_xattrs = 0usize;
        for inode in &meta.inodes {
            total_xattrs += inode.linux_xattrs().unwrap().len();
        }
        assert!(total_xattrs > 0, "expected linux xattrs in linux_xattrs_old.wim");
    }

    // 2. FILETIME conversion (0 -> None, Unix epoch -> (0,0), sub-second, pre-1970).
    assert_eq!(filetime_to_unix_timespec(0), None);
    assert_eq!(filetime_to_unix_timespec(116_444_736_000_000_000), Some((0, 0)));
    assert_eq!(
        filetime_to_unix_timespec(116_444_736_000_000_000 + 12_345_678),
        Some((1, 234_567_800))
    );
    assert_eq!(
        filetime_to_unix_timespec(116_444_736_000_000_000 - 1),
        Some((-1, 999_999_900))
    );

    // 3. Component validation.
    assert!(is_valid_dentry_component_unix(&"foo:bar".encode_utf16().collect::<Vec<_>>()));
    assert!(!is_valid_dentry_component_unix(&"a/b".encode_utf16().collect::<Vec<_>>()));
    assert!(!is_valid_dentry_component_windows(&"foo:bar".encode_utf16().collect::<Vec<_>>()));
    assert!(!is_valid_dentry_component_windows(&"a\\b".encode_utf16().collect::<Vec<_>>()));

    // 4. Reparse encode, RP_FIX Windows rewrite, and POSIX target translation.
    let target = LinkReparseTarget {
        substitute_name: "\\??\\C:\\Users\\Public".encode_utf16().collect(),
        print_name: "C:\\Users\\Public".encode_utf16().collect(),
        is_relative: false,
    };
    let encoded = encode_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &target).unwrap();
    let nt_root: Vec<u16> = "\\??\\D:\\".encode_utf16().collect();
    let fixed = fix_windows_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &encoded, &nt_root)
        .unwrap()
        .unwrap();
    let fixed_parsed = parse_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &fixed).unwrap();
    assert_eq!(
        fixed_parsed.substitute_name,
        "\\??\\D:\\Users\\Public".encode_utf16().collect::<Vec<_>>()
    );
    assert_eq!(
        fixed_parsed.print_name,
        "D:\\Users\\Public".encode_utf16().collect::<Vec<_>>()
    );

    assert_eq!(
        reparse_link_to_posix_target(IO_REPARSE_TAG_MOUNT_POINT, &encoded, None, false),
        Some(b"/Users/Public".to_vec())
    );
    assert_eq!(
        reparse_link_to_posix_target(
            IO_REPARSE_TAG_MOUNT_POINT,
            &encoded,
            Some(b"/mnt/win"),
            false
        ),
        Some(b"/mnt/win/Users/Public".to_vec())
    );
    let rel = LinkReparseTarget {
        substitute_name: "..\\WinSxS\\amd64".encode_utf16().collect(),
        print_name: "..\\WinSxS\\amd64".encode_utf16().collect(),
        is_relative: true,
    };
    let rel_enc = encode_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &rel).unwrap();
    assert_eq!(
        reparse_link_to_posix_target(IO_REPARSE_TAG_SYMLINK, &rel_enc, Some(b"/mnt/win"), false),
        Some(b"../WinSxS/amd64".to_vec())
    );

    // 5. Streaming non-solid matches read_resource_to_vec on plain data >4 MiB.
    let plain_data: Vec<u8> = (0..(5 * 1024 * 1024 + 123))
        .map(|i| (i * 31) as u8)
        .collect();
    let spec = ResourceSpec {
        offset_in_wim: 0,
        size_in_wim: plain_data.len() as u64,
        uncompressed_size: plain_data.len() as u64,
        compression_type: CompressionType::None,
        chunk_size: 0,
        is_solid: false,
        is_pipable: false,
    };
    let full = read_resource_to_vec(&plain_data, &spec).unwrap();
    let mut streamed = vec![0u8; plain_data.len()];
    let mut dec = MsCompressDecompressor::new();
    stream_non_solid_resource_with(&plain_data, &spec, &mut dec, |off, chunk| {
        let start = off as usize;
        streamed[start..start + chunk.len()].copy_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(streamed, full);

    // 6. Filtered solid streaming matches full solid streaming on selected chunks (uses boot-solid.esd if present, else synthetic solid resource).
    let mut solid_buf = Vec::new();
    solid_buf.extend_from_slice(&[0u8; 16]); // 16B alt header placeholder
    solid_buf.extend_from_slice(&4u32.to_le_bytes()); // chunk 0 csize = 4 (uncompressed)
    solid_buf.extend_from_slice(&4u32.to_le_bytes()); // chunk 1 csize = 4
    solid_buf.extend_from_slice(&4u32.to_le_bytes()); // chunk 2 csize = 4
    solid_buf.extend_from_slice(b"AAAA");
    solid_buf.extend_from_slice(b"BBBB");
    solid_buf.extend_from_slice(b"CCCC");
    let solid_spec = ResourceSpec {
        offset_in_wim: 0,
        size_in_wim: solid_buf.len() as u64,
        uncompressed_size: 12,
        compression_type: CompressionType::Lzms,
        chunk_size: 4,
        is_solid: true,
        is_pipable: false,
    };
    let mut all_chunks = Vec::new();
    stream_solid_resource(&solid_buf, &solid_spec, 2, |idx, uoff, data| {
        all_chunks.push((idx, uoff, data.to_vec()));
        Ok(())
    })
    .unwrap();
    assert_eq!(all_chunks.len(), 3);

    let mut filtered_chunks = Vec::new();
    stream_solid_resource_filtered(
        &solid_buf,
        &solid_spec,
        2,
        Some(2),
        Some(&[false, true, false]),
        |idx, uoff, data| {
            filtered_chunks.push((idx, uoff, data.to_vec()));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(filtered_chunks, vec![(1, 4, b"BBBB".to_vec())]);
}

#[test]
fn milestone2_sparse_writer_and_apply_planner() {
    // 1. Sparse chunk scanner coalesces contiguous non-zero blocks and skips 4 KiB zeros.
    let mut writes: Vec<(u64, usize)> = Vec::new();
    write_sparse_chunks(&vec![0u8; 8192], 100, |off, buf| {
        writes.push((off, buf.len()));
        Ok(())
    })
    .unwrap();
    assert!(writes.is_empty());

    let mut data = vec![0u8; 4096 * 4 + 17];
    data[0..4096].fill(0xAA);
    data[4096..8192].fill(0xBB);
    // 8192..12288 stays zero
    data[12288] = 1;
    data[4096 * 4 + 16] = 2;
    let mut regions: Vec<(u64, usize)> = Vec::new();
    write_sparse_chunks(&data, 64, |off, buf| {
        regions.push((off, buf.len()));
        Ok(())
    })
    .unwrap();
    assert_eq!(regions, vec![(64, 8192), (64 + 12288, 4096 + 17)]);

    // 2. ApplyPlan builds against wimlib fixture WIMs (case collisions & long paths).
    let unix_features = SupportedFeatures {
        case_sensitive_filenames: true,
        windows_filename_rules: false,
        hard_links: true,
        named_data_streams: false,
        reparse_points: false,
        symlink_reparse_points: true,
        directory_reparse_points: false,
        security_descriptors: false,
        dos_attributes: false,
        short_names: false,
        sparse_files: true,
        ntfs_compression: false,
        object_ids: false,
        windows_xattrs: false,
        linux_xattrs: true,
        unix_data: false,
        efs: false,
        timestamps: true,
    };
    let win_features = SupportedFeatures {
        case_sensitive_filenames: false,
        windows_filename_rules: true,
        hard_links: true,
        named_data_streams: true,
        reparse_points: true,
        symlink_reparse_points: true,
        directory_reparse_points: true,
        security_descriptors: true,
        dos_attributes: true,
        short_names: true,
        sparse_files: true,
        ntfs_compression: true,
        object_ids: true,
        windows_xattrs: true,
        linux_xattrs: false,
        unix_data: false,
        efs: true,
        timestamps: true,
    };

    let dup_path = Path::new("/home/stingray/dev/sgu/wimlib/tests/wims/duplicate_names.wim");
    if dup_path.exists() {
        let wim = WimArchive::open_file(dup_path).unwrap();
        let meta = wim.read_image_metadata(1).unwrap();
        let p_unix =
            ApplyPlan::build(&wim, &meta, unix_features, &ApplyOptions::default()).unwrap();
        assert_eq!(p_unix.planned_dentries.len(), 1);
    }

    // 3. Synthetic tree checks Windows vs Unix case-conflict and illegal-name pruning.
    let mut hdr_buf = [0u8; WIM_HEADER_SIZE];
    hdr_buf[0..8].copy_from_slice(WIM_MAGIC);
    hdr_buf[0x08..0x0C].copy_from_slice(&(WIM_HEADER_SIZE as u32).to_le_bytes());
    hdr_buf[0x0C..0x10].copy_from_slice(&WIM_VERSION_DEFAULT.to_le_bytes());
    hdr_buf[0x28..0x2C].copy_from_slice(&[1, 0, 1, 0]);
    let empty_wim = WimArchive::open(Arc::new(hdr_buf.to_vec())).unwrap();

    let mk_inode = |attrs: u32| Inode {
        attributes: attrs,
        security_id: None,
        creation_time: 0,
        last_access_time: 0,
        last_write_time: 0,
        ino: 0,
        nlink: 1,
        reparse_tag: 0,
        rp_reserved: 0,
        rp_flags: 0,
        streams: Vec::new(),
        tagged_items: Vec::new(),
    };
    let synth_meta = ImageMetadata {
        security_table: SecurityTable {
            descriptors: Vec::new(),
        },
        inodes: vec![mk_inode(0x10), mk_inode(0x80), mk_inode(0x80), mk_inode(0x80)],
        dentries: vec![
            Dentry {
                name: Vec::new(),
                short_name: Vec::new(),
                inode_idx: 0,
                children: vec![1, 2, 3],
            },
            Dentry {
                name: "Foo".encode_utf16().collect(),
                short_name: Vec::new(),
                inode_idx: 1,
                children: Vec::new(),
            },
            Dentry {
                name: "foo".encode_utf16().collect(),
                short_name: Vec::new(),
                inode_idx: 2,
                children: Vec::new(),
            },
            Dentry {
                name: "bad:name".encode_utf16().collect(),
                short_name: Vec::new(),
                inode_idx: 3,
                children: Vec::new(),
            },
        ],
        root: Some(0),
    };
    let s_unix =
        ApplyPlan::build(&empty_wim, &synth_meta, unix_features, &ApplyOptions::default()).unwrap();
    let s_win =
        ApplyPlan::build(&empty_wim, &synth_meta, win_features, &ApplyOptions::default()).unwrap();
    assert_eq!(s_unix.planned_dentries.len(), 3);
    assert_eq!(s_unix.warnings.case_conflicts_skipped, 0);
    assert_eq!(s_unix.warnings.invalid_names_skipped, 0);
    assert_eq!(s_win.planned_dentries.len(), 1);
    assert_eq!(s_win.warnings.case_conflicts_skipped, 1);
    assert_eq!(s_win.warnings.invalid_names_skipped, 1);

    let boot_wim = Path::new("/data/unsorted/sgu/tftpboot/Boot/boot.10.x86_64.default.wim");
    if boot_wim.exists() {
        let wim = WimArchive::open_file(boot_wim).unwrap();
        let meta = wim.read_image_metadata(1).unwrap();
        let plan = ApplyPlan::build(&wim, &meta, win_features, &ApplyOptions::default()).unwrap();
        assert!(!plan.dir_plan_idxs.is_empty());
        assert!(!plan.non_solid_jobs.is_empty());
        assert!(
            plan.non_solid_jobs
                .windows(2)
                .all(|w| w[0].spec.offset_in_wim <= w[1].spec.offset_in_wim)
        );
        // Primary alias picks an alias with a short_name when available.
        for (i, aliases) in plan.inode_aliases.iter().enumerate() {
            if aliases.len() > 1 && aliases.iter().any(|&pi| !plan.planned_dentries[pi].short_name.is_empty()) {
                let prim = plan.inode_primary_alias[i].unwrap();
                assert!(!plan.planned_dentries[prim].short_name.is_empty());
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn milestone3_unix_apply_wimlib_fixtures() {
    use wim_core::apply_image;
    let fixture_dir = Path::new("/home/stingray/dev/sgu/wimlib/tests/wims");
    if !fixture_dir.exists() {
        return;
    }

    let base_tmp = std::env::temp_dir().join(format!("wimrs_m3_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);

    for name in [
        "empty_dacl.wim",
        "longpaths.wim",
        "duplicate_names.wim",
        "dotdot.wim",
        "linux_xattrs_old.wim",
    ] {
        let out_dir = base_tmp.join(name.trim_end_matches(".wim"));
        let wim = WimArchive::open_file(fixture_dir.join(name)).unwrap();
        let stats = apply_image(&wim, 1, &out_dir, &ApplyOptions::default())
            .unwrap_or_else(|e| panic!("apply {name}: {e}"));
        assert!(out_dir.exists(), "{name} output dir missing");
        if name == "duplicate_names.wim" {
            assert_eq!(stats.files_extracted, 1);
            assert!(out_dir.join("1").exists());
        }
    }

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[cfg(unix)]
#[test]
fn milestone5_unix_apply_symlinks_rpfix_and_sparse() {
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::process::Command;
    use wim_core::apply_image;

    if Command::new("wimlib-imagex").arg("--version").output().is_err() {
        return;
    }

    let base_tmp = std::env::temp_dir().join(format!("wimrs_m5_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    let src_dir = base_tmp.join("src");
    let sub_dir = src_dir.join("sub");
    std::fs::create_dir_all(&sub_dir).unwrap();
    let src_canon = std::fs::canonicalize(&src_dir).unwrap();

    std::fs::write(src_canon.join("empty.txt"), b"").unwrap();
    let mut sparse_payload = vec![0u8; 64 * 1024];
    sparse_payload[..8192].fill(b'A');
    sparse_payload[56 * 1024..].fill(b'Z');
    let target_file = src_canon.join("sub/target.txt");
    std::fs::write(&target_file, &sparse_payload).unwrap();
    std::fs::hard_link(&target_file, src_canon.join("hl_link.txt")).unwrap();

    symlink("sub/target.txt", src_canon.join("rel_link")).unwrap();
    symlink(src_canon.join("sub/target.txt"), src_canon.join("abs_link")).unwrap();

    let wim_path = base_tmp.join("symlinks.wim");
    let cap_out = Command::new("wimlib-imagex")
        .args([
            "capture",
            src_canon.to_str().unwrap(),
            wim_path.to_str().unwrap(),
            "test",
            "--rpfix",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(
        cap_out.status.success(),
        "wimlib-imagex capture failed: {}",
        String::from_utf8_lossy(&cap_out.stderr)
    );

    let archive = WimArchive::open_file(&wim_path).unwrap();

    let out_rpfix = base_tmp.join("out_rpfix");
    let stats = apply_image(
        &archive,
        1,
        &out_rpfix,
        &ApplyOptions {
            rpfix: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let out_canon = std::fs::canonicalize(&out_rpfix).unwrap();

    let rel_got = std::fs::read_link(out_rpfix.join("rel_link")).unwrap();
    assert_eq!(rel_got, Path::new("sub/target.txt"));
    let abs_got = std::fs::read_link(out_rpfix.join("abs_link")).unwrap();
    assert_eq!(abs_got, out_canon.join("sub/target.txt"));
    assert!(!abs_got.to_string_lossy().contains("//"));

    assert!(std::fs::read(out_rpfix.join("empty.txt")).unwrap().is_empty());
    let data_got = std::fs::read(out_rpfix.join("sub/target.txt")).unwrap();
    assert_eq!(data_got, sparse_payload);

    let m_target = std::fs::symlink_metadata(out_rpfix.join("sub/target.txt")).unwrap();
    let m_link = std::fs::symlink_metadata(out_rpfix.join("hl_link.txt")).unwrap();
    assert_eq!(m_target.ino(), m_link.ino());
    assert_eq!(m_target.nlink(), 2);
    assert_eq!(stats.symlinks_created, 2);
    assert_eq!(stats.hard_links_created, 1);
    assert_eq!(stats.empty_files_created, 1);

    let out_norpfix = base_tmp.join("out_norpfix");
    apply_image(
        &archive,
        1,
        &out_norpfix,
        &ApplyOptions {
            rpfix: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        std::fs::read_link(out_norpfix.join("abs_link")).unwrap(),
        Path::new("/sub/target.txt")
    );
    assert_eq!(
        std::fs::read_link(out_norpfix.join("rel_link")).unwrap(),
        Path::new("sub/target.txt")
    );

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[cfg(unix)]
#[test]
fn milestone6_apply_progress_and_cancellation() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use wim_core::{ApplyPhase, ApplyProgress, ProgressAction, apply_image};

    let wim_path = Path::new("/data/unsorted/sgu/tftpboot/Boot/boot.10.x86_64.default.wim");
    let fallback = Path::new("/home/stingray/dev/sgu/wimlib/tests/wims/longpaths.wim");
    let src = if wim_path.exists() {
        wim_path
    } else if fallback.exists() {
        fallback
    } else {
        return;
    };

    let archive = WimArchive::open_file(src).unwrap();
    let base_tmp = std::env::temp_dir().join(format!("wimrs_m6_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);

    // 1. Verify full phase sequence + exact final totals.
    let events: Arc<Mutex<Vec<ApplyProgress>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let out_ok = base_tmp.join("ok");
    let stats = apply_image(
        &archive,
        1,
        &out_ok,
        &ApplyOptions {
            progress_interval: Duration::from_millis(20),
            progress: Some(Arc::new(move |p: &ApplyProgress| {
                events_cb.lock().unwrap().push(p.clone());
                ProgressAction::Continue
            })),
            ..Default::default()
        },
    )
    .unwrap();

    let recorded = events.lock().unwrap();
    let phases: Vec<ApplyPhase> = recorded.iter().map(|e| e.phase).collect();
    assert_eq!(phases.first().copied(), Some(ApplyPhase::ReadingMetadata));
    assert!(phases.contains(&ApplyPhase::Planning));
    assert!(phases.contains(&ApplyPhase::CreatingTree));
    assert!(phases.contains(&ApplyPhase::ExtractingData));
    assert!(phases.contains(&ApplyPhase::ApplyingMetadata));
    assert_eq!(phases.last().copied(), Some(ApplyPhase::Done));

    let last = recorded.last().unwrap();
    assert_eq!(last.dirs_created, stats.dirs_created);
    assert_eq!(last.dirs_created, last.dirs_total);
    assert_eq!(last.tree_items_created, last.tree_items_total);
    assert_eq!(last.metadata_applied, last.metadata_total);
    assert!(last.tree_items_total >= last.dirs_total);
    assert!(last.metadata_total >= last.dirs_total);
    assert_eq!(last.files_extracted, last.files_total);
    assert_eq!(last.bytes_written, stats.uncompressed_bytes_written);
    assert_eq!(last.bytes_written, last.bytes_total);
    assert_eq!(last.unique_bytes_read, stats.unique_blob_bytes);
    assert_eq!(last.unique_bytes_read, last.unique_bytes_total);
    drop(recorded);

    // 2. Verify cancellation returns WimError::Cancelled cleanly.
    let out_cancel = base_tmp.join("cancel");
    let res = apply_image(
        &archive,
        1,
        &out_cancel,
        &ApplyOptions {
            progress_interval: Duration::from_millis(1),
            progress: Some(Arc::new(|p: &ApplyProgress| {
                if p.phase == ApplyPhase::CreatingTree || p.phase == ApplyPhase::ExtractingData {
                    ProgressAction::Cancel
                } else {
                    ProgressAction::Continue
                }
            })),
            ..Default::default()
        },
    );
    assert!(matches!(res, Err(WimError::Cancelled)), "got {res:?}");

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn milestone7_http_range_source_info_verify_and_apply() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use wim_core::{HttpRangeOptions, HttpRangeSource, ReadAt};

    let wim_path = Path::new("/data/unsorted/sgu/tftpboot/Boot/boot.10.x86_64.default.wim");
    let fallback = Path::new("/home/stingray/dev/sgu/wimlib/tests/wims/longpaths.wim");
    let src_path = if wim_path.exists() {
        wim_path
    } else if fallback.exists() {
        fallback
    } else {
        return;
    };

    let data = Arc::new(std::fs::read(src_path).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let data_srv = Arc::clone(&data);

    let srv_handle = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            let Ok((stream, _)) = listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            let d = Arc::clone(&data_srv);
            std::thread::spawn(move || {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;

                loop {
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        break;
                    }
                    let mut parts = req_line.trim_end_matches(['\r', '\n']).split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("/");
                    let mut range_hdr: Option<(u64, u64)> = None;
                    let mut auth_ok = false;
                    let mut want_close = false;

                    loop {
                        let mut hline = String::new();
                        if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                            want_close = true;
                            break;
                        }
                        let t = hline.trim_end_matches(['\r', '\n']);
                        if t.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = t.split_once(':') {
                            let val = v.trim();
                            if k.eq_ignore_ascii_case("authorization") && val == "Bearer test-token"
                            {
                                auth_ok = true;
                            } else if k.eq_ignore_ascii_case("range") {
                                if let Some(spec) = val.strip_prefix("bytes=") {
                                    if let Some((a, b)) = spec.split_once('-') {
                                        if let (Ok(s), Ok(e)) =
                                            (a.parse::<u64>(), b.parse::<u64>())
                                        {
                                            range_hdr = Some((s, e));
                                        }
                                    }
                                }
                            } else if k.eq_ignore_ascii_case("connection")
                                && val.eq_ignore_ascii_case("close")
                            {
                                want_close = true;
                            }
                        }
                    }

                    if path == "/redirect.wim" {
                        let _ = write!(
                            writer,
                            "HTTP/1.1 302 Found\r\nLocation: /protected.wim\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                        );
                    } else if !auth_ok {
                        let _ = write!(
                            writer,
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        break;
                    } else if method == "HEAD" {
                        // Exercise HEAD 405 -> GET Range: bytes=0-0 fallback.
                        let _ = write!(
                            writer,
                            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                        );
                    } else if method == "GET" {
                        if let Some((start, end_req)) = range_hdr {
                            let total = d.len() as u64;
                            let end = end_req.min(total.saturating_sub(1));
                            let slice = &d[start as usize..=end as usize];
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: \"wim-v1\"\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                slice.len()
                            );
                            if writer.write_all(hdr.as_bytes()).is_err()
                                || writer.write_all(slice).is_err()
                            {
                                break;
                            }
                        } else {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                d.len()
                            );
                            if writer.write_all(hdr.as_bytes()).is_err()
                                || writer.write_all(&d).is_err()
                            {
                                break;
                            }
                        }
                    }
                    let _ = writer.flush();
                    if want_close {
                        break;
                    }
                }
            });
        }
    });

    let url = format!("http://127.0.0.1:{port}/redirect.wim");
    let opts = HttpRangeOptions {
        block_size: 2 * 1024 * 1024,
        max_cached_blocks: 16,
        direct_read_threshold: 4 * 1024 * 1024,
        headers: vec![("Authorization".into(), "Bearer test-token".into())],
        ..Default::default()
    };
    let http = Arc::new(HttpRangeSource::open_with(&url, opts).unwrap());
    assert_eq!(http.len(), data.len() as u64);

    let archive = WimArchive::open(Arc::clone(&http) as Arc<dyn ReadAt>).unwrap();
    let vstats = verify_archive(&archive, 8).unwrap();
    assert!(vstats.total_blobs > 0);
    let hstats = http.stats();
    assert!(hstats.cache_hits > 0, "expected block cache hits, got {hstats:?}");

    #[cfg(unix)]
    {
        use wim_core::apply_image;
        let base_tmp = std::env::temp_dir().join(format!("wimrs_m7_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_tmp);
        let astats = apply_image(&archive, 1, &base_tmp, &ApplyOptions::default()).unwrap();
        assert!(astats.files_extracted + astats.empty_files_created > 0);
        let _ = std::fs::remove_dir_all(&base_tmp);
    }

    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
}

#[test]
fn no_short_names_option_validation_and_planning() {
    let conflicting = ApplyOptions {
        no_short_names: true,
        strict_short_names: true,
        ..Default::default()
    };
    assert!(conflicting.validate().is_err());

    let mut hdr_buf = [0u8; WIM_HEADER_SIZE];
    hdr_buf[0..8].copy_from_slice(WIM_MAGIC);
    hdr_buf[0x08..0x0C].copy_from_slice(&(WIM_HEADER_SIZE as u32).to_le_bytes());
    hdr_buf[0x0C..0x10].copy_from_slice(&WIM_VERSION_DEFAULT.to_le_bytes());
    hdr_buf[0x28..0x2C].copy_from_slice(&[1, 0, 1, 0]);
    let empty_wim = WimArchive::open(Arc::new(hdr_buf.to_vec())).unwrap();

    let mk_inode = |attrs: u32, nlink: u32| Inode {
        attributes: attrs,
        security_id: None,
        creation_time: 0,
        last_access_time: 0,
        last_write_time: 0,
        ino: 0,
        nlink,
        reparse_tag: 0,
        rp_reserved: 0,
        rp_flags: 0,
        streams: Vec::new(),
        tagged_items: Vec::new(),
    };
    let meta = ImageMetadata {
        security_table: SecurityTable {
            descriptors: Vec::new(),
        },
        inodes: vec![mk_inode(0x10, 1), mk_inode(0x80, 2)],
        dentries: vec![
            Dentry {
                name: Vec::new(),
                short_name: Vec::new(),
                inode_idx: 0,
                children: vec![1, 2],
            },
            Dentry {
                name: "FirstLongName.txt".encode_utf16().collect(),
                short_name: Vec::new(),
                inode_idx: 1,
                children: Vec::new(),
            },
            Dentry {
                name: "SecondLongName.txt".encode_utf16().collect(),
                short_name: "SECOND~1.TXT".encode_utf16().collect(),
                inode_idx: 1,
                children: Vec::new(),
            },
        ],
        root: Some(0),
    };
    let make_features = |short_names: bool| SupportedFeatures {
        case_sensitive_filenames: false,
        windows_filename_rules: true,
        hard_links: true,
        named_data_streams: true,
        reparse_points: true,
        symlink_reparse_points: true,
        directory_reparse_points: true,
        security_descriptors: true,
        dos_attributes: true,
        short_names,
        sparse_files: true,
        ntfs_compression: true,
        object_ids: true,
        windows_xattrs: true,
        linux_xattrs: false,
        unix_data: false,
        efs: true,
        timestamps: true,
    };

    for short_names in [false, true] {
        let plan = ApplyPlan::build(
            &empty_wim,
            &meta,
            make_features(short_names),
            &ApplyOptions {
                no_short_names: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(plan.warnings.short_names_ignored, 0);
        assert!(plan.planned_dentries.iter().all(|pd| pd.short_name.is_empty()));
        assert_eq!(plan.inode_primary_alias[1], Some(0));
    }
}
