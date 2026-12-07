use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::error::{Result, WimError};
use crate::reparse::{IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK};
use crate::security::{NO_SECURITY_ID, SecurityTable};
use crate::tagged_items::{
    ObjectId, TAG_OBJECT_ID, TAG_WIMLIB_LINUX_XATTRS, TAG_WIMLIB_UNIX_DATA, TAG_XATTRS,
    TaggedItem, UnixData, XattrEntry, parse_object_id, parse_old_linux_xattrs, parse_tagged_items,
    parse_unix_data, parse_xattrs,
};

pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
pub const FILE_ATTRIBUTE_DEVICE: u32 = 0x0000_0040;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
pub const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
pub const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
pub const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
pub const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x0000_2000;
pub const FILE_ATTRIBUTE_ENCRYPTED: u32 = 0x0000_4000;
pub const FILE_ATTRIBUTE_VIRTUAL: u32 = 0x0001_0000;

pub const WIM_RP_FLAG_NOT_FIXED: u16 = 0x0001;

const DENTRY_DISK_SIZE: usize = 102;
const EXTRA_STREAM_DISK_SIZE: usize = 38;
const MAX_DIR_DEPTH: usize = 16_384;

/// Disambiguated stream kind for an entry in an inode's stream list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamType {
    Unknown,
    Data,
    ReparsePoint,
    EfsRpcRawData,
}

/// A single stream belonging to a WIM inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEntry {
    pub name: Option<Vec<u16>>,
    pub hash: [u8; 20],
    pub stream_type: StreamType,
}

impl StreamEntry {
    pub fn is_named_data(&self) -> bool {
        self.name.is_some() && self.stream_type == StreamType::Data
    }

    pub fn is_unnamed(&self) -> bool {
        self.name.is_none()
    }
}

/// Deduplicated file/directory inode referenced by one or more `Dentry` aliases.
#[derive(Debug, Clone)]
pub struct Inode {
    pub attributes: u32,
    pub security_id: Option<u32>,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub ino: u64,
    pub nlink: u32,
    pub reparse_tag: u32,
    pub rp_reserved: u16,
    pub rp_flags: u16,
    pub streams: Vec<StreamEntry>,
    pub tagged_items: Vec<TaggedItem>,
}

impl Inode {
    /// Returns `true` for plain directories (`DIRECTORY` set and `REPARSE_POINT` clear).
    pub fn is_directory(&self) -> bool {
        (self.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
            == FILE_ATTRIBUTE_DIRECTORY
    }

    pub fn is_reparse_point(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    pub fn is_encrypted(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_ENCRYPTED) != 0
    }

    /// Returns `true` if `FILE_ATTRIBUTE_DIRECTORY` is set (including directory junctions/symlinks).
    pub fn has_directory_attr(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    }

    /// Returns `true` for symlink or mount-point (junction) reparse points.
    pub fn is_symlink_or_junction(&self) -> bool {
        self.is_reparse_point()
            && matches!(
                self.reparse_tag,
                IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT
            )
    }

    pub fn is_sparse(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_SPARSE_FILE) != 0
    }

    pub fn is_compressed(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_COMPRESSED) != 0
    }

    pub fn reparse_stream(&self) -> Option<&StreamEntry> {
        self.streams
            .iter()
            .find(|s| s.name.is_none() && s.stream_type == StreamType::ReparsePoint)
    }

    pub fn efs_stream(&self) -> Option<&StreamEntry> {
        self.streams
            .iter()
            .find(|s| s.name.is_none() && s.stream_type == StreamType::EfsRpcRawData)
    }

    /// Returns Linux extended attributes, preferring `TAG_XATTRS` and falling back to `TAG_WIMLIB_LINUX_XATTRS`.
    pub fn linux_xattrs(&self) -> Result<Vec<XattrEntry>> {
        if let Some(item) = self.tagged_items.iter().find(|item| item.tag == TAG_XATTRS && item.data.len() >= 6) {
            return parse_xattrs(&item.data);
        }
        if let Some(item) = self
            .tagged_items
            .iter()
            .find(|item| item.tag == TAG_WIMLIB_LINUX_XATTRS && item.data.len() >= 12)
        {
            return parse_old_linux_xattrs(&item.data);
        }
        Ok(Vec::new())
    }

    /// Returns the primary unnamed stream matching wimlib's `iterate_dir_tree` priority.
    pub fn default_stream(&self) -> Option<&StreamEntry> {
        let want = if self.is_encrypted() {
            StreamType::EfsRpcRawData
        } else if self.is_reparse_point() {
            StreamType::ReparsePoint
        } else {
            StreamType::Data
        };
        self.streams
            .iter()
            .find(|s| s.name.is_none() && s.stream_type == want)
    }

    /// Returns the unnamed data stream (which may coexist with a `ReparsePoint` stream).
    pub fn unnamed_data_stream(&self) -> Option<&StreamEntry> {
        self.streams
            .iter()
            .find(|s| s.name.is_none() && s.stream_type == StreamType::Data)
    }

    /// Iterates all named alternate data streams.
    pub fn named_data_streams(&self) -> impl Iterator<Item = &StreamEntry> {
        self.streams.iter().filter(|s| s.is_named_data())
    }

    /// Parses any Windows Extended Attributes (`TAG_XATTRS`) attached to this inode.
    pub fn xattrs(&self) -> Result<Vec<XattrEntry>> {
        let mut all = Vec::new();
        for item in &self.tagged_items {
            if item.tag == TAG_XATTRS {
                all.extend(parse_xattrs(&item.data)?);
            }
        }
        Ok(all)
    }

    /// Returns the NTFS Object ID (`TAG_OBJECT_ID`), if present and non-null.
    pub fn object_id(&self) -> Option<ObjectId> {
        self.tagged_items
            .iter()
            .find(|item| item.tag == TAG_OBJECT_ID)
            .and_then(|item| parse_object_id(&item.data))
    }

    /// Returns POSIX ownership/mode metadata (`TAG_WIMLIB_UNIX_DATA`), if present.
    pub fn unix_data(&self) -> Option<UnixData> {
        self.tagged_items
            .iter()
            .find(|item| item.tag == TAG_WIMLIB_UNIX_DATA)
            .and_then(|item| parse_unix_data(&item.data))
    }
}

/// Arena node representing a directory entry in an image's tree.
#[derive(Debug, Clone)]
pub struct Dentry {
    pub name: Vec<u16>,
    pub short_name: Vec<u16>,
    pub inode_idx: usize,
    pub children: Vec<usize>,
}

/// Parsed image metadata resource: security table, arena directory tree, and fixed-up inodes.
#[derive(Debug, Clone)]
pub struct ImageMetadata {
    pub security_table: SecurityTable,
    pub inodes: Vec<Inode>,
    pub dentries: Vec<Dentry>,
    pub root: Option<usize>,
}

impl ImageMetadata {
    /// Parses a decompressed WIM image metadata resource buffer.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        let (security_table, root_offset) = SecurityTable::parse(buf)?;

        let mut builder = TreeBuilder {
            buf,
            dentries: Vec::new(),
            inodes: Vec::new(),
        };

        let root = builder.parse_root(root_offset)?;
        let mut meta = Self {
            security_table,
            inodes: builder.inodes,
            dentries: builder.dentries,
            root,
        };
        meta.fix_inodes();
        Ok(meta)
    }

    /// Traverses the dentry tree in pre-order (matching `wimlib-imagex dir` order), passing
    /// `(full_path, depth, dentry, inode)` to `f`.
    pub fn walk_preorder<F>(&self, mut f: F)
    where
        F: FnMut(&str, usize, &Dentry, &Inode),
    {
        let Some(root_idx) = self.root else {
            return;
        };
        enum Step {
            Enter(usize, usize),
            Exit(usize),
        }

        let mut path = String::from("/");
        let mut stack = Vec::with_capacity(64);
        stack.push(Step::Enter(root_idx, 0));

        while let Some(step) = stack.pop() {
            match step {
                Step::Enter(d_idx, depth) => {
                    let dentry = &self.dentries[d_idx];
                    let inode = &self.inodes[dentry.inode_idx];
                    if depth > 0 {
                        let saved_len = path.len();
                        if path.len() > 1 {
                            path.push('/');
                        }
                        push_utf16_display(&dentry.name, &mut path);
                        stack.push(Step::Exit(saved_len));
                    }
                    f(&path, depth, dentry, inode);
                    for &child_idx in dentry.children.iter().rev() {
                        stack.push(Step::Enter(child_idx, depth + 1));
                    }
                }
                Step::Exit(saved_len) => {
                    path.truncate(saved_len);
                }
            }
        }
    }

    fn fix_inodes(&mut self) {
        let Some(root_idx) = self.root else {
            self.inodes.clear();
            return;
        };

        // Pre-order traversal matching `dentry_tree_fix_inodes` (`src/inode_fixup.c`).
        let mut order = Vec::with_capacity(self.dentries.len());
        self.collect_preorder(root_idx, &mut order);

        let mut table: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut live = vec![false; self.inodes.len()];
        let mut has_inconsistency = false;
        let mut has_dir_hard_link = false;

        for d_idx in order {
            let cand_inode_idx = self.dentries[d_idx].inode_idx;
            let ino = self.inodes[cand_inode_idx].ino;
            if ino == 0 {
                live[cand_inode_idx] = true;
                continue;
            }

            let mut merged_into = None;
            if let Some(existing_list) = table.get(&ino) {
                let cand_hash = unnamed_data_hash(&self.inodes[cand_inode_idx]);
                let cand_is_dir = (self.inodes[cand_inode_idx].attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;

                for &existing_idx in existing_list {
                    let existing_hash = unnamed_data_hash(&self.inodes[existing_idx]);
                    if existing_hash != cand_hash {
                        has_inconsistency = true;
                        continue;
                    }
                    let existing_is_dir =
                        (self.inodes[existing_idx].attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    if cand_is_dir || existing_is_dir {
                        has_dir_hard_link = true;
                        continue;
                    }
                    merged_into = Some(existing_idx);
                    break;
                }
            }

            if let Some(existing_idx) = merged_into {
                self.dentries[d_idx].inode_idx = existing_idx;
                self.inodes[existing_idx].nlink += 1;
            } else {
                live[cand_inode_idx] = true;
                table.entry(ino).or_default().push(cand_inode_idx);
            }
        }

        // Compact dead preliminary inodes and normalize security IDs + inconsistent inode numbers.
        let sec_count = self.security_table.descriptors.len();
        let mut remap = vec![usize::MAX; self.inodes.len()];
        let mut compact = Vec::with_capacity(self.inodes.len());

        let old_inodes = std::mem::take(&mut self.inodes);
        for (old_idx, mut inode) in old_inodes.into_iter().enumerate() {
            if !live[old_idx] {
                continue;
            }
            if let Some(id) = inode.security_id
                && (id as usize) >= sec_count
            {
                inode.security_id = None;
            }
            if has_inconsistency || has_dir_hard_link {
                inode.ino = (compact.len() as u64) + 1;
            }
            remap[old_idx] = compact.len();
            compact.push(inode);
        }
        self.inodes = compact;
        for d in &mut self.dentries {
            d.inode_idx = remap[d.inode_idx];
        }
    }

    fn collect_preorder(&self, root_idx: usize, out: &mut Vec<usize>) {
        let mut stack = Vec::with_capacity(64);
        stack.push(root_idx);
        while let Some(d_idx) = stack.pop() {
            out.push(d_idx);
            for &child in self.dentries[d_idx].children.iter().rev() {
                stack.push(child);
            }
        }
    }
}

fn unnamed_data_hash(inode: &Inode) -> [u8; 20] {
    inode
        .unnamed_data_stream()
        .map(|s| s.hash)
        .unwrap_or([0u8; 20])
}

struct TreeBuilder<'a> {
    buf: &'a [u8],
    dentries: Vec<Dentry>,
    inodes: Vec<Inode>,
}

impl<'a> TreeBuilder<'a> {
    fn parse_root(&mut self, root_offset: usize) -> Result<Option<usize>> {
        let mut cur = root_offset;
        let Some(mut root_parsed) = self.read_one_dentry(&mut cur)? else {
            return Ok(None);
        };
        // Root dentry is always unnamed.
        root_parsed.name.clear();
        root_parsed.short_name.clear();

        if !root_parsed.inode.is_directory() {
            return Err(WimError::InvalidMetadata("root directory entry is not a directory"));
        }

        let subdir_offset = root_parsed.subdir_offset;
        let root_idx = self.push_dentry(root_parsed);
        if subdir_offset != 0 {
            self.populate_tree_iterative(root_idx, subdir_offset)?;
        }
        Ok(Some(root_idx))
    }

    fn populate_tree_iterative(&mut self, root_idx: usize, root_subdir_offset: u64) -> Result<()> {
        let mut stack: Vec<(usize, u64, usize)> = vec![(root_idx, root_subdir_offset, 0)];

        while let Some((parent_idx, subdir_offset, depth)) = stack.pop() {
            if depth >= MAX_DIR_DEPTH {
                return Err(WimError::InvalidMetadata(
                    "directory tree exceeds maximum depth (cycle?)",
                ));
            }
            let mut cur = usize::try_from(subdir_offset)
                .map_err(|_| WimError::InvalidMetadata("subdir_offset exceeds address space"))?;
            if cur > self.buf.len() {
                return Err(WimError::InvalidMetadata(
                    "subdir_offset past end of metadata resource",
                ));
            }

            let mut raw_children = Vec::new();
            while let Some(parsed) = self.read_one_dentry(&mut cur)? {
                if should_ignore_name(&parsed.name) {
                    continue;
                }
                raw_children.push(parsed);
            }

            // Collate siblings identically to wimlib (`$UpCase` insensitive first, then exact UTF-16LE),
            // keeping the first entry on exact case-sensitive duplicate sibling names.
            raw_children.sort_by(|a, b| cmp_utf16_wim(&a.name, &b.name));

            let mut children = Vec::with_capacity(raw_children.len());
            let mut pending_subdirs = Vec::new();
            let mut prev_name: Option<Vec<u16>> = None;
            for child in raw_children {
                if let Some(prev) = &prev_name
                    && *prev == child.name
                {
                    continue;
                }
                prev_name = Some(child.name.clone());

                let subdir_off = child.subdir_offset;
                let is_dir = child.inode.is_directory();
                let idx = self.push_dentry(child);
                if subdir_off != 0 && is_dir {
                    pending_subdirs.push((idx, subdir_off, depth + 1));
                }
                children.push(idx);
            }

            self.dentries[parent_idx].children = children;
            for item in pending_subdirs.into_iter().rev() {
                stack.push(item);
            }
        }

        Ok(())
    }

    fn push_dentry(&mut self, parsed: ParsedDentry) -> usize {
        let inode_idx = self.inodes.len();
        self.inodes.push(parsed.inode);
        let d_idx = self.dentries.len();
        self.dentries.push(Dentry {
            name: parsed.name,
            short_name: parsed.short_name,
            inode_idx,
            children: Vec::new(),
        });
        d_idx
    }

    fn read_one_dentry(&self, cur: &mut usize) -> Result<Option<ParsedDentry>> {
        let start = *cur;
        let rem = self
            .buf
            .len()
            .checked_sub(start)
            .ok_or(WimError::InvalidMetadata("dentry offset out of bounds"))?;
        if rem < 8 {
            return Err(WimError::InvalidMetadata(
                "truncated dentry length field",
            ));
        }

        let raw_len = u64::from_le_bytes(self.buf[start..start + 8].try_into().unwrap());
        let aligned_len_u64 = (raw_len + 7) & !7;
        if aligned_len_u64 <= 8 {
            *cur = start + 8;
            return Ok(None);
        }

        let len = usize::try_from(aligned_len_u64)
            .map_err(|_| WimError::InvalidMetadata("dentry length overflow"))?;
        if len < DENTRY_DISK_SIZE || len > rem {
            return Err(WimError::InvalidMetadata("invalid dentry length"));
        }

        let d = &self.buf[start..start + len];
        let attributes = u32::from_le_bytes(d[0x08..0x0C].try_into().unwrap());
        let raw_sec_id = i32::from_le_bytes(d[0x0C..0x10].try_into().unwrap());
        let security_id = if raw_sec_id == NO_SECURITY_ID || raw_sec_id < 0 {
            None
        } else {
            Some(raw_sec_id as u32)
        };
        let subdir_offset = u64::from_le_bytes(d[0x10..0x18].try_into().unwrap());
        let creation_time = u64::from_le_bytes(d[0x28..0x30].try_into().unwrap());
        let last_access_time = u64::from_le_bytes(d[0x30..0x38].try_into().unwrap());
        let last_write_time = u64::from_le_bytes(d[0x38..0x40].try_into().unwrap());
        let main_hash: [u8; 20] = d[0x40..0x54].try_into().unwrap();
        // Bytes 0x54..0x58 are `unknown_0x54`.

        let is_reparse = (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let (reparse_tag, rp_reserved, rp_flags, hard_link_group_id) = if is_reparse {
            (
                u32::from_le_bytes(d[0x58..0x5C].try_into().unwrap()),
                u16::from_le_bytes(d[0x5C..0x5E].try_into().unwrap()),
                u16::from_le_bytes(d[0x5E..0x60].try_into().unwrap()),
                0u64,
            )
        } else {
            (0, 0, 0, u64::from_le_bytes(d[0x58..0x60].try_into().unwrap()))
        };

        let num_extra_streams = u16::from_le_bytes(d[0x60..0x62].try_into().unwrap()) as usize;
        let short_name_nbytes = u16::from_le_bytes(d[0x62..0x64].try_into().unwrap()) as usize;
        let name_nbytes = u16::from_le_bytes(d[0x64..0x66].try_into().unwrap()) as usize;

        if (short_name_nbytes | name_nbytes) & 1 != 0 {
            return Err(WimError::InvalidMetadata("odd UTF-16LE filename byte length"));
        }

        // CRITICAL: On disk, long `name` precedes `short_name` starting at offset 0x66 (102).
        let mut pos = DENTRY_DISK_SIZE;
        let name_field_len = if name_nbytes != 0 { name_nbytes + 2 } else { 0 };
        let short_field_len = if short_name_nbytes != 0 { short_name_nbytes + 2 } else { 0 };
        let names_end = pos + name_field_len + short_field_len;
        if names_end > len {
            return Err(WimError::InvalidMetadata(
                "dentry filenames exceed dentry length",
            ));
        }

        let name = if name_nbytes != 0 {
            let units = decode_utf16_units(&d[pos..pos + name_nbytes]);
            pos += name_nbytes + 2;
            units
        } else {
            Vec::new()
        };

        let short_name = if short_name_nbytes != 0 {
            let units = decode_utf16_units(&d[pos..pos + short_name_nbytes]);
            pos += short_name_nbytes + 2;
            units
        } else {
            Vec::new()
        };
        debug_assert_eq!(pos, names_end);

        let extra_start = (names_end + 7) & !7;
        let tagged_items = if extra_start < len {
            parse_tagged_items(&d[extra_start..len])
        } else {
            Vec::new()
        };

        let mut cur_after = start + len;
        let mut streams = Vec::with_capacity(1 + num_extra_streams);
        streams.push(StreamEntry {
            name: None,
            hash: main_hash,
            stream_type: StreamType::Unknown,
        });

        let mut seen_extra_names: HashSet<Vec<u16>> = HashSet::new();
        for _ in 0..num_extra_streams {
            let srem = self
                .buf
                .len()
                .checked_sub(cur_after)
                .ok_or(WimError::InvalidMetadata("extra stream offset out of bounds"))?;
            if srem < EXTRA_STREAM_DISK_SIZE {
                return Err(WimError::InvalidMetadata("truncated extra stream entry"));
            }
            let s = &self.buf[cur_after..];
            let s_raw_len = u64::from_le_bytes(s[0x00..0x08].try_into().unwrap());
            let s_len = usize::try_from((s_raw_len + 7) & !7)
                .map_err(|_| WimError::InvalidMetadata("extra stream length overflow"))?;
            if s_len < EXTRA_STREAM_DISK_SIZE || s_len > srem {
                return Err(WimError::InvalidMetadata("invalid extra stream length"));
            }

            let s_hash: [u8; 20] = s[0x10..0x24].try_into().unwrap();
            let s_name_nbytes = u16::from_le_bytes(s[0x24..0x26].try_into().unwrap()) as usize;
            if s_name_nbytes & 1 != 0 || EXTRA_STREAM_DISK_SIZE + s_name_nbytes > s_len {
                return Err(WimError::InvalidMetadata("invalid extra stream name length"));
            }

            let s_name = if s_name_nbytes != 0 {
                let units = decode_utf16_units(&s[EXTRA_STREAM_DISK_SIZE..EXTRA_STREAM_DISK_SIZE + s_name_nbytes]);
                if units.contains(&0) {
                    return Err(WimError::InvalidMetadata("embedded NUL in extra stream name"));
                }
                if !seen_extra_names.insert(units.clone()) {
                    return Err(WimError::InvalidMetadata("duplicate extra stream name"));
                }
                Some(units)
            } else {
                None
            };

            streams.push(StreamEntry {
                name: s_name,
                hash: s_hash,
                stream_type: StreamType::Unknown,
            });
            cur_after += s_len;
        }

        assign_stream_types(attributes, &mut streams);
        *cur = cur_after;

        Ok(Some(ParsedDentry {
            name,
            short_name,
            subdir_offset,
            inode: Inode {
                attributes,
                security_id,
                creation_time,
                last_access_time,
                last_write_time,
                ino: hard_link_group_id,
                nlink: 1,
                reparse_tag,
                rp_reserved,
                rp_flags,
                streams,
                tagged_items,
            },
        }))
    }
}

struct ParsedDentry {
    name: Vec<u16>,
    short_name: Vec<u16>,
    subdir_offset: u64,
    inode: Inode,
}

fn assign_stream_types(attributes: u32, streams: &mut [StreamEntry]) {
    if (attributes & FILE_ATTRIBUTE_ENCRYPTED) != 0 {
        for s in streams.iter_mut() {
            if s.name.is_none() && s.hash != [0u8; 20] {
                s.stream_type = StreamType::EfsRpcRawData;
                break;
            }
        }
        return;
    }

    let is_reparse = (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    let mut found_reparse = false;
    let mut found_unnamed_data = false;

    for (i, s) in streams.iter_mut().enumerate() {
        if s.name.is_some() {
            s.stream_type = StreamType::Data;
        } else if i != 0 || s.hash != [0u8; 20] {
            if is_reparse && !found_reparse {
                found_reparse = true;
                s.stream_type = StreamType::ReparsePoint;
            } else if !found_unnamed_data {
                found_unnamed_data = true;
                s.stream_type = StreamType::Data;
            }
        }
    }

    if !found_reparse && !found_unnamed_data && !streams.is_empty() {
        streams[0].stream_type = if is_reparse {
            StreamType::ReparsePoint
        } else {
            StreamType::Data
        };
    }
}

fn should_ignore_name(name: &[u16]) -> bool {
    if name.is_empty() {
        return true;
    }
    if name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16] {
        return true;
    }
    name.contains(&0)
}

fn decode_utf16_units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

/// Converts UTF-16 code units to a Rust display string (lossy on unpaired surrogates).
pub fn utf16_to_display(units: &[u16]) -> String {
    let mut out = String::with_capacity(units.len());
    push_utf16_display(units, &mut out);
    out
}

fn push_utf16_display(units: &[u16], out: &mut String) {
    for r in char::decode_utf16(units.iter().copied()) {
        out.push(r.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
}

/// Converts a Windows FILETIME (100-ns intervals since 1601-01-01 UTC) to Unix `(secs, nsec)`.
///
/// Returns `None` when `ft == 0` (timestamp unset).
pub fn filetime_to_unix_timespec(ft: u64) -> Option<(i64, i64)> {
    const TICKS_PER_SEC: i128 = 10_000_000;
    const EPOCH_DIFF_TICKS: i128 = 116_444_736_000_000_000;
    if ft == 0 {
        return None;
    }
    let ticks = (ft as i128) - EPOCH_DIFF_TICKS;
    let secs = ticks.div_euclid(TICKS_PER_SEC) as i64;
    let nsec = (ticks.rem_euclid(TICKS_PER_SEC) * 100) as i64;
    Some((secs, nsec))
}

/// Returns `true` if `name` is a safe single filename component on Unix.
pub fn is_valid_dentry_component_unix(name: &[u16]) -> bool {
    !should_ignore_name(name) && !name.contains(&(b'/' as u16))
}

/// Returns `true` if `name` is a valid filename component on Windows/NTFS.
pub fn is_valid_dentry_component_windows(name: &[u16]) -> bool {
    if should_ignore_name(name) {
        return false;
    }
    !name.iter().any(|&u| {
        u < 0x20
            || matches!(
                u as u8,
                b'\\' | b'/' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'
            ) && u < 128
    })
}

/// Returns `true` if `name` strictly fits DOS 8.3 syntax, meaning NTFS will never
/// auto-generate a separate 8.3 short name (`$FILE_NAME` DOS entry) on file/dir creation.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn ntfs_never_generates_short_name(name: &[u16]) -> bool {
    #[inline]
    fn is_valid_dos_83_char(c: u16) -> bool {
        if c > 0x7F {
            return false;
        }
        matches!(
            c as u8,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'!'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'-'
                | b'@'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'}'
                | b'~'
        )
    }

    if name.is_empty() || name.len() > 12 {
        return false;
    }

    let mut dot_pos: Option<usize> = None;
    for (idx, &ch) in name.iter().enumerate() {
        if ch == b'.' as u16 {
            if dot_pos.is_some() {
                return false;
            }
            dot_pos = Some(idx);
        } else if !is_valid_dos_83_char(ch) {
            return false;
        }
    }

    match dot_pos {
        None => name.len() <= 8,
        Some(pos) => {
            let base_len = pos;
            let ext_len = name.len() - pos - 1;
            (1..=8).contains(&base_len) && (1..=3).contains(&ext_len)
        }
    }
}

/// Returns `true` if two UTF-16LE filenames are equal under NTFS `$UpCase` case-folding.
pub fn eq_utf16_ci(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let up = upcase_table();
    for i in 0..a.len() {
        if up[a[i] as usize] != up[b[i] as usize] {
            return false;
        }
    }
    true
}

/// Compares two UTF-16LE filenames using wimlib's exact NTFS `$UpCase` collation order.
pub fn cmp_utf16_wim(a: &[u16], b: &[u16]) -> Ordering {
    let up = upcase_table();
    let n = a.len().min(b.len());

    for i in 0..n {
        let ca = up[a[i] as usize];
        let cb = up[b[i] as usize];
        if ca != cb {
            return ca.cmp(&cb);
        }
    }
    match a.len().cmp(&b.len()) {
        Ordering::Equal => {}
        ord => return ord,
    }

    for i in 0..n {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

fn upcase_table() -> &'static [u16; 65_536] {
    static UPCASE: OnceLock<Box<[u16; 65_536]>> = OnceLock::new();
    UPCASE.get_or_init(|| {
        // Windows 10 NTFS `$UpCase` table compressed identically to `wimlib/src/encoding.c:294-364`.
        const COMPRESSED: &[u16] = &[
            0x0000, 0x0000, 0x0060, 0x0000, 0x0000, 0xffe0, 0x0019, 0x0061,
            0x0061, 0x0000, 0x001b, 0x005d, 0x0008, 0x0060, 0x0000, 0x0079,
            0x0000, 0x0000, 0x0000, 0xffff, 0x002f, 0x0100, 0x0002, 0x0000,
            0x0007, 0x012b, 0x0011, 0x0121, 0x002f, 0x0103, 0x0006, 0x0101,
            0x0000, 0x00c3, 0x0006, 0x0131, 0x0007, 0x012e, 0x0004, 0x0000,
            0x0003, 0x012f, 0x0000, 0x0061, 0x0004, 0x0130, 0x0000, 0x00a3,
            0x0003, 0x0000, 0x0000, 0x0082, 0x000b, 0x0131, 0x0006, 0x0189,
            0x0008, 0x012f, 0x0007, 0x012e, 0x0000, 0x0038, 0x0006, 0x0000,
            0x0000, 0xfffe, 0x0007, 0x01c4, 0x000f, 0x0101, 0x0000, 0xffb1,
            0x0015, 0x011e, 0x0004, 0x01cc, 0x002a, 0x0149, 0x0014, 0x0149,
            0x0007, 0x0000, 0x0009, 0x018c, 0x000b, 0x0138, 0x0000, 0x2a1f,
            0x0000, 0x2a1c, 0x0000, 0x0000, 0x0000, 0xff2e, 0x0000, 0xff32,
            0x0000, 0x0000, 0x0000, 0xff33, 0x0000, 0xff33, 0x0000, 0x0000,
            0x0000, 0xff36, 0x0000, 0x0000, 0x0000, 0xff35, 0x0004, 0x0000,
            0x0002, 0x0257, 0x0000, 0x0000, 0x0000, 0xff31, 0x0004, 0x0000,
            0x0000, 0xff2f, 0x0000, 0xff2d, 0x0000, 0x0000, 0x0000, 0x29f7,
            0x0003, 0x0000, 0x0002, 0x0269, 0x0000, 0x29fd, 0x0000, 0xff2b,
            0x0002, 0x0000, 0x0000, 0xff2a, 0x0007, 0x0000, 0x0000, 0x29e7,
            0x0002, 0x0000, 0x0000, 0xff26, 0x0005, 0x027e, 0x0003, 0x027e,
            0x0000, 0xffbb, 0x0000, 0xff27, 0x0000, 0xff27, 0x0000, 0xffb9,
            0x0005, 0x0000, 0x0000, 0xff25, 0x0065, 0x007b, 0x0079, 0x0293,
            0x0008, 0x012d, 0x0003, 0x019c, 0x0002, 0x037b, 0x002e, 0x0000,
            0x0000, 0xffda, 0x0000, 0xffdb, 0x0002, 0x03ad, 0x0012, 0x0060,
            0x000a, 0x0060, 0x0000, 0xffc0, 0x0000, 0xffc1, 0x0000, 0xffc1,
            0x0008, 0x0000, 0x0000, 0xfff8, 0x001a, 0x0118, 0x0000, 0x0007,
            0x0008, 0x018d, 0x0009, 0x0233, 0x0046, 0x0035, 0x0006, 0x0061,
            0x0000, 0xffb0, 0x000f, 0x0450, 0x0025, 0x010e, 0x000a, 0x036b,
            0x0032, 0x048b, 0x000e, 0x0100, 0x0000, 0xfff1, 0x0037, 0x048a,
            0x0026, 0x0465, 0x0034, 0x0000, 0x0000, 0xffd0, 0x0025, 0x0561,
            0x00de, 0x0293, 0x1714, 0x0587, 0x0000, 0x8a04, 0x0003, 0x0000,
            0x0000, 0x0ee6, 0x0087, 0x02ee, 0x0092, 0x1e01, 0x0069, 0x1df7,
            0x0000, 0x0008, 0x0007, 0x1f00, 0x0008, 0x0000, 0x000e, 0x1f02,
            0x0008, 0x1f0e, 0x0010, 0x1f06, 0x001a, 0x1f06, 0x0002, 0x1f0f,
            0x0007, 0x1f50, 0x0017, 0x1f19, 0x0000, 0x004a, 0x0000, 0x004a,
            0x0000, 0x0056, 0x0003, 0x1f72, 0x0000, 0x0064, 0x0000, 0x0064,
            0x0000, 0x0080, 0x0000, 0x0080, 0x0000, 0x0070, 0x0000, 0x0070,
            0x0000, 0x007e, 0x0000, 0x007e, 0x0028, 0x1f1e, 0x000c, 0x1f06,
            0x0000, 0x0000, 0x0000, 0x0009, 0x000f, 0x0000, 0x000d, 0x1fb3,
            0x000d, 0x1f44, 0x0008, 0x1fcd, 0x0006, 0x03f2, 0x0015, 0x1fbb,
            0x014e, 0x0587, 0x0000, 0xffe4, 0x0021, 0x0000, 0x0000, 0xfff0,
            0x000f, 0x2170, 0x000a, 0x0238, 0x0346, 0x0587, 0x0000, 0xffe6,
            0x0019, 0x24d0, 0x0746, 0x0587, 0x0026, 0x0561, 0x000b, 0x057e,
            0x0004, 0x012f, 0x0000, 0xd5d5, 0x0000, 0xd5d8, 0x000c, 0x022e,
            0x000e, 0x03f8, 0x006e, 0x1e33, 0x0011, 0x0000, 0x0000, 0xe3a0,
            0x0025, 0x2d00, 0x17f2, 0x0587, 0x6129, 0x2d26, 0x002e, 0x0201,
            0x002a, 0x1def, 0x0098, 0xa5b7, 0x0040, 0x1dff, 0x000e, 0x0368,
            0x000d, 0x022b, 0x034c, 0x2184, 0x5469, 0x2d26, 0x007f, 0x0061,
            0x0040, 0x0000,
        ];

        let mut table = vec![0u16; 65_536].into_boxed_slice();
        let mut p = 0usize;
        let mut i = 0usize;
        while i < 65_536 {
            let length = COMPRESSED[p] as usize;
            let src_pos = COMPRESSED[p + 1];
            p += 2;
            if length == 0 {
                table[i] = src_pos;
                i += 1;
            } else {
                let mut src = src_pos as usize;
                for _ in 0..length {
                    table[i] = table[src];
                    i += 1;
                    src += 1;
                }
            }
        }
        for (idx, val) in table.iter_mut().enumerate() {
            *val = val.wrapping_add(idx as u16);
        }
        table.try_into().unwrap()
    })
}

#[cfg(test)]
mod tests {
    use super::ntfs_never_generates_short_name;

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn ntfs_83_predicate_valid_names() {
        for name in [
            "A",
            "a",
            "FOO",
            "System32",
            "notepad.exe",
            "12345678.123",
            "a!#$%&'-.@^_",
            "a`{}~.txt",
            "x.y",
        ] {
            assert!(ntfs_never_generates_short_name(&u16s(name)), "expected valid 8.3: {name}");
        }
    }

    #[test]
    fn ntfs_83_predicate_invalid_names() {
        for name in [
            "",
            "Program Files",
            "123456789.txt",
            "123456789",
            "file.html",
            ".hidden",
            "foo.",
            "a.b.c",
            "a+b.txt",
            "a,b.txt",
            "a;b.txt",
            "a=b.txt",
            "a[b].txt",
            "café.txt",
            "foo\u{001F}.txt",
        ] {
            assert!(!ntfs_never_generates_short_name(&u16s(name)), "expected non-8.3: {name}");
        }
    }
}
