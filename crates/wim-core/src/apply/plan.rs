use std::collections::{BTreeMap, HashMap};

use crate::WimArchive;
use crate::blob_table::BlobRef;
use crate::error::{Result, WimError};
use crate::header::WIM_HDR_FLAG_RP_FIX;
use crate::metadata::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, ImageMetadata, eq_utf16_ci,
    is_valid_dentry_component_unix, is_valid_dentry_component_windows, utf16_to_display,
};
use crate::resource::ResourceSpec;
use crate::tagged_items::{TAG_WIMLIB_LINUX_XATTRS, TAG_XATTRS};

use super::{ApplyOptions, ApplyWarnings};

/// Target filesystem / OS capabilities queried before building an [`ApplyPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportedFeatures {
    pub case_sensitive_filenames: bool,
    pub windows_filename_rules: bool,
    pub hard_links: bool,
    pub named_data_streams: bool,
    pub reparse_points: bool,
    pub symlink_reparse_points: bool,
    pub directory_reparse_points: bool,
    pub security_descriptors: bool,
    pub dos_attributes: bool,
    pub short_names: bool,
    pub sparse_files: bool,
    pub ntfs_compression: bool,
    pub object_ids: bool,
    pub windows_xattrs: bool,
    pub linux_xattrs: bool,
    pub unix_data: bool,
    pub efs: bool,
    pub timestamps: bool,
}

/// A single extracted directory or file alias in top-down pre-order.
#[derive(Debug, Clone)]
pub struct PlannedDentry {
    pub dentry_idx: usize,
    pub inode_idx: usize,
    pub depth: usize,
    pub parent_plan_idx: Option<usize>,
    pub name_utf16: Vec<u16>,
    pub short_name: Vec<u16>,
    pub rel_path_utf16: Vec<u16>,
    pub rel_path_unix: String,
}

/// Stream destination type attached to an inode target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetStreamKind {
    UnnamedData,
    NamedData(Vec<u16>),
    ReparsePoint,
    EfsRawData,
}

/// Extracted inode destination referencing one deduplicated blob.
#[derive(Debug, Clone)]
pub struct StreamTarget {
    pub inode_idx: usize,
    pub primary_plan_idx: usize,
    pub alias_plan_idxs: Vec<usize>,
    pub kind: TargetStreamKind,
}

/// Non-solid blob extraction job sorted by archive file offset.
#[derive(Debug, Clone)]
pub struct NonSolidJob {
    pub blob_idx: usize,
    pub spec: ResourceSpec,
    pub hash: [u8; 20],
    pub targets: Vec<StreamTarget>,
}

/// Single blob inside a solid resource extraction plan, sorted by `(offset_in_res, size)`.
#[derive(Debug, Clone)]
pub struct SolidBlobJob {
    pub blob_idx: usize,
    pub offset_in_res: u64,
    pub size: u64,
    pub hash: [u8; 20],
    pub targets: Vec<StreamTarget>,
}

/// Per-solid-resource extraction schedule and active chunk filter mask.
#[derive(Debug, Clone)]
pub struct SolidResourcePlan {
    pub resource_id: usize,
    pub spec: ResourceSpec,
    pub blobs: Vec<SolidBlobJob>,
    pub needed_chunks: Vec<bool>,
}

/// Complete, pre-validated extraction plan for a single WIM image.
#[derive(Debug, Clone)]
pub struct ApplyPlan {
    pub effective_rpfix: bool,
    pub root_inode_idx: Option<usize>,
    pub planned_dentries: Vec<PlannedDentry>,
    pub inode_aliases: Vec<Vec<usize>>,
    pub inode_primary_alias: Vec<Option<usize>>,
    pub dir_plan_idxs: Vec<usize>,
    pub nondir_inodes: Vec<usize>,
    pub empty_nondir_inodes: Vec<usize>,
    pub empty_reparse_dentries: Vec<usize>,
    pub empty_ads: Vec<(usize, Vec<u16>)>,
    pub non_solid_jobs: Vec<NonSolidJob>,
    pub solid_resources: Vec<SolidResourcePlan>,
    pub warnings: ApplyWarnings,
}

impl ApplyPlan {
    /// Plans image extraction from `metadata` against `features` and `options`.
    pub fn build(
        archive: &WimArchive,
        metadata: &ImageMetadata,
        features: SupportedFeatures,
        options: &ApplyOptions,
    ) -> Result<Self> {
        Self::build_from_parts(
            archive.header.flags,
            &archive.blob_table,
            metadata,
            features,
            options,
        )
    }

    /// Plans image extraction directly from `header_flags` and `blob_table`.
    pub fn build_from_parts(
        header_flags: u32,
        blob_table: &crate::blob_table::BlobTable,
        metadata: &ImageMetadata,
        features: SupportedFeatures,
        options: &ApplyOptions,
    ) -> Result<Self> {
        let effective_rpfix =
            options.rpfix.unwrap_or((header_flags & WIM_HDR_FLAG_RP_FIX) != 0);

        let mut warnings = ApplyWarnings::default();
        if options.preserve_timestamps && !features.timestamps {
            if options.strict_timestamps {
                return Err(WimError::UnsupportedFeature(
                    "target filesystem does not support timestamps".into(),
                ));
            }
            warnings.timestamps_unsupported = true;
        }

        let mut planned_dentries = Vec::new();
        let mut dir_plan_idxs = Vec::new();
        let mut root_inode_idx = None;

        if let Some(root_idx) = metadata.root {
            root_inode_idx = Some(metadata.dentries[root_idx].inode_idx);
            let mut stack: Vec<(usize, usize, Option<usize>, Vec<u16>, String)> = Vec::new();
            let root = &metadata.dentries[root_idx];
            collect_valid_children(
                root,
                1,
                None,
                &[],
                "",
                metadata,
                features,
                &mut warnings,
                &mut stack,
            );

            while let Some((d_idx, depth, parent_plan_idx, rel_u16, rel_unix)) = stack.pop() {
                let dentry = &metadata.dentries[d_idx];
                let inode = &metadata.inodes[dentry.inode_idx];
                let plan_idx = planned_dentries.len();
                let is_dir_entry = is_dir_for_target(inode, features);

                if !options.no_short_names && !dentry.short_name.is_empty() && !features.short_names {
                    if options.strict_short_names {
                        return Err(WimError::UnsupportedFeature(
                            "target does not support 8.3 short names".into(),
                        ));
                    }
                    warnings.short_names_ignored += 1;
                }

                planned_dentries.push(PlannedDentry {
                    dentry_idx: d_idx,
                    inode_idx: dentry.inode_idx,
                    depth,
                    parent_plan_idx,
                    name_utf16: dentry.name.clone(),
                    short_name: if options.no_short_names {
                        Vec::new()
                    } else {
                        dentry.short_name.clone()
                    },
                    rel_path_utf16: rel_u16.clone(),
                    rel_path_unix: rel_unix.clone(),
                });

                if is_dir_entry {
                    dir_plan_idxs.push(plan_idx);
                    collect_valid_children(
                        dentry,
                        depth + 1,
                        Some(plan_idx),
                        &rel_u16,
                        &rel_unix,
                        metadata,
                        features,
                        &mut warnings,
                        &mut stack,
                    );
                }
            }
        }

        let num_inodes = metadata.inodes.len();
        let mut inode_aliases = vec![Vec::new(); num_inodes];
        let mut seen_inode = vec![false; num_inodes];
        let mut dir_inodes = Vec::with_capacity(dir_plan_idxs.len());
        let mut nondir_inodes = Vec::new();

        for (plan_idx, pd) in planned_dentries.iter().enumerate() {
            inode_aliases[pd.inode_idx].push(plan_idx);
            let inode = &metadata.inodes[pd.inode_idx];
            let is_dir = is_dir_for_target(inode, features);
            if !seen_inode[pd.inode_idx] {
                seen_inode[pd.inode_idx] = true;
                if is_dir {
                    dir_inodes.push(pd.inode_idx);
                } else {
                    nondir_inodes.push(pd.inode_idx);
                }
            }
        }

        let mut inode_primary_alias = vec![None; num_inodes];
        for (inode_idx, aliases) in inode_aliases.iter().enumerate() {
            if aliases.is_empty() {
                continue;
            }
            let primary = if features.short_names && !options.no_short_names {
                aliases
                    .iter()
                    .copied()
                    .find(|&pi| !planned_dentries[pi].short_name.is_empty())
                    .unwrap_or(aliases[0])
            } else {
                aliases[0]
            };
            inode_primary_alias[inode_idx] = Some(primary);
        }

        let mut empty_nondir_inodes = Vec::new();
        let mut empty_reparse_dentries = Vec::new();
        let mut empty_ads = Vec::new();

        let mut non_solid_targets: HashMap<usize, Vec<StreamTarget>> = HashMap::new();
        let mut solid_targets: BTreeMap<(usize, usize), Vec<StreamTarget>> = BTreeMap::new();

        let active_inodes = dir_inodes
            .iter()
            .copied()
            .chain(nondir_inodes.iter().copied());

        for inode_idx in active_inodes {
            let inode = &metadata.inodes[inode_idx];
            let primary_plan_idx = inode_primary_alias[inode_idx].unwrap();
            let alias_plan_idxs = inode_aliases[inode_idx].clone();
            let is_dir = is_dir_for_target(inode, features);

            if !options.no_acls && inode.security_id.is_some() && !features.security_descriptors {
                if options.strict_acls && !options.unix_data {
                    return Err(WimError::UnsupportedFeature(
                        "target does not support Windows security descriptors".into(),
                    ));
                }
                warnings.security_descriptors_ignored += 1;
            }
            if inode.is_sparse() && !features.sparse_files {
                warnings.sparse_files_ignored += 1;
            }
            if inode.is_compressed() && !features.ntfs_compression {
                warnings.compressed_files_ignored += 1;
            }
            if (inode.attributes & !(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_ARCHIVE)) != 0
                && !features.dos_attributes
            {
                warnings.dos_attributes_ignored += 1;
            }
            if inode.object_id().is_some() && !features.object_ids {
                warnings.object_ids_ignored += 1;
            }
            let has_win_xattr = inode
                .tagged_items
                .iter()
                .any(|t| t.tag == TAG_XATTRS && t.data.len() >= 6);
            let has_old_linux_xattr = inode
                .tagged_items
                .iter()
                .any(|t| t.tag == TAG_WIMLIB_LINUX_XATTRS && t.data.len() >= 12);
            if (has_win_xattr && !features.windows_xattrs && !features.linux_xattrs)
                || (has_old_linux_xattr && !features.linux_xattrs)
            {
                warnings.xattrs_ignored += 1;
            }

            if inode.is_encrypted() {
                if !features.efs {
                    warnings.efs_ignored += 1;
                    if !is_dir {
                        empty_nondir_inodes.push(inode_idx);
                    }
                    continue;
                }
                if let Some(efs) = inode.efs_stream() {
                    if efs.hash == [0u8; 20] {
                        if !is_dir {
                            empty_nondir_inodes.push(inode_idx);
                        }
                    } else {
                        push_blob_target(
                            blob_table,
                            efs.hash,
                            StreamTarget {
                                inode_idx,
                                primary_plan_idx,
                                alias_plan_idxs,
                                kind: TargetStreamKind::EfsRawData,
                            },
                            &mut non_solid_targets,
                            &mut solid_targets,
                        )?;
                    }
                } else if !is_dir {
                    empty_nondir_inodes.push(inode_idx);
                }
                continue;
            }

            let mut extracted_reparse = false;
            if inode.is_reparse_point() {
                let want_reparse = features.reparse_points
                    || (features.symlink_reparse_points && inode.is_symlink_or_junction());
                if want_reparse {
                    extracted_reparse = true;
                    match inode.reparse_stream() {
                        Some(rp) if rp.hash != [0u8; 20] => {
                            push_blob_target(
                                blob_table,
                                rp.hash,
                                StreamTarget {
                                    inode_idx,
                                    primary_plan_idx,
                                    alias_plan_idxs: alias_plan_idxs.clone(),
                                    kind: TargetStreamKind::ReparsePoint,
                                },
                                &mut non_solid_targets,
                                &mut solid_targets,
                            )?;
                        }
                        _ => {
                            empty_reparse_dentries.push(primary_plan_idx);
                        }
                    }
                } else {
                    if options.strict_symlinks && inode.is_symlink_or_junction() {
                        return Err(WimError::UnsupportedFeature(
                            "target does not support symbolic link reparse points".into(),
                        ));
                    }
                    warnings.other_reparse_points_ignored += 1;
                }
            }

            let allow_unnamed_data =
                !is_dir && !(inode.is_symlink_or_junction() && !features.reparse_points);
            if allow_unnamed_data {
                match inode.unnamed_data_stream() {
                    Some(st) if st.hash != [0u8; 20] => {
                        push_blob_target(
                            blob_table,
                            st.hash,
                            StreamTarget {
                                inode_idx,
                                primary_plan_idx,
                                alias_plan_idxs: alias_plan_idxs.clone(),
                                kind: TargetStreamKind::UnnamedData,
                            },
                            &mut non_solid_targets,
                            &mut solid_targets,
                        )?;
                    }
                    _ => {
                        if !extracted_reparse || features.reparse_points {
                            empty_nondir_inodes.push(inode_idx);
                        }
                    }
                }
            }

            for st in inode.named_data_streams() {
                if !features.named_data_streams {
                    warnings.named_streams_ignored += 1;
                    continue;
                }
                let stream_name = st.name.clone().unwrap_or_default();
                if st.hash == [0u8; 20] {
                    empty_ads.push((primary_plan_idx, stream_name));
                } else {
                    push_blob_target(
                        blob_table,
                        st.hash,
                        StreamTarget {
                            inode_idx,
                            primary_plan_idx,
                            alias_plan_idxs: alias_plan_idxs.clone(),
                            kind: TargetStreamKind::NamedData(stream_name),
                        },
                        &mut non_solid_targets,
                        &mut solid_targets,
                    )?;
                }
            }
        }

        let mut non_solid_jobs = Vec::with_capacity(non_solid_targets.len());
        for (blob_idx, targets) in non_solid_targets {
            let entry = &blob_table.non_solid_blobs[blob_idx];
            non_solid_jobs.push(NonSolidJob {
                blob_idx,
                spec: entry.spec,
                hash: entry.hash,
                targets,
            });
        }
        non_solid_jobs.sort_by_key(|j| (j.spec.offset_in_wim, j.blob_idx));

        let mut per_solid_blobs: BTreeMap<usize, Vec<SolidBlobJob>> = BTreeMap::new();
        for ((resource_id, blob_idx), targets) in solid_targets {
            let sres = &blob_table.solid_resources[resource_id];
            let entry = &sres.blobs[blob_idx];
            per_solid_blobs
                .entry(resource_id)
                .or_default()
                .push(SolidBlobJob {
                    blob_idx,
                    offset_in_res: entry.offset_in_res,
                    size: entry.size,
                    hash: entry.hash,
                    targets,
                });
        }

        let mut solid_resources = Vec::with_capacity(per_solid_blobs.len());
        for (resource_id, mut blobs) in per_solid_blobs {
            let spec = blob_table.solid_resources[resource_id].spec;
            blobs.sort_by_key(|b| (b.offset_in_res, b.size, b.blob_idx));
            let num_chunks = spec.num_chunks() as usize;
            let mut needed_chunks = vec![false; num_chunks];
            if num_chunks > 0 {
                let cs = spec.chunk_size as u64;
                for b in &blobs {
                    if b.size == 0 {
                        continue;
                    }
                    let first = (b.offset_in_res / cs) as usize;
                    let last = ((b.offset_in_res + b.size - 1) / cs) as usize;
                    for slot in &mut needed_chunks[first..=last.min(num_chunks - 1)] {
                        *slot = true;
                    }
                }
            }
            solid_resources.push(SolidResourcePlan {
                resource_id,
                spec,
                blobs,
                needed_chunks,
            });
        }

        Ok(Self {
            effective_rpfix,
            root_inode_idx,
            planned_dentries,
            inode_aliases,
            inode_primary_alias,
            dir_plan_idxs,
            nondir_inodes,
            empty_nondir_inodes,
            empty_reparse_dentries,
            empty_ads,
            non_solid_jobs,
            solid_resources,
            warnings,
        })
    }
}

fn is_dir_for_target(inode: &crate::metadata::Inode, features: SupportedFeatures) -> bool {
    if features.directory_reparse_points {
        inode.has_directory_attr()
    } else {
        inode.has_directory_attr() && !inode.is_symlink_or_junction()
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_valid_children(
    parent: &crate::metadata::Dentry,
    depth: usize,
    parent_plan_idx: Option<usize>,
    parent_u16: &[u16],
    parent_unix: &str,
    metadata: &ImageMetadata,
    features: SupportedFeatures,
    warnings: &mut ApplyWarnings,
    stack: &mut Vec<(usize, usize, Option<usize>, Vec<u16>, String)>,
) {
    let mut accepted: Vec<(usize, usize, Option<usize>, Vec<u16>, String)> =
        Vec::with_capacity(parent.children.len());
    let mut last_accepted_name: Option<&[u16]> = None;

    for &child_idx in &parent.children {
        let child = &metadata.dentries[child_idx];
        let valid = if features.windows_filename_rules {
            is_valid_dentry_component_windows(&child.name)
        } else {
            is_valid_dentry_component_unix(&child.name)
        };
        if !valid {
            warnings.invalid_names_skipped += 1;
            continue;
        }

        if !features.case_sensitive_filenames {
            if let Some(prev) = last_accepted_name {
                if eq_utf16_ci(prev, &child.name) {
                    warnings.case_conflicts_skipped += 1;
                    continue;
                }
            }
        }
        last_accepted_name = Some(&child.name);

        let mut rel_u16 = Vec::with_capacity(
            parent_u16.len() + child.name.len() + usize::from(!parent_u16.is_empty()),
        );
        if !parent_u16.is_empty() {
            rel_u16.extend_from_slice(parent_u16);
            rel_u16.push(b'\\' as u16);
        }
        rel_u16.extend_from_slice(&child.name);

        let comp = utf16_to_display(&child.name);
        let mut rel_unix = String::with_capacity(
            parent_unix.len() + comp.len() + usize::from(!parent_unix.is_empty()),
        );
        if !parent_unix.is_empty() {
            rel_unix.push_str(parent_unix);
            rel_unix.push('/');
        }
        rel_unix.push_str(&comp);

        accepted.push((child_idx, depth, parent_plan_idx, rel_u16, rel_unix));
    }

    // Push in reverse order so the LIFO stack yields forward collation order.
    for item in accepted.into_iter().rev() {
        stack.push(item);
    }
}

fn push_blob_target(
    blob_table: &crate::blob_table::BlobTable,
    hash: [u8; 20],
    target: StreamTarget,
    non_solid: &mut HashMap<usize, Vec<StreamTarget>>,
    solid: &mut BTreeMap<(usize, usize), Vec<StreamTarget>>,
) -> Result<()> {
    let Some(bref) = blob_table.lookup_by_hash(&hash) else {
        return Err(WimError::BlobNotFound {
            hash,
            context: format!("inode #{}", target.inode_idx),
        });
    };
    match bref {
        BlobRef::NonSolid(blob_idx) => {
            non_solid.entry(blob_idx).or_default().push(target);
        }
        BlobRef::Solid {
            resource_id,
            blob_idx,
        } => {
            solid.entry((resource_id, blob_idx)).or_default().push(target);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_table::BlobTable;
    use crate::metadata::{Dentry, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, Inode};
    use crate::security::SecurityTable;

    fn mk_inode(attrs: u32) -> Inode {
        Inode {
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
        }
    }

    #[test]
    fn plan_sets_parent_plan_idx_across_nested_tree() {
        let meta = ImageMetadata {
            security_table: SecurityTable::default(),
            inodes: vec![
                mk_inode(FILE_ATTRIBUTE_DIRECTORY),
                mk_inode(FILE_ATTRIBUTE_DIRECTORY),
                mk_inode(FILE_ATTRIBUTE_DIRECTORY),
                mk_inode(FILE_ATTRIBUTE_NORMAL),
                mk_inode(FILE_ATTRIBUTE_NORMAL),
            ],
            dentries: vec![
                Dentry {
                    name: Vec::new(),
                    short_name: Vec::new(),
                    inode_idx: 0,
                    children: vec![1, 4],
                },
                Dentry {
                    name: "Windows".encode_utf16().collect(),
                    short_name: Vec::new(),
                    inode_idx: 1,
                    children: vec![2],
                },
                Dentry {
                    name: "System32".encode_utf16().collect(),
                    short_name: Vec::new(),
                    inode_idx: 2,
                    children: vec![3],
                },
                Dentry {
                    name: "ntdll.dll".encode_utf16().collect(),
                    short_name: Vec::new(),
                    inode_idx: 3,
                    children: Vec::new(),
                },
                Dentry {
                    name: "bootmgr".encode_utf16().collect(),
                    short_name: Vec::new(),
                    inode_idx: 4,
                    children: Vec::new(),
                },
            ],
            root: Some(0),
        };
        let features = SupportedFeatures {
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
        let empty_blobs = BlobTable {
            solid_resources: Vec::new(),
            non_solid_blobs: Vec::new(),
            metadata_blob_indices: Vec::new(),
            hash_index: HashMap::new(),
            total_blob_entries_on_disk: 0,
            duplicate_blobs_skipped: 0,
        };
        let plan = ApplyPlan::build_from_parts(
            0,
            &empty_blobs,
            &meta,
            features,
            &ApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(plan.planned_dentries.len(), 4);

        let find = |name: &str| {
            plan.planned_dentries
                .iter()
                .position(|pd| pd.rel_path_unix == name)
                .unwrap()
        };
        let i_win = find("Windows");
        let i_sys32 = find("Windows/System32");
        let i_ntdll = find("Windows/System32/ntdll.dll");
        let i_bootmgr = find("bootmgr");

        assert_eq!(plan.planned_dentries[i_win].depth, 1);
        assert_eq!(plan.planned_dentries[i_win].parent_plan_idx, None);
        assert_eq!(plan.planned_dentries[i_bootmgr].depth, 1);
        assert_eq!(plan.planned_dentries[i_bootmgr].parent_plan_idx, None);
        assert_eq!(plan.planned_dentries[i_sys32].depth, 2);
        assert_eq!(plan.planned_dentries[i_sys32].parent_plan_idx, Some(i_win));
        assert_eq!(plan.planned_dentries[i_ntdll].depth, 3);
        assert_eq!(plan.planned_dentries[i_ntdll].parent_plan_idx, Some(i_sys32));
    }
}
