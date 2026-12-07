use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::c_void;
use std::path::Path;
use std::sync::{Condvar, Mutex, OnceLock, RwLock};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};
use windows_sys::Wdk::Foundation::{NtClose, OBJECT_ATTRIBUTES};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_ALLOCATION_INFORMATION, FILE_BASIC_INFORMATION, FILE_CREATE, FILE_DELETE_ON_CLOSE,
    FILE_DIRECTORY_FILE, FILE_DISPOSITION_INFORMATION, FILE_FULL_EA_INFORMATION,
    FILE_LINK_INFORMATION, FILE_NAME_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SEQUENTIAL_ONLY,
    FILE_SYNCHRONOUS_IO_NONALERT, FileAllocationInformation, FileBasicInformation,
    FileDispositionInformation, FileEndOfFileInformation, FileLinkInformation,
    FileShortNameInformation, NtCreateFile, NtFsControlFile, NtOpenSymbolicLinkObject,
    NtQueryInformationFile, NtReadFile, NtSetEaFile, NtSetInformationFile, NtSetSecurityObject,
    NtWriteFile,
};
use windows_sys::Wdk::System::SystemServices::{
    FILE_END_OF_FILE_INFORMATION, FILE_SHARE_VALID_FLAGS,
};
use windows_sys::Win32::Foundation::{
    ERROR_NOT_ALL_ASSIGNED, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE,
    GetLastError, HANDLE, LUID, NTSTATUS, OBJ_CASE_INSENSITIVE, STATUS_ACCESS_DENIED,
    STATUS_CANNOT_DELETE, STATUS_DUPLICATE_NAME, STATUS_EAS_NOT_SUPPORTED,
    STATUS_END_OF_FILE, STATUS_INVALID_EA_NAME, STATUS_INVALID_OWNER, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_PENDING,
    STATUS_PRIVILEGE_NOT_HELD, STATUS_SHORT_NAMES_NOT_ENABLED_ON_VOLUME, SetLastError,
    UNICODE_STRING,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, BACKUP_SECURITY_INFORMATION, DACL_SECURITY_INFORMATION,
    GROUP_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SACL_SECURITY_INFORMATION, SE_BACKUP_NAME, SE_CREATE_SYMBOLIC_LINK_NAME,
    SE_MANAGE_VOLUME_NAME, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, SE_SECURITY_NAME,
    SE_TAKE_OWNERSHIP_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    COMPRESSION_FORMAT_DEFAULT, COMPRESSION_FORMAT_NONE, CloseEncryptedFileRaw, DELETE,
    FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_INTEGRITY_STREAM, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_PINNED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
    FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY, FILE_ATTRIBUTE_UNPINNED,
    FILE_ATTRIBUTE_VIRTUAL, FILE_READ_DATA, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA, GetFullPathNameW, GetVolumeInformationByHandleW, GetVolumeInformationW,
    OpenEncryptedFileRawW, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER, WriteEncryptedFileRaw,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Ioctl::{
    FILE_FS_PERSISTENT_VOLUME_INFORMATION, FILE_OBJECTID_BUFFER, FILE_OBJECTID_BUFFER_0_0,
    FSCTL_SET_COMPRESSION, FSCTL_SET_OBJECT_ID, FSCTL_SET_PERSISTENT_VOLUME_STATE,
    FSCTL_SET_REPARSE_POINT, FSCTL_SET_SPARSE,
    PERSISTENT_VOLUME_STATE_SHORT_NAME_CREATION_DISABLED,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_SYSTEM_SECURITY, FILE_CASE_SENSITIVE_SEARCH, FILE_FILE_COMPRESSION, FILE_NAMED_STREAMS,
    FILE_PERSISTENT_ACLS, FILE_SUPPORTS_ENCRYPTION, FILE_SUPPORTS_EXTENDED_ATTRIBUTES,
    FILE_SUPPORTS_HARD_LINKS, FILE_SUPPORTS_OBJECT_IDS, FILE_SUPPORTS_REPARSE_POINTS,
    FILE_SUPPORTS_SPARSE_FILES,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, INFINITE, OpenProcessToken, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::{
    CREATE_FOR_DIR, CREATE_FOR_IMPORT, FILE_OPENED, OVERWRITE_HIDDEN,
};

use crate::WimArchive;
use crate::codec::MsCompressDecompressor;
use crate::error::{Result, WimError};
use crate::metadata::{
    ImageMetadata, Inode, WIM_RP_FLAG_NOT_FIXED, ntfs_never_generates_short_name, utf16_to_display,
};
use crate::reparse::{
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK, complete_reparse_point,
    fix_windows_link_reparse_data,
};
use crate::resource::{
    stream_non_solid_resource_with, stream_solid_resource_with_setup,
};
use crate::security::{PreparedSecurityDescriptor, prepare_windows_security_descriptor};
use crate::tagged_items::XattrEntry;

use super::plan::{
    ApplyPlan, NonSolidJob, PlannedDentry, SolidBlobJob, SolidResourcePlan, StreamTarget,
    SupportedFeatures, TargetStreamKind,
};
use super::progress::{ApplyPhase, ProgressReporter};
use super::sparse::write_sparse_chunks;
use super::{ApplyOptions, ApplyStats};

const MAX_DIRECT_HANDLES: usize = 64;
const HOT_PARENT_MIN_CHILDREN: usize = 16;
const HOT_PARENT_MAX_HANDLES: usize = 1024;
const DIR_OPEN_PARENT_MIN_ITEMS: usize = 4;
const SMALL_ALLOC_SKIP_BYTES: u64 = 64 * 1024;
const SPAN_PARALLEL_WRITE_MIN_BYTES: usize = 256 * 1024;
const DIR_WORK_BATCH: usize = 128;
const NONDIR_WORK_BATCH: usize = 64;
const SPECIAL_ATTRIBUTES: u32 = FILE_ATTRIBUTE_REPARSE_POINT
    | FILE_ATTRIBUTE_DIRECTORY
    | FILE_ATTRIBUTE_ENCRYPTED
    | FILE_ATTRIBUTE_SPARSE_FILE
    | FILE_ATTRIBUTE_COMPRESSED
    | FILE_ATTRIBUTE_DEVICE
    | FILE_ATTRIBUTE_INTEGRITY_STREAM
    | FILE_ATTRIBUTE_VIRTUAL
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_PINNED
    | FILE_ATTRIBUTE_UNPINNED
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
const LINK_RETRIES: usize = 32;

/// Owned NT kernel handle closed deterministically on drop.
struct OwnedHandle(HANDLE);

// SAFETY: NT file/directory handles live in the process-global handle table and
// synchronize in the kernel.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    #[inline]
    fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = NtClose(self.0);
            }
        }
    }
}

#[inline]
fn nt_success(status: NTSTATUS) -> bool {
    status >= 0
}

#[inline]
fn nt_err(op: &str, path: &str, status: NTSTATUS) -> WimError {
    WimError::Apply(format!(
        "{op} failed on \"{path}\" (NTSTATUS 0x{:08X})",
        status as u32
    ))
}

#[inline]
fn make_unicode_string(buf: &[u16]) -> Result<UNICODE_STRING> {
    let byte_len = u16::try_from(buf.len().saturating_mul(2))
        .map_err(|_| WimError::Apply("NT path exceeds 65534-byte UNICODE_STRING limit".into()))?;
    Ok(UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: buf.as_ptr().cast_mut(),
    })
}

fn enable_apply_privileges() {
    let mut token: HANDLE = core::ptr::null_mut();
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if ok == 0 || token.is_null() {
        return;
    }
    let _token_guard = OwnedHandle(token);

    let privs = [
        SE_RESTORE_NAME,
        SE_SECURITY_NAME,
        SE_TAKE_OWNERSHIP_NAME,
        SE_MANAGE_VOLUME_NAME,
        SE_CREATE_SYMBOLIC_LINK_NAME,
        SE_BACKUP_NAME,
    ];

    for name in privs {
        let mut luid = LUID::default();
        if unsafe { LookupPrivilegeValueW(core::ptr::null(), name, &mut luid) } == 0 {
            continue;
        }
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        unsafe {
            SetLastError(ERROR_SUCCESS);
            let _ = AdjustTokenPrivileges(
                _token_guard.as_raw(),
                0,
                &tp,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
            let _ = GetLastError() == ERROR_NOT_ALL_ASSIGNED;
        }
    }
}

fn path_to_wide_nul(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn resolve_target_paths(target_dir: &Path) -> Result<(Vec<u16>, Vec<u16>, Option<u16>)> {
    let input = path_to_wide_nul(target_dir);
    let req = unsafe { GetFullPathNameW(input.as_ptr(), 0, core::ptr::null_mut(), core::ptr::null_mut()) };
    if req == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut full = vec![0u16; req as usize + 1];
    let written = unsafe {
        GetFullPathNameW(
            input.as_ptr(),
            full.len() as u32,
            full.as_mut_ptr(),
            core::ptr::null_mut(),
        )
    };
    if written == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    full.truncate(written as usize);

    let unc_prefix: [u16; 8] = [
        b'\\' as u16,
        b'\\' as u16,
        b'?' as u16,
        b'\\' as u16,
        b'U' as u16,
        b'N' as u16,
        b'C' as u16,
        b'\\' as u16,
    ];
    let ext_prefix: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    let dev_prefix: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'.' as u16, b'\\' as u16];
    let slash2: [u16; 2] = [b'\\' as u16, b'\\' as u16];
    let nt_root_prefix: [u16; 4] = [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];
    let nt_unc_prefix: [u16; 8] = [
        b'\\' as u16,
        b'?' as u16,
        b'?' as u16,
        b'\\' as u16,
        b'U' as u16,
        b'N' as u16,
        b'C' as u16,
        b'\\' as u16,
    ];

    let (nt_path, win32_prefix) = if full.starts_with(&unc_prefix) {
        let tail = &full[unc_prefix.len()..];
        let mut nt = nt_unc_prefix.to_vec();
        nt.extend_from_slice(tail);
        (nt, full.clone())
    } else if full.starts_with(&ext_prefix) {
        let tail = &full[ext_prefix.len()..];
        let mut nt = nt_root_prefix.to_vec();
        nt.extend_from_slice(tail);
        (nt, full.clone())
    } else if full.starts_with(&dev_prefix) {
        let tail = &full[dev_prefix.len()..];
        let mut nt = nt_root_prefix.to_vec();
        nt.extend_from_slice(tail);
        let mut w32 = ext_prefix.to_vec();
        w32.extend_from_slice(tail);
        (nt, w32)
    } else if full.starts_with(&slash2) {
        let tail = &full[slash2.len()..];
        let mut nt = nt_unc_prefix.to_vec();
        nt.extend_from_slice(tail);
        let mut w32 = unc_prefix.to_vec();
        w32.extend_from_slice(tail);
        (nt, w32)
    } else {
        let mut nt = nt_root_prefix.to_vec();
        nt.extend_from_slice(&full);
        let mut w32 = ext_prefix.to_vec();
        w32.extend_from_slice(&full);
        (nt, w32)
    };

    let drive_slice = if full.starts_with(&ext_prefix) || full.starts_with(&dev_prefix) {
        &full[4..]
    } else {
        full.as_slice()
    };
    let drive_letter = if drive_slice.len() >= 2
        && drive_slice[1] == b':' as u16
        && ((drive_slice[0] >= b'a' as u16 && drive_slice[0] <= b'z' as u16)
            || (drive_slice[0] >= b'A' as u16 && drive_slice[0] <= b'Z' as u16))
    {
        Some(drive_slice[0])
    } else {
        None
    };

    Ok((nt_path, win32_prefix, drive_letter))
}

fn query_handle_is_compressed(h: HANDLE) -> bool {
    let mut info = FILE_BASIC_INFORMATION::default();
    let mut iosb = IO_STATUS_BLOCK::default();
    let st = unsafe {
        NtQueryInformationFile(
            h,
            &mut iosb,
            (&raw mut info).cast(),
            core::mem::size_of::<FILE_BASIC_INFORMATION>() as u32,
            FileBasicInformation,
        )
    };
    nt_success(st) && (info.FileAttributes & FILE_ATTRIBUTE_COMPRESSED) != 0
}

struct TargetRoot {
    target_nt_path: Vec<u16>,
    target_win32_prefix: Vec<u16>,
    drive_letter: Option<u16>,
    dir_handle: RwLock<Option<OwnedHandle>>,
    immutable_root: Option<HANDLE>,
    enable_short_names_result: OnceLock<bool>,
    xattrs_supported: AtomicBool,
    case_sensitive: AtomicBool,
    can_system_security: AtomicBool,
    root_is_compressed: bool,
}

// SAFETY: `immutable_root` duplicates a raw kernel handle owned inside `dir_handle` when
// `!has_efs`, and NT file/directory handles are kernel-synchronized across threads.
unsafe impl Send for TargetRoot {}
unsafe impl Sync for TargetRoot {}

impl TargetRoot {
    fn open(target_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(target_dir)?;
        let (target_nt_path, target_win32_prefix, drive_letter) = resolve_target_paths(target_dir)?;
        let handle = Self::open_root_handle(&target_nt_path, &target_dir.to_string_lossy())?;
        let root_is_compressed = query_handle_is_compressed(handle.as_raw());
        Ok(Self {
            target_nt_path,
            target_win32_prefix,
            drive_letter,
            dir_handle: RwLock::new(Some(handle)),
            immutable_root: None,
            enable_short_names_result: OnceLock::new(),
            xattrs_supported: AtomicBool::new(true),
            case_sensitive: AtomicBool::new(false),
            can_system_security: AtomicBool::new(true),
            root_is_compressed,
        })
    }

    fn set_immutable_root(&mut self) {
        if let Ok(guard) = self.dir_handle.read() {
            if let Some(h) = guard.as_ref() {
                self.immutable_root = Some(h.as_raw());
            }
        }
    }

    fn open_root_handle(target_nt_path: &[u16], display: &str) -> Result<OwnedHandle> {
        let obj_name = make_unicode_string(target_nt_path)?;
        let oa = OBJECT_ATTRIBUTES {
            Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &obj_name,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: core::ptr::null(),
            SecurityQualityOfService: core::ptr::null(),
        };
        let mut h: HANDLE = core::ptr::null_mut();
        let mut iosb = IO_STATUS_BLOCK::default();
        // Deliberately omit FILE_OPEN_REPARSE_POINT on the target root so extraction
        // follows if `target_dir` itself is a mount point or symlink.
        let status = unsafe {
            NtCreateFile(
                &mut h,
                FILE_TRAVERSE | SYNCHRONIZE,
                &oa,
                &mut iosb,
                core::ptr::null(),
                0,
                FILE_SHARE_VALID_FLAGS,
                FILE_OPEN_IF,
                FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT,
                core::ptr::null(),
                0,
            )
        };
        if !nt_success(status) {
            return Err(nt_err("open target directory", display, status));
        }
        Ok(OwnedHandle(h))
    }

    fn with_dir_handle<T>(&self, f: impl FnOnce(HANDLE) -> T) -> Result<T> {
        if let Some(h) = self.immutable_root {
            return Ok(f(h));
        }
        {
            let guard = self
                .dir_handle
                .read()
                .map_err(|_| WimError::Apply("target directory lock poisoned".into()))?;
            if let Some(h) = guard.as_ref() {
                return Ok(f(h.as_raw()));
            }
        }
        let mut guard = self
            .dir_handle
            .write()
            .map_err(|_| WimError::Apply("target directory lock poisoned".into()))?;
        if guard.is_none() {
            let reopened = Self::open_root_handle(&self.target_nt_path, &utf16_to_display(&self.target_nt_path))?;
            *guard = Some(reopened);
        }
        let h = guard.as_ref().expect("reopened root handle").as_raw();
        Ok(f(h))
    }

    fn without_dir_handle<T>(&self, f: impl FnOnce() -> T) -> Result<T> {
        debug_assert!(self.immutable_root.is_none());
        let mut guard = self
            .dir_handle
            .write()
            .map_err(|_| WimError::Apply("target directory lock poisoned".into()))?;
        *guard = None;
        let out = f();
        let reopened = Self::open_root_handle(&self.target_nt_path, &utf16_to_display(&self.target_nt_path))?;
        *guard = Some(reopened);
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn open_under_handle(
        &self,
        parent_h: HANDLE,
        name_utf16: &[u16],
        access: u32,
        file_attrs: u32,
        disp: u32,
        opts: u32,
        alloc_size: Option<i64>,
    ) -> std::result::Result<(OwnedHandle, usize), NTSTATUS> {
        let Ok(obj_name) = make_unicode_string(name_utf16) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let child_attrs = if self.case_sensitive.load(Ordering::Relaxed) {
            0
        } else {
            OBJ_CASE_INSENSITIVE
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: parent_h,
            ObjectName: &obj_name,
            Attributes: child_attrs,
            SecurityDescriptor: core::ptr::null(),
            SecurityQualityOfService: core::ptr::null(),
        };
        let alloc_ptr = alloc_size
            .as_ref()
            .map_or(core::ptr::null(), |sz| sz as *const i64);
        let mut h: HANDLE = core::ptr::null_mut();
        let mut iosb = IO_STATUS_BLOCK::default();
        let status = unsafe {
            NtCreateFile(
                &mut h,
                access | SYNCHRONIZE,
                &oa,
                &mut iosb,
                alloc_ptr,
                file_attrs,
                FILE_SHARE_VALID_FLAGS,
                disp,
                opts | FILE_OPEN_FOR_BACKUP_INTENT
                    | FILE_OPEN_REPARSE_POINT
                    | FILE_SYNCHRONOUS_IO_NONALERT,
                core::ptr::null(),
                0,
            )
        };
        if nt_success(status) {
            Ok((OwnedHandle(h), iosb.Information))
        } else {
            Err(status)
        }
    }

    fn open_relative(
        &self,
        rel_utf16: &[u16],
        access: u32,
        file_attrs: u32,
        disp: u32,
        opts: u32,
    ) -> std::result::Result<(OwnedHandle, usize), NTSTATUS> {
        self.open_relative_with_alloc(rel_utf16, access, file_attrs, disp, opts, None)
    }

    fn open_relative_with_alloc(
        &self,
        rel_utf16: &[u16],
        access: u32,
        file_attrs: u32,
        disp: u32,
        opts: u32,
        alloc_size: Option<i64>,
    ) -> std::result::Result<(OwnedHandle, usize), NTSTATUS> {
        if rel_utf16.is_empty() {
            let Ok(obj_name) = make_unicode_string(self.target_nt_path.as_slice()) else {
                return Err(STATUS_INVALID_PARAMETER);
            };
            let oa = OBJECT_ATTRIBUTES {
                Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &obj_name,
                Attributes: OBJ_CASE_INSENSITIVE,
                SecurityDescriptor: core::ptr::null(),
                SecurityQualityOfService: core::ptr::null(),
            };
            let alloc_ptr = alloc_size
                .as_ref()
                .map_or(core::ptr::null(), |sz| sz as *const i64);
            let mut h: HANDLE = core::ptr::null_mut();
            let mut iosb = IO_STATUS_BLOCK::default();
            let status = unsafe {
                NtCreateFile(
                    &mut h,
                    access | SYNCHRONIZE,
                    &oa,
                    &mut iosb,
                    alloc_ptr,
                    file_attrs,
                    FILE_SHARE_VALID_FLAGS,
                    disp,
                    opts | FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT,
                    core::ptr::null(),
                    0,
                )
            };
            if nt_success(status) {
                Ok((OwnedHandle(h), iosb.Information))
            } else {
                Err(status)
            }
        } else if let Some(root_h) = self.immutable_root {
            self.open_under_handle(root_h, rel_utf16, access, file_attrs, disp, opts, alloc_size)
        } else {
            let res = self.with_dir_handle(|root_h| {
                self.open_under_handle(root_h, rel_utf16, access, file_attrs, disp, opts, alloc_size)
            });
            match res {
                Ok(inner) => inner,
                Err(_) => Err(STATUS_INVALID_PARAMETER),
            }
        }
    }

    fn build_win32_nul_path(&self, rel_utf16: &[u16]) -> Vec<u16> {
        let mut out = Vec::with_capacity(self.target_win32_prefix.len() + 1 + rel_utf16.len() + 1);
        out.extend_from_slice(&self.target_win32_prefix);
        if !rel_utf16.is_empty() {
            if out.last() != Some(&(b'\\' as u16)) {
                out.push(b'\\' as u16);
            }
            out.extend_from_slice(rel_utf16);
        }
        out.push(0);
        out
    }
}

/// Pre-opened `FILE_TRAVERSE` handles for the highest-fanout parent directories.
///
/// Lock-free lookup via [`OnceLock<HotParentDirs>`]. Must be dropped via `OnceLock::take`
/// before Phase 3b applies restrictive DACLs or `READONLY` attributes to directories.
struct HotParentDirs {
    _handles: Vec<OwnedHandle>,
    by_plan_idx: Vec<HANDLE>,
}

// SAFETY: `_handles` keeps every non-null raw `HANDLE` in `by_plan_idx` alive for `&self`'s
// lifetime, and NT kernel directory handles synchronize across threads.
unsafe impl Send for HotParentDirs {}
unsafe impl Sync for HotParentDirs {}

impl HotParentDirs {
    fn open(root: &TargetRoot, plan: &ApplyPlan, has_efs: bool) -> Result<Self> {
        if has_efs || root.immutable_root.is_none() {
            return Ok(Self {
                _handles: Vec::new(),
                by_plan_idx: Vec::new(),
            });
        }
        let mut counts = vec![0usize; plan.planned_dentries.len()];
        for &inode_idx in &plan.nondir_inodes {
            for &pi in &plan.inode_aliases[inode_idx] {
                if let Some(ppi) = plan.planned_dentries[pi].parent_plan_idx {
                    counts[ppi] += 1;
                }
            }
        }
        let mut candidates: Vec<(usize, usize)> = counts
            .iter()
            .enumerate()
            .filter_map(|(ppi, &c)| (c >= HOT_PARENT_MIN_CHILDREN).then_some((ppi, c)))
            .collect();
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        candidates.truncate(HOT_PARENT_MAX_HANDLES);

        if candidates.is_empty() {
            return Ok(Self {
                _handles: Vec::new(),
                by_plan_idx: Vec::new(),
            });
        }

        let mut handles = Vec::with_capacity(candidates.len());
        let mut by_plan_idx = vec![core::ptr::null_mut(); plan.planned_dentries.len()];
        for (ppi, _) in candidates {
            let h = open_dir_by_plan_idx(root, plan, ppi)?;
            by_plan_idx[ppi] = h.as_raw();
            handles.push(h);
        }
        Ok(Self {
            _handles: handles,
            by_plan_idx,
        })
    }

    #[inline]
    fn get(&self, parent_plan_idx: Option<usize>) -> Option<HANDLE> {
        let ppi = parent_plan_idx?;
        let h = *self.by_plan_idx.get(ppi)?;
        if h.is_null() { None } else { Some(h) }
    }

}

fn lookup_hot_parent(hot_parents: &OnceLock<HotParentDirs>, parent_plan_idx: Option<usize>) -> Option<HANDLE> {
    let ppi = parent_plan_idx?;
    hot_parents.get().and_then(|hp| hp.get(Some(ppi)))
}

#[allow(clippy::too_many_arguments)]
fn open_dentry_via_hot(
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    pd: &PlannedDentry,
    access: u32,
    file_attrs: u32,
    disp: u32,
    opts: u32,
    alloc_size: Option<i64>,
) -> std::result::Result<(OwnedHandle, usize, Option<HANDLE>), NTSTATUS> {
    let parent_h = lookup_hot_parent(hot_parents, pd.parent_plan_idx);
    let res = match parent_h {
        Some(ph) => root.open_under_handle(
            ph,
            &pd.name_utf16,
            access,
            file_attrs,
            disp,
            opts,
            alloc_size,
        ),
        None => root.open_relative_with_alloc(
            &pd.rel_path_utf16,
            access,
            file_attrs,
            disp,
            opts,
            alloc_size,
        ),
    };
    res.map(|(h, info)| (h, info, parent_h))
}

fn wide_contains_ascii_ci(haystack: &[u16], needle_upper: &[u8]) -> bool {
    if needle_upper.is_empty() || haystack.len() < needle_upper.len() {
        return false;
    }
    haystack.windows(needle_upper.len()).any(|w| {
        w.iter().zip(needle_upper.iter()).all(|(&a, &b)| {
            let ca = if a <= 0x7F {
                (a as u8).to_ascii_uppercase()
            } else {
                0
            };
            ca == b
        })
    })
}

fn check_os_case_sensitivity() -> bool {
    let probe: [u16; 11] = [
        b'\\' as u16,
        b's' as u16,
        b'y' as u16,
        b's' as u16,
        b't' as u16,
        b'e' as u16,
        b'm' as u16,
        b'r' as u16,
        b'o' as u16,
        b'o' as u16,
        b't' as u16,
    ];
    let Ok(name) = make_unicode_string(&probe) else {
        return false;
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &name,
        Attributes: 0,
        SecurityDescriptor: core::ptr::null(),
        SecurityQualityOfService: core::ptr::null(),
    };
    let mut h: HANDLE = core::ptr::null_mut();
    let status = unsafe { NtOpenSymbolicLinkObject(&mut h, 0, &oa) };
    if nt_success(status) && !h.is_null() {
        let _ = OwnedHandle(h);
    }
    status == STATUS_OBJECT_NAME_NOT_FOUND
}

fn probe_supported_features(root: &TargetRoot) -> SupportedFeatures {
    let mut vol_flags: u32 = 0;
    let mut fs_name = [0u16; 264];

    let got_by_handle = root
        .with_dir_handle(|h| {
            unsafe {
                GetVolumeInformationByHandleW(
                    h,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &mut vol_flags,
                    fs_name.as_mut_ptr(),
                    fs_name.len() as u32,
                ) != 0
            }
        })
        .unwrap_or(false);

    if !got_by_handle {
        let root_drive = root
            .drive_letter
            .map(|ch| [ch, b':' as u16, b'\\' as u16, 0]);
        let ptr = root_drive
            .as_ref()
            .map_or(core::ptr::null(), |arr| arr.as_ptr());
        let _ = unsafe {
            GetVolumeInformationW(
                ptr,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut vol_flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
    }

    let fs_len = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
    let is_ntfs = wide_contains_ascii_ci(&fs_name[..fs_len], b"NTFS");
    if is_ntfs {
        vol_flags |= FILE_SUPPORTS_HARD_LINKS | FILE_SUPPORTS_EXTENDED_ATTRIBUTES;
    }

    let reparse_points = (vol_flags & FILE_SUPPORTS_REPARSE_POINTS) != 0;
    let case_sensitive = if (vol_flags & FILE_CASE_SENSITIVE_SEARCH) != 0 {
        check_os_case_sensitivity()
    } else {
        false
    };

    SupportedFeatures {
        case_sensitive_filenames: case_sensitive,
        windows_filename_rules: true,
        hard_links: (vol_flags & FILE_SUPPORTS_HARD_LINKS) != 0,
        named_data_streams: (vol_flags & FILE_NAMED_STREAMS) != 0,
        reparse_points,
        symlink_reparse_points: reparse_points,
        directory_reparse_points: reparse_points,
        security_descriptors: (vol_flags & FILE_PERSISTENT_ACLS) != 0,
        dos_attributes: true,
        short_names: is_ntfs,
        sparse_files: (vol_flags & FILE_SUPPORTS_SPARSE_FILES) != 0,
        ntfs_compression: (vol_flags & FILE_FILE_COMPRESSION) != 0,
        object_ids: (vol_flags & FILE_SUPPORTS_OBJECT_IDS) != 0,
        windows_xattrs: (vol_flags & FILE_SUPPORTS_EXTENDED_ATTRIBUTES) != 0,
        linux_xattrs: false,
        unix_data: false,
        efs: (vol_flags & FILE_SUPPORTS_ENCRYPTION) != 0,
        timestamps: true,
    }
}

struct BlobCounters {
    files_extracted: AtomicU64,
    empty_files_created: AtomicU64,
    hard_links_created: AtomicU64,
    symlinks_created: AtomicU64,
    reparse_points_set: AtomicU64,
    named_streams_extracted: AtomicU64,
    uncompressed_bytes_written: AtomicU64,
    unique_blob_bytes: AtomicU64,
    short_name_failures: AtomicU64,
    symlink_failures: AtomicU64,
    object_id_failures: AtomicU64,
    xattr_failures: AtomicU64,
    sd_degraded: AtomicU64,
    sd_ignored: AtomicU64,
}

impl Default for BlobCounters {
    fn default() -> Self {
        Self {
            files_extracted: AtomicU64::new(0),
            empty_files_created: AtomicU64::new(0),
            hard_links_created: AtomicU64::new(0),
            symlinks_created: AtomicU64::new(0),
            reparse_points_set: AtomicU64::new(0),
            named_streams_extracted: AtomicU64::new(0),
            uncompressed_bytes_written: AtomicU64::new(0),
            unique_blob_bytes: AtomicU64::new(0),
            short_name_failures: AtomicU64::new(0),
            symlink_failures: AtomicU64::new(0),
            object_id_failures: AtomicU64::new(0),
            xattr_failures: AtomicU64::new(0),
            sd_degraded: AtomicU64::new(0),
            sd_ignored: AtomicU64::new(0),
        }
    }
}

fn windows_plan_totals(
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    features: SupportedFeatures,
) -> (u64, u64, u64, u64) {
    let dirs_total = plan.dir_plan_idxs.len() as u64;
    let mut files_total = 0u64;
    let mut bytes_total = 0u64;
    let mut unique_bytes_total = 0u64;

    for &inode_idx in &plan.empty_nondir_inodes {
        if plan.inode_primary_alias[inode_idx].is_none() {
            continue;
        }
        let inode = &metadata.inodes[inode_idx];
        let count_as_empty = !(inode.is_reparse_point() && features.reparse_points)
            && !(inode.is_encrypted() && features.efs);
        if count_as_empty {
            let copies = if features.hard_links {
                1u64
            } else {
                plan.inode_aliases[inode_idx].len() as u64
            };
            files_total += copies;
        }
    }

    for &primary_pi in &plan.empty_reparse_dentries {
        let inode_idx = plan.planned_dentries[primary_pi].inode_idx;
        let copies = if features.hard_links {
            1u64
        } else {
            plan.inode_aliases[inode_idx].len() as u64
        };
        files_total += copies;
    }

    let mut accum = |size: u64, targets: &[StreamTarget]| {
        if size == 0 {
            return;
        }
        unique_bytes_total += size;
        for t in targets {
            let copies = if features.hard_links {
                1u64
            } else {
                t.alias_plan_idxs.len() as u64
            };
            match &t.kind {
                TargetStreamKind::UnnamedData => {
                    files_total += copies;
                    bytes_total += size * copies;
                }
                TargetStreamKind::NamedData(_) => {
                    bytes_total += size * copies;
                }
                TargetStreamKind::ReparsePoint => {
                    files_total += copies;
                }
                TargetStreamKind::EfsRawData => {
                    bytes_total += size * copies;
                    if !metadata.inodes[t.inode_idx].has_directory_attr() {
                        files_total += copies;
                    }
                }
            }
        }
    };

    for job in &plan.non_solid_jobs {
        accum(job.spec.uncompressed_size, &job.targets);
    }
    for splan in &plan.solid_resources {
        for job in &splan.blobs {
            accum(job.size, &job.targets);
        }
    }

    (dirs_total, files_total, bytes_total, unique_bytes_total)
}

/// Queries target filesystem capabilities on Windows (`GetVolumeInformationByHandleW`).
pub fn windows_supported_features(target_dir: &Path) -> Result<SupportedFeatures> {
    enable_apply_privileges();
    let root = TargetRoot::open(target_dir)?;
    Ok(probe_supported_features(&root))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NondirClass {
    SinglePass,
    EmptySinglePass,
    Deferred,
}

fn classify_nondir_inodes(
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    features: SupportedFeatures,
) -> (Vec<NondirClass>, bool) {
    let num_inodes = metadata.inodes.len();
    let mut stream_count = vec![0u32; num_inodes];
    let mut has_non_unnamed_data = vec![false; num_inodes];
    let mut overflow_ineligible = vec![false; num_inodes];
    let mut has_efs = false;

    if features.efs {
        for &pi in &plan.dir_plan_idxs {
            let inode_idx = plan.planned_dentries[pi].inode_idx;
            if metadata.inodes[inode_idx].is_encrypted() {
                has_efs = true;
                break;
            }
        }
        if !has_efs {
            for &inode_idx in &plan.nondir_inodes {
                if metadata.inodes[inode_idx].is_encrypted() {
                    has_efs = true;
                    break;
                }
            }
        }
    }

    for (primary_pi, _) in &plan.empty_ads {
        let inode_idx = plan.planned_dentries[*primary_pi].inode_idx;
        stream_count[inode_idx] = stream_count[inode_idx].saturating_add(1);
        has_non_unnamed_data[inode_idx] = true;
    }

    for &primary_pi in &plan.empty_reparse_dentries {
        let inode_idx = plan.planned_dentries[primary_pi].inode_idx;
        stream_count[inode_idx] = stream_count[inode_idx].saturating_add(1);
        has_non_unnamed_data[inode_idx] = true;
    }

    let count_target_handles = |targets: &[StreamTarget]| -> usize {
        targets
            .iter()
            .filter(|t| {
                matches!(
                    t.kind,
                    TargetStreamKind::UnnamedData | TargetStreamKind::NamedData(_)
                )
            })
            .map(|t| {
                if features.hard_links {
                    1usize
                } else {
                    t.alias_plan_idxs.len()
                }
            })
            .sum()
    };

    for job in &plan.non_solid_jobs {
        let has_overflow = count_target_handles(&job.targets) > MAX_DIRECT_HANDLES;
        let is_empty_blob = job.spec.uncompressed_size == 0;
        for t in &job.targets {
            stream_count[t.inode_idx] = stream_count[t.inode_idx].saturating_add(1);
            if t.kind != TargetStreamKind::UnnamedData {
                has_non_unnamed_data[t.inode_idx] = true;
            }
            if t.kind == TargetStreamKind::EfsRawData && features.efs {
                has_efs = true;
            }
            if has_overflow || is_empty_blob {
                overflow_ineligible[t.inode_idx] = true;
            }
        }
    }

    for splan in &plan.solid_resources {
        let cs = splan.spec.chunk_size.max(1) as u64;
        for job in &splan.blobs {
            let is_empty_blob = job.size == 0;
            let is_spanning = !is_empty_blob
                && (job.offset_in_res / cs) != ((job.offset_in_res + job.size - 1) / cs);
            let has_overflow =
                is_spanning && count_target_handles(&job.targets) > MAX_DIRECT_HANDLES;
            for t in &job.targets {
                stream_count[t.inode_idx] = stream_count[t.inode_idx].saturating_add(1);
                if t.kind != TargetStreamKind::UnnamedData {
                    has_non_unnamed_data[t.inode_idx] = true;
                }
                if t.kind == TargetStreamKind::EfsRawData && features.efs {
                    has_efs = true;
                }
                if has_overflow || is_empty_blob {
                    overflow_ineligible[t.inode_idx] = true;
                }
            }
        }
    }

    let mut classes = vec![NondirClass::Deferred; num_inodes];
    for &inode_idx in &plan.nondir_inodes {
        let inode = &metadata.inodes[inode_idx];
        if features.hard_links
            && plan.inode_primary_alias[inode_idx].is_some()
            && !inode.is_encrypted()
            && !inode.is_reparse_point()
            && !has_non_unnamed_data[inode_idx]
            && !overflow_ineligible[inode_idx]
        {
            if stream_count[inode_idx] == 1 {
                classes[inode_idx] = NondirClass::SinglePass;
            } else if stream_count[inode_idx] == 0 {
                classes[inode_idx] = NondirClass::EmptySinglePass;
            }
        }
    }

    (classes, has_efs)
}

#[inline]
fn get_prepared_sd(
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    id: Option<u32>,
) -> Option<&PreparedSecurityDescriptor> {
    id.and_then(|idx| prepared_sds.get(idx as usize))
        .and_then(|opt| opt.as_ref())
}

#[inline]
fn parent_is_compressed(
    parent_plan_idx: Option<usize>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    root: &TargetRoot,
) -> bool {
    match parent_plan_idx {
        Some(ppi) => metadata.inodes[plan.planned_dentries[ppi].inode_idx].is_compressed(),
        None => root.root_is_compressed,
    }
}

fn build_depth_dir_groups(plan: &ApplyPlan) -> Vec<Vec<(Option<usize>, Vec<usize>)>> {
    let max_depth = plan
        .dir_plan_idxs
        .iter()
        .map(|&pi| plan.planned_dentries[pi].depth)
        .max()
        .unwrap_or(0);
    if max_depth == 0 {
        return Vec::new();
    }

    let mut by_depth: Vec<Vec<usize>> = vec![Vec::new(); max_depth];
    for &pi in &plan.dir_plan_idxs {
        let d = plan.planned_dentries[pi].depth;
        if d >= 1 {
            by_depth[d - 1].push(pi);
        }
    }

    let mut grouped = Vec::with_capacity(max_depth);
    for mut level in by_depth {
        // Stable sort groups siblings under the same parent while preserving collation order.
        level.sort_by_key(|&pi| plan.planned_dentries[pi].parent_plan_idx);
        let mut parent_runs: Vec<(Option<usize>, Vec<usize>)> = Vec::new();
        for pi in level {
            let ppi = plan.planned_dentries[pi].parent_plan_idx;
            match parent_runs.last_mut() {
                Some((cur_ppi, items)) if *cur_ppi == ppi => items.push(pi),
                _ => parent_runs.push((ppi, vec![pi])),
            }
        }
        grouped.push(parent_runs);
    }
    grouped
}

struct DirWorkUnit<'a> {
    parent_plan_idx: Option<usize>,
    shared_idx: Option<usize>,
    items: &'a [usize],
}

fn open_dir_by_plan_idx(root: &TargetRoot, plan: &ApplyPlan, dir_plan_idx: usize) -> Result<OwnedHandle> {
    let pd = &plan.planned_dentries[dir_plan_idx];
    let (h, _) = root
        .open_relative(
            &pd.rel_path_utf16,
            FILE_TRAVERSE,
            0,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
        )
        .map_err(|s| nt_err("open parent directory", &utf16_to_display(&pd.rel_path_utf16), s))?;
    Ok(h)
}

fn prepare_dir_level_units<'a>(
    root: &TargetRoot,
    plan: &ApplyPlan,
    level_groups: &'a [(Option<usize>, Vec<usize>)],
    has_efs: bool,
) -> Result<(Vec<OwnedHandle>, Vec<DirWorkUnit<'a>>)> {
    let mut shared_parents = Vec::new();
    let mut units = Vec::new();
    for (ppi, list) in level_groups {
        let shared_idx = if list.len() > DIR_WORK_BATCH && !has_efs {
            if let Some(pi) = *ppi {
                let h = open_dir_by_plan_idx(root, plan, pi)?;
                let idx = shared_parents.len();
                shared_parents.push(h);
                Some(idx)
            } else {
                None
            }
        } else {
            None
        };
        for chunk in list.chunks(DIR_WORK_BATCH) {
            units.push(DirWorkUnit {
                parent_plan_idx: *ppi,
                shared_idx,
                items: chunk,
            });
        }
    }
    Ok((shared_parents, units))
}

#[allow(clippy::too_many_arguments)]
fn run_phase1_tree(
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    depth_groups: &[Vec<(Option<usize>, Vec<usize>)>],
    precreated_nondirs: &[usize],
    inode_class: &[NondirClass],
    empty_set: &HashSet<usize>,
    has_efs: bool,
    features: SupportedFeatures,
    options: &ApplyOptions,
    eff_threads: usize,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<u64> {
    let mut dirs_created = 0u64;
    // Phase 1a: Create directories top-down, parallelized across siblings at each depth.
    for level_groups in depth_groups {
        reporter.check_cancelled()?;
        let (shared_parents, units) = prepare_dir_level_units(root, plan, level_groups, has_efs)?;
        if units.is_empty() {
            continue;
        }
        let dirs_in_level: u64 = units.iter().map(|u| u.items.len() as u64).sum();

        let run_unit = |unit: &DirWorkUnit<'_>| -> Result<()> {
            let owned_parent = if unit.shared_idx.is_none()
                && !has_efs
                && unit.items.len() >= DIR_OPEN_PARENT_MIN_ITEMS
            {
                if let Some(pi) = unit.parent_plan_idx {
                    Some(open_dir_by_plan_idx(root, plan, pi)?)
                } else {
                    None
                }
            } else {
                None
            };
            let parent_h = unit
                .shared_idx
                .map(|i| shared_parents[i].as_raw())
                .or_else(|| owned_parent.as_ref().map(|h| h.as_raw()));

            for &plan_idx in unit.items {
                reporter.check_cancelled()?;
                let pd = &plan.planned_dentries[plan_idx];
                let inode = &metadata.inodes[pd.inode_idx];
                create_directory_at(
                    root,
                    parent_h,
                    pd,
                    inode,
                    plan,
                    metadata,
                    features,
                    options,
                    counters,
                )?;
                reporter.add_dirs(1);
                reporter.add_tree_items(1);
                reporter.maybe_emit(ApplyPhase::CreatingTree)?;
            }
            Ok(())
        };

        if eff_threads <= 1 || units.len() <= 1 {
            for unit in &units {
                run_unit(unit)?;
            }
        } else {
            let next_unit = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let workers = eff_threads.min(units.len());
            std::thread::scope(|s| -> Result<()> {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    handles.push(s.spawn(|| -> Result<()> {
                        while !abort.load(Ordering::Relaxed) && !reporter.is_cancelled() {
                            let idx = next_unit.fetch_add(1, Ordering::Relaxed);
                            if idx >= units.len() {
                                break;
                            }
                            if let Err(e) = run_unit(&units[idx]) {
                                abort.store(true, Ordering::Relaxed);
                                return Err(e);
                            }
                        }
                        reporter.check_cancelled()?;
                        Ok(())
                    }));
                }
                for h in handles {
                    h.join()
                        .map_err(|_| WimError::Apply("phase 1 directory worker panicked".into()))??;
                }
                Ok(())
            })?;
        }

        drop(shared_parents);
        dirs_created += dirs_in_level;
    }

    let opened_hot = HotParentDirs::open(root, plan, has_efs)?;
    let _ = hot_parents.set(opened_hot);

    // Phase 1b: Precreate empty single-pass files and deferred nondirectory entries; regular
    // non-empty unnamed data files are created single-pass during Phase 2.
    let nd_count = precreated_nondirs.len();
    if eff_threads <= 1 || nd_count < 64 {
        for &inode_idx in precreated_nondirs {
            reporter.check_cancelled()?;
            create_nondir_inode(
                root,
                hot_parents,
                plan,
                metadata,
                prepared_sds,
                inode_idx,
                inode_class[inode_idx],
                empty_set.contains(&inode_idx),
                features,
                options,
                counters,
                reporter,
            )?;
            reporter.add_tree_items(1);
            reporter.maybe_emit(ApplyPhase::CreatingTree)?;
        }
    } else {
        let next_nd = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let workers = eff_threads.min(nd_count.div_ceil(NONDIR_WORK_BATCH).max(1));
        std::thread::scope(|s| -> Result<()> {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(s.spawn(|| -> Result<()> {
                    while !abort.load(Ordering::Relaxed) && !reporter.is_cancelled() {
                        let start = next_nd.fetch_add(NONDIR_WORK_BATCH, Ordering::Relaxed);
                        if start >= nd_count {
                            break;
                        }
                        let end = (start + NONDIR_WORK_BATCH).min(nd_count);
                        for &inode_idx in &precreated_nondirs[start..end] {
                            if let Err(e) = create_nondir_inode(
                                root,
                                hot_parents,
                                plan,
                                metadata,
                                prepared_sds,
                                inode_idx,
                                inode_class[inode_idx],
                                empty_set.contains(&inode_idx),
                                features,
                                options,
                                counters,
                                reporter,
                            ) {
                                abort.store(true, Ordering::Relaxed);
                                return Err(e);
                            }
                            reporter.add_tree_items(1);
                            if let Err(e) = reporter.maybe_emit(ApplyPhase::CreatingTree) {
                                abort.store(true, Ordering::Relaxed);
                                return Err(e);
                            }
                        }
                    }
                    reporter.check_cancelled()?;
                    Ok(())
                }));
            }
            for h in handles {
                h.join()
                    .map_err(|_| WimError::Apply("phase 1 nondir worker panicked".into()))??;
            }
            Ok(())
        })?;
    }

    // Phase 1c: Create empty named data streams (DesiredAccess = 0 workaround for restrictive
    // parent DACLs) and zero-payload reparse points.
    for (primary_pi, stream_name) in &plan.empty_ads {
        reporter.check_cancelled()?;
        let pd = &plan.planned_dentries[*primary_pi];
        let aliases: &[usize] = if features.hard_links {
            core::slice::from_ref(primary_pi)
        } else {
            &plan.inode_aliases[pd.inode_idx]
        };
        for &alias_pi in aliases {
            let apd = &plan.planned_dentries[alias_pi];
            let parent_h = lookup_hot_parent(hot_parents, apd.parent_plan_idx);
            let ads_leaf = make_ads_rel_path(&apd.name_utf16, stream_name);
            let ads_rel = make_ads_rel_path(&apd.rel_path_utf16, stream_name);
            let _ = supersede_file_or_stream_at(root, parent_h, &ads_leaf, &ads_rel, 0, None)?;
            counters
                .named_streams_extracted
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    for primary_pi in &plan.empty_reparse_dentries {
        reporter.check_cancelled()?;
        let pd = &plan.planned_dentries[*primary_pi];
        let inode = &metadata.inodes[pd.inode_idx];
        let aliases: &[usize] = if features.hard_links {
            core::slice::from_ref(primary_pi)
        } else {
            &plan.inode_aliases[pd.inode_idx]
        };
        for &alias_pi in aliases {
            let apd = &plan.planned_dentries[alias_pi];
            apply_reparse_payload(root, &apd.rel_path_utf16, inode, &[], plan, options, counters)?;
            reporter.add_files(1);
        }
    }

    Ok(dirs_created)
}

#[allow(clippy::too_many_arguments)]
fn run_phase3_metadata(
    root: &TargetRoot,
    hot_parents: &mut OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    depth_groups: &[Vec<(Option<usize>, Vec<usize>)>],
    deferred_meta_nondirs: &[usize],
    has_efs: bool,
    features: SupportedFeatures,
    options: &ApplyOptions,
    eff_threads: usize,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<()> {
    // Phase 3a: Apply deferred nondirectory metadata before directory ACLs/READONLY.
    {
        let hot_ref: &OnceLock<HotParentDirs> = &*hot_parents;
        let meta_nd_count = deferred_meta_nondirs.len();
        let meta_workers = eff_threads.min(meta_nd_count.div_ceil(NONDIR_WORK_BATCH).max(1));
        if meta_workers <= 1 || meta_nd_count < 64 {
            for &inode_idx in deferred_meta_nondirs {
                reporter.check_cancelled()?;
                apply_nondir_metadata(
                    root,
                    hot_ref,
                    plan,
                    metadata,
                    prepared_sds,
                    inode_idx,
                    features,
                    options,
                    counters,
                )?;
                reporter.add_metadata(1);
                reporter.maybe_emit(ApplyPhase::ApplyingMetadata)?;
            }
        } else {
            let next_nd = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            std::thread::scope(|s| -> Result<()> {
                let mut handles = Vec::with_capacity(meta_workers);
                for _ in 0..meta_workers {
                    handles.push(s.spawn(|| -> Result<()> {
                        while !abort.load(Ordering::Relaxed) && !reporter.is_cancelled() {
                            let start = next_nd.fetch_add(NONDIR_WORK_BATCH, Ordering::Relaxed);
                            if start >= meta_nd_count {
                                break;
                            }
                            let end = (start + NONDIR_WORK_BATCH).min(meta_nd_count);
                            for &inode_idx in &deferred_meta_nondirs[start..end] {
                                if let Err(e) = apply_nondir_metadata(
                                    root,
                                    hot_ref,
                                    plan,
                                    metadata,
                                    prepared_sds,
                                    inode_idx,
                                    features,
                                    options,
                                    counters,
                                ) {
                                    abort.store(true, Ordering::Relaxed);
                                    return Err(e);
                                }
                                reporter.add_metadata(1);
                                if let Err(e) = reporter.maybe_emit(ApplyPhase::ApplyingMetadata) {
                                    abort.store(true, Ordering::Relaxed);
                                    return Err(e);
                                }
                            }
                        }
                        reporter.check_cancelled()?;
                        Ok(())
                    }));
                }
                for h in handles {
                    h.join()
                        .map_err(|_| WimError::Apply("phase 3 metadata worker panicked".into()))??;
                }
                Ok(())
            })?;
        }
    }

    // Close all cached parent FILE_TRAVERSE handles before Phase 3b applies directory ACLs/READONLY.
    let _ = hot_parents.take();

    // Phase 3b: Apply directory metadata bottom-up, parallelized across siblings at each depth.
    for level_groups in depth_groups.iter().rev() {
        reporter.check_cancelled()?;
        let (shared_parents, units) = prepare_dir_level_units(root, plan, level_groups, has_efs)?;
        if units.is_empty() {
            continue;
        }

        let run_unit = |unit: &DirWorkUnit<'_>| -> Result<()> {
            let owned_parent = if unit.shared_idx.is_none()
                && !has_efs
                && unit.items.len() >= DIR_OPEN_PARENT_MIN_ITEMS
            {
                if let Some(pi) = unit.parent_plan_idx {
                    Some(open_dir_by_plan_idx(root, plan, pi)?)
                } else {
                    None
                }
            } else {
                None
            };
            let parent_h = unit
                .shared_idx
                .map(|i| shared_parents[i].as_raw())
                .or_else(|| owned_parent.as_ref().map(|h| h.as_raw()));

            for &plan_idx in unit.items {
                reporter.check_cancelled()?;
                let pd = &plan.planned_dentries[plan_idx];
                let inode = &metadata.inodes[pd.inode_idx];
                apply_metadata_at(
                    root,
                    parent_h,
                    &pd.name_utf16,
                    &pd.rel_path_utf16,
                    inode,
                    false,
                    prepared_sds,
                    features,
                    options,
                    counters,
                )?;
                reporter.add_metadata(1);
                reporter.maybe_emit(ApplyPhase::ApplyingMetadata)?;
            }
            Ok(())
        };

        if eff_threads <= 1 || units.len() <= 1 {
            for unit in &units {
                run_unit(unit)?;
            }
        } else {
            let next_unit = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let workers = eff_threads.min(units.len());
            std::thread::scope(|s| -> Result<()> {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    handles.push(s.spawn(|| -> Result<()> {
                        while !abort.load(Ordering::Relaxed) && !reporter.is_cancelled() {
                            let idx = next_unit.fetch_add(1, Ordering::Relaxed);
                            if idx >= units.len() {
                                break;
                            }
                            if let Err(e) = run_unit(&units[idx]) {
                                abort.store(true, Ordering::Relaxed);
                                return Err(e);
                            }
                        }
                        reporter.check_cancelled()?;
                        Ok(())
                    }));
                }
                for h in handles {
                    h.join()
                        .map_err(|_| WimError::Apply("phase 3 directory worker panicked".into()))??;
                }
                Ok(())
            })?;
        }

        drop(shared_parents);
    }

    // Phase 3c: Target root metadata.
    if let Some(root_inode_idx) = plan.root_inode_idx {
        apply_metadata_at(
            root,
            None,
            &[],
            &[],
            &metadata.inodes[root_inode_idx],
            true,
            prepared_sds,
            features,
            options,
            counters,
        )?;
        reporter.add_metadata(1);
    }

    Ok(())
}

/// Extracts `image_index` into `target_dir` using native Windows NT APIs.
pub(crate) fn apply_windows(
    archive: &WimArchive,
    image_index: u32,
    metadata: &ImageMetadata,
    metadata_time: std::time::Duration,
    target_dir: &Path,
    options: &ApplyOptions,
    reporter: &mut ProgressReporter,
) -> Result<ApplyStats> {
    reporter.emit_phase(ApplyPhase::Planning)?;
    enable_apply_privileges();
    let mut root = TargetRoot::open(target_dir)?;
    let features = probe_supported_features(&root);
    root.xattrs_supported
        .store(features.windows_xattrs, Ordering::Relaxed);
    root.case_sensitive
        .store(features.case_sensitive_filenames, Ordering::Relaxed);

    let t_plan = Instant::now();
    let plan = ApplyPlan::build(archive, metadata, features, options)?;
    let (inode_class, has_efs) = classify_nondir_inodes(&plan, metadata, features);
    if !has_efs {
        root.set_immutable_root();
    }
    let prepared_sds: Vec<Option<PreparedSecurityDescriptor>> =
        if !options.no_acls && features.security_descriptors {
            metadata
                .security_table
                .descriptors
                .iter()
                .map(|opt| opt.as_deref().map(prepare_windows_security_descriptor))
                .collect()
        } else {
            Vec::new()
        };

    let depth_groups = build_depth_dir_groups(&plan);
    let mut precreated_nondirs = Vec::new();
    let mut deferred_meta_nondirs = Vec::new();
    for &inode_idx in &plan.nondir_inodes {
        match inode_class[inode_idx] {
            NondirClass::SinglePass => {}
            NondirClass::EmptySinglePass => precreated_nondirs.push(inode_idx),
            NondirClass::Deferred => {
                precreated_nondirs.push(inode_idx);
                deferred_meta_nondirs.push(inode_idx);
            }
        }
    }
    let sort_by_parent = |list: &mut Vec<usize>| {
        list.sort_by_key(|&inode_idx| {
            plan.inode_primary_alias[inode_idx]
                .and_then(|pi| plan.planned_dentries[pi].parent_plan_idx)
        });
    };
    sort_by_parent(&mut precreated_nondirs);
    sort_by_parent(&mut deferred_meta_nondirs);

    let plan_time = t_plan.elapsed();

    let (dirs_total, files_total, bytes_total, unique_bytes_total) =
        windows_plan_totals(&plan, metadata, features);
    reporter.set_totals(dirs_total, files_total, bytes_total, unique_bytes_total);
    let tree_items_total = (plan.dir_plan_idxs.len() + precreated_nondirs.len()) as u64;
    let metadata_total = (deferred_meta_nondirs.len()
        + plan.dir_plan_idxs.len()
        + usize::from(plan.root_inode_idx.is_some())) as u64;
    reporter.set_phase_totals(tree_items_total, metadata_total);

    let eff_threads = if options.threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        options.threads
    };

    let counters = BlobCounters::default();
    let mut hot_parents: OnceLock<HotParentDirs> = OnceLock::new();
    let mut stats = ApplyStats {
        image_index,
        metadata_time,
        plan_time,
        warnings: plan.warnings,
        ..Default::default()
    };

    let empty_set: HashSet<usize> = plan.empty_nondir_inodes.iter().copied().collect();

    if plan.non_solid_jobs.is_empty() && !plan.solid_resources.is_empty() {
        let mut extract_start: Option<Instant> = None;
        let mut tree_time = Duration::ZERO;
        let mut dirs_created = 0u64;

        extract_single_solid_resource(
            archive,
            &root,
            &hot_parents,
            &plan,
            &plan.solid_resources[0],
            metadata,
            &prepared_sds,
            &inode_class,
            features,
            options,
            eff_threads,
            &counters,
            reporter,
            || {
                reporter.emit_phase(ApplyPhase::CreatingTree)?;
                let t_tree = Instant::now();
                dirs_created = run_phase1_tree(
                    &root,
                    &hot_parents,
                    &plan,
                    metadata,
                    &prepared_sds,
                    &depth_groups,
                    &precreated_nondirs,
                    &inode_class,
                    &empty_set,
                    has_efs,
                    features,
                    options,
                    eff_threads,
                    &counters,
                    reporter,
                )?;
                tree_time = t_tree.elapsed();
                reporter.emit_phase(ApplyPhase::ExtractingData)?;
                extract_start = Some(Instant::now());
                Ok(())
            },
        )?;
        stats.dirs_created = dirs_created;
        stats.create_tree_time = tree_time;

        for splan in &plan.solid_resources[1..] {
            extract_single_solid_resource(
                archive,
                &root,
                &hot_parents,
                &plan,
                splan,
                metadata,
                &prepared_sds,
                &inode_class,
                features,
                options,
                eff_threads,
                &counters,
                reporter,
                || Ok(()),
            )?;
        }
        stats.extract_time = extract_start.map_or(Duration::ZERO, |t| t.elapsed());
    } else {
        reporter.emit_phase(ApplyPhase::CreatingTree)?;
        let t_tree = Instant::now();
        stats.dirs_created = run_phase1_tree(
            &root,
            &hot_parents,
            &plan,
            metadata,
            &prepared_sds,
            &depth_groups,
            &precreated_nondirs,
            &inode_class,
            &empty_set,
            has_efs,
            features,
            options,
            eff_threads,
            &counters,
            reporter,
        )?;
        stats.create_tree_time = t_tree.elapsed();

        reporter.emit_phase(ApplyPhase::ExtractingData)?;
        let t_extract = Instant::now();
        extract_non_solid_phase(
            archive,
            &root,
            &hot_parents,
            &plan,
            metadata,
            &prepared_sds,
            &inode_class,
            features,
            options,
            eff_threads,
            &counters,
            reporter,
        )?;
        extract_solid_phase(
            archive,
            &root,
            &hot_parents,
            &plan,
            metadata,
            &prepared_sds,
            &inode_class,
            features,
            options,
            eff_threads,
            &counters,
            reporter,
        )?;
        stats.extract_time = t_extract.elapsed();
    }

    reporter.emit_phase(ApplyPhase::ApplyingMetadata)?;
    let t_meta = Instant::now();
    run_phase3_metadata(
        &root,
        &mut hot_parents,
        &plan,
        metadata,
        &prepared_sds,
        &depth_groups,
        &deferred_meta_nondirs,
        has_efs,
        features,
        options,
        eff_threads,
        &counters,
        reporter,
    )?;
    stats.metadata_apply_time = t_meta.elapsed();

    stats.files_extracted = counters.files_extracted.into_inner();
    stats.empty_files_created = counters.empty_files_created.into_inner();
    stats.hard_links_created = counters.hard_links_created.into_inner();
    stats.symlinks_created = counters.symlinks_created.into_inner();
    stats.reparse_points_set = counters.reparse_points_set.into_inner();
    stats.named_streams_extracted = counters.named_streams_extracted.into_inner();
    stats.uncompressed_bytes_written = counters.uncompressed_bytes_written.into_inner();
    stats.unique_blob_bytes = counters.unique_blob_bytes.into_inner();
    stats.warnings.short_name_failures += counters.short_name_failures.into_inner();
    stats.warnings.symlink_failures += counters.symlink_failures.into_inner();
    stats.warnings.security_descriptors_degraded += counters.sd_degraded.into_inner();
    stats.warnings.security_descriptors_ignored += counters.sd_ignored.into_inner();
    stats.warnings.object_ids_ignored += counters.object_id_failures.into_inner();
    stats.warnings.xattrs_ignored += counters.xattr_failures.into_inner();
    reporter.emit_phase(ApplyPhase::Done)?;

    Ok(stats)
}

fn make_ads_rel_path(base_rel_utf16: &[u16], stream_name: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(base_rel_utf16.len() + 1 + stream_name.len());
    out.extend_from_slice(base_rel_utf16);
    out.push(b':' as u16);
    out.extend_from_slice(stream_name);
    out
}

fn delete_file_or_stream_at(
    root: &TargetRoot,
    parent_h: Option<HANDLE>,
    leaf_utf16: &[u16],
    rel_utf16: &[u16],
) -> Result<()> {
    let open_del = |perms: u32, flags: u32| -> std::result::Result<(OwnedHandle, usize), NTSTATUS> {
        match parent_h {
            Some(ph) => root.open_under_handle(ph, leaf_utf16, perms, 0, FILE_OPEN, flags, None),
            None => root.open_relative(rel_utf16, perms, 0, FILE_OPEN, flags),
        }
    };
    let mut flags = FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE;
    let mut perms = DELETE;
    let mut opened = open_del(perms, flags);
    if opened.as_ref().err().copied() == Some(STATUS_CANNOT_DELETE) {
        flags &= !FILE_DELETE_ON_CLOSE;
        perms |= FILE_WRITE_ATTRIBUTES;
        opened = open_del(perms, flags);
    }

    let (handle, _) = opened.map_err(|s| nt_err("open for deletion", &utf16_to_display(rel_utf16), s))?;
    if (flags & FILE_DELETE_ON_CLOSE) == 0 {
        let basic = FILE_BASIC_INFORMATION {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: FILE_ATTRIBUTE_NORMAL,
        };
        let mut iosb = IO_STATUS_BLOCK::default();
        let st = unsafe {
            NtSetInformationFile(
                handle.as_raw(),
                &mut iosb,
                (&raw const basic).cast(),
                core::mem::size_of::<FILE_BASIC_INFORMATION>() as u32,
                FileBasicInformation,
            )
        };
        if !nt_success(st) {
            return Err(nt_err("reset attributes before deletion", &utf16_to_display(rel_utf16), st));
        }

        let disp = FILE_DISPOSITION_INFORMATION { DeleteFile: 1 };
        let st = unsafe {
            NtSetInformationFile(
                handle.as_raw(),
                &mut iosb,
                (&raw const disp).cast(),
                core::mem::size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
                FileDispositionInformation,
            )
        };
        if !nt_success(st) {
            return Err(nt_err("set delete disposition", &utf16_to_display(rel_utf16), st));
        }
    }
    drop(handle);
    Ok(())
}

fn supersede_file_or_stream_at(
    root: &TargetRoot,
    parent_h: Option<HANDLE>,
    leaf_utf16: &[u16],
    rel_utf16: &[u16],
    access: u32,
    alloc_size: Option<i64>,
) -> Result<OwnedHandle> {
    // FILE_ATTRIBUTE_SYSTEM avoids inheriting FILE_ATTRIBUTE_ENCRYPTED from parent directories
    // prior to Phase 2/3 metadata setup, and delete+recreate avoids PE ramdisk FILE_SUPERSEDE bugs.
    let create_once = || -> std::result::Result<(OwnedHandle, usize), NTSTATUS> {
        match parent_h {
            Some(ph) => root.open_under_handle(
                ph,
                leaf_utf16,
                access,
                FILE_ATTRIBUTE_SYSTEM,
                FILE_CREATE,
                FILE_NON_DIRECTORY_FILE,
                alloc_size,
            ),
            None => root.open_relative_with_alloc(
                rel_utf16,
                access,
                FILE_ATTRIBUTE_SYSTEM,
                FILE_CREATE,
                FILE_NON_DIRECTORY_FILE,
                alloc_size,
            ),
        }
    };
    match create_once() {
        Ok((h, _)) => Ok(h),
        Err(STATUS_OBJECT_NAME_COLLISION) => {
            delete_file_or_stream_at(root, parent_h, leaf_utf16, rel_utf16)?;
            create_once()
                .map(|(h, _)| h)
                .map_err(|s| nt_err("create file", &utf16_to_display(rel_utf16), s))
        }
        Err(s) => Err(nt_err("create file", &utf16_to_display(rel_utf16), s)),
    }
}

fn nt_fsctl(h: HANDLE, code: u32, input: Option<&[u8]>) -> NTSTATUS {
    let mut iosb = IO_STATUS_BLOCK::default();
    let (ptr, len) = match input {
        Some(b) => (b.as_ptr().cast(), b.len() as u32),
        None => (core::ptr::null(), 0),
    };
    let mut status = unsafe {
        NtFsControlFile(
            h,
            core::ptr::null_mut(),
            None,
            core::ptr::null(),
            &mut iosb,
            code,
            ptr,
            len,
            core::ptr::null_mut(),
            0,
        )
    };
    if status == STATUS_PENDING {
        let wait_res = unsafe { WaitForSingleObject(h, INFINITE) };
        if wait_res == 0 {
            status = unsafe { iosb.Anonymous.Status };
        } else {
            status = STATUS_INVALID_PARAMETER;
        }
    }
    status
}

fn set_compression_direct(h: HANDLE, rel_utf16: &[u16], want_compressed: bool) -> Result<()> {
    let state: u16 = if want_compressed {
        COMPRESSION_FORMAT_DEFAULT as u16
    } else {
        COMPRESSION_FORMAT_NONE as u16
    };
    let bytes = state.to_le_bytes();
    let st = nt_fsctl(h, FSCTL_SET_COMPRESSION, Some(&bytes));
    if !nt_success(st) {
        return Err(nt_err("set compression attribute", &utf16_to_display(rel_utf16), st));
    }
    Ok(())
}

fn adjust_compression_attribute(
    h: HANDLE,
    rel_utf16: &[u16],
    inode: &Inode,
    features: SupportedFeatures,
) -> Result<()> {
    if !features.ntfs_compression {
        return Ok(());
    }
    let want_compressed = inode.is_compressed();
    let mut info = FILE_BASIC_INFORMATION::default();
    let mut iosb = IO_STATUS_BLOCK::default();
    let st = unsafe {
        NtQueryInformationFile(
            h,
            &mut iosb,
            (&raw mut info).cast(),
            core::mem::size_of::<FILE_BASIC_INFORMATION>() as u32,
            FileBasicInformation,
        )
    };
    if nt_success(st) && want_compressed == ((info.FileAttributes & FILE_ATTRIBUTE_COMPRESSED) != 0) {
        return Ok(());
    }
    set_compression_direct(h, rel_utf16, want_compressed)
}

fn set_sparse_flag(h: HANDLE, rel_utf16: &[u16]) -> Result<()> {
    let st = nt_fsctl(h, FSCTL_SET_SPARSE, None);
    if !nt_success(st) {
        return Err(nt_err("set sparse flag", &utf16_to_display(rel_utf16), st));
    }
    Ok(())
}

fn try_enable_short_names_on_volume(root: &TargetRoot) -> bool {
    *root.enable_short_names_result.get_or_init(|| {
        let Some(ch) = root.drive_letter else {
            return false;
        };
        let vol_nt: [u16; 6] = [
            b'\\' as u16,
            b'?' as u16,
            b'?' as u16,
            b'\\' as u16,
            ch,
            b':' as u16,
        ];
        let Ok(name) = make_unicode_string(&vol_nt) else {
            return false;
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &name,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: core::ptr::null(),
            SecurityQualityOfService: core::ptr::null(),
        };
        let mut h: HANDLE = core::ptr::null_mut();
        let mut iosb = IO_STATUS_BLOCK::default();
        let st = unsafe {
            NtCreateFile(
                &mut h,
                GENERIC_WRITE | SYNCHRONIZE,
                &oa,
                &mut iosb,
                core::ptr::null(),
                0,
                FILE_SHARE_VALID_FLAGS,
                FILE_OPEN,
                FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT,
                core::ptr::null(),
                0,
            )
        };
        if !nt_success(st) {
            return false;
        }
        let _guard = OwnedHandle(h);
        let info = FILE_FS_PERSISTENT_VOLUME_INFORMATION {
            VolumeFlags: 0,
            FlagMask: PERSISTENT_VOLUME_STATE_SHORT_NAME_CREATION_DISABLED,
            Version: 1,
            Reserved: 0,
        };
        let info_bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw const info).cast::<u8>(),
                core::mem::size_of::<FILE_FS_PERSISTENT_VOLUME_INFORMATION>(),
            )
        };
        nt_success(nt_fsctl(
            _guard.as_raw(),
            FSCTL_SET_PERSISTENT_VOLUME_STATE,
            Some(info_bytes),
        ))
    })
}

fn remove_conflicting_short_name_at(
    root: &TargetRoot,
    parent_h: Option<HANDLE>,
    rel_utf16: &[u16],
    short_name: &[u16],
) -> NTSTATUS {
    let opened = match parent_h {
        Some(ph) => root.open_under_handle(ph, short_name, GENERIC_WRITE | DELETE, 0, FILE_OPEN, 0, None),
        None => {
            let parent_len = rel_utf16
                .iter()
                .rposition(|&c| c == b'\\' as u16)
                .map_or(0, |p| p + 1);
            let mut conflict_rel = Vec::with_capacity(parent_len + short_name.len());
            conflict_rel.extend_from_slice(&rel_utf16[..parent_len]);
            conflict_rel.extend_from_slice(short_name);
            root.open_relative(&conflict_rel, GENERIC_WRITE | DELETE, 0, FILE_OPEN, 0)
        }
    };
    let (handle, _) = match opened {
        Ok(pair) => pair,
        Err(st) => return st,
    };

    let header_bytes = core::mem::offset_of!(FILE_NAME_INFORMATION, FileName);
    let buf_bytes = header_bytes + 13 * 2;
    let mut storage = [0u64; 8];
    let mut iosb = IO_STATUS_BLOCK::default();

    let mut status = unsafe {
        NtSetInformationFile(
            handle.as_raw(),
            &mut iosb,
            storage.as_mut_ptr().cast(),
            buf_bytes as u32,
            FileShortNameInformation,
        )
    };
    if status == STATUS_INVALID_PARAMETER {
        let info = unsafe { &mut *(storage.as_mut_ptr().cast::<FILE_NAME_INFORMATION>()) };
        info.FileNameLength = 12 * 2;
        let dest = unsafe {
            core::slice::from_raw_parts_mut(storage.as_mut_ptr().cast::<u8>().add(header_bytes).cast::<u16>(), 13)
        };
        let seed = (rel_utf16.len() as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(handle.as_raw() as usize as u64);
        let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        for (i, slot) in dest[..8].iter_mut().enumerate() {
            let idx = ((seed >> (i * 5)) as usize + i) % alphabet.len();
            *slot = alphabet[idx] as u16;
        }
        dest[8] = b'.' as u16;
        dest[9] = b'W' as u16;
        dest[10] = b'L' as u16;
        dest[11] = b'B' as u16;
        dest[12] = 0;

        status = unsafe {
            NtSetInformationFile(
                handle.as_raw(),
                &mut iosb,
                storage.as_mut_ptr().cast(),
                buf_bytes as u32,
                FileShortNameInformation,
            )
        };
    }
    status
}

#[allow(clippy::too_many_arguments)]
fn set_short_name_at(
    h: HANDLE,
    root: &TargetRoot,
    parent_h: Option<HANDLE>,
    leaf_name: &[u16],
    rel_utf16: &[u16],
    short_name: &[u16],
    existed: bool,
    features: SupportedFeatures,
    options: &ApplyOptions,
    short_name_failures: &AtomicU64,
) -> Result<()> {
    if options.no_short_names || !features.short_names {
        return Ok(());
    }
    if short_name.is_empty() && !existed && ntfs_never_generates_short_name(leaf_name) {
        return Ok(());
    }

    let short_bytes = short_name.len() * 2;
    let header_bytes = core::mem::offset_of!(FILE_NAME_INFORMATION, FileName);
    let buf_bytes = header_bytes + short_bytes.max(2) + 2;
    let mut stack_buf = [0u64; 8];
    let mut heap_buf = Vec::new();
    let storage: &mut [u64] = if buf_bytes <= core::mem::size_of_val(&stack_buf) {
        &mut stack_buf
    } else {
        heap_buf.resize(buf_bytes.div_ceil(8), 0);
        &mut heap_buf
    };
    unsafe {
        let info = &mut *(storage.as_mut_ptr().cast::<FILE_NAME_INFORMATION>());
        info.FileNameLength = short_bytes as u32;
        if !short_name.is_empty() {
            let dst = core::slice::from_raw_parts_mut(
                storage.as_mut_ptr().cast::<u8>().add(header_bytes).cast::<u16>(),
                short_name.len(),
            );
            dst.copy_from_slice(short_name);
        }
    }

    let mut call_set_short_name = || -> NTSTATUS {
        let mut iosb = IO_STATUS_BLOCK::default();
        unsafe {
            NtSetInformationFile(
                h,
                &mut iosb,
                storage.as_mut_ptr().cast(),
                buf_bytes as u32,
                FileShortNameInformation,
            )
        }
    };

    let mut status = call_set_short_name();
    if nt_success(status) {
        return Ok(());
    }

    if short_name.is_empty()
        && matches!(
            status,
            STATUS_INVALID_PARAMETER | STATUS_SHORT_NAMES_NOT_ENABLED_ON_VOLUME
        )
    {
        return Ok(());
    }

    if status == STATUS_SHORT_NAMES_NOT_ENABLED_ON_VOLUME
        && try_enable_short_names_on_volume(root)
    {
        status = call_set_short_name();
        if nt_success(status) {
            return Ok(());
        }
    }

    if status == STATUS_OBJECT_NAME_COLLISION && !short_name.is_empty() {
        for attempt in 0..32 {
            let rm_status = remove_conflicting_short_name_at(root, parent_h, rel_utf16, short_name);
            if !(nt_success(rm_status) || rm_status == STATUS_OBJECT_NAME_NOT_FOUND) {
                break;
            }
            status = call_set_short_name();
            if nt_success(status) {
                return Ok(());
            }
            if status != STATUS_OBJECT_NAME_COLLISION {
                break;
            }
            if attempt >= 1 {
                std::thread::yield_now();
            }
        }
    }

    if options.strict_short_names {
        return Err(nt_err("set short name", &utf16_to_display(rel_utf16), status));
    }
    if !short_name.is_empty() {
        short_name_failures.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn create_directory_at(
    root: &TargetRoot,
    parent_h: Option<HANDLE>,
    pd: &PlannedDentry,
    inode: &Inode,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
) -> Result<()> {
    let perms = GENERIC_READ | GENERIC_WRITE | DELETE;
    let opened = match parent_h {
        Some(ph) => root.open_under_handle(
            ph,
            &pd.name_utf16,
            perms,
            FILE_ATTRIBUTE_SYSTEM,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE,
            None,
        ),
        None => root.open_relative(
            &pd.rel_path_utf16,
            perms,
            FILE_ATTRIBUTE_SYSTEM,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE,
        ),
    };
    let (handle, info) = opened
        .map_err(|s| nt_err("create directory", &utf16_to_display(&pd.rel_path_utf16), s))?;

    let existed = info == FILE_OPENED as usize;
    if existed {
        // Clear existing READONLY so creating ADS on existing directories succeeds.
        let basic = FILE_BASIC_INFORMATION {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: FILE_ATTRIBUTE_NORMAL,
        };
        let mut iosb = IO_STATUS_BLOCK::default();
        unsafe {
            let _ = NtSetInformationFile(
                handle.as_raw(),
                &mut iosb,
                (&raw const basic).cast(),
                core::mem::size_of::<FILE_BASIC_INFORMATION>() as u32,
                FileBasicInformation,
            );
        }
    }

    set_short_name_at(
        handle.as_raw(),
        root,
        parent_h,
        &pd.name_utf16,
        &pd.rel_path_utf16,
        &pd.short_name,
        existed,
        features,
        options,
        &counters.short_name_failures,
    )?;
    if existed {
        adjust_compression_attribute(handle.as_raw(), &pd.rel_path_utf16, inode, features)?;
    } else if features.ntfs_compression
        && inode.is_compressed() != parent_is_compressed(pd.parent_plan_idx, plan, metadata, root)
    {
        set_compression_direct(handle.as_raw(), &pd.rel_path_utf16, inode.is_compressed())?;
    }
    Ok(())
}

fn create_hard_link_at(
    h: HANDLE,
    root: &TargetRoot,
    parent_h: Option<HANDLE>,
    alias_leaf_utf16: &[u16],
    alias_rel_utf16: &[u16],
) -> Result<()> {
    let header_bytes = core::mem::offset_of!(FILE_LINK_INFORMATION, FileName);
    let target_name = if parent_h.is_some() {
        alias_leaf_utf16
    } else {
        alias_rel_utf16
    };
    let name_bytes = target_name.len() * 2;
    let buf_bytes = header_bytes + name_bytes + 2;
    let mut stack_buf = [0u64; 32];
    let mut heap_buf = Vec::new();
    let storage: &mut [u64] = if buf_bytes <= core::mem::size_of_val(&stack_buf) {
        &mut stack_buf
    } else {
        heap_buf.resize(buf_bytes.div_ceil(8), 0);
        &mut heap_buf
    };

    let mut try_link = |attempts: usize| -> Result<std::result::Result<(), NTSTATUS>> {
        let mut exec = |root_h: HANDLE| -> std::result::Result<(), NTSTATUS> {
            unsafe {
                let info = &mut *(storage.as_mut_ptr().cast::<FILE_LINK_INFORMATION>());
                info.Anonymous.ReplaceIfExists = 1;
                info.RootDirectory = root_h;
                info.FileNameLength = name_bytes as u32;
                let dst = core::slice::from_raw_parts_mut(
                    storage.as_mut_ptr().cast::<u8>().add(header_bytes).cast::<u16>(),
                    target_name.len() + 1,
                );
                dst[..target_name.len()].copy_from_slice(target_name);
                dst[target_name.len()] = 0;
            }
            let mut iosb = IO_STATUS_BLOCK::default();
            let mut last_status = 0;
            for _ in 0..attempts {
                let status = unsafe {
                    NtSetInformationFile(
                        h,
                        &mut iosb,
                        storage.as_mut_ptr().cast(),
                        buf_bytes as u32,
                        FileLinkInformation,
                    )
                };
                if nt_success(status) {
                    return Ok(());
                }
                last_status = status;
            }
            Err(last_status)
        };
        if let Some(ph) = parent_h {
            Ok(exec(ph))
        } else {
            root.with_dir_handle(exec)
        }
    };

    if let Err(mut last_status) = try_link(LINK_RETRIES)? {
        if last_status == STATUS_ACCESS_DENIED {
            let _ = delete_file_or_stream_at(root, parent_h, alias_leaf_utf16, alias_rel_utf16);
            match try_link(1)? {
                Ok(()) => return Ok(()),
                Err(retry_status) => last_status = retry_status,
            }
        }
        return Err(nt_err("create hard link", &utf16_to_display(alias_rel_utf16), last_status));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn create_single_pass_file(
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    pd: &PlannedDentry,
    inode: &Inode,
    blob_size: u64,
    is_sparse: bool,
    is_sequential: bool,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
) -> Result<(OwnedHandle, bool)> {
    let want_acls = !options.no_acls && features.security_descriptors;
    let mut access = GENERIC_READ | GENERIC_WRITE | DELETE;
    if want_acls {
        access |= WRITE_DAC | WRITE_OWNER;
        if root.can_system_security.load(Ordering::Relaxed) {
            access |= ACCESS_SYSTEM_SECURITY;
        }
    }
    let is_compressed = inode.is_compressed() && features.ntfs_compression;
    // Skip pre-allocation for small blobs so NTFS keeps resident data inside the MFT record.
    let alloc_size = if !is_sparse && !is_compressed && blob_size > SMALL_ALLOC_SKIP_BYTES {
        i64::try_from(blob_size).ok()
    } else {
        None
    };
    let opts = if is_sequential {
        FILE_NON_DIRECTORY_FILE | FILE_SEQUENTIAL_ONLY
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    let parent_h = lookup_hot_parent(hot_parents, pd.parent_plan_idx);
    let mut collided = false;
    let (handle, has_sys_sec) = loop {
        let res = match parent_h {
            Some(ph) => root.open_under_handle(
                ph,
                &pd.name_utf16,
                access,
                FILE_ATTRIBUTE_SYSTEM,
                FILE_CREATE,
                opts,
                alloc_size,
            ),
            None => root.open_relative_with_alloc(
                &pd.rel_path_utf16,
                access,
                FILE_ATTRIBUTE_SYSTEM,
                FILE_CREATE,
                opts,
                alloc_size,
            ),
        };
        match res {
            Ok((h, _)) => break (h, (access & ACCESS_SYSTEM_SECURITY) != 0),
            Err(STATUS_OBJECT_NAME_COLLISION) if !collided => {
                collided = true;
                delete_file_or_stream_at(root, parent_h, &pd.name_utf16, &pd.rel_path_utf16)?;
            }
            Err(status) if matches!(status, STATUS_PRIVILEGE_NOT_HELD | STATUS_ACCESS_DENIED) => {
                if (access & ACCESS_SYSTEM_SECURITY) != 0 {
                    if status == STATUS_PRIVILEGE_NOT_HELD {
                        root.can_system_security.store(false, Ordering::Relaxed);
                    }
                    access &= !ACCESS_SYSTEM_SECURITY;
                    continue;
                }
                if (access & WRITE_OWNER) != 0 {
                    access &= !WRITE_OWNER;
                    continue;
                }
                if (access & WRITE_DAC) != 0 {
                    access &= !WRITE_DAC;
                    continue;
                }
                return Err(nt_err("create file", &utf16_to_display(&pd.rel_path_utf16), status));
            }
            Err(status) => {
                return Err(nt_err("create file", &utf16_to_display(&pd.rel_path_utf16), status));
            }
        }
    };

    if is_compressed != parent_is_compressed(pd.parent_plan_idx, plan, metadata, root)
        && features.ntfs_compression
    {
        set_compression_direct(handle.as_raw(), &pd.rel_path_utf16, inode.is_compressed())?;
    }
    if is_sparse && features.sparse_files {
        set_sparse_flag(handle.as_raw(), &pd.rel_path_utf16)?;
    }
    set_short_name_at(
        handle.as_raw(),
        root,
        parent_h,
        &pd.name_utf16,
        &pd.rel_path_utf16,
        &pd.short_name,
        false,
        features,
        options,
        &counters.short_name_failures,
    )?;

    Ok((handle, has_sys_sec))
}

#[allow(clippy::too_many_arguments)]
fn finalize_single_pass_handle(
    h: HANDLE,
    has_system_security: bool,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_idx: usize,
    primary_pi: usize,
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
) -> Result<()> {
    let pd = &plan.planned_dentries[primary_pi];
    let inode = &metadata.inodes[inode_idx];

    set_object_id(h, inode, features, &counters.object_id_failures);
    set_windows_xattrs(
        h,
        root,
        &pd.rel_path_utf16,
        inode,
        features,
        &counters.xattr_failures,
    )?;

    let aliases = &plan.inode_aliases[inode_idx];
    let sd_opt = if !options.no_acls && features.security_descriptors {
        get_prepared_sd(prepared_sds, inode.security_id)
    } else {
        None
    };

    if aliases.len() <= 1 {
        if let Some(prep) = sd_opt {
            set_security_descriptor(
                h,
                &pd.rel_path_utf16,
                prep,
                has_system_security,
                options,
                &counters.sd_degraded,
                &counters.sd_ignored,
            )?;
        }
        apply_basic_info(h, &pd.rel_path_utf16, inode, false, options)?;
        return Ok(());
    }

    let final_attrs = filtered_file_attributes(inode);
    let is_readonly = (final_attrs & FILE_ATTRIBUTE_READONLY) != 0;
    let pre_link_attrs = if is_readonly {
        let stripped = final_attrs & !FILE_ATTRIBUTE_READONLY;
        if stripped == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            stripped
        }
    } else {
        final_attrs
    };

    // Finalize timestamps/attributes before creating secondary hard links so NTFS populates
    // each secondary alias's $FILE_NAME directory index entry with the final size & metadata.
    apply_basic_info_with_attrs(h, &pd.rel_path_utf16, inode, pre_link_attrs, false, options)?;

    for &alias_pi in aliases {
        if alias_pi != primary_pi {
            let apd = &plan.planned_dentries[alias_pi];
            let ap_parent_h = lookup_hot_parent(hot_parents, apd.parent_plan_idx);
            create_hard_link_at(
                h,
                root,
                ap_parent_h,
                &apd.name_utf16,
                &apd.rel_path_utf16,
            )?;
            counters.hard_links_created.fetch_add(1, Ordering::Relaxed);
        }
    }

    if is_readonly {
        for &alias_pi in aliases {
            if alias_pi == primary_pi {
                continue;
            }
            let apd = &plan.planned_dentries[alias_pi];
            let (ah, _, _) = open_dentry_via_hot(
                root,
                hot_parents,
                apd,
                FILE_WRITE_ATTRIBUTES,
                0,
                FILE_OPEN,
                0,
                None,
            )
            .map_err(|status| {
                nt_err(
                    "open hard link for readonly attribute",
                    &utf16_to_display(&apd.rel_path_utf16),
                    status,
                )
            })?;
            apply_basic_info_with_attrs(
                ah.as_raw(),
                &apd.rel_path_utf16,
                inode,
                final_attrs,
                false,
                options,
            )?;
        }
    }

    if let Some(prep) = sd_opt {
        set_security_descriptor(
            h,
            &pd.rel_path_utf16,
            prep,
            has_system_security,
            options,
            &counters.sd_degraded,
            &counters.sd_ignored,
        )?;
    }

    if is_readonly {
        apply_basic_info_with_attrs(h, &pd.rel_path_utf16, inode, final_attrs, false, options)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn create_nondir_inode(
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_idx: usize,
    class: NondirClass,
    is_empty: bool,
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<()> {
    let Some(primary_pi) = plan.inode_primary_alias[inode_idx] else {
        return Ok(());
    };
    let inode = &metadata.inodes[inode_idx];
    let aliases = &plan.inode_aliases[inode_idx];
    let count_as_empty = is_empty
        && !(inode.is_reparse_point() && features.reparse_points)
        && !(inode.is_encrypted() && features.efs);

    if class == NondirClass::EmptySinglePass {
        let pd = &plan.planned_dentries[primary_pi];
        let is_sparse = inode.is_sparse() && features.sparse_files;
        let (h, has_sys_sec) = create_single_pass_file(
            root,
            hot_parents,
            pd,
            inode,
            0,
            is_sparse,
            false,
            plan,
            metadata,
            features,
            options,
            counters,
        )?;
        finalize_single_pass_handle(
            h.as_raw(),
            has_sys_sec,
            root,
            hot_parents,
            plan,
            metadata,
            prepared_sds,
            inode_idx,
            primary_pi,
            features,
            options,
            counters,
        )?;
        if count_as_empty {
            counters.empty_files_created.fetch_add(1, Ordering::Relaxed);
            reporter.add_files(1);
        }
        return Ok(());
    }

    let access = GENERIC_READ | GENERIC_WRITE | DELETE;
    if features.hard_links {
        let pd = &plan.planned_dentries[primary_pi];
        let parent_h = lookup_hot_parent(hot_parents, pd.parent_plan_idx);
        let h = supersede_file_or_stream_at(
            root,
            parent_h,
            &pd.name_utf16,
            &pd.rel_path_utf16,
            access,
            None,
        )?;
        if features.ntfs_compression
            && inode.is_compressed()
                != parent_is_compressed(pd.parent_plan_idx, plan, metadata, root)
        {
            set_compression_direct(h.as_raw(), &pd.rel_path_utf16, inode.is_compressed())?;
        }
        if inode.is_sparse() && features.sparse_files {
            set_sparse_flag(h.as_raw(), &pd.rel_path_utf16)?;
        }
        set_short_name_at(
            h.as_raw(),
            root,
            parent_h,
            &pd.name_utf16,
            &pd.rel_path_utf16,
            &pd.short_name,
            false,
            features,
            options,
            &counters.short_name_failures,
        )?;
        for &alias_pi in aliases {
            if alias_pi != primary_pi {
                let apd = &plan.planned_dentries[alias_pi];
                let ap_parent_h = lookup_hot_parent(hot_parents, apd.parent_plan_idx);
                create_hard_link_at(
                    h.as_raw(),
                    root,
                    ap_parent_h,
                    &apd.name_utf16,
                    &apd.rel_path_utf16,
                )?;
                counters.hard_links_created.fetch_add(1, Ordering::Relaxed);
            }
        }
        if count_as_empty {
            counters.empty_files_created.fetch_add(1, Ordering::Relaxed);
            reporter.add_files(1);
        }
    } else {
        for &alias_pi in aliases {
            let apd = &plan.planned_dentries[alias_pi];
            let parent_h = lookup_hot_parent(hot_parents, apd.parent_plan_idx);
            let h = supersede_file_or_stream_at(
                root,
                parent_h,
                &apd.name_utf16,
                &apd.rel_path_utf16,
                access,
                None,
            )?;
            if features.ntfs_compression
                && inode.is_compressed()
                    != parent_is_compressed(apd.parent_plan_idx, plan, metadata, root)
            {
                set_compression_direct(h.as_raw(), &apd.rel_path_utf16, inode.is_compressed())?;
            }
            if inode.is_sparse() && features.sparse_files {
                set_sparse_flag(h.as_raw(), &apd.rel_path_utf16)?;
            }
            set_short_name_at(
                h.as_raw(),
                root,
                parent_h,
                &apd.name_utf16,
                &apd.rel_path_utf16,
                &apd.short_name,
                false,
                features,
                options,
                &counters.short_name_failures,
            )?;
            if count_as_empty {
                counters.empty_files_created.fetch_add(1, Ordering::Relaxed);
                reporter.add_files(1);
            }
        }
    }
    Ok(())
}

fn nt_write_all_at(h: HANDLE, mut data: &[u8], mut offset: u64, path_hint: &[u16]) -> Result<()> {
    while !data.is_empty() {
        let len = data.len().min(i32::MAX as usize) as u32;
        let offs = i64::try_from(offset)
            .map_err(|_| WimError::Apply("write offset overflow".into()))?;
        let mut iosb = IO_STATUS_BLOCK::default();
        let status = unsafe {
            NtWriteFile(
                h,
                core::ptr::null_mut(),
                None,
                core::ptr::null(),
                &mut iosb,
                data.as_ptr().cast(),
                len,
                &offs,
                core::ptr::null(),
            )
        };
        if !nt_success(status) {
            return Err(nt_err("write file data", &utf16_to_display(path_hint), status));
        }
        let written = iosb.Information;
        if written == 0 {
            return Err(WimError::Apply("NtWriteFile wrote 0 bytes".into()));
        }
        data = &data[written..];
        offset += written as u64;
    }
    Ok(())
}

fn set_allocation_size(h: HANDLE, size: u64) {
    if let Ok(alloc) = i64::try_from(size) {
        let info = FILE_ALLOCATION_INFORMATION { AllocationSize: alloc };
        let mut iosb = IO_STATUS_BLOCK::default();
        unsafe {
            let _ = NtSetInformationFile(
                h,
                &mut iosb,
                (&raw const info).cast(),
                core::mem::size_of::<FILE_ALLOCATION_INFORMATION>() as u32,
                FileAllocationInformation,
            );
        }
    }
}

fn set_end_of_file(h: HANDLE, size: u64, path_hint: &[u16]) -> Result<()> {
    let eof = i64::try_from(size).map_err(|_| WimError::Apply("EOF size overflow".into()))?;
    let info = FILE_END_OF_FILE_INFORMATION { EndOfFile: eof };
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtSetInformationFile(
            h,
            &mut iosb,
            (&raw const info).cast(),
            core::mem::size_of::<FILE_END_OF_FILE_INFORMATION>() as u32,
            FileEndOfFileInformation,
        )
    };
    if !nt_success(status) {
        return Err(nt_err("set end of file", &utf16_to_display(path_hint), status));
    }
    Ok(())
}

struct OpenStreamTarget {
    rel_utf16: Vec<u16>,
    handle: OwnedHandle,
    is_sparse: bool,
    single_pass: Option<(usize, usize, bool)>,
}

fn open_stream_dentry(
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    pd: &PlannedDentry,
    is_sparse: bool,
    is_compressed: bool,
    blob_size: u64,
) -> Result<OpenStreamTarget> {
    let (handle, _, _) = open_dentry_via_hot(
        root,
        hot_parents,
        pd,
        FILE_WRITE_DATA,
        0,
        FILE_OPEN_IF,
        FILE_SEQUENTIAL_ONLY,
        None,
    )
    .map_err(|s| {
        nt_err(
            "open stream for writing",
            &utf16_to_display(&pd.rel_path_utf16),
            s,
        )
    })?;
    if !is_sparse && !is_compressed && blob_size > SMALL_ALLOC_SKIP_BYTES {
        set_allocation_size(handle.as_raw(), blob_size);
    }
    Ok(OpenStreamTarget {
        rel_utf16: pd.rel_path_utf16.clone(),
        handle,
        is_sparse,
        single_pass: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn open_stream_target(
    root: &TargetRoot,
    hot_parents: Option<&OnceLock<HotParentDirs>>,
    parent_plan_idx: Option<usize>,
    leaf_utf16: &[u16],
    rel_utf16: Vec<u16>,
    is_sparse: bool,
    is_compressed: bool,
    is_named_stream: bool,
    blob_size: u64,
) -> Result<OpenStreamTarget> {
    let parent_h = hot_parents.and_then(|hp| lookup_hot_parent(hp, parent_plan_idx));
    let opened = match parent_h {
        Some(ph) => root.open_under_handle(
            ph,
            leaf_utf16,
            FILE_WRITE_DATA,
            0,
            FILE_OPEN_IF,
            FILE_SEQUENTIAL_ONLY,
            None,
        ),
        None => root.open_relative(
            &rel_utf16,
            FILE_WRITE_DATA,
            0,
            FILE_OPEN_IF,
            FILE_SEQUENTIAL_ONLY,
        ),
    };
    let (handle, _) = opened
        .map_err(|s| nt_err("open stream for writing", &utf16_to_display(&rel_utf16), s))?;
    if is_sparse {
        if is_named_stream {
            set_sparse_flag(handle.as_raw(), &rel_utf16)?;
        }
    } else if !is_compressed && blob_size > SMALL_ALLOC_SKIP_BYTES {
        set_allocation_size(handle.as_raw(), blob_size);
    }
    Ok(OpenStreamTarget {
        rel_utf16,
        handle,
        is_sparse,
        single_pass: None,
    })
}

fn copy_nt_stream(
    root: &TargetRoot,
    src_rel: &[u16],
    dst_rel: &[u16],
    dst_sparse: bool,
    dst_compressed: bool,
    dst_named: bool,
    blob_size: u64,
) -> Result<()> {
    let (src_h, _) = root
        .open_relative(
            src_rel,
            FILE_READ_DATA,
            0,
            FILE_OPEN,
            FILE_SEQUENTIAL_ONLY | FILE_SYNCHRONOUS_IO_NONALERT,
        )
        .map_err(|s| nt_err("open source stream for copy", &utf16_to_display(src_rel), s))?;

    let dst = open_stream_target(
        root,
        None,
        None,
        dst_rel,
        dst_rel.to_vec(),
        dst_sparse,
        dst_compressed,
        dst_named,
        blob_size,
    )?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut off = 0u64;
    while off < blob_size {
        let to_read = buf.len().min((blob_size - off) as usize) as u32;
        let offs = i64::try_from(off).map_err(|_| WimError::Apply("copy offset overflow".into()))?;
        let mut iosb = IO_STATUS_BLOCK::default();
        let st = unsafe {
            NtReadFile(
                src_h.as_raw(),
                core::ptr::null_mut(),
                None,
                core::ptr::null(),
                &mut iosb,
                buf.as_mut_ptr().cast(),
                to_read,
                &offs,
                core::ptr::null(),
            )
        };
        if st == STATUS_END_OF_FILE {
            break;
        }
        if !nt_success(st) {
            return Err(nt_err("read stream during copy", &utf16_to_display(src_rel), st));
        }
        let n = iosb.Information;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if dst.is_sparse {
            write_sparse_chunks(chunk, off, |w_off, b| {
                nt_write_all_at(dst.handle.as_raw(), b, w_off, &dst.rel_utf16)
            })?;
        } else {
            nt_write_all_at(dst.handle.as_raw(), chunk, off, &dst.rel_utf16)?;
        }
        off += n as u64;
    }
    if off != blob_size {
        return Err(WimError::Apply(format!(
            "short read copying stream {} to {}: expected {} bytes, got {}",
            utf16_to_display(src_rel),
            utf16_to_display(dst_rel),
            blob_size,
            off,
        )));
    }
    if dst.is_sparse {
        set_end_of_file(dst.handle.as_raw(), blob_size, &dst.rel_utf16)?;
    }
    Ok(())
}

fn apply_reparse_payload(
    root: &TargetRoot,
    rel_utf16: &[u16],
    inode: &Inode,
    wim_blob: &[u8],
    plan: &ApplyPlan,
    options: &ApplyOptions,
    counters: &BlobCounters,
) -> Result<()> {
    let fixed = if plan.effective_rpfix && (inode.rp_flags & WIM_RP_FLAG_NOT_FIXED) == 0 {
        fix_windows_link_reparse_data(inode.reparse_tag, wim_blob, &root.target_nt_path)?
    } else {
        None
    };
    let payload = fixed.as_deref().unwrap_or(wim_blob);
    let full = complete_reparse_point(inode.reparse_tag, inode.rp_reserved, payload)?;

    let (handle, _) = root
        .open_relative(rel_utf16, GENERIC_WRITE, 0, FILE_OPEN, 0)
        .map_err(|s| nt_err("open target for reparse point", &utf16_to_display(rel_utf16), s))?;

    let status = nt_fsctl(handle.as_raw(), FSCTL_SET_REPARSE_POINT, Some(&full));
    drop(handle);
    if nt_success(status) {
        counters.reparse_points_set.fetch_add(1, Ordering::Relaxed);
        if matches!(inode.reparse_tag, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT) {
            counters.symlinks_created.fetch_add(1, Ordering::Relaxed);
        }
        return Ok(());
    }

    if !options.strict_symlinks
        && matches!(status, STATUS_PRIVILEGE_NOT_HELD | STATUS_ACCESS_DENIED)
        && matches!(inode.reparse_tag, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
    {
        counters.symlink_failures.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }

    Err(nt_err("set reparse point", &utf16_to_display(rel_utf16), status))
}

struct EfsImportState<'a> {
    data: &'a [u8],
    offset: Cell<usize>,
}

unsafe extern "system" fn import_encrypted_data(
    pbdata: *mut u8,
    pvcallbackcontext: *const c_void,
    ullength: *mut u32,
) -> u32 {
    unsafe {
        let state = &*(pvcallbackcontext.cast::<EfsImportState<'_>>());
        let off = state.offset.get();
        let avail = state.data.len().saturating_sub(off);
        let req = (*ullength) as usize;
        let copy_len = avail.min(req);
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(state.data.as_ptr().add(off), pbdata, copy_len);
            state.offset.set(off + copy_len);
        }
        *ullength = copy_len as u32;
        ERROR_SUCCESS
    }
}

fn run_efs_import(
    win32_path: &[u16],
    flags: u32,
    raw_efs: &[u8],
) -> std::result::Result<(), (bool, u32)> {
    let mut raw_ctx: *mut c_void = core::ptr::null_mut();
    let err = unsafe { OpenEncryptedFileRawW(win32_path.as_ptr(), flags, &mut raw_ctx) };
    if err != ERROR_SUCCESS {
        return Err((true, err));
    }

    let state = EfsImportState {
        data: raw_efs,
        offset: Cell::new(0),
    };
    let write_err = unsafe {
        let r = WriteEncryptedFileRaw(
            Some(import_encrypted_data),
            (&raw const state).cast(),
            raw_ctx.cast_const(),
        );
        CloseEncryptedFileRaw(raw_ctx.cast_const());
        r
    };
    if write_err != ERROR_SUCCESS {
        return Err((false, write_err));
    }
    Ok(())
}

fn apply_efs_payload(
    root: &TargetRoot,
    rel_utf16: &[u16],
    is_dir: bool,
    raw_efs: &[u8],
) -> Result<()> {
    let win32_path = root.build_win32_nul_path(rel_utf16);
    let mut flags = CREATE_FOR_IMPORT | OVERWRITE_HIDDEN;
    if is_dir {
        flags |= CREATE_FOR_DIR;
    }

    let res = match run_efs_import(&win32_path, flags, raw_efs) {
        Err((true, ERROR_SHARING_VIOLATION)) => {
            root.without_dir_handle(|| run_efs_import(&win32_path, flags, raw_efs))?
        }
        other => other,
    };

    match res {
        Ok(()) => Ok(()),
        Err((true, err)) => Err(WimError::Apply(format!(
            "OpenEncryptedFileRawW failed on \"{}\" (Win32 error {err})",
            utf16_to_display(rel_utf16)
        ))),
        Err((false, err)) => Err(WimError::Apply(format!(
            "WriteEncryptedFileRaw failed on \"{}\" (Win32 error {err})",
            utf16_to_display(rel_utf16)
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_blob_outputs(
    targets: &[StreamTarget],
    blob_size: u64,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    inode_class: &[NondirClass],
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
) -> Result<(Vec<OpenStreamTarget>, Vec<(Vec<u16>, bool, bool, bool)>, bool, bool)> {
    let mut open_handles = Vec::new();
    let mut overflow = Vec::new();
    let mut need_reparse_buf = false;
    let mut need_efs_buf = false;

    for target in targets {
        let inode = &metadata.inodes[target.inode_idx];
        let aliases: &[usize] = if features.hard_links {
            core::slice::from_ref(&target.primary_plan_idx)
        } else {
            &target.alias_plan_idxs
        };
        let is_sparse = inode.is_sparse() && features.sparse_files;
        let is_compressed = inode.is_compressed() && features.ntfs_compression;
        match &target.kind {
            TargetStreamKind::UnnamedData => {
                if inode_class[target.inode_idx] == NondirClass::SinglePass
                    && open_handles.len() < MAX_DIRECT_HANDLES
                {
                    let pi = target.primary_plan_idx;
                    let pd = &plan.planned_dentries[pi];
                    let (h, has_sys_sec) = create_single_pass_file(
                        root,
                        hot_parents,
                        pd,
                        inode,
                        blob_size,
                        is_sparse,
                        true,
                        plan,
                        metadata,
                        features,
                        options,
                        counters,
                    )?;
                    open_handles.push(OpenStreamTarget {
                        rel_utf16: pd.rel_path_utf16.clone(),
                        handle: h,
                        is_sparse,
                        single_pass: Some((target.inode_idx, pi, has_sys_sec)),
                    });
                } else {
                    for &pi in aliases {
                        let pd = &plan.planned_dentries[pi];
                        if open_handles.len() < MAX_DIRECT_HANDLES {
                            open_handles.push(open_stream_dentry(
                                root,
                                hot_parents,
                                pd,
                                is_sparse,
                                is_compressed,
                                blob_size,
                            )?);
                        } else {
                            overflow.push((pd.rel_path_utf16.clone(), is_sparse, is_compressed, false));
                        }
                    }
                }
            }
            TargetStreamKind::NamedData(sname) => {
                for &pi in aliases {
                    let pd = &plan.planned_dentries[pi];
                    let leaf = make_ads_rel_path(&pd.name_utf16, sname);
                    let rel = make_ads_rel_path(&pd.rel_path_utf16, sname);
                    if open_handles.len() < MAX_DIRECT_HANDLES {
                        open_handles.push(open_stream_target(
                            root,
                            Some(hot_parents),
                            pd.parent_plan_idx,
                            &leaf,
                            rel,
                            is_sparse,
                            is_compressed,
                            true,
                            blob_size,
                        )?);
                    } else {
                        overflow.push((rel, is_sparse, is_compressed, true));
                    }
                }
            }
            TargetStreamKind::ReparsePoint => need_reparse_buf = true,
            TargetStreamKind::EfsRawData => need_efs_buf = true,
        }
    }

    Ok((open_handles, overflow, need_reparse_buf, need_efs_buf))
}

#[allow(clippy::too_many_arguments)]
fn finalize_blob_outputs(
    targets: &[StreamTarget],
    blob_size: u64,
    open_handles: Vec<OpenStreamTarget>,
    overflow: Vec<(Vec<u16>, bool, bool, bool)>,
    mem_buf: Option<&[u8]>,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
    bytes_already_reported: bool,
) -> Result<()> {
    let mut first_data_rel: Option<Vec<u16>> = None;
    for oh in &open_handles {
        if oh.is_sparse {
            set_end_of_file(oh.handle.as_raw(), blob_size, &oh.rel_utf16)?;
        }
        if let Some((inode_idx, primary_pi, has_sys_sec)) = oh.single_pass {
            finalize_single_pass_handle(
                oh.handle.as_raw(),
                has_sys_sec,
                root,
                hot_parents,
                plan,
                metadata,
                prepared_sds,
                inode_idx,
                primary_pi,
                features,
                options,
                counters,
            )?;
        }
        if first_data_rel.is_none() {
            first_data_rel = Some(oh.rel_utf16.clone());
        }
    }
    drop(open_handles);

    if let Some(src_rel) = &first_data_rel {
        for (dst_rel, dst_sparse, dst_compressed, dst_named) in overflow {
            copy_nt_stream(
                root,
                src_rel,
                &dst_rel,
                dst_sparse,
                dst_compressed,
                dst_named,
                blob_size,
            )?;
        }
    }

    for target in targets {
        let inode = &metadata.inodes[target.inode_idx];
        let copies = if features.hard_links {
            1u64
        } else {
            target.alias_plan_idxs.len() as u64
        };
        let aliases: &[usize] = if features.hard_links {
            core::slice::from_ref(&target.primary_plan_idx)
        } else {
            &target.alias_plan_idxs
        };

        match &target.kind {
            TargetStreamKind::UnnamedData => {
                counters.files_extracted.fetch_add(copies, Ordering::Relaxed);
                let written = blob_size * copies;
                counters
                    .uncompressed_bytes_written
                    .fetch_add(written, Ordering::Relaxed);
                reporter.add_files(copies);
                if !bytes_already_reported {
                    reporter.add_bytes(written, 0);
                }
            }
            TargetStreamKind::NamedData(_) => {
                counters
                    .named_streams_extracted
                    .fetch_add(copies, Ordering::Relaxed);
                let written = blob_size * copies;
                counters
                    .uncompressed_bytes_written
                    .fetch_add(written, Ordering::Relaxed);
                if !bytes_already_reported {
                    reporter.add_bytes(written, 0);
                }
            }
            TargetStreamKind::ReparsePoint => {
                let raw = mem_buf.unwrap_or(&[]);
                for &pi in aliases {
                    let pd = &plan.planned_dentries[pi];
                    apply_reparse_payload(root, &pd.rel_path_utf16, inode, raw, plan, options, counters)?;
                }
                reporter.add_files(copies);
            }
            TargetStreamKind::EfsRawData => {
                let raw = mem_buf.unwrap_or(&[]);
                let is_dir = inode.has_directory_attr();
                for &pi in aliases {
                    let pd = &plan.planned_dentries[pi];
                    apply_efs_payload(root, &pd.rel_path_utf16, is_dir, raw)?;
                }
                if !is_dir {
                    counters.files_extracted.fetch_add(copies, Ordering::Relaxed);
                    reporter.add_files(copies);
                }
                let written = blob_size * copies;
                counters
                    .uncompressed_bytes_written
                    .fetch_add(written, Ordering::Relaxed);
                if !bytes_already_reported {
                    reporter.add_bytes(written, 0);
                }
            }
        }
    }

    counters.unique_blob_bytes.fetch_add(blob_size, Ordering::Relaxed);
    if !bytes_already_reported {
        reporter.add_bytes(0, blob_size);
    }
    reporter.maybe_emit(ApplyPhase::ExtractingData)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_non_solid_job(
    archive: &WimArchive,
    job: &NonSolidJob,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_class: &[NondirClass],
    features: SupportedFeatures,
    options: &ApplyOptions,
    dec: &mut MsCompressDecompressor,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<()> {
    reporter.check_cancelled()?;
    let blob_size = job.spec.uncompressed_size;
    let data_copies: u64 = job
        .targets
        .iter()
        .filter(|t| {
            matches!(
                t.kind,
                TargetStreamKind::UnnamedData
                    | TargetStreamKind::NamedData(_)
                    | TargetStreamKind::EfsRawData
            )
        })
        .map(|t| {
            if features.hard_links {
                1u64
            } else {
                t.alias_plan_idxs.len() as u64
            }
        })
        .sum();
    let (open_handles, overflow, need_rp, need_efs) = prepare_blob_outputs(
        &job.targets,
        blob_size,
        root,
        hot_parents,
        plan,
        metadata,
        inode_class,
        features,
        options,
        counters,
    )?;

    let mut hasher = options.verify_hashes.then(Sha1::new);
    let mut mem_buf = (need_rp || need_efs).then(Vec::new);

    stream_non_solid_resource_with(archive.source(), &job.spec, dec, |off, chunk| {
        reporter.check_cancelled()?;
        if let Some(h) = &mut hasher {
            h.update(chunk);
        }
        if let Some(mb) = &mut mem_buf {
            mb.extend_from_slice(chunk);
        }
        for oh in &open_handles {
            if oh.is_sparse {
                write_sparse_chunks(chunk, off, |w_off, b| {
                    nt_write_all_at(oh.handle.as_raw(), b, w_off, &oh.rel_utf16)
                })?;
            } else {
                nt_write_all_at(oh.handle.as_raw(), chunk, off, &oh.rel_utf16)?;
            }
        }
        reporter.add_bytes(chunk.len() as u64 * data_copies, chunk.len() as u64);
        reporter.maybe_emit(ApplyPhase::ExtractingData)?;
        Ok(())
    })?;

    if let Some(h) = hasher {
        let actual: [u8; 20] = h.finalize().into();
        if actual != job.hash {
            return Err(WimError::HashMismatch {
                expected: job.hash,
                actual,
                context: format!("non-solid blob #{}", job.blob_idx),
            });
        }
    }

    finalize_blob_outputs(
        &job.targets,
        blob_size,
        open_handles,
        overflow,
        mem_buf.as_deref(),
        root,
        hot_parents,
        plan,
        metadata,
        prepared_sds,
        features,
        options,
        counters,
        reporter,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_non_solid_phase(
    archive: &WimArchive,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_class: &[NondirClass],
    features: SupportedFeatures,
    options: &ApplyOptions,
    eff_threads: usize,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<()> {
    let ns_count = plan.non_solid_jobs.len();
    if eff_threads <= 1 || ns_count <= 1 {
        let mut dec = MsCompressDecompressor::new();
        for job in &plan.non_solid_jobs {
            extract_non_solid_job(
                archive,
                job,
                root,
                hot_parents,
                plan,
                metadata,
                prepared_sds,
                inode_class,
                features,
                options,
                &mut dec,
                counters,
                reporter,
            )?;
        }
        return Ok(());
    }

    let next_ns = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let workers = eff_threads.min(ns_count);
    std::thread::scope(|s| -> Result<()> {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(s.spawn(|| -> Result<()> {
                let mut dec = MsCompressDecompressor::new();
                while !abort.load(Ordering::Relaxed) && !reporter.is_cancelled() {
                    let idx = next_ns.fetch_add(1, Ordering::Relaxed);
                    if idx >= ns_count {
                        break;
                    }
                    if let Err(e) = extract_non_solid_job(
                        archive,
                        &plan.non_solid_jobs[idx],
                        root,
                        hot_parents,
                        plan,
                        metadata,
                        prepared_sds,
                        inode_class,
                        features,
                        options,
                        &mut dec,
                        counters,
                        reporter,
                    ) {
                        abort.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                }
                reporter.check_cancelled()?;
                Ok(())
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| WimError::Apply("non-solid worker panicked".into()))??;
        }
        Ok(())
    })
}

fn verify_solid_blob_hash(job: &SolidBlobJob, data: &[u8], options: &ApplyOptions) -> Result<()> {
    if options.verify_hashes {
        let actual: [u8; 20] = Sha1::digest(data).into();
        if actual != job.hash {
            return Err(WimError::HashMismatch {
                expected: job.hash,
                actual,
                context: format!("solid blob #{}", job.blob_idx),
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_in_memory_solid_blob(
    job: &SolidBlobJob,
    data: &[u8],
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_class: &[NondirClass],
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<()> {
    reporter.check_cancelled()?;
    verify_solid_blob_hash(job, data, options)?;

    for target in &job.targets {
        let inode = &metadata.inodes[target.inode_idx];
        let copies = if features.hard_links {
            1u64
        } else {
            target.alias_plan_idxs.len() as u64
        };
        let aliases: &[usize] = if features.hard_links {
            core::slice::from_ref(&target.primary_plan_idx)
        } else {
            &target.alias_plan_idxs
        };
        let is_sparse = inode.is_sparse() && features.sparse_files;
        let is_compressed = inode.is_compressed() && features.ntfs_compression;

        match &target.kind {
            TargetStreamKind::UnnamedData => {
                if inode_class[target.inode_idx] == NondirClass::SinglePass {
                    let pi = target.primary_plan_idx;
                    let pd = &plan.planned_dentries[pi];
                    let (h, has_sys_sec) = create_single_pass_file(
                        root,
                        hot_parents,
                        pd,
                        inode,
                        job.size,
                        is_sparse,
                        true,
                        plan,
                        metadata,
                        features,
                        options,
                        counters,
                    )?;
                    if is_sparse {
                        write_sparse_chunks(data, 0, |off, b| {
                            nt_write_all_at(h.as_raw(), b, off, &pd.rel_path_utf16)
                        })?;
                        set_end_of_file(h.as_raw(), job.size, &pd.rel_path_utf16)?;
                    } else if !data.is_empty() {
                        nt_write_all_at(h.as_raw(), data, 0, &pd.rel_path_utf16)?;
                    }
                    finalize_single_pass_handle(
                        h.as_raw(),
                        has_sys_sec,
                        root,
                        hot_parents,
                        plan,
                        metadata,
                        prepared_sds,
                        target.inode_idx,
                        pi,
                        features,
                        options,
                        counters,
                    )?;
                } else {
                    for &pi in aliases {
                        let pd = &plan.planned_dentries[pi];
                        let oh = open_stream_dentry(
                            root,
                            hot_parents,
                            pd,
                            is_sparse,
                            is_compressed,
                            job.size,
                        )?;
                        if oh.is_sparse {
                            write_sparse_chunks(data, 0, |off, b| {
                                nt_write_all_at(oh.handle.as_raw(), b, off, &oh.rel_utf16)
                            })?;
                            set_end_of_file(oh.handle.as_raw(), job.size, &oh.rel_utf16)?;
                        } else if !data.is_empty() {
                            nt_write_all_at(oh.handle.as_raw(), data, 0, &oh.rel_utf16)?;
                        }
                    }
                }
                let written = job.size * copies;
                counters.files_extracted.fetch_add(copies, Ordering::Relaxed);
                counters
                    .uncompressed_bytes_written
                    .fetch_add(written, Ordering::Relaxed);
                reporter.add_files(copies);
                reporter.add_bytes(written, 0);
            }
            TargetStreamKind::NamedData(sname) => {
                for &pi in aliases {
                    let pd = &plan.planned_dentries[pi];
                    let leaf = make_ads_rel_path(&pd.name_utf16, sname);
                    let rel = make_ads_rel_path(&pd.rel_path_utf16, sname);
                    let oh = open_stream_target(
                        root,
                        Some(hot_parents),
                        pd.parent_plan_idx,
                        &leaf,
                        rel,
                        is_sparse,
                        is_compressed,
                        true,
                        job.size,
                    )?;
                    if oh.is_sparse {
                        write_sparse_chunks(data, 0, |off, b| {
                            nt_write_all_at(oh.handle.as_raw(), b, off, &oh.rel_utf16)
                        })?;
                        set_end_of_file(oh.handle.as_raw(), job.size, &oh.rel_utf16)?;
                    } else if !data.is_empty() {
                        nt_write_all_at(oh.handle.as_raw(), data, 0, &oh.rel_utf16)?;
                    }
                }
                let written = job.size * copies;
                counters
                    .named_streams_extracted
                    .fetch_add(copies, Ordering::Relaxed);
                counters
                    .uncompressed_bytes_written
                    .fetch_add(written, Ordering::Relaxed);
                reporter.add_bytes(written, 0);
            }
            TargetStreamKind::ReparsePoint => {
                for &pi in aliases {
                    let pd = &plan.planned_dentries[pi];
                    apply_reparse_payload(root, &pd.rel_path_utf16, inode, data, plan, options, counters)?;
                }
                reporter.add_files(copies);
            }
            TargetStreamKind::EfsRawData => {
                let is_dir = inode.has_directory_attr();
                for &pi in aliases {
                    let pd = &plan.planned_dentries[pi];
                    apply_efs_payload(root, &pd.rel_path_utf16, is_dir, data)?;
                }
                if !is_dir {
                    counters.files_extracted.fetch_add(copies, Ordering::Relaxed);
                    reporter.add_files(copies);
                }
                let written = job.size * copies;
                counters
                    .uncompressed_bytes_written
                    .fetch_add(written, Ordering::Relaxed);
                reporter.add_bytes(written, 0);
            }
        }
    }

    counters.unique_blob_bytes.fetch_add(job.size, Ordering::Relaxed);
    reporter.add_bytes(0, job.size);
    Ok(())
}

#[derive(Clone, Copy)]
struct ChunkSlicePtr {
    ptr: *const u8,
    len: usize,
    chunk_start: u64,
    jobs_ptr: *const usize,
    jobs_len: usize,
}

// SAFETY: `ChunkSlicePtr` (`ptr` and `jobs_ptr`) is accessed by pool workers strictly while
// `SolidWriterPool::dispatch_with` (or its `DispatchGuard`) blocks on `cv_done` until
// `active_workers == 0`, guaranteeing both slices outlive worker use across return and unwind.
unsafe impl Send for ChunkSlicePtr {}
unsafe impl Sync for ChunkSlicePtr {}

struct SolidPoolState {
    generation: u64,
    shutdown: bool,
    chunk: Option<ChunkSlicePtr>,
    active_workers: usize,
    first_err: Option<WimError>,
}

struct SolidPoolShared<'scope, 'a> {
    splan_blobs: &'scope [SolidBlobJob],
    next_job: AtomicUsize,
    abort: AtomicBool,
    state: Mutex<SolidPoolState>,
    cv_work: Condvar,
    cv_done: Condvar,
    root: &'a TargetRoot,
    hot_parents: &'a OnceLock<HotParentDirs>,
    plan: &'a ApplyPlan,
    metadata: &'a ImageMetadata,
    prepared_sds: &'a [Option<PreparedSecurityDescriptor>],
    inode_class: &'a [NondirClass],
    features: SupportedFeatures,
    options: &'a ApplyOptions,
    counters: &'a BlobCounters,
    reporter: &'a ProgressReporter,
}

struct WorkerActiveGuard<'scope, 'a> {
    shared: &'scope SolidPoolShared<'scope, 'a>,
    armed: bool,
}

impl Drop for WorkerActiveGuard<'_, '_> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.abort.store(true, Ordering::Release);
            if let Ok(mut st) = self.shared.state.lock() {
                if st.first_err.is_none() {
                    st.first_err = Some(WimError::Apply("solid fan-out worker panicked".into()));
                }
                st.active_workers = st.active_workers.saturating_sub(1);
                if st.active_workers == 0 {
                    st.chunk = None;
                    self.shared.cv_done.notify_one();
                }
            }
        }
    }
}

struct DispatchGuard<'p, 'scope, 'a> {
    shared: &'p SolidPoolShared<'scope, 'a>,
    armed: bool,
}

impl Drop for DispatchGuard<'_, '_, '_> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.abort.store(true, Ordering::Release);
            let mut st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            while st.active_workers > 0 {
                st = self.shared.cv_done.wait(st).unwrap_or_else(|p| p.into_inner());
            }
        }
    }
}

struct SolidWriterPool<'scope, 'a> {
    shared: &'scope SolidPoolShared<'scope, 'a>,
    fanout: usize,
    handles: Vec<std::thread::ScopedJoinHandle<'scope, ()>>,
}

impl<'scope, 'a> SolidWriterPool<'scope, 'a> {
    fn spawn<'env>(
        s: &'scope std::thread::Scope<'scope, 'env>,
        shared: &'scope SolidPoolShared<'scope, 'a>,
        fanout: usize,
    ) -> Self {
        let mut handles = Vec::with_capacity(fanout);
        for _ in 0..fanout {
            handles.push(s.spawn(move || {
                let mut seen_gen = 0u64;

                loop {
                    let chunk_ptr = {
                        let mut st = shared.state.lock().unwrap_or_else(|p| p.into_inner());
                        while !st.shutdown && (st.chunk.is_none() || st.generation == seen_gen) {
                            st = shared.cv_work.wait(st).unwrap_or_else(|p| p.into_inner());
                        }
                        if st.shutdown {
                            break;
                        }
                        seen_gen = st.generation;
                        st.chunk.unwrap()
                    };

                    let mut active_guard = WorkerActiveGuard { shared, armed: true };
                    let chunk_slice = unsafe {
                        core::slice::from_raw_parts(chunk_ptr.ptr, chunk_ptr.len)
                    };
                    let mut err_opt: Option<WimError> = None;

                    while !shared.abort.load(Ordering::Acquire) && !shared.reporter.is_cancelled() {
                        let idx = shared.next_job.fetch_add(1, Ordering::Relaxed);
                        if idx >= chunk_ptr.jobs_len {
                            break;
                        }
                        let job_idx = unsafe { *chunk_ptr.jobs_ptr.add(idx) };
                        let job = &shared.splan_blobs[job_idx];
                        let rel_s = (job.offset_in_res - chunk_ptr.chunk_start) as usize;
                        let rel_e = rel_s + job.size as usize;
                        if let Err(e) = extract_in_memory_solid_blob(
                            job,
                            &chunk_slice[rel_s..rel_e],
                            shared.root,
                            shared.hot_parents,
                            shared.plan,
                            shared.metadata,
                            shared.prepared_sds,
                            shared.inode_class,
                            shared.features,
                            shared.options,
                            shared.counters,
                            shared.reporter,
                        ) {
                            shared.abort.store(true, Ordering::Release);
                            err_opt = Some(e);
                            break;
                        }
                        if let Err(e) = shared.reporter.maybe_emit(ApplyPhase::ExtractingData) {
                            shared.abort.store(true, Ordering::Release);
                            err_opt = Some(e);
                            break;
                        }
                    }

                    let mut st = shared.state.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(e) = err_opt {
                        if st.first_err.is_none() {
                            st.first_err = Some(e);
                        }
                    }
                    st.active_workers -= 1;
                    if st.active_workers == 0 {
                        st.chunk = None;
                        shared.cv_done.notify_one();
                    }
                    active_guard.armed = false;
                }
            }));
        }
        Self {
            shared,
            fanout,
            handles,
        }
    }

    fn dispatch_with<F>(
        &self,
        chunk_data: &[u8],
        chunk_start: u64,
        jobs: &[usize],
        on_main: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Result<()>,
    {
        self.shared.next_job.store(0, Ordering::Relaxed);
        self.shared.abort.store(false, Ordering::Release);
        {
            let mut st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            st.first_err = None;
            st.active_workers = self.fanout;
            st.chunk = Some(ChunkSlicePtr {
                ptr: chunk_data.as_ptr(),
                len: chunk_data.len(),
                chunk_start,
                jobs_ptr: jobs.as_ptr(),
                jobs_len: jobs.len(),
            });
            st.generation = st.generation.wrapping_add(1);
            self.shared.cv_work.notify_all();
        }

        let mut guard = DispatchGuard {
            shared: self.shared,
            armed: true,
        };

        let main_res = on_main();
        if main_res.is_err() {
            self.shared.abort.store(true, Ordering::Release);
        }

        let mut st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        while st.active_workers > 0 {
            st = self
                .shared
                .cv_done
                .wait(st)
                .unwrap_or_else(|p| p.into_inner());
        }
        guard.armed = false;

        main_res?;
        if let Some(e) = st.first_err.take() {
            return Err(e);
        }
        self.shared.reporter.check_cancelled()?;
        Ok(())
    }
}

impl Drop for SolidWriterPool<'_, '_> {
    fn drop(&mut self) {
        {
            let mut st = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            st.shutdown = true;
            self.shared.cv_work.notify_all();
        }
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

#[inline]
fn write_single_open_handle(oh: &OpenStreamTarget, slice: &[u8], blob_off: u64) -> Result<()> {
    if oh.is_sparse {
        write_sparse_chunks(slice, blob_off, |w_off, b| {
            nt_write_all_at(oh.handle.as_raw(), b, w_off, &oh.rel_utf16)
        })
    } else {
        nt_write_all_at(oh.handle.as_raw(), slice, blob_off, &oh.rel_utf16)
    }
}

fn write_spanning_slice(
    open_handles: &[OpenStreamTarget],
    hasher: &mut Option<Sha1>,
    mem_buf: &mut Option<Vec<u8>>,
    slice: &[u8],
    blob_off: u64,
    allow_parallel: bool,
) -> Result<()> {
    if let Some(mb) = mem_buf {
        mb.extend_from_slice(slice);
    }
    let parallel_multi =
        allow_parallel && open_handles.len() >= 2 && slice.len() >= SPAN_PARALLEL_WRITE_MIN_BYTES;
    let parallel_single_hash =
        allow_parallel && open_handles.len() == 1 && hasher.is_some() && slice.len() >= 4 * 1024 * 1024;
    if !parallel_multi && !parallel_single_hash {
        if let Some(h) = hasher {
            h.update(slice);
        }
        for oh in open_handles {
            write_single_open_handle(oh, slice, blob_off)?;
        }
        return Ok(());
    }

    let next_oh = AtomicUsize::new(0);
    let abort_w = AtomicBool::new(false);
    std::thread::scope(|s| -> Result<()> {
        let hash_handle = hasher.as_mut().map(|h| {
            s.spawn(move || {
                h.update(slice);
            })
        });

        let extra_writers = if open_handles.len() >= 2 {
            open_handles.len().min(4) - 1
        } else {
            0
        };
        let run_writes = || -> Result<()> {
            while !abort_w.load(Ordering::Relaxed) {
                let idx = next_oh.fetch_add(1, Ordering::Relaxed);
                if idx >= open_handles.len() {
                    break;
                }
                if let Err(e) = write_single_open_handle(&open_handles[idx], slice, blob_off) {
                    abort_w.store(true, Ordering::Relaxed);
                    return Err(e);
                }
            }
            Ok(())
        };

        let mut writer_handles = Vec::with_capacity(extra_writers);
        for _ in 0..extra_writers {
            writer_handles.push(s.spawn(run_writes));
        }
        let mut first_err = run_writes().err();
        for wh in writer_handles {
            match wh.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(WimError::Apply("spanning write worker panicked".into()));
                    }
                }
            }
        }
        if let Some(hh) = hash_handle {
            if hh.join().is_err() && first_err.is_none() {
                first_err = Some(WimError::Apply("spanning hash worker panicked".into()));
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    })
}

struct ActiveSolidBlob<'a> {
    job: &'a SolidBlobJob,
    end: u64,
    hasher: Option<Sha1>,
    open_handles: Vec<OpenStreamTarget>,
    overflow: Vec<(Vec<u16>, bool, bool, bool)>,
    mem_buf: Option<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
fn finish_active_solid_blob(
    mut act: ActiveSolidBlob<'_>,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<()> {
    if let Some(h) = act.hasher.take() {
        let actual: [u8; 20] = h.finalize().into();
        if actual != act.job.hash {
            return Err(WimError::HashMismatch {
                expected: act.job.hash,
                actual,
                context: format!("solid blob #{}", act.job.blob_idx),
            });
        }
    }
    finalize_blob_outputs(
        &act.job.targets,
        act.job.size,
        act.open_handles,
        act.overflow,
        act.mem_buf.as_deref(),
        root,
        hot_parents,
        plan,
        metadata,
        prepared_sds,
        features,
        options,
        counters,
        reporter,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn process_spanning_blobs<'splan>(
    active: &mut Vec<ActiveSolidBlob<'splan>>,
    splan_blobs: &'splan [SolidBlobJob],
    new_ids: &[usize],
    chunk_start: u64,
    chunk_data: &[u8],
    allow_parallel: bool,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_class: &[NondirClass],
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<()> {
    let chunk_end = chunk_start + chunk_data.len() as u64;
    let mut still_active = Vec::with_capacity(active.len());
    for mut act in active.drain(..) {
        let overlap_start = chunk_start.max(act.job.offset_in_res);
        let overlap_end = chunk_end.min(act.end);
        if overlap_start < overlap_end {
            let rel_s = (overlap_start - chunk_start) as usize;
            let rel_e = (overlap_end - chunk_start) as usize;
            let blob_off = overlap_start - act.job.offset_in_res;
            write_spanning_slice(
                &act.open_handles,
                &mut act.hasher,
                &mut act.mem_buf,
                &chunk_data[rel_s..rel_e],
                blob_off,
                allow_parallel,
            )?;
        }

        if act.end <= chunk_end {
            finish_active_solid_blob(
                act,
                root,
                hot_parents,
                plan,
                metadata,
                prepared_sds,
                features,
                options,
                counters,
                reporter,
            )?;
        } else {
            still_active.push(act);
        }
    }
    *active = still_active;

    for &job_idx in new_ids {
        let job = &splan_blobs[job_idx];
        let end = job.offset_in_res + job.size;
        let (open_handles, overflow, need_rp, need_efs) = prepare_blob_outputs(
            &job.targets,
            job.size,
            root,
            hot_parents,
            plan,
            metadata,
            inode_class,
            features,
            options,
            counters,
        )?;
        let mut act = ActiveSolidBlob {
            job,
            end,
            hasher: options.verify_hashes.then(Sha1::new),
            open_handles,
            overflow,
            mem_buf: (need_rp || need_efs)
                .then(|| Vec::with_capacity(job.size.min(64 * 1024) as usize)),
        };
        let overlap_start = chunk_start.max(job.offset_in_res);
        let overlap_end = chunk_end.min(end);
        if overlap_start < overlap_end {
            let rel_s = (overlap_start - chunk_start) as usize;
            let rel_e = (overlap_end - chunk_start) as usize;
            let blob_off = overlap_start - job.offset_in_res;
            write_spanning_slice(
                &act.open_handles,
                &mut act.hasher,
                &mut act.mem_buf,
                &chunk_data[rel_s..rel_e],
                blob_off,
                allow_parallel,
            )?;
        }
        if end <= chunk_end {
            finish_active_solid_blob(
                act,
                root,
                hot_parents,
                plan,
                metadata,
                prepared_sds,
                features,
                options,
                counters,
                reporter,
            )?;
        } else {
            active.push(act);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_single_solid_resource<FSetup>(
    archive: &WimArchive,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    splan: &SolidResourcePlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_class: &[NondirClass],
    features: SupportedFeatures,
    options: &ApplyOptions,
    eff_threads: usize,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
    before_consume: FSetup,
) -> Result<()>
where
    FSetup: FnOnce() -> Result<()>,
{
    reporter.check_cancelled()?;
    let cs = splan.spec.chunk_size.max(1) as usize;
    let max_in_flight = options
        .max_solid_in_flight
        .or_else(|| Some((1024 * 1024 * 1024 / cs).clamp(2, 12)));

    let fanout = eff_threads.min(8);
    let use_pool = fanout > 1 && splan.blobs.len() >= 2;
    let shared = SolidPoolShared {
        splan_blobs: &splan.blobs,
        next_job: AtomicUsize::new(0),
        abort: AtomicBool::new(false),
        state: Mutex::new(SolidPoolState {
            generation: 0,
            shutdown: false,
            chunk: None,
            active_workers: 0,
            first_err: None,
        }),
        cv_work: Condvar::new(),
        cv_done: Condvar::new(),
        root,
        hot_parents,
        plan,
        metadata,
        prepared_sds,
        inode_class,
        features,
        options,
        counters,
        reporter,
    };

    let mut active: Vec<ActiveSolidBlob<'_>> = Vec::new();
    let mut blob_cursor = 0usize;
    let mut contained: Vec<usize> = Vec::new();
    let mut new_spanning: Vec<usize> = Vec::new();

    std::thread::scope(|s| -> Result<()> {
        let pool = use_pool.then(|| SolidWriterPool::spawn(s, &shared, fanout));

        stream_solid_resource_with_setup(
            archive.source(),
            &splan.spec,
            eff_threads,
            max_in_flight,
            Some(&splan.needed_chunks),
            before_consume,
            |_chunk_idx, chunk_start, chunk_data| {
                reporter.check_cancelled()?;
                let chunk_end = chunk_start + chunk_data.len() as u64;
                contained.clear();
                new_spanning.clear();

                while blob_cursor < splan.blobs.len()
                    && splan.blobs[blob_cursor].offset_in_res < chunk_end
                {
                    let job_idx = blob_cursor;
                    let job = &splan.blobs[job_idx];
                    blob_cursor += 1;
                    let end = job.offset_in_res + job.size;
                    if end <= chunk_start || job.size == 0 {
                        continue;
                    }
                    if job.offset_in_res >= chunk_start && end <= chunk_end {
                        contained.push(job_idx);
                    } else {
                        new_spanning.push(job_idx);
                    }
                }

                let has_spanning = !active.is_empty() || !new_spanning.is_empty();
                if let Some(pool_ref) = pool
                    .as_ref()
                    .filter(|_| !contained.is_empty() && (contained.len() >= 2 || has_spanning))
                {
                    if contained.len() >= 2 {
                        contained.sort_by(|&a, &b| {
                            let wa = splan.blobs[a]
                                .size
                                .saturating_mul(splan.blobs[a].targets.len() as u64);
                            let wb = splan.blobs[b]
                                .size
                                .saturating_mul(splan.blobs[b].targets.len() as u64);
                            wb.cmp(&wa)
                        });
                    }
                    pool_ref.dispatch_with(chunk_data, chunk_start, &contained, || {
                        process_spanning_blobs(
                            &mut active,
                            &splan.blobs,
                            &new_spanning,
                            chunk_start,
                            chunk_data,
                            false,
                            root,
                            hot_parents,
                            plan,
                            metadata,
                            prepared_sds,
                            inode_class,
                            features,
                            options,
                            counters,
                            reporter,
                        )
                    })?;
                } else {
                    process_spanning_blobs(
                        &mut active,
                        &splan.blobs,
                        &new_spanning,
                        chunk_start,
                        chunk_data,
                        true,
                        root,
                        hot_parents,
                        plan,
                        metadata,
                        prepared_sds,
                        inode_class,
                        features,
                        options,
                        counters,
                        reporter,
                    )?;
                    for &job_idx in &contained {
                        reporter.check_cancelled()?;
                        let job = &splan.blobs[job_idx];
                        let rel_s = (job.offset_in_res - chunk_start) as usize;
                        let rel_e = rel_s + job.size as usize;
                        extract_in_memory_solid_blob(
                            job,
                            &chunk_data[rel_s..rel_e],
                            root,
                            hot_parents,
                            plan,
                            metadata,
                            prepared_sds,
                            inode_class,
                            features,
                            options,
                            counters,
                            reporter,
                        )?;
                        reporter.maybe_emit(ApplyPhase::ExtractingData)?;
                    }
                }

                reporter.maybe_emit(ApplyPhase::ExtractingData)?;
                Ok(())
            },
        )?;

        drop(pool);
        Ok(())
    })?;

    if !active.is_empty() {
        return Err(WimError::InvalidChunk("solid blob extended past resource EOF"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_solid_phase(
    archive: &WimArchive,
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_class: &[NondirClass],
    features: SupportedFeatures,
    options: &ApplyOptions,
    eff_threads: usize,
    counters: &BlobCounters,
    reporter: &ProgressReporter,
) -> Result<()> {
    for splan in &plan.solid_resources {
        extract_single_solid_resource(
            archive,
            root,
            hot_parents,
            plan,
            splan,
            metadata,
            prepared_sds,
            inode_class,
            features,
            options,
            eff_threads,
            counters,
            reporter,
            || Ok(()),
        )?;
    }
    Ok(())
}

fn set_object_id(
    h: HANDLE,
    inode: &Inode,
    features: SupportedFeatures,
    object_id_failures: &AtomicU64,
) {
    if !features.object_ids {
        return;
    }
    let Some(oid) = inode.object_id() else {
        return;
    };
    let mut obj_buf = FILE_OBJECTID_BUFFER::default();
    obj_buf.ObjectId = oid.object_id;
    obj_buf.Anonymous.Anonymous = FILE_OBJECTID_BUFFER_0_0 {
        BirthVolumeId: oid.birth_volume_id,
        BirthObjectId: oid.birth_object_id,
        DomainId: oid.domain_id,
    };
    let obj_bytes = unsafe {
        core::slice::from_raw_parts(
            (&raw const obj_buf).cast::<u8>(),
            core::mem::size_of::<FILE_OBJECTID_BUFFER>(),
        )
    };
    let status = nt_fsctl(h, FSCTL_SET_OBJECT_ID, Some(obj_bytes));
    if !nt_success(status) && status != STATUS_DUPLICATE_NAME && status != STATUS_OBJECT_NAME_COLLISION {
        object_id_failures.fetch_add(1, Ordering::Relaxed);
    }
}

fn pack_ea_buffer(entries: &[XattrEntry]) -> Result<Vec<u32>> {
    let header_len = core::mem::offset_of!(FILE_FULL_EA_INFORMATION, EaName);
    let mut total_bytes = 0usize;
    for entry in entries {
        if entry.name.len() > u8::MAX as usize || entry.value.len() > u16::MAX as usize {
            return Err(WimError::InvalidMetadata("EA entry exceeds Windows limits"));
        }
        let rec = (header_len + entry.name.len() + 1 + entry.value.len() + 3) & !3;
        total_bytes = total_bytes
            .checked_add(rec)
            .ok_or(WimError::InvalidMetadata("EA buffer length overflow"))?;
    }
    if u32::try_from(total_bytes).is_err() {
        return Err(WimError::InvalidMetadata("EA buffer exceeds u32 size"));
    }

    let mut storage = vec![0u32; total_bytes.div_ceil(4)];
    let base = storage.as_mut_ptr().cast::<u8>();
    let mut offset = 0usize;

    for (idx, entry) in entries.iter().enumerate() {
        let rec = (header_len + entry.name.len() + 1 + entry.value.len() + 3) & !3;
        let is_last = idx + 1 == entries.len();
        unsafe {
            let ea = &mut *(base.add(offset).cast::<FILE_FULL_EA_INFORMATION>());
            ea.NextEntryOffset = if is_last { 0 } else { rec as u32 };
            ea.Flags = entry.flags;
            ea.EaNameLength = entry.name.len() as u8;
            ea.EaValueLength = entry.value.len() as u16;
            let name_dst = base.add(offset + header_len);
            core::ptr::copy_nonoverlapping(entry.name.as_ptr(), name_dst, entry.name.len());
            *name_dst.add(entry.name.len()) = 0;
            core::ptr::copy_nonoverlapping(
                entry.value.as_ptr(),
                name_dst.add(entry.name.len() + 1),
                entry.value.len(),
            );
        }
        offset += rec;
    }

    Ok(storage)
}

fn set_windows_xattrs(
    h: HANDLE,
    root: &TargetRoot,
    rel_utf16: &[u16],
    inode: &Inode,
    features: SupportedFeatures,
    xattr_failures: &AtomicU64,
) -> Result<()> {
    if !features.windows_xattrs || !root.xattrs_supported.load(Ordering::Relaxed) {
        return Ok(());
    }
    let xattrs = inode.xattrs()?;
    if xattrs.is_empty() {
        return Ok(());
    }
    let packed = pack_ea_buffer(&xattrs)?;
    let byte_len = (packed.len() * 4) as u32;
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe { NtSetEaFile(h, &mut iosb, packed.as_ptr().cast(), byte_len) };
    if nt_success(status) {
        return Ok(());
    }
    if status == STATUS_EAS_NOT_SUPPORTED {
        if !inode.is_reparse_point() {
            root.xattrs_supported.store(false, Ordering::Relaxed);
        }
        return Ok(());
    }
    if status == STATUS_INVALID_EA_NAME {
        xattr_failures.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    Err(nt_err("set extended attributes", &utf16_to_display(rel_utf16), status))
}

fn set_security_descriptor(
    h: HANDLE,
    rel_utf16: &[u16],
    prep: &PreparedSecurityDescriptor,
    has_system_security: bool,
    options: &ApplyOptions,
    sd_degraded: &AtomicU64,
    sd_ignored: &AtomicU64,
) -> Result<()> {
    let mut info = 0u32;
    if prep.has_owner {
        info |= OWNER_SECURITY_INFORMATION;
    }
    if prep.has_group {
        info |= GROUP_SECURITY_INFORMATION;
    }
    if prep.has_dacl {
        info |= DACL_SECURITY_INFORMATION;
    }

    let mut downgraded = false;
    if has_system_security {
        info |= SACL_SECURITY_INFORMATION
            | LABEL_SECURITY_INFORMATION
            | BACKUP_SECURITY_INFORMATION;
    } else if prep.has_sacl {
        if options.strict_acls {
            return Err(nt_err(
                "set security descriptor",
                &utf16_to_display(rel_utf16),
                STATUS_PRIVILEGE_NOT_HELD,
            ));
        }
        downgraded = true;
    }

    if info == 0 {
        if downgraded {
            sd_ignored.fetch_add(1, Ordering::Relaxed);
        }
        return Ok(());
    }

    let sd_ptr: PSECURITY_DESCRIPTOR = prep.aligned.as_ptr().cast_mut().cast();

    loop {
        let status = unsafe { NtSetSecurityObject(h, info, sd_ptr) };
        if nt_success(status) {
            if downgraded {
                sd_degraded.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(());
        }

        if !options.strict_acls
            && matches!(
                status,
                STATUS_PRIVILEGE_NOT_HELD | STATUS_ACCESS_DENIED | STATUS_INVALID_OWNER
            )
        {
            const SYSTEM_INFO_MASK: u32 = SACL_SECURITY_INFORMATION
                | LABEL_SECURITY_INFORMATION
                | BACKUP_SECURITY_INFORMATION;
            if status != STATUS_INVALID_OWNER && (info & SYSTEM_INFO_MASK) != 0 {
                info &= !SYSTEM_INFO_MASK;
            } else if (info & OWNER_SECURITY_INFORMATION) != 0 {
                info &= !OWNER_SECURITY_INFORMATION;
            } else if (info & GROUP_SECURITY_INFORMATION) != 0 {
                info &= !GROUP_SECURITY_INFORMATION;
            } else if (info & DACL_SECURITY_INFORMATION) != 0 {
                info &= !DACL_SECURITY_INFORMATION;
            } else {
                sd_ignored.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            if info == 0 {
                sd_ignored.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            downgraded = true;
            continue;
        }

        if options.strict_acls {
            return Err(nt_err("set security descriptor", &utf16_to_display(rel_utf16), status));
        }
        sd_ignored.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
}

fn open_metadata_handle_at(
    root: &TargetRoot,
    parent_h: Option<HANDLE>,
    leaf_utf16: &[u16],
    rel_utf16: &[u16],
    want_acls: bool,
) -> Result<(OwnedHandle, bool)> {
    let mut perms = FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
    if want_acls {
        perms |= WRITE_DAC | WRITE_OWNER;
        if root.can_system_security.load(Ordering::Relaxed) {
            perms |= ACCESS_SYSTEM_SECURITY;
        }
    }
    loop {
        let res = match parent_h {
            Some(ph) => root.open_under_handle(ph, leaf_utf16, perms, 0, FILE_OPEN, 0, None),
            None => root.open_relative(rel_utf16, perms, 0, FILE_OPEN, 0),
        };
        match res {
            Ok((h, _)) => return Ok((h, (perms & ACCESS_SYSTEM_SECURITY) != 0)),
            Err(status) if matches!(status, STATUS_PRIVILEGE_NOT_HELD | STATUS_ACCESS_DENIED) => {
                if (perms & ACCESS_SYSTEM_SECURITY) != 0 {
                    if status == STATUS_PRIVILEGE_NOT_HELD {
                        root.can_system_security.store(false, Ordering::Relaxed);
                    }
                    perms &= !ACCESS_SYSTEM_SECURITY;
                    continue;
                }
                if (perms & WRITE_OWNER) != 0 {
                    perms &= !WRITE_OWNER;
                    continue;
                }
                if (perms & WRITE_DAC) != 0 {
                    perms &= !WRITE_DAC;
                    continue;
                }
                return Err(nt_err("open for metadata", &utf16_to_display(rel_utf16), status));
            }
            Err(status) => {
                return Err(nt_err("open for metadata", &utf16_to_display(rel_utf16), status));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_metadata_at(
    root: &TargetRoot,
    parent_h: Option<HANDLE>,
    leaf_utf16: &[u16],
    rel_utf16: &[u16],
    inode: &Inode,
    is_root: bool,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
) -> Result<()> {
    let want_acls = !options.no_acls && features.security_descriptors;
    let (handle, has_sys_sec) =
        open_metadata_handle_at(root, parent_h, leaf_utf16, rel_utf16, want_acls)?;

    set_object_id(handle.as_raw(), inode, features, &counters.object_id_failures);
    set_windows_xattrs(
        handle.as_raw(),
        root,
        rel_utf16,
        inode,
        features,
        &counters.xattr_failures,
    )?;

    if want_acls {
        if let Some(prep) = get_prepared_sd(prepared_sds, inode.security_id) {
            set_security_descriptor(
                handle.as_raw(),
                rel_utf16,
                prep,
                has_sys_sec,
                options,
                &counters.sd_degraded,
                &counters.sd_ignored,
            )?;
        }
    }

    apply_basic_info(handle.as_raw(), rel_utf16, inode, is_root, options)?;

    Ok(())
}

#[inline]
fn filtered_file_attributes(inode: &Inode) -> u32 {
    let mut mask = SPECIAL_ATTRIBUTES;
    if inode.is_directory() {
        mask |= FILE_ATTRIBUTE_TEMPORARY;
    }
    let filtered = inode.attributes & !mask;
    if filtered == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        filtered
    }
}

/// Applies explicit file attributes and timestamps via `FileBasicInformation` on an open handle.
///
/// On NTFS, `NtSetInformationFile(FileBasicInformation)` updates both `$STANDARD_INFORMATION`
/// and the specific `$FILE_NAME` directory index entry associated with `h`.
fn apply_basic_info_with_attrs(
    h: HANDLE,
    rel_utf16: &[u16],
    inode: &Inode,
    attrs: u32,
    is_root: bool,
    options: &ApplyOptions,
) -> Result<()> {
    let (ctime, atime, mtime) = if options.preserve_timestamps {
        (
            inode.creation_time as i64,
            inode.last_access_time as i64,
            inode.last_write_time as i64,
        )
    } else {
        (0, 0, 0)
    };
    let basic = FILE_BASIC_INFORMATION {
        CreationTime: ctime,
        LastAccessTime: atime,
        LastWriteTime: mtime,
        ChangeTime: 0,
        FileAttributes: attrs,
    };
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtSetInformationFile(
            h,
            &mut iosb,
            (&raw const basic).cast(),
            core::mem::size_of::<FILE_BASIC_INFORMATION>() as u32,
            FileBasicInformation,
        )
    };
    if !nt_success(status) && !(is_root && status == STATUS_INVALID_PARAMETER) {
        return Err(nt_err("set basic info", &utf16_to_display(rel_utf16), status));
    }

    Ok(())
}

fn apply_basic_info(
    h: HANDLE,
    rel_utf16: &[u16],
    inode: &Inode,
    is_root: bool,
    options: &ApplyOptions,
) -> Result<()> {
    let attrs = filtered_file_attributes(inode);
    apply_basic_info_with_attrs(h, rel_utf16, inode, attrs, is_root, options)
}

#[allow(clippy::too_many_arguments)]
fn apply_nondir_metadata(
    root: &TargetRoot,
    hot_parents: &OnceLock<HotParentDirs>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    prepared_sds: &[Option<PreparedSecurityDescriptor>],
    inode_idx: usize,
    features: SupportedFeatures,
    options: &ApplyOptions,
    counters: &BlobCounters,
) -> Result<()> {
    let Some(primary_pi) = plan.inode_primary_alias[inode_idx] else {
        return Ok(());
    };
    let inode = &metadata.inodes[inode_idx];
    let aliases = &plan.inode_aliases[inode_idx];
    if features.hard_links {
        // Sync secondary aliases' $FILE_NAME directory index entries before primary_pi
        // applies potentially restrictive DACLs; close each handle before the next alias.
        for &alias_pi in aliases {
            if alias_pi == primary_pi {
                continue;
            }
            let apd = &plan.planned_dentries[alias_pi];
            let (h, _, _) = open_dentry_via_hot(
                root,
                hot_parents,
                apd,
                FILE_WRITE_ATTRIBUTES,
                0,
                FILE_OPEN,
                0,
                None,
            )
            .map_err(|status| {
                nt_err(
                    "open hard link for basic info",
                    &utf16_to_display(&apd.rel_path_utf16),
                    status,
                )
            })?;
            apply_basic_info(h.as_raw(), &apd.rel_path_utf16, inode, false, options)?;
            drop(h);
        }
        let pd = &plan.planned_dentries[primary_pi];
        let parent_h = lookup_hot_parent(hot_parents, pd.parent_plan_idx);
        apply_metadata_at(
            root,
            parent_h,
            &pd.name_utf16,
            &pd.rel_path_utf16,
            inode,
            false,
            prepared_sds,
            features,
            options,
            counters,
        )?;
    } else {
        for &alias_pi in aliases {
            let apd = &plan.planned_dentries[alias_pi];
            let parent_h = lookup_hot_parent(hot_parents, apd.parent_plan_idx);
            apply_metadata_at(
                root,
                parent_h,
                &apd.name_utf16,
                &apd.rel_path_utf16,
                inode,
                false,
                prepared_sds,
                features,
                options,
                counters,
            )?;
        }
    }
    Ok(())
}
