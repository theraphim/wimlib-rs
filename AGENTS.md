# wimlib-rs Agent Guidelines

## Windows / NTFS Apply Invariants (`crates/wim-core/src/apply/windows.rs`)

- **Sync `FileBasicInformation` on every hard-link alias**: Phase 1b creates nondirectory files with `FILE_ATTRIBUTE_SYSTEM` and size `0` before linking secondary aliases, and Phase 2 writes data through `primary_pi` only. On NTFS, data writes and `FileBasicInformation` calls through one link update `$STANDARD_INFORMATION` and only *that* link's parent directory `$FILE_NAME` index entry. Phase 3 must apply `FileBasicInformation` to **all** secondary hard-link aliases (before `primary_pi` sets potentially restrictive DACLs) so WinRT/Shell directory enumerations never see stale `FILE_ATTRIBUTE_SYSTEM` or `Size=0` entries.
- **Normalize self-relative `SECURITY_DESCRIPTOR`s with `OffsetSacl == 0`**: Clear `SE_SACL_PRESENT`, `SE_SACL_AUTO_INHERITED`, and `SE_SACL_AUTO_INHERIT_REQ` (while preserving `SE_SACL_PROTECTED`) in `prepare_windows_security_descriptor` so `NtSetSecurityObject` does not materialize an explicit empty `S:NO_ACCESS_CONTROL` SACL.
- **Verify stream copy completeness**: In `copy_nt_stream` (blobs with >64 targets), always verify copied bytes `== blob_size` after the read loop so premature EOF cannot silently truncate copies.

## NTFS Parity Verification Invariants

- Never rely solely on `GetFileInformationByHandle` when verifying NTFS parity against `dism.exe` — it reads `$STANDARD_INFORMATION` and masks stale directory index entries. Always verify `WIN32_FIND_DATAW` (`FindFirstFileW`) attributes, sizes, and timestamps alongside handle-level metadata.
- Include `LABEL_SECURITY_INFORMATION` (`0x10`) alongside `OWNER | GROUP | DACL | SACL` when comparing SDDL security descriptors.

## Windows Cross-Compilation

- Do not override `RUSTFLAGS` in the environment when cross-compiling `wimrs.exe` for `--target x86_64-pc-windows-gnu`, and verify with `x86_64-w64-mingw32-objdump -p` that the release binary imports no MinGW runtime DLLs.
