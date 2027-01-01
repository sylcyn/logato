//! Files that only their owner can read.
//!
//! Unix uses modes `0600` and `0700`. Windows names the current user as owner and as the only one
//! in a protected access list. Other systems are refused rather than given default permissions.

use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Reserve a new owner-only file in an existing trusted directory.
/// Never opens or replaces an existing path. The caller owns the open handle.
pub fn create_owner_only_file(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        platform::create_private(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Create an empty owner-only file at `path` if nothing is there yet, for a database that is about to
/// be opened. Never replaces an existing file, including one another process creates meanwhile.
/// Creates missing parent directories.
///
/// On Windows, companion files that `SQLite` creates later (`-wal`, `-shm`, `-journal`) take the
/// folder's permissions. A folder created here is private. One that already exists must be one that
/// only its owner can read.
pub fn ensure_owner_only_file(path: &Path) -> io::Result<()> {
    if path.exists() {
        return Ok(());
    }
    create_parents(path)?;
    match create_owner_only_file(path) {
        // Not for a dangling link: the database would be created at its target, unprotected.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.exists() => Ok(()),
        created => created.map(drop),
    }
}

/// What every line of [`crate::AuditRecord::to_json`] starts with.
const JSON_LINE_START: &[u8] = br#"{"@t":""#;

/// Opens the readable log at `path` to add lines to its end, creating it for its owner only.
///
/// An existing file must already be such a log, so a wrong path cannot damage another file. Links
/// are refused. Unix takes away everyone else's access to an existing file, Windows leaves its
/// permissions as they are.
pub fn open_plaintext_log(path: &Path) -> io::Result<std::fs::File> {
    ensure_owner_only_file(path)?;
    let refuse = |why| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    if !std::fs::symlink_metadata(path)?.is_file() {
        return refuse("not a regular file");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .open(path)?;
    let mut start = Vec::new();
    (&file)
        .take(JSON_LINE_START.len() as u64)
        .read_to_end(&mut start)?;
    if !start.is_empty() && start != JSON_LINE_START {
        return refuse("the file holds something other than a readable log");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    // A crash can leave half a line. The next entry must not join it.
    if !start.is_empty() {
        let mut last = [0];
        (&file).seek(io::SeekFrom::End(-1))?;
        (&file).read_exact(&mut last)?;
        if last != *b"\n" {
            (&file).write_all(b"\n")?;
        }
    }
    Ok(file)
}

fn create_parents(path: &Path) -> io::Result<()> {
    path.parent().map_or(Ok(()), create_private_dirs)
}

/// Creates `dir` and any missing parents so that only the current user can use them. Folders that
/// already exist keep their permissions.
pub fn create_private_dirs(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    platform::create_private_dirs(dir)
}

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

fn sibling_temp_path(target: &Path, attempt: u32) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    // Do not repeat a potentially long bundle name in the temporary component.
    // Keep the sibling distinct even if the caller uses this naming scheme.
    let mut tmp = parent.join(format!(".logato-tmp-{pid}-{seq}-{nanos}-{attempt}"));
    if tmp == target {
        tmp.set_extension("tmp");
    }
    tmp
}

/// Atomically writes `bytes` to `path` with strict owner-only OS permissions:
/// * **Unix**: Creates a fresh sibling temp file via `O_CREAT | O_EXCL` (`create_new(true)`) with
///   mode `0600` (never follows symlinks), writes + `sync_all`, atomically renames into `path`,
///   and `fsync`s the parent directory. Missing parent directories are created with mode `0700`;
///   directories that already exist are left untouched.
/// * **Windows**: Creates a fresh sibling temp file via `CREATE_NEW` with an explicit owner and a
///   Protected Owner-Only NTFS DACL (`O:<USER_SID>D:P(A;;GA;;;<USER_SID>)`, owned strictly by the
///   current user even when the process is elevated), writes + `FlushFileBuffers`, and atomically
///   replaces `path` via `MoveFileExW`. Missing parent directories are created with the same
///   access, which everything created inside them inherits.
/// * **Other targets**: Returns [`io::ErrorKind::Unsupported`] without touching the filesystem.
pub fn write_owner_only_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Windows would silently stop reading the path at a NUL.
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    create_parents(path)?;
    platform::write_owner_only_file_impl(path, bytes)
}

#[cfg(unix)]
mod platform {
    use std::io::{self, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    use super::sibling_temp_path;

    /// Creates any missing components of `parent` with mode `0700`. Directories that already
    /// exist keep their current mode.
    pub fn create_private_dirs(parent: &Path) -> io::Result<()> {
        let missing: Vec<_> = parent
            .ancestors()
            .take_while(|dir| !dir.as_os_str().is_empty() && !dir.exists())
            .collect();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        // Or a power failure could lose the new folders and what was just saved in them.
        missing.into_iter().try_for_each(sync_parent_dir)
    }

    /// Flushes the directory entry created by the rename so the new file survives a crash.
    pub(super) fn sync_parent_dir(path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent)?.sync_all()
    }

    pub fn write_owner_only_file_impl(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut last_err = None;
        for attempt in 0..32u32 {
            let tmp_path = sibling_temp_path(path, attempt);
            let mut file = match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => return Err(e),
            };

            let write_res = (|| -> io::Result<()> {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                file.write_all(bytes)?;
                file.sync_all()?;
                Ok(())
            })();
            drop(file);
            if let Err(err) = write_res {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
            if let Err(err) = std::fs::rename(&tmp_path, path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
            return sync_parent_dir(path);
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("failed to allocate unique temp file")))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows {
    //! Zero-dependency Win32 owner-only SID DACL construction and atomic restricted file I/O.

    use core::ffi::c_void;
    use core::ptr::null_mut;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const ERROR_FILE_EXISTS: i32 = 80;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

    const SE_FILE_OBJECT: u32 = 1;
    #[cfg(test)]
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    /// Win32 `SECURITY_ATTRIBUTES` layout for `CreateFileW`.
    #[repr(C)]
    pub struct WinSecurityAttributes {
        /// Byte size of this struct (`size_of::<WinSecurityAttributes>()`).
        pub length: u32,
        /// Pointer to a live `SECURITY_DESCRIPTOR` owned by [`OwnerOnlySecurityDescriptor`].
        pub security_descriptor: *mut c_void,
        /// Always `0` (`FALSE`) so child processes do not inherit restricted handles by default.
        pub inherit_handle: i32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const WinSecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: *mut c_void) -> i32;
        fn CreateDirectoryW(
            lp_path_name: *const u16,
            lp_security_attributes: *const WinSecurityAttributes,
        ) -> i32;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        #[cfg(test)]
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        #[cfg(test)]
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *mut c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;
    }

    struct OwnedHandle(*mut c_void);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid owned Win32 kernel handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocPtr(*mut c_void);

    impl Drop for LocalAllocPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by a Win32 API requiring `LocalFree`.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    /// Owned Win32 `SECURITY_DESCRIPTOR` naming the current Windows user SID as owner and granting
    /// `GENERIC_ALL` exclusively to that SID with a Protected DACL (`D:P`, blocking inherited
    /// parent ACEs). Objects created with it are owned by the user itself,
    /// not by `BUILTIN\Administrators`, even when the creating process is elevated.
    pub struct OwnerOnlySecurityDescriptor {
        sd: *mut c_void,
    }

    // SAFETY: The self-relative `SECURITY_DESCRIPTOR` allocated by Windows is immutable once
    // constructed and freed once via `LocalFree` on `Drop`.
    unsafe impl Send for OwnerOnlySecurityDescriptor {}
    // SAFETY: Concurrent read-only access to the immutable `SECURITY_DESCRIPTOR` buffer is safe.
    unsafe impl Sync for OwnerOnlySecurityDescriptor {}

    impl Drop for OwnerOnlySecurityDescriptor {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                // SAFETY: `self.sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe {
                    let _ = LocalFree(self.sd);
                }
            }
        }
    }

    impl OwnerOnlySecurityDescriptor {
        /// Queries the current process token's user SID and builds a Protected Owner-Only
        /// `SECURITY_DESCRIPTOR` (`O:<USER_SID>D:P(A;;GA;;;<USER_SID>)`).
        ///
        /// The explicit `O:` owner matters for elevated processes, whose default owner for new
        /// objects is `BUILTIN\Administrators`; a process may always name its own user SID.
        pub fn for_current_user() -> io::Result<Self> {
            Self::granting(";GA")
        }

        /// The same for a folder. Files and folders created in it later inherit the access.
        fn for_folder() -> io::Result<Self> {
            Self::granting("OICI;FA")
        }

        /// `access` holds the inheritance flags and the rights of the only entry.
        fn granting(access: &str) -> io::Result<Self> {
            let user_sid = current_user_sid_string()?;
            let sddl = format!("O:{user_sid}D:P(A;{access};;;{user_sid})");
            let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(core::iter::once(0)).collect();

            let mut sd: *mut c_void = null_mut();
            // SAFETY: `wide_sddl` is a valid NUL-terminated UTF-16 SDDL string; `sd` receives
            // an owned LocalAlloc security descriptor freed in `Drop`.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide_sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &raw mut sd,
                    null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { sd })
        }

        /// Builds a [`WinSecurityAttributes`] borrowing this descriptor.
        ///
        /// The caller must keep `&self` alive for the full duration of the Win32 call that uses
        /// the returned struct.
        pub fn as_security_attributes(&self) -> WinSecurityAttributes {
            #[allow(clippy::cast_possible_truncation)]
            let length = core::mem::size_of::<WinSecurityAttributes>() as u32;
            WinSecurityAttributes {
                length,
                security_descriptor: self.sd,
                inherit_handle: 0,
            }
        }

        #[cfg(test)]
        /// Renders this descriptor's owner + DACL as a Windows SDDL string.
        pub fn sddl_string(&self) -> io::Result<String> {
            security_descriptor_to_sddl(self.sd)
        }

        fn dacl_ptr(&self) -> io::Result<*mut c_void> {
            let mut present: i32 = 0;
            let mut dacl: *mut c_void = null_mut();
            let mut defaulted: i32 = 0;
            // SAFETY: `self.sd` is a valid live self-relative `SECURITY_DESCRIPTOR`.
            let ok = unsafe {
                GetSecurityDescriptorDacl(
                    self.sd,
                    &raw mut present,
                    &raw mut dacl,
                    &raw mut defaulted,
                )
            };
            if ok == 0 || present == 0 || dacl.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(dacl)
        }
    }

    /// Queries the current process token and returns the active Windows user's string SID.
    pub fn current_user_sid_string() -> io::Result<String> {
        let mut token_raw: *mut c_void = null_mut();
        // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle; `token_raw`
        // receives a real handle wrapped immediately in `OwnedHandle`.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token_raw) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle(token_raw);

        let mut needed: u32 = 0;
        // SAFETY: Sizing query with null buffer and zero length per Microsoft documentation.
        let _ = unsafe {
            GetTokenInformation(token.0, TOKEN_USER_CLASS, null_mut(), 0, &raw mut needed)
        };
        let last = io::Error::last_os_error();
        if needed == 0 || last.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(last);
        }

        // Allocate aligned u64 backing storage so casting to `*const TokenUser` is properly aligned.
        let word_count = (needed as usize).div_ceil(core::mem::size_of::<u64>());
        let mut buf = vec![0u64; word_count];
        let mut returned: u32 = 0;
        // SAFETY: `buf` has at least `needed` writable bytes and `align_of::<u64>() >= align_of::<TokenUser>()`.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &raw mut returned,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if (returned as usize) < core::mem::size_of::<TokenUser>() {
            return Err(io::Error::other("short TokenUser buffer"));
        }

        // SAFETY: `buf` starts with a kernel-populated `TokenUser` struct with valid alignment.
        let sid_ptr = unsafe { (*buf.as_ptr().cast::<TokenUser>()).user.sid };
        if sid_ptr.is_null() {
            return Err(io::Error::other("null user SID in process token"));
        }

        let mut sid_wstr: *mut u16 = null_mut();
        // SAFETY: `sid_ptr` points into `buf` (still alive); `sid_wstr` is freed via `LocalAllocPtr`.
        let ok = unsafe { ConvertSidToStringSidW(sid_ptr, &raw mut sid_wstr) };
        if ok == 0 || sid_wstr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _sid_guard = LocalAllocPtr(sid_wstr.cast::<c_void>());
        utf16_nul_ptr_to_string(sid_wstr)
    }

    #[cfg(test)]
    /// Reads the current NTFS owner + DACL of `path` as a Windows SDDL string.
    pub fn read_file_dacl_sddl(path: &Path) -> io::Result<String> {
        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();
        let mut sd_raw: *mut c_void = null_mut();
        let info_flags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: `wide_path` is NUL-terminated UTF-16; `sd_raw` is freed via `LocalAllocPtr`.
        let win_err = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                info_flags,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &raw mut sd_raw,
            )
        };
        if win_err != 0 || sd_raw.is_null() {
            return Err(io::Error::from_raw_os_error(win_err.cast_signed()));
        }
        let _sd_guard = LocalAllocPtr(sd_raw);
        security_descriptor_to_sddl(sd_raw)
    }

    #[cfg(test)]
    fn security_descriptor_to_sddl(sd: *mut c_void) -> io::Result<String> {
        let mut sddl_ptr: *mut u16 = null_mut();
        // SAFETY: Callers pass a valid live `SECURITY_DESCRIPTOR`; `sddl_ptr` is freed via
        // `LocalAllocPtr`.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut sddl_ptr,
                null_mut(),
            )
        };
        if ok == 0 || sddl_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _sddl_guard = LocalAllocPtr(sddl_ptr.cast::<c_void>());
        utf16_nul_ptr_to_string(sddl_ptr)
    }

    fn utf16_nul_ptr_to_string(ptr: *const u16) -> io::Result<String> {
        let mut len = 0usize;
        // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated UTF-16 Win32 string.
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
                if len > 4096 {
                    return Err(io::Error::other("unterminated Win32 UTF-16 string"));
                }
            }
            let slice = core::slice::from_raw_parts(ptr, len);
            String::from_utf16(slice)
                .map_err(|_| io::Error::other("invalid UTF-16 in Win32 security string"))
        }
    }

    fn write_and_flush_win_handle(
        handle: *mut c_void,
        dacl: *mut c_void,
        bytes: &[u8],
    ) -> io::Result<()> {
        // Belt-and-suspenders: reinforce Protected Owner-Only DACL on the live handle.
        // SAFETY: `handle` holds `WRITE_DAC` and `dacl` lives inside the caller's `SECURITY_DESCRIPTOR`.
        let acl_err = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if acl_err != 0 {
            return Err(io::Error::from_raw_os_error(acl_err.cast_signed()));
        }

        let mut offset = 0usize;
        while offset < bytes.len() {
            let chunk_len = (bytes.len() - offset).min(u32::MAX as usize);
            #[allow(clippy::cast_possible_truncation)]
            let to_write = chunk_len as u32;
            let mut written: u32 = 0;
            // SAFETY: `bytes[offset..offset + chunk_len]` is readable and `handle` is open.
            let ok = unsafe {
                WriteFile(
                    handle,
                    bytes.as_ptr().add(offset),
                    to_write,
                    &raw mut written,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "WriteFile wrote 0 bytes",
                ));
            }
            offset += written as usize;
        }

        // SAFETY: `handle` is a valid open file handle.
        if unsafe { FlushFileBuffers(handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn create_private_dirs(dir: &Path) -> io::Result<()> {
        if dir.is_dir() {
            return Ok(());
        }
        let dir = std::path::absolute(dir)?;
        let sd = OwnerOnlySecurityDescriptor::for_folder()?;
        let sa = sd.as_security_attributes();
        let missing: Vec<&Path> = dir.ancestors().take_while(|d| !d.is_dir()).collect();
        for dir in missing.into_iter().rev() {
            let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
            if wide.contains(&0) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            wide.push(0);
            // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` borrows `sd`, which outlives the call.
            if unsafe { CreateDirectoryW(wide.as_ptr(), &raw const sa) } == 0 {
                let err = io::Error::last_os_error();
                // Another process may have created it meanwhile.
                if !dir.is_dir() {
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn create_new(wide: &[u16], sa: &WinSecurityAttributes) -> io::Result<OwnedHandle> {
        // `CREATE_NEW` guarantees a brand-new file; the descriptor's explicit `O:<USER_SID>`
        // makes the current user its owner (even when elevated) and applies our Protected
        // Owner-Only DACL from byte 0 (never opens existing files or symlinks).
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` borrows `sd` cleanly.
        let handle_raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE | WRITE_DAC,
                // Another process may open the same new database at once. The file is private
                // from the start, so sharing it shows nothing to other users.
                FILE_SHARE_ALL,
                sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };

        if handle_raw == INVALID_HANDLE_VALUE || handle_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle(handle_raw))
    }

    pub(super) fn create_private(path: &Path) -> io::Result<std::fs::File> {
        use std::os::windows::io::FromRawHandle;
        let sd = OwnerOnlySecurityDescriptor::for_current_user()?;
        let path = std::path::absolute(path)?;
        let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        wide.push(0);
        let handle = create_new(&wide, &sd.as_security_attributes())?;
        if let Err(err) = write_and_flush_win_handle(handle.0, sd.dacl_ptr()?, &[]) {
            // Otherwise the next attempt would find this file and use it without protection.
            drop(handle);
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }
        let raw = std::mem::ManuallyDrop::new(handle).0;
        // SAFETY: CREATE_NEW succeeded and ownership transfers exclusively to File.
        Ok(unsafe { std::fs::File::from_raw_handle(raw) })
    }

    pub(super) fn write_owner_only_file_impl(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let sd = OwnerOnlySecurityDescriptor::for_current_user()?;
        let sa = sd.as_security_attributes();
        let dacl = sd.dacl_ptr()?;
        let wide_dest: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();

        let mut last_err = None;
        for attempt in 0..32u32 {
            let tmp_path = super::sibling_temp_path(path, attempt);
            let wide_tmp: Vec<u16> = tmp_path
                .as_os_str()
                .encode_wide()
                .chain(core::iter::once(0))
                .collect();

            let handle = match create_new(&wide_tmp, &sa) {
                Ok(handle) => handle,
                Err(err) if err.raw_os_error() == Some(ERROR_FILE_EXISTS) => {
                    last_err = Some(err);
                    continue;
                }
                Err(err) => return Err(err),
            };
            let write_res = write_and_flush_win_handle(handle.0, dacl, bytes);
            drop(handle);

            if let Err(err) = write_res {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }

            // Atomically replace `path` with the newly created owner-only file.
            // SAFETY: Both paths are valid NUL-terminated UTF-16 strings.
            let moved = unsafe {
                MoveFileExW(
                    wide_tmp.as_ptr(),
                    wide_dest.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if moved == 0 {
                let err = io::Error::last_os_error();
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
            return Ok(());
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("failed to allocate unique temp file")))
    }
}

#[cfg(windows)]
use windows as platform;

#[cfg(not(any(unix, windows)))]
mod platform {
    use std::io;
    use std::path::Path;

    const UNSUPPORTED: &str = "owner-only file storage is not supported on this target";

    pub fn create_private_dirs(_parent: &Path) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED))
    }

    /// Fails closed: this target has no owner-only permission model we can enforce, so secrets
    /// are never written with default permissions.
    pub fn write_owner_only_file_impl(_path: &Path, _bytes: &[u8]) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The user as Windows writes it in a descriptor, where the built-in administrator is `LA`.
    #[cfg(windows)]
    fn current_user() -> io::Result<String> {
        let sid = windows::current_user_sid_string()?;
        assert!(sid.starts_with("S-1-"));
        let administrator = sid.starts_with("S-1-5-21-") && sid.ends_with("-500");
        Ok(if administrator { "LA".into() } else { sid })
    }

    #[test]
    fn long_destination_keeps_a_short_sibling_name() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("logato-path-{}", std::process::id()));
        let path = dir.join("x".repeat(110));
        let tmp = sibling_temp_path(&path, 0);
        assert_eq!(path.parent(), tmp.parent());
        assert!(tmp.as_os_str().len() < path.as_os_str().len());
        write_owner_only_file(&path, b"one")?;
        write_owner_only_file(&path, b"two")?;
        assert_eq!(std::fs::read(&path)?, b"two");
        std::fs::remove_file(path)?;
        std::fs::remove_dir(dir)
    }

    #[test]
    fn a_readable_log_is_private_and_never_opens_another_file() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("logato-readable-{}", std::process::id()));
        let path = dir.join("new/log.jsonl");
        for line in [&br#"{"@t":"1"}"#[..], br#"{"@t":"2"}"#] {
            open_plaintext_log(&path)?.write_all(line)?;
        }
        assert_eq!(std::fs::read(&path)?, b"{\"@t\":\"1\"}\n{\"@t\":\"2\"}");
        #[cfg(windows)]
        assert!(windows::read_file_dacl_sddl(&path)?.contains("D:P"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(&path, open)?;
            drop(open_plaintext_log(&path)?);
            let mode = std::fs::metadata(&path)?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600);

            let link = dir.join("link");
            std::os::unix::fs::symlink(&path, &link)?;
            assert!(open_plaintext_log(&link).is_err());
        }
        let other = dir.join("notes.txt");
        for content in [&b"notes"[..], b"{", br#"{"path":"audit.db"}"#] {
            std::fs::write(&other, content)?;
            assert!(open_plaintext_log(&other).is_err());
            assert_eq!(std::fs::read(&other)?, content);
        }
        assert!(open_plaintext_log(&dir).is_err());
        std::fs::remove_dir_all(dir)
    }

    #[test]
    fn write_owner_only_file_creates_and_enforces_strict_owner_permissions() -> io::Result<()> {
        let path =
            std::env::temp_dir().join(format!("logato_owner_only_{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&path);

        {
            use std::io::Write;
            let mut file = create_owner_only_file(&path)?;
            file.write_all(b"secret-v1")?;
        }
        assert!(create_owner_only_file(&path).is_err());
        #[cfg(windows)]
        let original_acl = windows::read_file_dacl_sddl(&path)?;
        assert_eq!(std::fs::read(&path)?, b"secret-v1");

        // Overwrite existing file too and verify strict ACL/mode persists.
        write_owner_only_file(&path, b"secret-v2")?;
        assert_eq!(std::fs::read(&path)?, b"secret-v2");

        #[cfg(windows)]
        {
            let sid = current_user()?;
            let sddl = windows::read_file_dacl_sddl(&path)?;
            assert_eq!(sddl, original_acl);
            assert!(
                sddl.contains(&format!("O:{sid}")),
                "expected owner SID O:{sid} in {sddl}"
            );
            assert!(
                sddl.contains("D:P"),
                "expected Protected DACL (D:P), got {sddl}"
            );
            assert!(
                !sddl.contains(";WD)") && !sddl.contains(";AU)") && !sddl.contains(";BU)"),
                "unexpected broad principal in owner-only DACL: {sddl}"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        ensure_owner_only_file(&path)?;
        assert_eq!(std::fs::read(&path)?, b"secret-v2");

        let _ = std::fs::remove_file(&path);
        assert!(write_owner_only_file(Path::new("cut\0short"), b"x").is_err());
        assert!(!Path::new("cut").exists());
        #[cfg(unix)]
        {
            let target = path.with_extension("target");
            std::os::unix::fs::symlink(&target, &path)?;
            assert!(ensure_owner_only_file(&path).is_err());
            assert!(!target.exists());
            std::fs::remove_file(&path)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn owner_only_descriptor_names_current_user_as_owner() -> io::Result<()> {
        let sd = windows::OwnerOnlySecurityDescriptor::for_current_user()?;
        let sid = current_user()?;
        let sddl = sd.sddl_string()?;
        assert!(
            sddl.starts_with(&format!("O:{sid}")),
            "descriptor must carry an explicit owner, got {sddl}"
        );
        assert!(
            sddl.contains(&format!("D:P(A;;GA;;;{sid})")),
            "expected Protected Owner-Only DACL, got {sddl}"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn new_folders_and_what_others_create_in_them_are_private() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("logato_private_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let inner = root.join("a").join("b");
        write_owner_only_file(&inner.join("secret.bin"), b"secret")?;
        // Created as SQLite creates its own files, without asking for any permissions.
        std::fs::write(inner.join("plain"), b"x")?;
        std::fs::create_dir(inner.join("folder"))?;
        let sid = current_user()?;
        for (path, protected) in [
            (root.clone(), true),
            (inner.clone(), true),
            (inner.join("plain"), false),
            (inner.join("folder"), false),
        ] {
            let sddl = windows::read_file_dacl_sddl(&path)?;
            assert_eq!(sddl.contains("D:P"), protected, "{sddl}");
            assert_eq!(sddl.matches('(').count(), 1, "{sddl}");
            assert!(sddl.ends_with(&format!(";{sid})")), "{sddl}");
        }
        #[cfg(feature = "sqlite")]
        {
            let _open = crate::SqliteAuditSink::open_file(inner.join("audit.db"))
                .map_err(io::Error::other)?;
            for name in ["audit.db-wal", "audit.db-shm"] {
                let sddl = windows::read_file_dacl_sddl(&inner.join(name))?;
                assert_eq!(sddl.matches('(').count(), 1, "{sddl}");
                assert!(sddl.ends_with(&format!(";{sid})")), "{sddl}");
            }
        }
        assert!(write_owner_only_file(&root.join("c\0d").join("x"), b"x").is_err());
        assert!(!root.join("c").exists());
        std::fs::remove_dir_all(&root)
    }

    #[cfg(unix)]
    #[test]
    fn write_owner_only_file_creates_missing_parents_with_0700() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("logato_parents_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let path = root.join("a").join("b").join("secret.bin");

        write_owner_only_file(&path, b"secret")?;
        assert_eq!(std::fs::read(&path)?, b"secret");
        for dir in [root.clone(), root.join("a"), root.join("a").join("b")] {
            let mode = std::fs::metadata(&dir)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "unexpected mode on {}", dir.display());
        }

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
