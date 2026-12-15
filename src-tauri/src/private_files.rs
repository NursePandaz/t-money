//! Decrypted previews and recovery-key exports must be private from the first byte.
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    pub fn directory(path: &Path) -> io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(path)?;
        let result = fs::File::open(path).and_then(|file| check(&file));
        if result.is_err() {
            let _ = fs::remove_dir(path);
        }
        result
    }

    pub fn file(path: &Path) -> io::Result<fs::File> {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        if let Err(e) = check(&file) {
            let _ = fs::remove_file(path);
            return Err(e);
        }
        Ok(file)
    }

    fn check(file: &fs::File) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        reject_inherited_acl(file)?;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "choose a location that supports owner-only permissions",
            ));
        }
        Ok(())
    }

    // macOS extended ACLs may grant access in addition to the mode bits.
    // Inspect the newly created, still-empty object. Never fill an object
    // that another user could already have opened under an inherited ACL.
    #[cfg(target_os = "macos")]
    fn reject_inherited_acl(file: &fs::File) -> io::Result<()> {
        use std::{ffi::c_void, os::fd::AsRawFd, ptr};
        extern "C" {
            fn acl_get_fd(fd: i32) -> *mut c_void;
            fn acl_get_entry(acl: *mut c_void, entry_id: i32, entry: *mut *mut c_void) -> i32;
            fn acl_free(acl: *mut c_void) -> i32;
        }
        // Darwin's acl_get_fd returns ENOENT for a file with no extended ACL.
        let acl = unsafe { acl_get_fd(file.as_raw_fd()) };
        if acl.is_null() {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(e)
            };
        }
        let mut entry = ptr::null_mut();
        let has_entry = unsafe { acl_get_entry(acl, 0, &mut entry) } == 0; // ACL_FIRST_ENTRY
        let error = io::Error::last_os_error();
        unsafe {
            acl_free(acl);
        }
        if has_entry {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "choose a folder without inherited sharing permissions",
            ));
        }
        // Darwin reports EINVAL when the ACL contains zero entries.
        if error.kind() != io::ErrorKind::InvalidInput {
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle},
        },
        ptr,
    };
    use windows_sys::{
        core::w,
        Win32::{
            Foundation::{LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE},
            Security::{
                Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SECURITY_ATTRIBUTES,
            },
            Storage::FileSystem::{
                CreateDirectoryW, CreateFileW, GetVolumeInformationByHandleW, CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            },
        },
    };

    fn with_acl<T>(
        path: &Path,
        create: impl FnOnce(*const u16, &SECURITY_ATTRIBUTES) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
        if name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid file name",
            ));
        }
        name.push(0);
        // A protected DACL with a single allow entry for the object's owner.
        // Supplying it at create time avoids inheriting broad destination ACLs.
        let mut descriptor = ptr::null_mut();
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("D:P(A;;FA;;;OW)"),
                1,
                &mut descriptor,
                ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let result = create(name.as_ptr(), &attrs);
            LocalFree(descriptor);
            result
        }
    }

    pub fn directory(path: &Path) -> io::Result<()> {
        with_acl(path, |name, attrs| {
            if unsafe { CreateDirectoryW(name, attrs) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    }

    pub fn file(path: &Path) -> io::Result<fs::File> {
        let file = with_acl(path, |name, attrs| {
            let handle = unsafe {
                CreateFileW(
                    name,
                    GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    attrs,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { fs::File::from_raw_handle(handle) })
        })?;
        let mut flags = 0;
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut flags,
                ptr::null_mut(),
                0,
            )
        };
        // FILE_PERSISTENT_ACLS (WinNT.h). FAT volumes silently ignore DACLs.
        if ok == 0 || flags & 8 == 0 {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "choose a location that supports owner-only permissions",
            ));
        }
        Ok(file)
    }
}

fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = platform::file(path)?;
    let result = file.write_all(data).and_then(|_| file.sync_all());
    drop(file);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

/// Replace a confirmed overwrite with a fresh private file, including when the
/// old file was shared or was a symlink. A failed write preserves the old file.
pub fn export_key(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = destination.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let staged = parent.join(format!(".tmoney-key-{}.tmp", Uuid::new_v4()));
    write_new(&staged, bytes)?;
    let result = fs::rename(&staged, destination);
    if result.is_err() {
        let _ = fs::remove_file(staged);
    }
    result
}

/// The single-instance application owns this subdirectory of its per-user
/// cache. Files left by a crashed process or a still-running viewer are
/// retried at startup. Only generated file names are ever removed.
pub struct Previews {
    cache: PathBuf,
    directory: std::sync::Mutex<Option<PathBuf>>,
}

impl Previews {
    pub fn new(cache: &Path) -> Self {
        // The single-instance lock has been acquired. Any directories created
        // by previous instances contain previews left after exit or a crash.
        if let Ok(entries) = fs::read_dir(cache) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name
                    .to_str()
                    .and_then(|s| s.strip_prefix("attachment-previews-"))
                    .is_some_and(|s| Uuid::parse_str(s).is_ok())
                {
                    Self::remove_directory(&entry.path());
                }
            }
        }
        Self {
            cache: cache.to_owned(),
            directory: Default::default(),
        }
    }

    pub fn open(
        &self,
        name: &str,
        bytes: &[u8],
        viewer: impl FnOnce(&Path) -> Result<(), String>,
    ) -> Result<PathBuf, String> {
        // Preserve the document type without treating any bank-file string
        // as a directory or a file name. Unrecognized types can use Save As.
        let ext = Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "pdf"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "heic"
                | "txt"
                | "csv"
                | "html"
                | "htm"
                | "doc"
                | "docx"
                | "xls"
                | "xlsx"
                | "ofx"
                | "qfx"
                | "qif"
        ) {
            return Err("This attachment type has no preview. Use Save As to save a copy.".into());
        }
        let mut directory = self
            .directory
            .lock()
            .map_err(|_| "Preview directory is unavailable")?;
        let dir = match directory.as_ref() {
            Some(dir) => dir,
            None => {
                fs::create_dir_all(&self.cache).map_err(|e| e.to_string())?;
                let fresh = self
                    .cache
                    .join(format!("attachment-previews-{}", Uuid::new_v4()));
                // Never adopt an existing directory, even after a random-name collision.
                platform::directory(&fresh)
                    .map_err(|e| format!("Could not create private preview directory: {e}"))?;
                directory.insert(fresh)
            }
        };
        let path = dir.join(format!("{}.{}", Uuid::new_v4(), ext));
        write_new(&path, bytes).map_err(|e| format!("Could not write private preview: {e}"))?;
        if let Err(e) = viewer(&path) {
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        Ok(path)
    }

    pub fn cleanup(&self) {
        if let Ok(mut dir) = self.directory.lock() {
            if let Some(path) = dir.take() {
                Self::remove_directory(&path);
            }
        }
    }

    fn remove_directory(dir: &Path) {
        if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && !is_link(&m)) {
            return;
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| Uuid::parse_str(s).is_ok())
                {
                    let _ = fs::remove_file(path);
                }
            }
        }
        let _ = fs::remove_dir(dir);
    }
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return meta.file_attributes() & 0x400 != 0; // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(unix)]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("tmoney-test-{}", Uuid::new_v4()));
            platform::directory(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn previews_use_generated_private_paths_and_clean_up() {
        let root = TestDir::new();
        let previews = Previews::new(&root.0);
        let path = previews
            .open("../unchecked/statement.PDF", b"example", |_| Ok(()))
            .unwrap();
        assert!(path.starts_with(&root.0));
        assert!(Uuid::parse_str(path.file_stem().unwrap().to_str().unwrap()).is_ok());
        assert_eq!(path.extension().unwrap(), "pdf");
        assert_eq!(fs::read(&path).unwrap(), b"example");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        }
        previews.cleanup();
        assert!(!path.exists());
    }

    #[test]
    fn failed_or_unsupported_preview_leaves_no_plaintext() {
        let root = TestDir::new();
        let previews = Previews::new(&root.0);
        assert!(previews
            .open("receipt.pdf", b"example", |_| Err("viewer failed".into()))
            .is_err());
        assert!(previews
            .open("receipt.exe", b"example", |_| panic!(
                "unexpected viewer invocation"
            ))
            .is_err());
        for sub in fs::read_dir(&root.0).unwrap().flatten() {
            assert_eq!(fs::read_dir(sub.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn key_replaces_existing_export_with_private_file() {
        let root = TestDir::new();
        let key = root.0.join("key.txt");
        fs::write(&key, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        }
        export_key(&key, b"new").unwrap();
        assert_eq!(fs::read(&key).unwrap(), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o077, 0);
        }
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn exporting_over_a_symlink_leaves_its_target_intact() {
        let root = TestDir::new();
        let target = root.0.join("original");
        let link = root.0.join("key");
        fs::write(&target, "old").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        export_key(&link, b"new").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read(&link).unwrap(), b"new");
    }

    #[test]
    fn next_launch_clears_abandoned_generated_previews_only() {
        let root = TestDir::new();
        let first = Previews::new(&root.0);
        let old = first.open("file.pdf", b"old", |_| Ok(())).unwrap();
        drop(first); // No normal-exit cleanup.
        let unrelated = root.0.join("other");
        fs::write(&unrelated, b"keep").unwrap();
        let _next = Previews::new(&root.0);
        assert!(!old.exists());
        assert!(unrelated.exists());
    }
}
