//! Pin the generation directory once; never resolve its pathname for children.
use std::fs::File;
use std::io;
use std::path::Path;

pub(crate) struct OutputDirectory {
    #[cfg(unix)]
    file: File,
}

#[cfg(unix)]
impl OutputDirectory {
    pub(crate) fn open_empty(path: &Path) -> io::Result<Self> {
        use std::fs::{DirBuilder, OpenOptions};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        // Path::components normalizes away some '.' components. Inspect the
        // original bytes so a slash or dot cannot make O_NOFOLLOW follow a link.
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty()
            || bytes.ends_with(b"/")
            || bytes
                .split(|b| *b == b'/')
                .any(|part| part == b"." || part == b"..")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output directory must not end in '/' or contain '.' or '..' components",
            ));
        }
        let open = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
        };
        let file = match open() {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new().mode(0o700).create(path)?;
                open()?
            }
            Err(error) => return Err(error),
        };
        require_empty(&file)?;
        Ok(Self { file })
    }

    pub(crate) fn create(&self, name: &str) -> io::Result<File> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};

        if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a single output filename",
            ));
        }
        let name = CString::new(name)?;
        // SAFETY: the directory File and CString remain live for this call.
        // openat creates a fresh regular file relative to that pinned directory,
        // refuses every existing entry (including links), and starts at 0600.
        let fd = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful openat returned a new owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

#[cfg(unix)]
fn require_empty(file: &File) -> io::Result<()> {
    use std::ffi::CStr;
    use std::os::fd::AsRawFd;

    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: this non-null stream owns the descriptor handed to
            // fdopendir; closedir is called exactly once.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let duplicate = file.try_clone()?;
    // SAFETY: the duplicated directory descriptor is valid. On failure it is
    // still owned by File; on success ownership passes to the directory stream.
    let stream = unsafe { libc::fdopendir(duplicate.as_raw_fd()) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    std::mem::forget(duplicate);
    let stream = Stream(stream);
    loop {
        clear_errno()?;
        // SAFETY: this live stream is exclusively used here; each returned
        // dirent is inspected before the next readdir/closedir call.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(error)
            };
        }
        // SAFETY: readdir returns a dirent with a NUL-terminated d_name.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "output directory must be empty",
            ));
        }
    }
}

#[cfg(unix)]
fn clear_errno() -> io::Result<()> {
    // SAFETY: these libc accessors return the current thread's errno pointer.
    // Clearing it distinguishes end-of-directory from a readdir error.
    #[cfg(any(target_os = "linux", target_os = "dragonfly"))]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    unsafe {
        *libc::__error() = 0;
    }
    #[cfg(any(target_os = "android", target_os = "openbsd", target_os = "netbsd"))]
    unsafe {
        *libc::__errno() = 0;
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    unsafe {
        *libc::___errno() = 0;
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "dragonfly",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "android",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "solaris",
        target_os = "illumos"
    )))]
    return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "directory enumeration is unsupported on this host",
    ));
    #[cfg(any(
        target_os = "linux",
        target_os = "dragonfly",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "android",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "solaris",
        target_os = "illumos"
    ))]
    Ok(())
}

#[cfg(not(unix))]
impl OutputDirectory {
    pub(crate) fn open_empty(_: &Path) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private-key generation requires a Unix host",
        ))
    }
    pub(crate) fn create(&self, _: &str) -> io::Result<File> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private-key generation requires a Unix host",
        ))
    }
}
