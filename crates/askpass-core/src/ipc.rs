//! Peer-authenticated local IPC transport (Unix Domain Sockets / Windows Named Pipes).

use std::io::{Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::AskpassError;

const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Wire request sent by `connmgr-helper` to the `connmgr` IPC server.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum IpcRequest {
    ClaimLaunch {
        session_id: String,
    },
    Askpass {
        askpass_token: String,
        prompt: String,
    },
    NotifyExit {
        session_id: String,
        askpass_token: String,
        exit_code: i32,
    },
}

/// Wire response returned by the `connmgr` IPC server.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum IpcResponse {
    LaunchDescriptor {
        host_alias: String,
        ssh_config_path: Option<std::path::PathBuf>,
        ssh_binary: std::path::PathBuf,
        has_host_password: bool,
        has_key_passphrase: bool,
        askpass_token: String,
        ipc_addr: String,
    },
    AskpassAnswer {
        answer: String,
    },
    AskpassCancel,
    Ack,
    Error {
        message: String,
    },
}

/// Returns the deterministic, user-scoped local IPC endpoint for `session_id`.
pub(crate) fn ipc_addr_for_session(session_id: &str) -> Result<String, AskpassError> {
    platform::ipc_addr_for_session(session_id)
}

/// Writes a length-prefixed JSON frame, zeroizing the serialized buffer on drop.
pub(crate) fn write_frame<T: Serialize>(
    stream: &mut IpcStream,
    msg: &T,
) -> Result<(), AskpassError> {
    let payload =
        Zeroizing::new(serde_json::to_vec(msg).map_err(|e| AskpassError::Protocol(e.to_string()))?);
    if payload.len() > MAX_FRAME_BYTES {
        return Err(AskpassError::Protocol(format!(
            "IPC frame exceeds max size ({} > {MAX_FRAME_BYTES})",
            payload.len()
        )));
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len_bytes)?;
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(())
}

/// Reads a length-prefixed JSON frame into a zeroizing buffer before deserializing.
pub(crate) fn read_frame<T: DeserializeOwned>(stream: &mut IpcStream) -> Result<T, AskpassError> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(AskpassError::Protocol(format!(
            "invalid IPC frame length {len}"
        )));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(|e| AskpassError::Protocol(e.to_string()))
}

/// Performs a single request/response round-trip over an authenticated local IPC channel.
pub(crate) fn send_request(addr: &str, req: &IpcRequest) -> Result<IpcResponse, AskpassError> {
    let mut stream = IpcStream::connect(addr)?;
    write_frame(&mut stream, req)?;
    read_frame(&mut stream)
}

pub(crate) use platform::{IpcListener, IpcStream};

#[cfg(unix)]
mod platform {
    use std::fs::{self, DirBuilder};
    use std::io::{self, ErrorKind, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use crate::AskpassError;

    const MAX_UNIX_SOCK_PATH_LEN: usize = 100;

    pub(crate) struct IpcStream(UnixStream);

    impl IpcStream {
        pub(crate) fn connect(addr: &str) -> Result<Self, AskpassError> {
            let stream = UnixStream::connect(addr)?;
            verify_peer_uid(&stream)?;
            Ok(Self(stream))
        }

        pub(crate) fn set_read_timeout(
            &mut self,
            timeout: Option<Duration>,
        ) -> Result<(), AskpassError> {
            self.0.set_read_timeout(timeout)?;
            Ok(())
        }
    }

    impl Read for IpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for IpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    pub(crate) struct IpcListener {
        listener: UnixListener,
        socket_path: PathBuf,
    }

    impl IpcListener {
        pub(crate) fn bind(addr: &str) -> Result<Self, AskpassError> {
            let socket_path = PathBuf::from(addr);
            if let Some(parent) = socket_path.parent() {
                ensure_secure_runtime_dir(parent)?;
            }
            if fs::symlink_metadata(&socket_path).is_ok() {
                return Err(AskpassError::Ipc(format!(
                    "IPC socket path already exists: {}",
                    socket_path.display()
                )));
            }

            let listener = UnixListener::bind(&socket_path)?;
            fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;

            Ok(Self {
                listener,
                socket_path,
            })
        }

        pub(crate) fn accept_timeout(
            &self,
            timeout: Duration,
        ) -> Result<Option<IpcStream>, AskpassError> {
            let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };

            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    return Ok(None);
                }
                return Err(err.into());
            }
            if rc == 0 {
                return Ok(None);
            }

            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    verify_peer_uid(&stream)?;
                    Ok(Some(IpcStream(stream)))
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(None),
                Err(err) => Err(err.into()),
            }
        }
    }

    impl Drop for IpcListener {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.socket_path);
        }
    }

    pub(crate) fn ipc_addr_for_session(session_id: &str) -> Result<String, AskpassError> {
        let uid = current_euid();
        let subdir_name = format!("connmgr-{uid}");
        let sock_name = format!("connmgr-{session_id}.sock");

        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
            && !xdg.is_empty()
        {
            let xdg_path = PathBuf::from(&xdg);
            if is_owned_dir(&xdg_path, uid) {
                let candidate = xdg_path.join(&subdir_name).join(&sock_name);
                if candidate.as_os_str().len() <= MAX_UNIX_SOCK_PATH_LEN {
                    ensure_secure_runtime_dir(&xdg_path.join(&subdir_name))?;
                    return Ok(candidate.to_string_lossy().into_owned());
                }
            }
        }

        let temp_dir = std::env::temp_dir();
        let temp_candidate = temp_dir.join(&subdir_name).join(&sock_name);
        let base = if temp_candidate.as_os_str().len() <= MAX_UNIX_SOCK_PATH_LEN {
            temp_dir
        } else {
            PathBuf::from("/tmp")
        };

        let runtime_dir = base.join(&subdir_name);
        ensure_secure_runtime_dir(&runtime_dir)?;
        let sock_path = runtime_dir.join(&sock_name);
        if sock_path.as_os_str().len() > MAX_UNIX_SOCK_PATH_LEN {
            return Err(AskpassError::Ipc(format!(
                "Unix socket path exceeds safe sun_path limit: {}",
                sock_path.display()
            )));
        }
        Ok(sock_path.to_string_lossy().into_owned())
    }

    fn current_euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn is_owned_dir(path: &Path, uid: u32) -> bool {
        match fs::symlink_metadata(path) {
            Ok(meta) => !meta.file_type().is_symlink() && meta.is_dir() && meta.uid() == uid,
            Err(_) => false,
        }
    }

    fn ensure_secure_runtime_dir(dir: &Path) -> Result<(), AskpassError> {
        let uid = current_euid();
        match fs::symlink_metadata(dir) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                match DirBuilder::new().mode(0o700).create(dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Err(err) => return Err(err.into()),
        }

        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AskpassError::PeerAuthFailed(format!(
                "runtime dir {} is not a real directory",
                dir.display()
            )));
        }
        if meta.uid() != uid {
            return Err(AskpassError::PeerAuthFailed(format!(
                "runtime dir {} owned by uid {}, expected {uid}",
                dir.display(),
                meta.uid()
            )));
        }
        if (meta.mode() & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            let recheck = fs::symlink_metadata(dir)?;
            if (recheck.mode() & 0o077) != 0 {
                return Err(AskpassError::PeerAuthFailed(format!(
                    "failed to restrict runtime dir {} permissions to 0700",
                    dir.display()
                )));
            }
        }
        Ok(())
    }

    fn verify_peer_uid(stream: &UnixStream) -> Result<(), AskpassError> {
        let expected_uid = current_euid();

        #[cfg(target_os = "linux")]
        {
            let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(AskpassError::PeerAuthFailed(format!(
                    "SO_PEERCRED failed: {}",
                    io::Error::last_os_error()
                )));
            }
            if cred.uid != expected_uid {
                return Err(AskpassError::PeerAuthFailed(format!(
                    "peer UID {} != expected UID {expected_uid}",
                    cred.uid
                )));
            }
            Ok(())
        }

        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            let mut euid: libc::uid_t = 0;
            let mut egid: libc::gid_t = 0;
            let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
            if rc != 0 {
                return Err(AskpassError::PeerAuthFailed(format!(
                    "getpeereid failed: {}",
                    io::Error::last_os_error()
                )));
            }
            if euid != expected_uid {
                return Err(AskpassError::PeerAuthFailed(format!(
                    "peer UID {euid} != expected UID {expected_uid}"
                )));
            }
            Ok(())
        }

        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        {
            let _ = stream;
            let _ = expected_uid;
            Err(AskpassError::PeerAuthFailed(
                "peer credential verification unsupported on this Unix OS".to_owned(),
            ))
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsStr;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE,
        GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_KERNEL_OBJECT, SET_ACCESS,
        SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, EqualSid, GetTokenInformation, InitializeSecurityDescriptor, NO_INHERITANCE,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, ResetEvent, SetEvent,
        WaitForMultipleObjects, WaitForSingleObject,
    };

    use crate::AskpassError;

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const PIPE_BUF_SIZE: u32 = 65_536;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct PipeHandleGuard {
        handle: HANDLE,
        connected: bool,
    }

    impl PipeHandleGuard {
        fn new(handle: HANDLE) -> Self {
            Self {
                handle,
                connected: false,
            }
        }

        fn into_raw(mut self) -> HANDLE {
            let h = self.handle;
            self.handle = std::ptr::null_mut();
            self.connected = false;
            h
        }
    }

    impl Drop for PipeHandleGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                unsafe {
                    if self.connected {
                        let _ = DisconnectNamedPipe(self.handle);
                    }
                    CloseHandle(self.handle);
                }
            }
        }
    }

    mod send_handle {
        use windows_sys::Win32::Foundation::HANDLE;

        pub(super) struct SendHandle(HANDLE);

        unsafe impl Send for SendHandle {}

        impl SendHandle {
            pub(super) fn new(handle: HANDLE) -> Self {
                Self(handle)
            }

            pub(super) fn raw(&self) -> HANDLE {
                self.0
            }
        }
    }

    use send_handle::SendHandle;

    pub(crate) struct IpcStream {
        handle: HANDLE,
        is_server: bool,
        read_timeout: Option<Duration>,
    }

    unsafe impl Send for IpcStream {}

    impl IpcStream {
        pub(crate) fn connect(addr: &str) -> Result<Self, AskpassError> {
            let wide: Vec<u16> = OsStr::new(addr)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            for _ in 0..20 {
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        std::ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        std::ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    if let Err(err) = verify_pipe_owner_sid(handle) {
                        unsafe {
                            CloseHandle(handle);
                        }
                        return Err(err);
                    }
                    return Ok(Self {
                        handle,
                        is_server: false,
                        read_timeout: None,
                    });
                }
                let err = unsafe { GetLastError() };
                if err == ERROR_PIPE_BUSY {
                    unsafe {
                        WaitNamedPipeW(wide.as_ptr(), 150);
                    }
                    continue;
                }
                return Err(io::Error::from_raw_os_error(err as i32).into());
            }

            Err(AskpassError::Ipc(format!(
                "timed out waiting for busy named pipe {addr}"
            )))
        }

        pub(crate) fn set_read_timeout(
            &mut self,
            timeout: Option<Duration>,
        ) -> Result<(), AskpassError> {
            self.read_timeout = timeout;
            Ok(())
        }
    }

    impl Read for IpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _event_guard = HandleGuard(event);

            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event;

            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut bytes_read = 0u32;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut bytes_read,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                return Ok(bytes_read as usize);
            }

            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                return Ok(0);
            }
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }

            let wait_ms = match self.read_timeout {
                Some(d) => d.as_millis().min((u32::MAX - 1) as u128) as u32,
                None => INFINITE,
            };

            let wait_rc = unsafe { WaitForSingleObject(event, wait_ms) };
            if wait_rc == WAIT_OBJECT_0 {
                let gor =
                    unsafe { GetOverlappedResult(self.handle, &overlapped, &mut bytes_read, 0) };
                if gor != 0 {
                    return Ok(bytes_read as usize);
                }
                let gerr = unsafe { GetLastError() };
                if gerr == ERROR_BROKEN_PIPE || gerr == ERROR_NO_DATA {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(gerr as i32));
            }

            // Cancel pending overlapped I/O and wait synchronously before `overlapped` and `buf`
            // go out of scope so the kernel cannot write into freed memory.
            unsafe {
                CancelIoEx(self.handle, &overlapped);
            }
            let mut cancelled_bytes = 0u32;
            let gor =
                unsafe { GetOverlappedResult(self.handle, &overlapped, &mut cancelled_bytes, 1) };
            if gor != 0 {
                return Ok(cancelled_bytes as usize);
            }
            let gerr = unsafe { GetLastError() };
            if gerr == ERROR_BROKEN_PIPE || gerr == ERROR_NO_DATA {
                return Ok(0);
            }
            if wait_rc == WAIT_TIMEOUT && gerr == ERROR_OPERATION_ABORTED {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "named pipe read timed out",
                ));
            }
            Err(io::Error::from_raw_os_error(gerr as i32))
        }
    }

    impl Write for IpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _event_guard = HandleGuard(event);

            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event;

            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    to_write,
                    &mut written,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                return Ok(written as usize);
            }

            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }

            let gor = unsafe { GetOverlappedResult(self.handle, &overlapped, &mut written, 1) };
            if gor == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            let ok = unsafe { FlushFileBuffers(self.handle) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for IpcStream {
        fn drop(&mut self) {
            unsafe {
                if self.is_server {
                    let _ = FlushFileBuffers(self.handle);
                    let _ = DisconnectNamedPipe(self.handle);
                }
                CloseHandle(self.handle);
            }
        }
    }

    pub(crate) struct IpcListener {
        rx: Receiver<Result<IpcStream, AskpassError>>,
        shutdown: Arc<AtomicBool>,
        shutdown_event: SendHandle,
        acceptor: Option<JoinHandle<()>>,
    }

    impl IpcListener {
        pub(crate) fn bind(addr: &str) -> Result<Self, AskpassError> {
            let first_pipe = PipeHandleGuard::new(create_user_only_pipe_instance(addr, true)?);
            let shutdown_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if shutdown_event.is_null() {
                return Err(io::Error::last_os_error().into());
            }

            let (tx, rx) = mpsc::channel();
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_bg = Arc::clone(&shutdown);
            let shutdown_event_bg = SendHandle::new(shutdown_event);
            let first_pipe_bg = SendHandle::new(first_pipe.into_raw());
            let addr_bg = addr.to_owned();

            let acceptor = thread::spawn(move || {
                let shutdown_event_bg = shutdown_event_bg;
                let first_pipe_bg = first_pipe_bg;
                let accept_event =
                    unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
                if accept_event.is_null() {
                    let err = io::Error::last_os_error();
                    let _guard = PipeHandleGuard::new(first_pipe_bg.raw());
                    let _ = tx.send(Err(err.into()));
                    return;
                }
                let _accept_event_guard = HandleGuard(accept_event);

                let mut current = PipeHandleGuard::new(first_pipe_bg.raw());
                loop {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }

                    unsafe {
                        let _ = ResetEvent(accept_event);
                    }
                    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
                    overlapped.hEvent = accept_event;

                    let connected_rc = unsafe { ConnectNamedPipe(current.handle, &mut overlapped) };
                    if connected_rc != 0 {
                        current.connected = true;
                    } else {
                        let err = unsafe { GetLastError() };
                        if err == ERROR_PIPE_CONNECTED {
                            current.connected = true;
                        } else if err == ERROR_IO_PENDING {
                            let handles = [shutdown_event_bg.raw(), accept_event];
                            let wait_rc =
                                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                            if wait_rc == WAIT_OBJECT_0 {
                                unsafe {
                                    CancelIoEx(current.handle, &overlapped);
                                }
                                let mut dummy = 0u32;
                                let gor = unsafe {
                                    GetOverlappedResult(current.handle, &overlapped, &mut dummy, 1)
                                };
                                if gor != 0 {
                                    current.connected = true;
                                }
                                break;
                            } else if wait_rc == WAIT_OBJECT_0 + 1 {
                                let mut dummy = 0u32;
                                let gor = unsafe {
                                    GetOverlappedResult(current.handle, &overlapped, &mut dummy, 0)
                                };
                                if gor == 0 {
                                    let code = unsafe { GetLastError() };
                                    if code == ERROR_NO_DATA {
                                        unsafe {
                                            let _ = DisconnectNamedPipe(current.handle);
                                        }
                                        continue;
                                    }
                                    let err = io::Error::from_raw_os_error(code as i32);
                                    let _ = tx.send(Err(err.into()));
                                    break;
                                }
                                current.connected = true;
                            } else {
                                let err = io::Error::last_os_error();
                                unsafe {
                                    CancelIoEx(current.handle, &overlapped);
                                }
                                let mut dummy = 0u32;
                                let gor = unsafe {
                                    GetOverlappedResult(current.handle, &overlapped, &mut dummy, 1)
                                };
                                if gor != 0 {
                                    current.connected = true;
                                }
                                let _ = tx.send(Err(err.into()));
                                break;
                            }
                        } else if err == ERROR_NO_DATA {
                            unsafe {
                                let _ = DisconnectNamedPipe(current.handle);
                            }
                            continue;
                        } else {
                            let _ = tx.send(Err(io::Error::from_raw_os_error(err as i32).into()));
                            break;
                        }
                    }

                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }

                    // Create the replacement listening instance BEFORE forwarding the accepted
                    // stream so concurrent callers never hit a transient 0-handle pipe gap.
                    let next = match create_user_only_pipe_instance(&addr_bg, false) {
                        Ok(h) => PipeHandleGuard::new(h),
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    };

                    let stream = IpcStream {
                        handle: current.into_raw(),
                        is_server: true,
                        read_timeout: None,
                    };
                    if tx.send(Ok(stream)).is_err() {
                        break;
                    }

                    current = next;
                }
            });

            Ok(Self {
                rx,
                shutdown,
                shutdown_event: SendHandle::new(shutdown_event),
                acceptor: Some(acceptor),
            })
        }

        pub(crate) fn accept_timeout(
            &self,
            timeout: Duration,
        ) -> Result<Option<IpcStream>, AskpassError> {
            match self.rx.recv_timeout(timeout) {
                Ok(Ok(stream)) => Ok(Some(stream)),
                Ok(Err(e)) => Err(e),
                Err(RecvTimeoutError::Timeout) => Ok(None),
                Err(RecvTimeoutError::Disconnected) => {
                    Err(AskpassError::Ipc("named pipe acceptor exited".to_owned()))
                }
            }
        }
    }

    impl Drop for IpcListener {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            unsafe {
                let _ = SetEvent(self.shutdown_event.raw());
            }
            if let Some(handle) = self.acceptor.take() {
                let _ = handle.join();
            }
            unsafe {
                CloseHandle(self.shutdown_event.raw());
            }
        }
    }

    pub(crate) fn ipc_addr_for_session(session_id: &str) -> Result<String, AskpassError> {
        Ok(format!(r"\\.\pipe\connmgr-{session_id}"))
    }

    fn verify_pipe_owner_sid(pipe_handle: HANDLE) -> Result<(), AskpassError> {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(AskpassError::PeerAuthFailed(
                    "OpenProcessToken failed when verifying named pipe owner".to_owned(),
                ));
            }
            let _token_guard = HandleGuard(token);

            let mut needed = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                return Err(AskpassError::PeerAuthFailed(
                    "GetTokenInformation size query failed when verifying named pipe owner"
                        .to_owned(),
                ));
            }

            let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
            let mut buf = vec![0u64; words];
            if GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            ) == 0
            {
                return Err(AskpassError::PeerAuthFailed(
                    "GetTokenInformation failed when verifying named pipe owner".to_owned(),
                ));
            }
            let token_user = std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>());

            let mut owner_sid: PSID = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let sec_status = GetSecurityInfo(
                pipe_handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            );
            struct SdGuard(PSECURITY_DESCRIPTOR);
            impl Drop for SdGuard {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        unsafe {
                            LocalFree(self.0 as HLOCAL);
                        }
                    }
                }
            }
            let _sd_guard = SdGuard(sd);

            if sec_status != ERROR_SUCCESS || owner_sid.is_null() {
                return Err(AskpassError::PeerAuthFailed(format!(
                    "GetSecurityInfo failed for named pipe owner ({sec_status})"
                )));
            }

            if EqualSid(owner_sid, token_user.User.Sid) == 0 {
                return Err(AskpassError::PeerAuthFailed(
                    "named pipe owner SID does not match current user SID".to_owned(),
                ));
            }
            Ok(())
        }
    }

    fn create_user_only_pipe_instance(
        addr: &str,
        first_instance: bool,
    ) -> Result<HANDLE, AskpassError> {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(AskpassError::PeerAuthFailed(
                    "OpenProcessToken failed when creating named pipe ACL".to_owned(),
                ));
            }
            let _token_guard = HandleGuard(token);

            let mut needed = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                return Err(AskpassError::PeerAuthFailed(
                    "GetTokenInformation size query failed".to_owned(),
                ));
            }

            let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
            let mut buf = vec![0u64; words];
            if GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            ) == 0
            {
                return Err(AskpassError::PeerAuthFailed(
                    "GetTokenInformation failed when querying current user SID".to_owned(),
                ));
            }

            let token_user = std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>());
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: FILE_ALL_ACCESS,
                grfAccessMode: SET_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: std::ptr::null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_USER,
                    ptstrName: token_user.User.Sid.cast(),
                },
            };

            let mut dacl: *mut ACL = std::ptr::null_mut();
            let acl_status = SetEntriesInAclW(1, &ea, std::ptr::null(), &mut dacl);
            if acl_status != ERROR_SUCCESS {
                return Err(AskpassError::PeerAuthFailed(format!(
                    "SetEntriesInAclW failed with code {acl_status}"
                )));
            }
            struct AclGuard(*mut ACL);
            impl Drop for AclGuard {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        unsafe {
                            LocalFree(self.0 as HLOCAL);
                        }
                    }
                }
            }
            let _dacl_guard = AclGuard(dacl);

            let mut sd: SECURITY_DESCRIPTOR = std::mem::zeroed();
            if InitializeSecurityDescriptor(
                (&mut sd as *mut SECURITY_DESCRIPTOR).cast(),
                SECURITY_DESCRIPTOR_REVISION,
            ) == 0
            {
                return Err(AskpassError::PeerAuthFailed(
                    "InitializeSecurityDescriptor failed".to_owned(),
                ));
            }
            if SetSecurityDescriptorDacl((&mut sd as *mut SECURITY_DESCRIPTOR).cast(), 1, dacl, 0)
                == 0
            {
                return Err(AskpassError::PeerAuthFailed(
                    "SetSecurityDescriptorDacl failed".to_owned(),
                ));
            }
            if SetSecurityDescriptorOwner(
                (&mut sd as *mut SECURITY_DESCRIPTOR).cast(),
                token_user.User.Sid,
                0,
            ) == 0
            {
                return Err(AskpassError::PeerAuthFailed(
                    "SetSecurityDescriptorOwner failed".to_owned(),
                ));
            }

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: (&mut sd as *mut SECURITY_DESCRIPTOR).cast(),
                bInheritHandle: 0,
            };

            let wide_name: Vec<u16> = OsStr::new(addr)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
            if first_instance {
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }

            let pipe = CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUF_SIZE,
                PIPE_BUF_SIZE,
                0,
                &sa,
            );
            if pipe == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error().into());
            }
            Ok(pipe)
        }
    }
}
