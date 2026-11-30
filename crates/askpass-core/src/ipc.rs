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
            &self,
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
        CloseHandle, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_SUCCESS, GENERIC_READ,
        GENERIC_WRITE, GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID,
        TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, GetTokenInformation, InitializeSecurityDescriptor, NO_INHERITANCE,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl,
        SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::AskpassError;

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const PIPE_BUF_SIZE: u32 = 65_536;

    pub(crate) struct IpcStream {
        handle: HANDLE,
        is_server: bool,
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
                        0,
                        std::ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    return Ok(Self {
                        handle,
                        is_server: false,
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
            &self,
            _timeout: Option<Duration>,
        ) -> Result<(), AskpassError> {
            Ok(())
        }
    }

    impl Read for IpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut bytes_read = 0u32;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut bytes_read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(109) {
                    // ERROR_BROKEN_PIPE => EOF
                    return Ok(0);
                }
                return Err(err);
            }
            Ok(bytes_read as usize)
        }
    }

    impl Write for IpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    to_write,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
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
        addr: String,
        rx: Receiver<Result<IpcStream, AskpassError>>,
        shutdown: Arc<AtomicBool>,
        acceptor: Option<JoinHandle<()>>,
    }

    impl IpcListener {
        pub(crate) fn bind(addr: &str) -> Result<Self, AskpassError> {
            let first_pipe = create_user_only_pipe_instance(addr, true)?;
            let (tx, rx) = mpsc::channel();
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_bg = Arc::clone(&shutdown);
            let addr_bg = addr.to_owned();

            let acceptor = thread::spawn(move || {
                let mut current = SendHandle(first_pipe);
                loop {
                    let connected = unsafe { ConnectNamedPipe(current.0, std::ptr::null_mut()) };
                    let ok = if connected != 0 {
                        true
                    } else {
                        unsafe { GetLastError() == ERROR_PIPE_CONNECTED }
                    };

                    if shutdown_bg.load(Ordering::Acquire) {
                        unsafe {
                            if ok {
                                let _ = DisconnectNamedPipe(current.0);
                            }
                            CloseHandle(current.0);
                        }
                        break;
                    }

                    if !ok {
                        let err = io::Error::last_os_error();
                        unsafe { CloseHandle(current.0) };
                        let _ = tx.send(Err(err.into()));
                        break;
                    }

                    let stream = IpcStream {
                        handle: current.0,
                        is_server: true,
                    };
                    if tx.send(Ok(stream)).is_err() {
                        break;
                    }

                    match create_user_only_pipe_instance(&addr_bg, false) {
                        Ok(next) => current = SendHandle(next),
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
            });

            Ok(Self {
                addr: addr.to_owned(),
                rx,
                shutdown,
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
            let wide: Vec<u16> = OsStr::new(&self.addr)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let poke = CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if poke != INVALID_HANDLE_VALUE {
                    CloseHandle(poke);
                }
            }
            if let Some(handle) = self.acceptor.take() {
                let _ = handle.join();
            }
        }
    }

    struct SendHandle(HANDLE);
    unsafe impl Send for SendHandle {}

    pub(crate) fn ipc_addr_for_session(session_id: &str) -> Result<String, AskpassError> {
        Ok(format!(r"\\.\pipe\connmgr-{session_id}"))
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
            struct HandleGuard(HANDLE);
            impl Drop for HandleGuard {
                fn drop(&mut self) {
                    unsafe {
                        CloseHandle(self.0);
                    }
                }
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
            let mut open_mode = PIPE_ACCESS_DUPLEX;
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
