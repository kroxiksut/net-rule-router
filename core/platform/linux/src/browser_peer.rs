//! Linux browser peer verification, with a bounded isolated systemd query.
//!
//! The caller gets the same verified connection on which it may send a frame.
//! An unsupported kernel or systemd, a changed peer, or a failed worker rejects
//! the connection. This authenticates neither a browser nor an extension.
#![allow(unsafe_code)]

#[cfg(test)]
use std::io::Write;
use std::io::{self, Read};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(test)]
struct DeadlineStream {
    stream: UnixStream,
    deadline: Instant,
}

// Keep at most one outstanding launch per host process. A stalled spawn stays
// owned by its thread; once spawn returns the child is killed and reaped.
static LAUNCH_BUSY: AtomicBool = AtomicBool::new(false);

fn worker_slot_name() -> String {
    // SAFETY: getuid has no arguments or memory safety preconditions.
    let uid = unsafe { libc::getuid() };
    #[cfg(not(test))]
    {
        format!("nrr-peer-verifier-{uid}")
    }
    // Each nextest test is a separate process under the same UID.
    #[cfg(test)]
    {
        format!("nrr-peer-verifier-test-{uid}-{}", std::process::id())
    }
}

fn bounded_worker(mut cmd: Command, deadline: Instant) -> io::Result<Vec<u8>> {
    LAUNCH_BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| io::Error::other("worker already active"))?;
    // Abstract Unix addresses cannot be unlinked and rebound while held. The
    // limit is per UID and network namespace, not across network namespaces.
    let slot = (|| {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};
        let name = worker_slot_name();
        UnixListener::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes())?)
    })();
    let slot = match slot {
        Ok(slot) => slot,
        Err(error) => {
            LAUNCH_BUSY.store(false, Ordering::Release);
            return Err(error);
        }
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if let Err(error) = std::thread::Builder::new()
        .name("peer-verifier".into())
        .spawn(move || {
            let _slot = slot;
            struct Release;
            impl Drop for Release {
                fn drop(&mut self) {
                    LAUNCH_BUSY.store(false, Ordering::Release);
                }
            }
            let _release = Release;
            let result = (|| {
                let mut child = cmd.spawn()?;
                loop {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "worker timeout"));
                    }
                    let status = match child.try_wait() {
                        Ok(status) => status,
                        Err(error) => {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(error);
                        }
                    };
                    if let Some(status) = status {
                        let mut response = Vec::new();
                        if let Some(output) = child.stdout.take() {
                            // SAFETY: output owns a live pipe; fcntl does not retain pointers.
                            let flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFL) };
                            // SAFETY: the same owned pipe receives valid status flags.
                            if flags < 0
                                || unsafe {
                                    libc::fcntl(
                                        output.as_raw_fd(),
                                        libc::F_SETFL,
                                        flags | libc::O_NONBLOCK,
                                    )
                                } < 0
                            {
                                return Err(io::Error::last_os_error());
                            }
                            output.take(32).read_to_end(&mut response)?;
                        }
                        return if status.success() {
                            Ok(response)
                        } else {
                            Err(io::Error::other("worker failed"))
                        };
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            })();
            let _ = tx.send(result);
        })
    {
        LAUNCH_BUSY.store(false, Ordering::Release);
        return Err(error);
    }
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(io::ErrorKind::TimedOut)?;
    rx.recv_timeout(remaining).map_err(|error| match error {
        std::sync::mpsc::RecvTimeoutError::Timeout => {
            io::Error::new(io::ErrorKind::TimedOut, "worker timeout")
        }
        std::sync::mpsc::RecvTimeoutError::Disconnected => io::Error::other("worker stopped"),
    })?
}

#[cfg(test)]
impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

#[cfg(test)]
impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        let count = self.stream.read(buf)?;
        self.remaining()?;
        Ok(count)
    }
}

#[cfg(test)]
impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        let count = self.stream.write(buf)?;
        self.remaining()?;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()?;
        self.remaining().map(|_| ())
    }
}

fn peer_cred(stream: &UnixStream) -> io::Result<(i32, u32, u32)> {
    // SAFETY: ucred is a plain C integer structure; zero is a valid initial value.
    let mut cred: libc::ucred = unsafe { zeroed() };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: both output pointers refer to writable values of the specified sizes.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != size_of::<libc::ucred>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((cred.pid, cred.uid, cred.gid))
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    Ok(peer_cred(stream)?.1)
}

fn release_service_socket(stream: UnixStream) {
    drop(stream);
}

fn connect_service(path: &str) -> io::Result<UnixStream> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    socket.connect(&socket2::SockAddr::unix(path)?)?;
    socket.set_nonblocking(false)?;
    let fd: OwnedFd = socket.into();
    Ok(UnixStream::from(fd))
}

#[derive(Debug)]
struct PeerPidfdUnsupported;

impl std::fmt::Display for PeerPidfdUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SO_PEERPIDFD unavailable")
    }
}

impl std::error::Error for PeerPidfdUnsupported {}

/// Whether this error came specifically from an unsupported SO_PEERPIDFD.
pub fn is_peer_pidfd_unsupported(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<PeerPidfdUnsupported>())
}

fn classify_peer_pidfd_error(error: io::Error) -> io::Error {
    if error.raw_os_error() == Some(libc::ENOPROTOOPT) {
        io::Error::new(io::ErrorKind::Unsupported, PeerPidfdUnsupported)
    } else {
        error
    }
}

fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut fd = -1_i32;
    let mut size = size_of::<i32>() as libc::socklen_t;
    // SAFETY: both output pointers refer to writable values of the specified sizes.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut fd as *mut i32).cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(classify_peer_pidfd_error(io::Error::last_os_error()));
    }
    if fd < 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: a successful SO_PEERPIDFD call returned a new owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if size as usize != size_of::<i32>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(fd)
}

fn live(pidfd: &OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: p is one initialized pollfd and the zero timeout cannot block.
    unsafe { libc::poll(&mut p, 1, 0) == 0 }
}

fn same_verified_peer(stream: &UnixStream, expected: (i32, u32, u32), pidfd: &OwnedFd) -> bool {
    peer_cred(stream).ok() == Some(expected) && live(pidfd)
}

fn worker(bus_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    // The worker receives only a pidfd, never the connected service socket.
    // SAFETY: duplicate stdin into a new owned descriptor; no ownership of
    // the process's standard input is assumed by this library function.
    let duplicate = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fcntl returned a fresh descriptor owned by this process.
    let pidfd = unsafe { OwnedFd::from_raw_fd(duplicate) };
    if !live(&pidfd) {
        return Err("service peer exited".into());
    }
    let bus = UnixStream::connect(bus_path)?;
    if peer_uid(&bus)? != 0 {
        return Err("untrusted bus uid".into());
    }
    zbus::block_on(async {
        let connection = zbus::connection::Builder::unix_stream(bus).build().await?;
        let owner = connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetNameOwner",
                &("org.freedesktop.systemd1",),
            )
            .await?;
        let owner: String = owner.body().deserialize()?;
        if !owner.starts_with(':') {
            return Err("invalid unique owner".into());
        }
        let uid = connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetConnectionUnixUser",
                &(owner.as_str(),),
            )
            .await?;
        let uid: u32 = uid.body().deserialize()?;
        if uid != 0 {
            return Err("untrusted systemd owner".into());
        }
        let reply = connection
            .call_method(
                Some(owner.as_str()),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "GetUnitByPIDFD",
                &(zbus::Fd::from(pidfd.as_fd()),),
            )
            .await?;
        if reply.header().sender().map(|name| name.as_str()) != Some(owner.as_str()) {
            return Err("wrong sender".into());
        }
        let (_path, unit, invocation): (zbus::OwnedObjectPath, String, Vec<u8>) =
            reply.body().deserialize()?;
        let current = connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetNameOwner",
                &("org.freedesktop.systemd1",),
            )
            .await?;
        let current: String = current.body().deserialize()?;
        if current != owner {
            return Err("systemd bus owner changed".into());
        }
        if unit != nrr_shared::product_identity::SYSTEMD_UNIT_NAME
            || invocation.len() != 16
            || !live(&pidfd)
        {
            return Err("untrusted service unit".into());
        }
        println!("verified");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

/// A checked connection and a pinned peer whose lifetime must cover I/O.
pub struct VerifiedPeer {
    stream: UnixStream,
    pidfd: OwnedFd,
}

/// A pinned service process; a dead peer must never receive a new frame.
pub struct PeerLease(OwnedFd);

impl PeerLease {
    /// Return false once the verified process has exited.
    pub fn is_alive(&self) -> bool {
        live(&self.0)
    }
}

impl VerifiedPeer {
    /// Keep the returned lease alive while using the returned stream.
    pub fn into_parts(self) -> (UnixStream, PeerLease) {
        (self.stream, PeerLease(self.pidfd))
    }
}

fn parent(
    stream: UnixStream,
    service_path: &str,
    deadline: Instant,
) -> Result<VerifiedPeer, Box<dyn std::error::Error>> {
    // Both connections are nonblocking; no bytes are sent before identity is checked.
    // SAFETY: stream owns a live descriptor and F_GETFD has no pointer argument.
    let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err("service socket may leak to worker".into());
    }
    let original_cred = peer_cred(&stream)?;
    if original_cred.1 != 0 {
        return Err("untrusted service uid".into());
    }
    let pidfd = peer_pidfd(&stream)?;
    if !live(&pidfd) {
        return Err("service peer exited".into());
    }
    let input = pidfd.try_clone()?;
    // Close the socket before spawning. CLOEXEC does not close it in pre-exec.
    release_service_socket(stream);
    // /proc/self/exe resolves in the child before exec, pinning this running
    // executable's inode instead of reopening its replaceable original path.
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("--nrr-browser-peer-worker")
        .env_clear()
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: the child performs only async-signal-safe setrlimit calls before exec.
    unsafe {
        cmd.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 64 * 1024 * 1024,
                rlim_max: 64 * 1024 * 1024,
            };
            if libc::setrlimit(libc::RLIMIT_AS, &limit) != 0 {
                return Err(io::Error::last_os_error());
            }
            let core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &core) != 0 {
                return Err(io::Error::last_os_error());
            }
            let files = libc::rlimit {
                rlim_cur: 32,
                rlim_max: 32,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &files) != 0 {
                return Err(io::Error::last_os_error());
            }
            let cpu = libc::rlimit {
                rlim_cur: 2,
                rlim_max: 2,
            };
            if libc::setrlimit(libc::RLIMIT_CPU, &cpu) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let response = bounded_worker(cmd, deadline)?;
    if response != b"verified\n" || !live(&pidfd) {
        return Err("worker rejected service".into());
    }
    let stream = connect_service(service_path)?;
    // The pinned original process must still be alive and own this connection.
    if !same_verified_peer(&stream, original_cred, &pidfd) {
        return Err("service peer changed".into());
    }
    if Instant::now() >= deadline {
        return Err("verification deadline".into());
    }
    Ok(VerifiedPeer { stream, pidfd })
}

/// Open the real service endpoint only after checking its connected peer.
pub fn connect_verified(deadline: Instant) -> io::Result<VerifiedPeer> {
    connect_verified_at(
        nrr_shared::ipc_transport::SERVICE_ENDPOINT_ADDRESS,
        deadline,
    )
}

fn parent_error(error: Box<dyn std::error::Error>) -> io::Error {
    if error
        .downcast_ref::<io::Error>()
        .is_some_and(is_peer_pidfd_unsupported)
    {
        io::Error::new(io::ErrorKind::Unsupported, PeerPidfdUnsupported)
    } else {
        io::Error::other(error.to_string())
    }
}

fn connect_verified_at(service_path: &str, deadline: Instant) -> io::Result<VerifiedPeer> {
    // Only the initial endpoint-open error may indicate endpoint absence.
    let stream = connect_service(service_path)?;
    parent(stream, service_path, deadline).map_err(parent_error)
}

/// Entry point for the isolated helper, invoked only by the native host.
pub fn run_worker() -> bool {
    worker("/run/dbus/system_bus_socket").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    static TEST_WORKER_SLOT: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn only_the_peer_pidfd_marker_reports_unsupported() {
        let marked = classify_peer_pidfd_error(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
        assert!(is_peer_pidfd_unsupported(&marked));
        assert!(!is_peer_pidfd_unsupported(&io::Error::from_raw_os_error(
            libc::ENOPROTOOPT
        )));
        assert!(!is_peer_pidfd_unsupported(&classify_peer_pidfd_error(
            io::Error::from_raw_os_error(libc::EACCES)
        )));
        assert!(!is_peer_pidfd_unsupported(&io::Error::other(
            "worker failed"
        )));
        let absent = parent_error(Box::new(io::Error::from(io::ErrorKind::NotFound)));
        assert_eq!(absent.kind(), io::ErrorKind::Other);
        let unrelated = parent_error(Box::new(io::Error::from_raw_os_error(libc::ENOPROTOOPT)));
        assert_eq!(unrelated.kind(), io::ErrorKind::Other);
        assert!(!is_peer_pidfd_unsupported(&unrelated));
        assert!(is_peer_pidfd_unsupported(&parent_error(Box::new(marked))));
    }

    #[test]
    fn fake_local_listener_receives_no_protocol_bytes() {
        let _serial = TEST_WORKER_SLOT.lock().expect("test slot");
        use std::os::unix::net::UnixListener;
        let directory = tempfile::tempdir().expect("test directory");
        let path = directory.path().join("service.sock");
        let listener = UnixListener::bind(&path).expect("fake listener");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("fake connection");
            let mut received = Vec::new();
            stream.read_to_end(&mut received).expect("read fake");
            received.len()
        });
        let result = connect_verified_at(
            path.to_str().expect("test path"),
            Instant::now() + Duration::from_secs(2),
        );
        assert!(result.is_err(), "unmanaged fake was accepted");
        assert_eq!(
            server.join().expect("fake finished"),
            0,
            "fake received protocol bytes"
        );
    }

    #[test]
    fn oversized_dbus_header_is_rejected_before_body_allocation() {
        for endian in [b'l', b'B'] {
            let mut header = [0_u8; 16];
            header[..4].copy_from_slice(&[endian, 2, 1, 1]);
            let encode = |n: u32| {
                if endian == b'l' {
                    n.to_le_bytes()
                } else {
                    n.to_be_bytes()
                }
            };
            header[8..12].copy_from_slice(&encode(1));
            for (body, fields) in [(64 * 1024, 0), (0, 64 * 1024), (u32::MAX, 0)] {
                header[4..8].copy_from_slice(&encode(body));
                header[12..16].copy_from_slice(&encode(fields));
                assert!(
                    zbus::message::PrimaryHeader::parse_with_len(&header).is_err(),
                    "oversized frame was accepted"
                );
            }
        }
    }

    #[test]
    fn exited_peer_is_not_accepted_even_when_cached_credentials_match() {
        use std::io::BufRead;
        let path = std::env::temp_dir().join(format!("nrr-peer-exit-{}.sock", std::process::id()));
        let mut fake = Command::new("python3").args(["-u", "-c", "import os,socket,sys; p=sys.argv[1]; s=socket.socket(socket.AF_UNIX); s.bind(p); s.listen(); print('ready',flush=True); c,_=s.accept(); sys.stdin.readline(); c.close(); s.close(); os.unlink(p)"])
            .arg(&path).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("fake server");
        let mut output = std::io::BufReader::new(fake.stdout.take().expect("fake stdout"));
        let mut line = String::new();
        output.read_line(&mut line).expect("fake ready");
        assert_eq!(line.trim(), "ready");
        let stream = UnixStream::connect(&path).expect("connect fake");
        let cred = peer_cred(&stream).expect("peer cred");
        let pidfd = peer_pidfd(&stream).expect("peer pidfd");
        fake.stdin
            .take()
            .expect("fake stdin")
            .write_all(b"exit\n")
            .expect("signal exit");
        assert!(fake.wait().expect("fake exited").success());
        assert!(
            !same_verified_peer(&stream, cred, &pidfd),
            "dead peer accepted"
        );
    }

    #[test]
    fn replacement_process_receives_no_bytes_after_verification() {
        use std::io::BufRead;
        let (original, _peer) = UnixStream::pair().expect("original socket");
        let cred = peer_cred(&original).expect("original credentials");
        let pidfd = peer_pidfd(&original).expect("original pidfd");
        release_service_socket(original);
        let path =
            std::env::temp_dir().join(format!("nrr-peer-replace-{}.sock", std::process::id()));
        let mut fake = Command::new("python3").args(["-u", "-c", "import os,socket,sys; p=sys.argv[1]; s=socket.socket(socket.AF_UNIX); s.bind(p); s.listen(); print('ready',flush=True); c,_=s.accept(); c.settimeout(3); print(len(c.recv(16)),flush=True); c.close(); s.close(); os.unlink(p)"])
            .arg(&path).stdout(Stdio::piped()).spawn().expect("fake server");
        let mut output = std::io::BufReader::new(fake.stdout.take().expect("fake stdout"));
        let mut line = String::new();
        output.read_line(&mut line).expect("fake ready");
        assert_eq!(line.trim(), "ready");
        let stream = UnixStream::connect(&path).expect("connect fake");
        assert!(
            !same_verified_peer(&stream, cred, &pidfd),
            "replaced peer accepted"
        );
        drop(stream);
        line.clear();
        output.read_line(&mut line).expect("fake byte count");
        assert_eq!(line.trim(), "0", "replacement received bytes");
        assert!(fake.wait().expect("fake exited").success());
    }

    #[test]
    fn verifier_pre_exec_must_not_inherit_the_service_socket() {
        let _serial = TEST_WORKER_SLOT.lock().expect("test slot");
        let (service, _peer) = UnixStream::pair().expect("service socket");
        let service_fd = service.as_raw_fd();
        let mut original: libc::stat = unsafe { zeroed() };
        assert_eq!(unsafe { libc::fstat(service_fd, &mut original) }, 0);
        let (device, inode) = (original.st_dev, original.st_ino);
        release_service_socket(service);
        let mut command = Command::new("/bin/true");
        unsafe {
            command.pre_exec(move || {
                let mut observed: libc::stat = zeroed();
                if libc::fstat(service_fd, &mut observed) == 0
                    && observed.st_dev == device
                    && observed.st_ino == inode
                {
                    return Err(io::Error::other("service socket inherited before exec"));
                }
                Ok(())
            });
        }
        bounded_worker(command, Instant::now() + Duration::from_secs(2))
            .expect("verifier must launch without inheriting the service socket");
    }

    #[test]
    fn another_process_holding_the_worker_slot_denies_a_new_launch() {
        let _serial = TEST_WORKER_SLOT.lock().expect("test slot");
        use std::io::BufRead;
        let mut holder = Command::new("python3").args(["-c", "import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind('\\0'+sys.argv[1]); print('ready',flush=True); time.sleep(3)"])
            .arg(worker_slot_name())
            .stdout(Stdio::piped()).spawn().expect("start other process");
        let mut ready = String::new();
        std::io::BufReader::new(holder.stdout.take().expect("holder stdout"))
            .read_line(&mut ready)
            .expect("wait for slot");
        assert_eq!(ready.trim(), "ready");
        let result = bounded_worker(
            Command::new("/bin/true"),
            Instant::now() + Duration::from_secs(1),
        );
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!(
            result
                .expect_err("the other process owns the worker slot")
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }

    #[test]
    fn inherited_stdout_cannot_hold_the_worker_slot_after_parent_exit() {
        let _serial = TEST_WORKER_SLOT.lock().expect("test slot");
        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 1 & printf 'verified\\n'"])
            .stdout(Stdio::piped())
            // The orphan retains stdout for this test. Do not let it retain
            // the test runner's stderr pipe as well.
            .stderr(Stdio::null());
        let deadline = Instant::now() + Duration::from_millis(100);
        let _ = bounded_worker(command, deadline);
        let until = Instant::now() + Duration::from_millis(300);
        while LAUNCH_BUSY.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !LAUNCH_BUSY.load(Ordering::Acquire),
            "inherited stdout kept the worker slot occupied"
        );
    }

    #[test]
    fn slow_drip_cannot_extend_response_deadline() {
        let (client, mut server) = UnixStream::pair().expect("socket pair");
        let _sender = std::thread::spawn(move || {
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(25));
                if server.write_all(b"x").is_err() {
                    break;
                }
            }
        });
        let start = Instant::now();
        let mut client = DeadlineStream {
            stream: client,
            deadline: start + Duration::from_millis(80),
        };
        let mut bytes = [0; 10];
        let result = client.read_exact(&mut bytes);
        assert!(
            result.is_err() && start.elapsed() < Duration::from_millis(200),
            "slow stream exceeded total deadline"
        );
    }

    #[test]
    fn stalled_exec_must_not_hold_the_caller_past_deadline() {
        let _serial = TEST_WORKER_SLOT.lock().expect("test slot");
        let start = Instant::now();
        let mut command = Command::new("/bin/true");
        // Simulates a child stalled before exec; nanosleep is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                let delay = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 250_000_000,
                };
                libc::nanosleep(&delay, std::ptr::null_mut());
                Ok(())
            });
        }
        let result = bounded_worker(command, start + Duration::from_millis(80));
        assert!(matches!(result, Err(ref e) if e.kind() == io::ErrorKind::TimedOut));
        assert!(
            start.elapsed() < Duration::from_millis(180),
            "spawn waited for stalled pre-exec child"
        );
        let second = bounded_worker(
            Command::new("/bin/true"),
            Instant::now() + Duration::from_secs(1),
        );
        assert!(
            second.is_err(),
            "a second launch was accepted while spawn was stalled"
        );
        let until = Instant::now() + Duration::from_secs(2);
        while LAUNCH_BUSY.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !LAUNCH_BUSY.load(Ordering::Acquire),
            "late child was not reaped"
        );
    }
}
