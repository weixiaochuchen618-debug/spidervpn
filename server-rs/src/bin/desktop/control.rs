//! The SSH entry point forwards manager actions to the running pairing process.
//! An abstract Unix socket belongs to this Linux network namespace and disappears
//! when the listener exits. Both ends check the kernel's peer credentials.
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

const NAME: &[u8] = b"spidervpn-desktop-pair-v1";
const MAX_REQUEST: usize = 1024;
const MAX_REPLY: usize = 131_072;

fn check_peer(stream: &UnixStream) -> io::Result<()> {
    let mut cred = libc::ucred { pid: 0, uid: !0, gid: !0 };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SO_PEERCRED returns the identity at bind/connect time.
    let result = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
        (&mut cred as *mut libc::ucred).cast(), &mut len) };
    if result != 0 { return Err(io::Error::last_os_error()); }
    if len as usize != size_of::<libc::ucred>() || cred.uid != 0 || cred.pid <= 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))
}

fn read_message(stream: &UnixStream, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    stream.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit { return Err(io::Error::from(io::ErrorKind::InvalidData)); }
    Ok(bytes)
}

pub(super) fn client(args: &[OsString]) -> io::Result<()> {
    if args.first().and_then(|a| a.to_str()) == Some("desktop-create") && io::stdout().is_terminal() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let args = args.iter().map(|v| v.to_str().ok_or(io::ErrorKind::InvalidInput))
        .collect::<Result<Vec<_>, _>>()?;
    let request = serde_json::to_vec(&args)?;
    if request.len() > MAX_REQUEST { return Err(io::Error::from(io::ErrorKind::InvalidInput)); }
    let mut stream = UnixStream::connect_addr(&SocketAddr::from_abstract_name(NAME)?)?;
    check_peer(&stream)?;
    stream.write_all(&request)?;
    stream.shutdown(Shutdown::Write)?;
    let bytes = read_message(&stream, MAX_REPLY)?;
    let value: Value = serde_json::from_slice(&bytes)?;
    if !value.get("ok").is_some_and(Value::is_boolean) {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    out.write_all(b"\n")
}

pub(super) struct Control(UnixListener);

impl Control {
    pub(super) fn bind() -> io::Result<Self> {
        let listener = UnixListener::bind_addr(&SocketAddr::from_abstract_name(NAME)?)?;
        listener.set_nonblocking(true)?;
        Ok(Self(listener))
    }

    pub(super) fn run(self, stop: &AtomicBool, command: impl Fn(&[String]) -> Value) -> io::Result<()> {
        while !stop.load(Ordering::Acquire) {
            match self.0.accept() {
                Ok((stream, _)) => { let _ = Self::handle(stream, &command); }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => { stop.store(true, Ordering::Release); return Err(e); }
            }
        }
        Ok(())
    }

    fn handle(mut stream: UnixStream, command: &impl Fn(&[String]) -> Value) -> io::Result<()> {
        check_peer(&stream)?;
        let request = read_message(&stream, MAX_REQUEST)?;
        let value = match serde_json::from_slice::<Vec<String>>(&request) {
            Ok(args) if (1..=3).contains(&args.len()) => command(&args),
            _ => json!({"ok":false,"code":"InvalidRequest"}),
        };
        let reply = Zeroizing::new(serde_json::to_vec(&value)?);
        if reply.len() > MAX_REPLY { return Err(io::Error::from(io::ErrorKind::InvalidData)); }
        stream.write_all(&reply)?;
        stream.shutdown(Shutdown::Write)
    }
}
