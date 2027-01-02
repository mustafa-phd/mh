//! Shared Linux `epoll`, `SO_REUSEPORT` listener, and O(1) `ConnSlab` utilities used by `httpbin_mh` and `e2e_bench`.

pub use crate::conn_slab::ConnSlab;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{FromRawFd, RawFd};

pub const EPOLL_CLOEXEC: i32 = 0x80000;
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;

const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const SOCK_STREAM: i32 = 1;
const SOCK_NONBLOCK: i32 = 0x800;
const SOCK_CLOEXEC: i32 = 0x80000;
const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_ERROR: i32 = 4;
const SO_REUSEPORT: i32 = 15;
const IPPROTO_TCP: i32 = 6;
const TCP_NODELAY: i32 = 1;
const EINPROGRESS: i32 = 115;
const EINTR: i32 = 4;
const LISTEN_BACKLOG: i32 = 1024;

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

unsafe extern "C" {
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
    fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const std::ffi::c_void, optlen: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut std::ffi::c_void, optlen: *mut u32) -> i32;
    fn bind(fd: i32, addr: *const std::ffi::c_void, addrlen: u32) -> i32;
    fn connect(fd: i32, addr: *const std::ffi::c_void, addrlen: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn close(fd: i32) -> i32;
}

/// Initiates a non-blocking TCP connection with `TCP_NODELAY` set.
///
/// Returns `(stream, true)` if the connection completed immediately, or `(stream, false)` if the
/// handshake is in progress (`EINPROGRESS`/`EINTR`) and the caller should await `EPOLLOUT` and
/// verify completion with [`check_socket_error`].
pub fn connect_nonblocking(addr: SocketAddr) -> io::Result<(TcpStream, bool)> {
    let domain = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    // SAFETY: `socket` takes integer constants (`AF_INET`/`AF_INET6`, `SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC`, 0)
    // with no pointer arguments; a non-negative return value is a newly created owned socket fd.
    let fd = unsafe { socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: i32 = 1;
    // SAFETY: `fd` is a valid open TCP socket fd; `&one` points to an initialized `i32` of size 4.
    let _ = unsafe { setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (&raw const one).cast(), std::mem::size_of::<i32>() as u32) };
    let conn_rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = SockAddrIn { sin_family: AF_INET as u16, sin_port: v4.port().to_be(), sin_addr: u32::from_ne_bytes(v4.ip().octets()), sin_zero: [0u8; 8] };
            // SAFETY: `fd` is a valid open IPv4 socket fd; `&sa` is an initialized `sockaddr_in`
            // with exact byte size `size_of::<SockAddrIn>()` valid for the duration of `connect`.
            unsafe { connect(fd, (&raw const sa).cast(), std::mem::size_of::<SockAddrIn>() as u32) }
        }
        SocketAddr::V6(v6) => {
            let sa = SockAddrIn6 { sin6_family: AF_INET6 as u16, sin6_port: v6.port().to_be(), sin6_flowinfo: v6.flowinfo().to_be(), sin6_addr: v6.ip().octets(), sin6_scope_id: v6.scope_id() };
            // SAFETY: `fd` is a valid open IPv6 socket fd; `&sa` is an initialized `sockaddr_in6`
            // with exact byte size `size_of::<SockAddrIn6>()` valid for the duration of `connect`.
            unsafe { connect(fd, (&raw const sa).cast(), std::mem::size_of::<SockAddrIn6>() as u32) }
        }
    };
    if conn_rc == 0 {
        // SAFETY: `fd` is a valid, connected non-blocking TCP socket fd uniquely owned here;
        // ownership is transferred exactly once to `TcpStream`.
        return Ok((unsafe { TcpStream::from_raw_fd(fd) }, true));
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(EINPROGRESS | EINTR)) {
        // SAFETY: `fd` is a valid, connecting non-blocking TCP socket fd uniquely owned here;
        // ownership is transferred exactly once to `TcpStream`.
        return Ok((unsafe { TcpStream::from_raw_fd(fd) }, false));
    }
    // SAFETY: `fd` is uniquely owned here and not yet transferred to `TcpStream`; close once on error.
    let _ = unsafe { close(fd) };
    Err(err)
}

/// Queries `SO_ERROR` on `fd` to verify completion of an asynchronous non-blocking `connect`.
pub fn check_socket_error(fd: RawFd) -> io::Result<()> {
    let mut so_err: i32 = 0;
    let mut len: u32 = std::mem::size_of::<i32>() as u32;
    // SAFETY: `so_err` and `len` are valid initialized stack variables with exact byte size `len`
    // for the duration of `getsockopt(SOL_SOCKET, SO_ERROR)`, and the kernel validates `fd`.
    let rc = unsafe { getsockopt(fd, SOL_SOCKET, SO_ERROR, (&raw mut so_err).cast(), &raw mut len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if so_err != 0 {
        return Err(io::Error::from_raw_os_error(so_err));
    }
    Ok(())
}

/// Binds a TCP listener with `SO_REUSEADDR` and `SO_REUSEPORT` for multi-worker epoll scaling.
pub fn bind_reuseport_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    // SAFETY: `socket` takes integer constants (`AF_INET`/`AF_INET6`, `SOCK_STREAM | SOCK_CLOEXEC`, 0)
    // with no pointer arguments; a non-negative return value is a newly created owned socket fd.
    let fd = unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: i32 = 1;
    for opt in [SO_REUSEADDR, SO_REUSEPORT] {
        // SAFETY: `fd` is a valid open socket fd; `&one` points to an initialized `i32` of size 4
        // valid for the duration of the `setsockopt` call.
        let rc = unsafe { setsockopt(fd, SOL_SOCKET, opt, (&raw const one).cast(), std::mem::size_of::<i32>() as u32) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `fd` is uniquely owned here and not yet transferred to `TcpListener`; close once on error.
            let _ = unsafe { close(fd) };
            return Err(err);
        }
    }
    let bind_rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = SockAddrIn { sin_family: AF_INET as u16, sin_port: v4.port().to_be(), sin_addr: u32::from_ne_bytes(v4.ip().octets()), sin_zero: [0u8; 8] };
            // SAFETY: `fd` is a valid open IPv4 socket fd; `&sa` is an initialized `sockaddr_in`
            // with exact byte size `size_of::<SockAddrIn>()` valid for the duration of `bind`.
            unsafe { bind(fd, (&raw const sa).cast(), std::mem::size_of::<SockAddrIn>() as u32) }
        }
        SocketAddr::V6(v6) => {
            let sa = SockAddrIn6 { sin6_family: AF_INET6 as u16, sin6_port: v6.port().to_be(), sin6_flowinfo: v6.flowinfo().to_be(), sin6_addr: v6.ip().octets(), sin6_scope_id: v6.scope_id() };
            // SAFETY: `fd` is a valid open IPv6 socket fd; `&sa` is an initialized `sockaddr_in6`
            // with exact byte size `size_of::<SockAddrIn6>()` valid for the duration of `bind`.
            unsafe { bind(fd, (&raw const sa).cast(), std::mem::size_of::<SockAddrIn6>() as u32) }
        }
    };
    if bind_rc < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `fd` is uniquely owned here and not yet transferred to `TcpListener`; close once on error.
        let _ = unsafe { close(fd) };
        return Err(err);
    }
    // SAFETY: `fd` is a valid bound TCP socket fd; `listen` takes only integer arguments.
    let listen_rc = unsafe { listen(fd, LISTEN_BACKLOG) };
    if listen_rc < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `fd` is uniquely owned here and not yet transferred to `TcpListener`; close once on error.
        let _ = unsafe { close(fd) };
        return Err(err);
    }
    // SAFETY: `fd` is a valid, bound, listening TCP socket fd uniquely owned by this function;
    // ownership is transferred exactly once to `TcpListener`.
    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

/// Owned Linux `epoll` file descriptor wrapper.
pub struct Epoll {
    fd: RawFd,
}

impl Epoll {
    pub fn new() -> io::Result<Self> {
        // SAFETY: `epoll_create1(EPOLL_CLOEXEC)` is a Linux syscall taking only an integer
        // flags bitmask with no pointer arguments; a non-negative return value is a newly
        // allocated, uniquely owned epoll fd that `Epoll::drop` will close.
        let fd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { fd })
        }
    }

    pub fn add(&self, target: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut ev = EpollEvent { events, data: token };
        // SAFETY: `self.fd` is a valid owned epoll fd; `&mut ev` points to a fully
        // initialized, ABI-compatible `EpollEvent` (matching Linux `struct epoll_event`)
        // valid for the duration of `epoll_ctl(EPOLL_CTL_ADD)`, and the kernel validates `target`.
        let rc = unsafe { epoll_ctl(self.fd, EPOLL_CTL_ADD, target, &raw mut ev) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn modify(&self, target: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut ev = EpollEvent { events, data: token };
        // SAFETY: `self.fd` is a valid owned epoll fd; `&mut ev` points to a fully
        // initialized, ABI-compatible `EpollEvent` (matching Linux `struct epoll_event`)
        // valid for the duration of `epoll_ctl(EPOLL_CTL_MOD)`, and the kernel validates `target`.
        let rc = unsafe { epoll_ctl(self.fd, EPOLL_CTL_MOD, target, &raw mut ev) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn del(&self, target: RawFd) {
        // SAFETY: `self.fd` is a valid owned epoll fd; Linux 2.6.9+ ignores the `event`
        // pointer for `EPOLL_CTL_DEL`, so passing a null pointer is valid, and the kernel
        // validates `target`.
        let _ = unsafe { epoll_ctl(self.fd, EPOLL_CTL_DEL, target, std::ptr::null_mut()) };
    }

    pub fn wait(&self, events: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
        // SAFETY: `self.fd` is a valid owned epoll fd; `events` is a uniquely borrowed,
        // initialized `&mut [EpollEvent]` slice so `events.as_mut_ptr()` is non-null and
        // writable for `events.len()` entries, and `epoll_wait` writes at most `maxevents` items.
        let rc = unsafe { epoll_wait(self.fd, events.as_mut_ptr(), events.len() as i32, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                Ok(0)
            } else {
                Err(err)
            }
        } else {
            Ok(rc as usize)
        }
    }
}

impl Drop for Epoll {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is a valid epoll fd uniquely owned by `self` (created by
        // `epoll_create1` in `Epoll::new`) and is closed exactly once here during `Drop`.
        let _ = unsafe { close(self.fd) };
    }
}
