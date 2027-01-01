//! Genuine `kqueue(2)` event reactor and `SO_REUSEPORT` multi-core listener support
//! for BSD/macOS platforms (`macos`, `freebsd`, `openbsd`, `netbsd`, `dragonfly`).

pub const KQ_INTEREST_READ: u32 = 0x01;
pub const KQ_INTEREST_WRITE: u32 = 0x02;

/// Exact `EVFILT_READ` / `EVFILT_WRITE` filter mutations required to transition
/// a connection from `prev` interest bitmask to `desired` interest bitmask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KqueueInterestDiff {
    pub add_read: bool,
    pub del_read: bool,
    pub add_write: bool,
    pub del_write: bool,
}

impl KqueueInterestDiff {
    #[inline]
    pub const fn compute(prev: u32, desired: u32) -> Self {
        let had_read = (prev & KQ_INTEREST_READ) != 0;
        let want_read = (desired & KQ_INTEREST_READ) != 0;
        let had_write = (prev & KQ_INTEREST_WRITE) != 0;
        let want_write = (desired & KQ_INTEREST_WRITE) != 0;
        Self { add_read: !had_read && want_read, del_read: had_read && !want_read, add_write: !had_write && want_write, del_write: had_write && !want_write }
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        !self.add_read && !self.del_read && !self.add_write && !self.del_write
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
pub(crate) mod sys {
    use std::ffi::c_void;
    use std::io;
    use std::net::{SocketAddr, TcpListener};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use super::{KqueueInterestDiff, KQ_INTEREST_READ, KQ_INTEREST_WRITE};
    use crate::httpbin_mh::{refresh_cached_date_if_due, Connection, DriveReason, EventLoopDateGuard, EventLoopState, EventReactor};

    const AF_INET: i32 = 2;
    #[cfg(target_os = "macos")]
    const AF_INET6: i32 = 30;
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    const AF_INET6: i32 = 28;
    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    const AF_INET6: i32 = 24;

    const SOCK_STREAM: i32 = 1;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_REUSEADDR: i32 = 0x0004;
    const SO_REUSEPORT: i32 = 0x0200;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;
    const LISTEN_BACKLOG: i32 = 1024;

    #[cfg(not(target_os = "netbsd"))]
    type FilterTy = i16;
    #[cfg(not(target_os = "netbsd"))]
    type FlagsTy = u16;
    #[cfg(target_os = "netbsd")]
    type FilterTy = u32;
    #[cfg(target_os = "netbsd")]
    type FlagsTy = u32;

    #[cfg(not(target_os = "netbsd"))]
    const EVFILT_READ: FilterTy = -1;
    #[cfg(not(target_os = "netbsd"))]
    const EVFILT_WRITE: FilterTy = -2;
    #[cfg(target_os = "netbsd")]
    const EVFILT_READ: FilterTy = 0;
    #[cfg(target_os = "netbsd")]
    const EVFILT_WRITE: FilterTy = 1;

    const EV_ADD: FlagsTy = 0x0001;
    const EV_DELETE: FlagsTy = 0x0002;
    const EV_ENABLE: FlagsTy = 0x0004;
    const EV_ERROR: FlagsTy = 0x4000;
    const EV_EOF: FlagsTy = 0x8000;

    #[repr(C)]
    struct SockAddrIn {
        sin_len: u8,
        sin_family: u8,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_len: u8,
        sin6_family: u8,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: isize,
    }

    #[cfg(any(target_os = "macos", target_os = "dragonfly"))]
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Kevent {
        pub ident: usize,
        pub filter: FilterTy,
        pub flags: FlagsTy,
        pub fflags: u32,
        pub data: isize,
        pub udata: *mut c_void,
    }

    #[cfg(target_os = "freebsd")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Kevent {
        pub ident: usize,
        pub filter: FilterTy,
        pub flags: FlagsTy,
        pub fflags: u32,
        pub data: i64,
        pub udata: *mut c_void,
        pub ext: [u64; 4],
    }

    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Kevent {
        pub ident: usize,
        pub filter: FilterTy,
        pub flags: FlagsTy,
        pub fflags: u32,
        pub data: i64,
        pub udata: *mut c_void,
    }

    impl Kevent {
        #[inline]
        const fn zeroed() -> Self {
            Self {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
                #[cfg(target_os = "freebsd")]
                ext: [0; 4],
            }
        }

        #[inline]
        const fn new(fd: RawFd, filter: FilterTy, flags: FlagsTy, token: u64) -> Self {
            Self {
                ident: fd as usize,
                filter,
                flags,
                fflags: 0,
                data: 0,
                udata: (token as usize) as *mut c_void,
                #[cfg(target_os = "freebsd")]
                ext: [0; 4],
            }
        }
    }

    unsafe extern "C" {
        fn kqueue() -> i32;
        fn kevent(kq: i32, changelist: *const Kevent, nchanges: i32, eventlist: *mut Kevent, nevents: i32, timeout: *const Timespec) -> i32;
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
        fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
        fn close(fd: i32) -> i32;
    }

    /// Binds a TCP listener with `SO_REUSEADDR` and `SO_REUSEPORT` for multi-core kqueue scaling.
    pub fn bind_reuseport_listener(addr: SocketAddr) -> io::Result<TcpListener> {
        let domain = match addr {
            SocketAddr::V4(_) => AF_INET,
            SocketAddr::V6(_) => AF_INET6,
        };
        // SAFETY: `socket` takes integer constants (`AF_INET`/`AF_INET6`, `SOCK_STREAM`, 0)
        // with no pointer arguments; a non-negative return value is a newly created owned socket fd.
        let fd = unsafe { socket(domain, SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid open socket fd; `F_SETFD` with `FD_CLOEXEC` takes integer arguments only.
        let _ = unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) };
        let one: i32 = 1;
        for opt in [SO_REUSEADDR, SO_REUSEPORT] {
            // SAFETY: `fd` is a valid open socket fd; `&one` points to an initialized `i32` valid for `setsockopt`.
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
                let sa = SockAddrIn { sin_len: std::mem::size_of::<SockAddrIn>() as u8, sin_family: AF_INET as u8, sin_port: v4.port().to_be(), sin_addr: u32::from_ne_bytes(v4.ip().octets()), sin_zero: [0u8; 8] };
                // SAFETY: `fd` is a valid IPv4 socket fd; `&sa` is an initialized BSD `sockaddr_in` of exact size.
                unsafe { bind(fd, (&raw const sa).cast(), std::mem::size_of::<SockAddrIn>() as u32) }
            }
            SocketAddr::V6(v6) => {
                let sa = SockAddrIn6 {
                    sin6_len: std::mem::size_of::<SockAddrIn6>() as u8,
                    sin6_family: AF_INET6 as u8,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo().to_be(),
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: `fd` is a valid IPv6 socket fd; `&sa` is an initialized BSD `sockaddr_in6` of exact size.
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

    pub struct Kqueue {
        fd: RawFd,
    }

    impl Kqueue {
        pub fn new() -> io::Result<Self> {
            // SAFETY: `kqueue()` takes no arguments; a non-negative return value is a newly created owned kqueue fd.
            let fd = unsafe { kqueue() };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a valid kqueue fd; `F_SETFD` with `FD_CLOEXEC` sets close-on-exec.
            let _ = unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) };
            Ok(Self { fd })
        }

        pub fn submit(&self, changes: &[Kevent]) -> io::Result<()> {
            if changes.is_empty() {
                return Ok(());
            }
            // SAFETY: `self.fd` is a valid owned kqueue fd; `changes` points to `changes.len()` initialized
            // ABI-compatible `Kevent` structs; `eventlist` is null with `nevents = 0` so no events are written.
            let rc = unsafe { kevent(self.fd, changes.as_ptr(), changes.len() as i32, std::ptr::null_mut(), 0, std::ptr::null()) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub fn wait(&self, changes: &[Kevent], events: &mut [Kevent], timeout_ms: i32) -> io::Result<usize> {
            let ts = Timespec { tv_sec: i64::from(timeout_ms / 1000), tv_nsec: ((timeout_ms % 1000) as isize) * 1_000_000 };
            let ts_ptr = if timeout_ms < 0 { std::ptr::null() } else { &raw const ts };
            let ch_ptr = if changes.is_empty() { std::ptr::null() } else { changes.as_ptr() };
            loop {
                // SAFETY: `self.fd` is a valid owned kqueue fd; `changes` (when non-empty) and `events` are valid
                // initialized slices of ABI-compatible `Kevent` structs, and `ts_ptr` is null or points to an
                // initialized `Timespec` valid for the duration of `kevent(2)`.
                let rc = unsafe { kevent(self.fd, ch_ptr, changes.len() as i32, events.as_mut_ptr(), events.len() as i32, ts_ptr) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        if changes.is_empty() {
                            return Ok(0);
                        }
                        continue;
                    }
                    return Err(err);
                }
                return Ok(rc as usize);
            }
        }
    }

    impl Drop for Kqueue {
        fn drop(&mut self) {
            // SAFETY: `self.fd` is a valid kqueue fd uniquely owned by `self` and closed exactly once on `Drop`.
            let _ = unsafe { close(self.fd) };
        }
    }

    struct KqueueReactor {
        kq: Kqueue,
        changes: Vec<Kevent>,
    }

    impl KqueueReactor {
        fn new(kq: Kqueue) -> Self {
            Self { kq, changes: Vec::with_capacity(64) }
        }

        #[inline]
        fn compute_interest(conn: &Connection) -> u32 {
            let mut mask = 0u32;
            if conn.want_read() {
                mask |= KQ_INTEREST_READ;
            }
            if conn.want_write() {
                mask |= KQ_INTEREST_WRITE;
            }
            mask
        }

        #[inline]
        fn queue_diff(&mut self, fd: RawFd, diff: KqueueInterestDiff, token: u64) {
            if diff.add_read {
                self.changes.push(Kevent::new(fd, EVFILT_READ, EV_ADD | EV_ENABLE, token));
            } else if diff.del_read {
                self.changes.push(Kevent::new(fd, EVFILT_READ, EV_DELETE, token));
            }
            if diff.add_write {
                self.changes.push(Kevent::new(fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, token));
            } else if diff.del_write {
                self.changes.push(Kevent::new(fd, EVFILT_WRITE, EV_DELETE, token));
            }
        }
    }

    impl EventReactor for KqueueReactor {
        #[inline]
        fn on_add(&mut self, conn: &mut Connection, token: u64) -> bool {
            let desired = Self::compute_interest(conn);
            let diff = KqueueInterestDiff::compute(0, desired);
            let fd = conn.stream.as_raw_fd();
            self.changes.retain(|ev| ev.ident != fd as usize);
            let mut batch = [Kevent::zeroed(); 2];
            let mut n = 0usize;
            if diff.add_read {
                batch[n] = Kevent::new(fd, EVFILT_READ, EV_ADD | EV_ENABLE, token);
                n += 1;
            }
            if diff.add_write {
                batch[n] = Kevent::new(fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, token);
                n += 1;
            }
            if n == 0 || self.kq.submit(&batch[..n]).is_ok() {
                conn.interest = desired;
                true
            } else {
                false
            }
        }

        #[inline]
        fn on_update(&mut self, conn: &mut Connection, token: u64) -> bool {
            let desired = Self::compute_interest(conn);
            let diff = KqueueInterestDiff::compute(conn.interest, desired);
            if diff.is_empty() {
                return true;
            }
            self.queue_diff(conn.stream.as_raw_fd(), diff, token);
            conn.interest = desired;
            true
        }

        #[inline]
        fn on_remove(&mut self, conn: &Connection) {
            let fd = conn.stream.as_raw_fd();
            self.changes.retain(|ev| ev.ident != fd as usize);
            let mut batch = [Kevent::zeroed(); 2];
            let mut n = 0usize;
            if (conn.interest & KQ_INTEREST_READ) != 0 {
                batch[n] = Kevent::new(fd, EVFILT_READ, EV_DELETE, 0);
                n += 1;
            }
            if (conn.interest & KQ_INTEREST_WRITE) != 0 {
                batch[n] = Kevent::new(fd, EVFILT_WRITE, EV_DELETE, 0);
                n += 1;
            }
            if n > 0 {
                let _ = self.kq.submit(&batch[..n]);
            }
        }
    }

    /// O(1) readiness event loop powered by `kqueue(2)` with batched filter updates,
    /// generational `ConnSlab` tokens in `kevent.udata`, and min-heap timers.
    pub fn serve_kqueue(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> io::Result<()> {
        const LISTENER_TOKEN: u64 = 0;

        let kq = Kqueue::new()?;
        let listener_ev = [Kevent::new(listener.as_raw_fd(), EVFILT_READ, EV_ADD | EV_ENABLE, LISTENER_TOKEN)];
        kq.submit(&listener_ev)?;
        let mut reactor = KqueueReactor::new(kq);
        let mut state = EventLoopState::new();
        let mut events = [Kevent::zeroed(); 256];
        let _date_guard = EventLoopDateGuard::enter(Instant::now());

        loop {
            if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
                return Ok(());
            }

            let max_wait_ms: i32 = if stop.is_some() { 5 } else { 50 };
            let timeout_ms = state.next_timeout_ms(Instant::now(), max_wait_ms);
            let n = reactor.kq.wait(&reactor.changes, &mut events, timeout_ms)?;
            reactor.changes.clear();
            let now = Instant::now();
            refresh_cached_date_if_due(now);

            for ev in &events[..n] {
                let token = ev.udata as usize as u64;
                if token == LISTENER_TOKEN {
                    let _ = state.accept_ready(&listener, now, &mut reactor, true);
                    continue;
                }
                let is_err = (ev.flags & EV_ERROR) != 0;
                let is_eof = (ev.flags & EV_EOF) != 0;
                state.drive_token(token, now, DriveReason::Io { err: is_err, hup: is_eof }, &mut reactor);
            }

            state.drive_due_timers(now, &mut reactor);
            state.sweep_expired(now, &mut reactor);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kqueue_interest_diff_transitions_are_exact() {
        assert_eq!(KqueueInterestDiff::compute(0, KQ_INTEREST_READ), KqueueInterestDiff { add_read: true, del_read: false, add_write: false, del_write: false });
        assert_eq!(KqueueInterestDiff::compute(KQ_INTEREST_READ, KQ_INTEREST_WRITE), KqueueInterestDiff { add_read: false, del_read: true, add_write: true, del_write: false });
        assert_eq!(KqueueInterestDiff::compute(KQ_INTEREST_READ | KQ_INTEREST_WRITE, KQ_INTEREST_READ), KqueueInterestDiff { add_read: false, del_read: false, add_write: false, del_write: true });
        assert!(KqueueInterestDiff::compute(KQ_INTEREST_READ, KQ_INTEREST_READ).is_empty());
        assert_eq!(KqueueInterestDiff::compute(KQ_INTEREST_READ | KQ_INTEREST_WRITE, 0), KqueueInterestDiff { add_read: false, del_read: true, add_write: false, del_write: true });
    }
}
