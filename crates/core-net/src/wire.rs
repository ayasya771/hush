use socket2::{Domain, Protocol, Socket, Type};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

const FAN: usize = 256;
#[cfg(unix)]
const FILES_WANTED: libc::rlim_t = 1_024;
#[cfg(unix)]
const FILES_LEFT_FREE: usize = 96;
const MOST_HEARD: usize = 1_024;
const BUFFER_BYTES: usize = 2 * 1024 * 1024;
const SOMEWHERE_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const SOMEWHERE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

pub struct Wire {
    sockets: Vec<UdpSocket>,
    has_v6: bool,
    routes: HashMap<SocketAddr, usize>,
    next: Cell<usize>,
    heard: RefCell<HashMap<SocketAddr, usize>>,
}

impl From<UdpSocket> for Wire {
    fn from(main: UdpSocket) -> Self {
        Self {
            sockets: vec![main],
            has_v6: false,
            routes: HashMap::new(),
            next: Cell::new(0),
            heard: RefCell::default(),
        }
    }
}

impl Wire {
    pub fn add_v6(&mut self) {
        let Ok(own) = self.local_addr() else { return };
        let may_have = own.is_ipv4() && !self.has_v6 && self.sockets.len() == 1;
        if may_have && safe_way_out_v6().is_some() {
            let any = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
            let socket = [own.port(), 0]
                .into_iter()
                .find_map(|port| bind(SocketAddr::new(any, port), BUFFER_BYTES).ok());
            self.has_v6 = socket.is_some();
            self.sockets.extend(socket);
        }
    }

    pub fn send_to(&self, packet: &[u8], to: SocketAddr) -> io::Result<usize> {
        let at = match self.routes.get(&to) {
            Some(&at) => at,
            None => usize::from(self.has_v6 && to.is_ipv6()),
        };
        self.sockets[at].send_to(packet, to)
    }

    pub fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let count = self.sockets.len();
        for step in 0..count {
            let at = (self.next.get() + step) % count;
            let last = self.sockets[at].recv_from(buffer);
            let is_empty = last
                .as_ref()
                .is_err_and(|e| at > 0 || e.kind() == io::ErrorKind::WouldBlock);
            if !is_empty {
                self.next.set(at);
                if let Ok((_, from)) = &last
                    && at >= self.fixed()
                {
                    let mut heard = self.heard.borrow_mut();
                    if heard.len() < MOST_HEARD {
                        heard.insert(*from, at);
                    }
                }
                return last;
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sockets[0].local_addr()
    }

    pub fn own_v6(&self) -> Option<SocketAddr> {
        let port = self.sockets[1..].first()?.local_addr().ok()?.port();
        let own = safe_way_out_v6().filter(|_| self.has_v6)?;
        Some(SocketAddr::new(own, port))
    }

    fn fixed(&self) -> usize {
        1 + usize::from(self.has_v6)
    }

    pub fn fan_out(&mut self, packet: &[u8], to: SocketAddr) {
        let any = self
            .local_addr()
            .map_or(Ipv4Addr::UNSPECIFIED.into(), |own| own.ip());
        let most = self.fixed() + room_for_sockets().min(FAN);
        while self.sockets.len() < most {
            match bind(SocketAddr::new(any, 0), 0) {
                Ok(socket) => self.sockets.push(socket),
                Err(_) => break,
            }
        }
        for socket in &self.sockets[self.fixed()..] {
            let _ = socket.send_to(packet, to);
        }
    }

    pub fn keep(&mut self, from: SocketAddr) {
        if let Some(&at) = self.heard.get_mut().get(&from) {
            self.routes.entry(from).or_insert(at);
        }
    }

    pub fn is_fanned(&self) -> bool {
        self.sockets.len() > self.fixed() + self.routes.len()
    }

    pub fn fold(&mut self) {
        let fixed = self.fixed();
        let mut used: Vec<usize> = self.routes.values().copied().collect();
        used.sort_unstable();
        used.dedup();
        let mut at = 0;
        self.sockets.retain(|_| {
            at += 1;
            at <= fixed || used.binary_search(&(at - 1)).is_ok()
        });
        for place in self.routes.values_mut() {
            *place = fixed + used.partition_point(|&at| at < *place);
        }
        self.next.set(0);
        self.heard.get_mut().clear();
    }
}

fn bind(addr: SocketAddr, buffer: usize) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    if buffer > 0 {
        let _ = socket.set_recv_buffer_size(buffer);
        let _ = socket.set_send_buffer_size(buffer);
    }
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

pub fn way_out(towards: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = match towards {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let probe = UdpSocket::bind((any, 0)).ok()?;
    probe.connect((towards, 9)).ok()?;
    let own = probe.local_addr().ok()?.ip();
    (!own.is_unspecified() && !own.is_loopback()).then_some(own)
}

pub fn way_out_v4() -> Option<Ipv4Addr> {
    match way_out(SOMEWHERE_V4)? {
        IpAddr::V4(own) => Some(own),
        IpAddr::V6(_) => None,
    }
}

fn safe_way_out_v6() -> Option<IpAddr> {
    let v6 = way_out(SOMEWHERE_V6)?;
    let leaves_together = way_out(SOMEWHERE_V4).is_none_or(|v4| same_interface(v4, v6));
    leaves_together.then_some(v6)
}

#[cfg(unix)]
fn room_for_sockets() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return FAN / 2;
    }
    if limit.rlim_cur < FILES_WANTED {
        let raised = libc::rlimit {
            rlim_cur: FILES_WANTED.min(limit.rlim_max),
            rlim_max: limit.rlim_max,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            limit = raised;
        }
    }
    usize::try_from(limit.rlim_cur)
        .unwrap_or(usize::MAX)
        .saturating_sub(FILES_LEFT_FREE)
}

#[cfg(windows)]
fn room_for_sockets() -> usize {
    FAN
}

#[cfg(unix)]
fn same_interface(a: IpAddr, b: IpAddr) -> bool {
    let mut list = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return false;
    }
    let mut names = [None, None];
    let mut entry = list;
    while let Some(current) = unsafe { entry.as_ref() } {
        if let Some(address) = unsafe { current.ifa_addr.as_ref() } {
            let ip = match i32::from(address.sa_family) {
                libc::AF_INET => {
                    let v4: libc::sockaddr_in = unsafe {
                        current
                            .ifa_addr
                            .cast::<libc::sockaddr_in>()
                            .read_unaligned()
                    };
                    Some(IpAddr::from(v4.sin_addr.s_addr.to_ne_bytes()))
                }
                libc::AF_INET6 => {
                    let v6: libc::sockaddr_in6 = unsafe {
                        current
                            .ifa_addr
                            .cast::<libc::sockaddr_in6>()
                            .read_unaligned()
                    };
                    Some(IpAddr::from(v6.sin6_addr.s6_addr))
                }
                _ => None,
            };
            for (name, wanted) in names.iter_mut().zip([a, b]) {
                if ip == Some(wanted) {
                    *name = Some(unsafe { std::ffi::CStr::from_ptr(current.ifa_name) }.to_owned());
                }
            }
        }
        entry = current.ifa_next;
    }
    unsafe { libc::freeifaddrs(list) };
    let [a, b] = names.map(|name| name.map(std::ffi::CString::into_bytes));
    let base = |name: Vec<u8>| {
        name.strip_prefix(b"v4-")
            .map_or(name.clone(), <[u8]>::to_vec)
    };
    a.is_some() && a.map(base) == b.map(base)
}

#[cfg(windows)]
fn same_interface(_: IpAddr, _: IpAddr) -> bool {
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetBestInterfaceEx(address: *const u8, index: *mut u32) -> u32;
    }
    let index = |towards: IpAddr| {
        let address = socket2::SockAddr::from(SocketAddr::new(towards, 9));
        let mut index = 0u32;
        let failed = unsafe { GetBestInterfaceEx(address.as_ptr().cast(), &mut index) };
        (failed == 0).then_some(index)
    };
    let v4 = index(SOMEWHERE_V4);
    v4.is_some() && v4 == index(SOMEWHERE_V6)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn new() -> Wire {
        let main = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        main.set_nonblocking(true).unwrap();
        Wire::from(main)
    }

    fn drain(wire: &mut Wire) -> Vec<(Vec<u8>, SocketAddr)> {
        std::thread::sleep(Duration::from_millis(60));
        let mut buffer = [0u8; 16];
        let mut all = Vec::new();
        while let Ok((len, from)) = wire.recv_from(&mut buffer) {
            wire.keep(from);
            all.push((buffer[..len].to_vec(), from));
        }
        all
    }

    #[test]
    fn many_small_doors_lead_to_one_person_each() {
        let (mut strict, mut a, mut b) = (new(), new(), new());
        let (to_a, to_b) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        strict.fan_out(b"hello", to_a);
        strict.fan_out(b"hello", to_b);
        assert!(strict.is_fanned());
        let (at_a, at_b) = (drain(&mut a), drain(&mut b));
        assert!(at_a.len() > 200 && at_a.len() == at_b.len());
        a.send_to(b"from a", at_a[17].1).unwrap();
        b.send_to(b"from b", at_b[90].1).unwrap();
        assert_eq!(drain(&mut strict).len(), 2);
        strict.fold();
        assert!(!strict.is_fanned());
        assert_eq!(strict.sockets.len(), 3);
        strict.send_to(b"to a", to_a).unwrap();
        strict.send_to(b"to b", to_b).unwrap();
        assert_eq!(drain(&mut a), [(b"to a".to_vec(), at_a[17].1)]);
        assert_eq!(drain(&mut b), [(b"to b".to_vec(), at_b[90].1)]);
        a.send_to(b"again", at_a[17].1).unwrap();
        assert_eq!(drain(&mut strict), [(b"again".to_vec(), to_a)]);
    }

    #[test]
    fn both_kinds_of_addresses_use_one_wire() {
        let (mut a, mut b) = (new(), new());
        a.add_v6();
        b.add_v6();
        println!("own second address: {}", a.own_v6().is_some());
        let mut expected = vec![b"four".to_vec()];
        a.send_to(b"four", b.local_addr().unwrap()).unwrap();
        if a.has_v6 && b.has_v6 {
            let port = b.sockets[1].local_addr().unwrap().port();
            let to = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
            a.send_to(b"six", to).unwrap();
            expected.push(b"six".to_vec());
        }
        let heard: Vec<Vec<u8>> = drain(&mut b).into_iter().map(|(text, _)| text).collect();
        assert_eq!(heard, expected);
    }
}
