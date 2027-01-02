use crate::wire::way_out_v4;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

const LEASE_SECONDS: u32 = 7_200;
const STAYS_FRESH: Duration = Duration::from_secs(600);
const CLOSING_LIMIT: Duration = Duration::from_millis(150);
const PATIENCE: Duration = Duration::from_millis(1_200);
const SLOW_ROUTER: Duration = Duration::from_secs(3);
const LARGEST_PAGE: usize = 262_144;
const PMP_PORT: u16 = 5_351;
const SEARCH: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1_900);

#[derive(PartialEq)]
enum Lock {
    Pmp { gateway: SocketAddrV4, inside: u16 },
    Upnp { control: Control, outside: u16 },
}

#[derive(PartialEq)]
struct Control {
    host: SocketAddrV4,
    path: String,
    service: String,
}

pub struct Door {
    pub outside: SocketAddr,
    inside: Ipv4Addr,
    opened: Instant,
    locks: Vec<Lock>,
}

impl Door {
    pub fn open(inside: Ipv4Addr, port: u16, tell: impl Fn(Self) + Clone + Send + 'static) {
        let [a, b, c, _] = inside.octets();
        let helpers = [1, 254].map(|last| {
            let gateway = SocketAddrV4::new(Ipv4Addr::new(a, b, c, last), PMP_PORT);
            let tell = tell.clone();
            std::thread::spawn(move || {
                if let Some(door) = ask_pmp(gateway, inside, port) {
                    tell(door);
                }
            })
        });
        let control = find_control(inside);
        if let Some(door) = control.and_then(|control| ask_upnp(control, inside, port)) {
            tell(door);
        }
        for helper in helpers {
            let _ = helper.join();
        }
    }

    fn new(outside: SocketAddr, inside: Ipv4Addr, lock: Lock) -> Self {
        Self {
            outside,
            inside,
            opened: Instant::now(),
            locks: vec![lock],
        }
    }

    pub fn leads_here(&self) -> bool {
        way_out_v4() == Some(self.inside)
    }

    pub fn is_fresh(&self) -> bool {
        self.opened.elapsed() < STAYS_FRESH && self.leads_here()
    }

    pub fn joined_by(mut self, mut newer: Self) -> Self {
        for lock in std::mem::take(&mut self.locks) {
            if !newer.locks.contains(&lock) {
                newer.locks.push(lock);
            }
        }
        newer
    }
}

impl Lock {
    fn close(self) {
        match self {
            Self::Pmp { gateway, inside } => {
                if let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
                    let _ = socket.send_to(&pmp_request(inside, 0, 0), gateway);
                }
            }
            Self::Upnp { control, outside } => {
                let body = format!(
                    "<NewRemoteHost></NewRemoteHost><NewExternalPort>{outside}</NewExternalPort>\
                     <NewProtocol>UDP</NewProtocol>"
                );
                let _ = control.call("DeletePortMapping", &body);
            }
        }
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        let locks = std::mem::take(&mut self.locks).into_iter();
        let closing: Vec<_> = locks
            .map(|lock| std::thread::spawn(move || lock.close()))
            .collect();
        let asked = Instant::now();
        while !closing.iter().all(|one| one.is_finished()) && asked.elapsed() < CLOSING_LIMIT {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

fn pmp_request(inside: u16, outside: u16, seconds: u32) -> [u8; 12] {
    let mut packet = [0u8; 12];
    packet[1] = 1;
    packet[4..6].copy_from_slice(&inside.to_be_bytes());
    packet[6..8].copy_from_slice(&outside.to_be_bytes());
    packet[8..].copy_from_slice(&seconds.to_be_bytes());
    packet
}

fn ask_pmp(gateway: SocketAddrV4, inside: Ipv4Addr, port: u16) -> Option<Door> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect(gateway).ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .ok()?;
    let ask = |request: &[u8], len: usize| {
        let mut answer = [0u8; 32];
        for _ in 0..3 {
            socket.send(request).ok()?;
            if let Ok(got) = socket.recv(&mut answer)
                && got >= len
                && answer[..4] == [0, request[1] + 128, 0, 0]
            {
                return Some(answer);
            }
        }
        None
    };
    let address = ask(&[0, 0], 12)?;
    let mapping = ask(&pmp_request(port, port, LEASE_SECONDS), 16)?;
    let ip = Ipv4Addr::new(address[8], address[9], address[10], address[11]);
    let outside = SocketAddr::from((ip, u16::from_be_bytes([mapping[10], mapping[11]])));
    let lock = Lock::Pmp {
        gateway,
        inside: port,
    };
    Some(Door::new(outside, inside, lock))
}

fn find_control(local: Ipv4Addr) -> Option<Control> {
    let socket = UdpSocket::bind((local, 0)).ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .ok()?;
    socket2::SockRef::from(&socket)
        .set_multicast_if_v4(&local)
        .ok()?;
    for kind in [
        "device:InternetGatewayDevice:1",
        "service:WANIPConnection:1",
    ] {
        let search = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\
             MX: 1\r\nST: urn:schemas-upnp-org:{kind}\r\n\r\n"
        );
        socket.send_to(search.as_bytes(), SEARCH).ok()?;
    }
    let began = Instant::now();
    let mut page = [0u8; 2_048];
    while began.elapsed() < PATIENCE {
        let Ok((len, SocketAddr::V4(from))) = socket.recv_from(&mut page) else {
            continue;
        };
        let text = String::from_utf8_lossy(&page[..len]);
        let location = text.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("location").then(|| value.trim())
        });
        let control = location
            .and_then(split_address)
            .filter(|(host, _)| host.ip() == from.ip() && is_next_to(*host.ip(), local))
            .and_then(|(host, path)| read_description(host, &path));
        if control.is_some() {
            return control;
        }
    }
    None
}

fn is_next_to(router: Ipv4Addr, own: Ipv4Addr) -> bool {
    router.is_private() && router.octets()[..3] == own.octets()[..3]
}

fn split_address(url: &str) -> Option<(SocketAddrV4, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = host
        .parse()
        .or_else(|_| format!("{host}:80").parse())
        .ok()?;
    Some((host, if path.is_empty() { "/" } else { path }.to_owned()))
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = text.find(open)? + open.len();
    let end = text[start..].find(close)?;
    Some(text[start..start + end].trim())
}

fn is_safe_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|b| {
            b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"' | b'\'' | b'&' | b'\r' | b'\n')
        })
}

fn read_description(host: SocketAddrV4, path: &str) -> Option<Control> {
    if !path.starts_with('/') || !is_safe_http_token(path) {
        return None;
    }
    let request = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n");
    let page = exchange(host, &request)?.ok()?;
    page.split("<service>").skip(1).find_map(|part| {
        let service = between(part, "<serviceType>", "</serviceType>")?;
        let wanted =
            service.contains(":WANIPConnection:") || service.contains(":WANPPPConnection:");
        if !wanted || !is_safe_http_token(service) {
            return None;
        }
        let raw_path = between(part, "<controlURL>", "</controlURL>")?;
        let path = match split_address(raw_path) {
            Some((other, path)) if other == host => path,
            Some(_) => return None,
            None if raw_path.starts_with('/') => raw_path.to_owned(),
            None => format!("/{raw_path}"),
        };
        if !path.starts_with('/') || !is_safe_http_token(&path) {
            return None;
        }
        Some(Control {
            host,
            path,
            service: service.to_owned(),
        })
    })
}

fn exchange(host: SocketAddrV4, request: &str) -> Option<Result<String, String>> {
    let mut stream = TcpStream::connect_timeout(&host.into(), PATIENCE).ok()?;
    stream.set_read_timeout(Some(SLOW_ROUTER)).ok()?;
    stream.set_write_timeout(Some(PATIENCE)).ok()?;
    stream.write_all(request.as_bytes()).ok()?;
    let (mut page, mut part) = (Vec::new(), [0u8; 4_096]);
    let began = Instant::now();
    while !is_whole(&page) && page.len() < LARGEST_PAGE && began.elapsed() < SLOW_ROUTER {
        match stream.read(&mut part) {
            Ok(len @ 1..) => page.extend(&part[..len]),
            _ => break,
        }
    }
    let page = String::from_utf8_lossy(&page).into_owned();
    let is_fine = page.lines().next()?.contains(" 200");
    Some(if is_fine { Ok(page) } else { Err(page) })
}

fn is_whole(page: &[u8]) -> bool {
    let Some(end) = page.windows(4).position(|part| part == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&page[..end]);
    let mut fields = head.lines().filter_map(|line| line.split_once(':'));
    let length = fields.find(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    length
        .and_then(|(_, length)| length.trim().parse::<usize>().ok())
        .is_some_and(|length| page.len() >= end + 4 + length)
}

impl Control {
    fn call(&self, action: &str, arguments: &str) -> Option<Result<String, String>> {
        let Self {
            host,
            path,
            service,
        } = self;
        let body = format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
             <u:{action} xmlns:u=\"{service}\">{arguments}</u:{action}></s:Body></s:Envelope>"
        );
        let head = format!(
            "POST {path} HTTP/1.0\r\nHost: {host}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n\
             SOAPAction: \"{service}#{action}\"\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        exchange(*host, &(head + &body))
    }
}

fn ask_upnp(control: Control, inside: Ipv4Addr, port: u16) -> Option<Door> {
    let page = control.call("GetExternalIPAddress", "")?.ok()?;
    let ip: Ipv4Addr = between(&page, "<NewExternalIPAddress>", "</NewExternalIPAddress>")?
        .parse()
        .ok()?;
    let mut answer = None;
    for seconds in [LEASE_SECONDS, 0] {
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort>\
             <NewProtocol>UDP</NewProtocol><NewInternalPort>{port}</NewInternalPort>\
             <NewInternalClient>{inside}</NewInternalClient><NewEnabled>1</NewEnabled>\
             <NewPortMappingDescription>call</NewPortMappingDescription>\
             <NewLeaseDuration>{seconds}</NewLeaseDuration>"
        );
        answer = control.call("AddPortMapping", &arguments);
        if !matches!(answer, Some(Err(_))) {
            break;
        }
    }
    let lock = Lock::Upnp {
        control,
        outside: port,
    };
    match answer {
        Some(Ok(_)) => Some(Door::new(
            SocketAddr::new(IpAddr::V4(ip), port),
            inside,
            lock,
        )),
        Some(Err(_)) => None,
        None => {
            lock.close();
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    fn router(
        answers: impl Fn(&str) -> Option<&'static str> + Send + 'static,
    ) -> (SocketAddrV4, mpsc::Receiver<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(host) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let (told, heard) = mpsc::channel();
        std::thread::spawn(move || {
            let mut asleep = Vec::new();
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                stream
                    .set_read_timeout(Some(Duration::from_millis(100)))
                    .unwrap();
                let mut request = Vec::new();
                let _ = (&mut stream).take(4_000).read_to_end(&mut request);
                let request = String::from_utf8(request).unwrap();
                let status = answers(&request);
                let action = between(&request, "#", "\"").map(str::to_owned);
                let _ = action.map(|action| told.send(action));
                let body = if request.starts_with("GET /desc.xml") {
                    "<service><serviceType>urn:x:service:Layer3Forwarding:1</serviceType>\
                     <controlURL>/no</controlURL></service><service><serviceType>\
                     urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
                     <controlURL>ctl/ip</controlURL></service>"
                } else {
                    "<NewExternalIPAddress>203.0.113.77</NewExternalIPAddress>"
                };
                if let Some(status) = status {
                    let length = body.len();
                    let page =
                        format!("HTTP/1.1 {status}\r\nContent-length: {length}\r\n\r\n{body}");
                    let _ = stream.write_all(page.as_bytes());
                }
                asleep.push(stream);
            }
        });
        (host, heard)
    }

    #[test]
    fn a_router_opens_and_closes_one_door() {
        let (host, heard) = router(|request| {
            let refused = request.contains("<NewLeaseDuration>7200<");
            Some(if refused { "500 Error" } else { "200 OK" })
        });
        let began = Instant::now();
        let control = read_description(host, "/desc.xml").unwrap();
        assert!(began.elapsed() < PATIENCE);
        assert_eq!(control.path, "/ctl/ip");
        let door = ask_upnp(control, Ipv4Addr::new(192, 168, 1, 20), 40_001).unwrap();
        assert_eq!(door.outside, "203.0.113.77:40001".parse().unwrap());
        drop(door);
        let expected = [
            "GetExternalIPAddress",
            "AddPortMapping",
            "AddPortMapping",
            "DeletePortMapping",
        ];
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn a_router_that_does_not_answer_in_time_keeps_no_door_open() {
        let (host, heard) = router(|request| (!request.contains("#Add")).then_some("200 OK"));
        let control = read_description(host, "/desc.xml").unwrap();
        assert!(ask_upnp(control, Ipv4Addr::new(192, 168, 1, 20), 40_003).is_none());
        let expected = [
            "GetExternalIPAddress",
            "AddPortMapping",
            "DeletePortMapping",
        ];
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn a_small_router_answers_the_short_way_and_no_door_is_closed_too_early() {
        let router = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(gateway) = router.local_addr().unwrap() else {
            unreachable!()
        };
        let (told, heard) = mpsc::channel();
        std::thread::spawn(move || {
            let mut request = [0u8; 32];
            loop {
                let Ok((len, from)) = router.recv_from(&mut request) else {
                    continue;
                };
                let mut answer = vec![0, request[1] + 128, 0, 0, 0, 0, 0, 9];
                if len == 2 {
                    answer.extend([198, 51, 100, 4]);
                } else {
                    let _ = told.send(request[11]);
                    answer.extend([request[4], request[5], 200, 10, 0, 0, 28, 32]);
                }
                router.send_to(&answer, from).unwrap();
            }
        });
        let ask = |port| ask_pmp(gateway, Ipv4Addr::LOCALHOST, port).unwrap();
        let (first, again, other) = (ask(40_002), ask(40_002), ask(40_004));
        assert_eq!(first.outside, "198.51.100.4:51210".parse().unwrap());
        let door = first.joined_by(again).joined_by(other);
        assert_eq!(door.locks.len(), 2);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(heard.try_iter().count(), 3);
        drop(door);
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(0));
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(0));
        assert!(heard.try_recv().is_err());
    }

    #[test]
    fn strange_addresses_are_refused() {
        assert!(split_address("https://1.2.3.4/x").is_none());
        assert!(split_address("http://name/x").is_none());
        let (host, path) = split_address("http://192.168.1.1/x/y").unwrap();
        assert_eq!((host.port(), path.as_str()), (80, "/x/y"));
    }
}
