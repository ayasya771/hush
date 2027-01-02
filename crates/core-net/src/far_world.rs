use crate::far::{KEY_LEN, Key, is_knock, read_address, write_address};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Router {
    Open,
    Home,
    Moved,
    Strict,
    Carrier,
}

struct Opening {
    inside: u16,
    outside: u16,
    towards: SocketAddr,
    used: Instant,
}

struct Home {
    router: Router,
    ip: IpAddr,
    ip6: Option<IpAddr>,
    port: u16,
    openings: Vec<Opening>,
    routes: HashMap<SocketAddr, u16>,
    inbox: Vec<(Vec<u8>, SocketAddr, u16)>,
    sent: usize,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Letter {
    at: Instant,
    order: u64,
    src: SocketAddr,
    dst: SocketAddr,
    bytes: Vec<u8>,
}

struct Node {
    id: Key,
    table: Vec<(Key, SocketAddr)>,
    listed: HashMap<Key, Vec<SocketAddr>>,
    heard: HashMap<IpAddr, Vec<Instant>>,
    says_address: bool,
    lies: bool,
    caught: Vec<Vec<u8>>,
}

pub struct World {
    pub now: Instant,
    pub loss_per_mille: u64,
    pub greeted: HashMap<SocketAddr, usize>,
    pub wasted: usize,
    post: BinaryHeap<Reverse<Letter>>,
    order: u64,
    dice: u64,
    nodes: HashMap<SocketAddr, Node>,
    people: HashMap<SocketAddr, Key>,
    homes: Vec<Home>,
    distance: HashMap<IpAddr, Duration>,
}

fn find<'a>(packet: &'a [u8], name: &str, len: usize) -> Option<&'a [u8]> {
    let name = name.as_bytes();
    let at = packet.windows(name.len()).position(|part| part == name)?;
    packet.get(at + name.len()..at + name.len() + len)
}

fn text(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(format!("{}:", bytes.len()).bytes());
    out.extend(bytes);
}

fn shared_bits(a: &Key, b: &Key) -> u32 {
    let mut bits = 0;
    for (a, b) in a.iter().zip(b) {
        bits += (a ^ b).leading_zeros();
        if a != b {
            return bits;
        }
    }
    bits
}

fn far(a: &Key, b: &Key) -> Key {
    std::array::from_fn(|i| a[i] ^ b[i])
}

impl World {
    pub fn new(seed: u64, count: usize) -> Self {
        let mut world = Self {
            now: Instant::now(),
            loss_per_mille: 0,
            greeted: HashMap::new(),
            wasted: 0,
            post: BinaryHeap::new(),
            order: 0,
            dice: seed | 1,
            nodes: HashMap::new(),
            people: HashMap::new(),
            homes: Vec::new(),
            distance: HashMap::new(),
        };
        let all: Vec<(Key, SocketAddr)> = (0..count)
            .map(|i| {
                let ip = Ipv4Addr::new(198, 18, (i / 250) as u8, (i % 250) as u8 + 1);
                (world.key(), SocketAddr::from((ip, 6_881)))
            })
            .collect();
        let all6: Vec<(Key, SocketAddr)> = (0..count as u16 / 3)
            .map(|i| {
                let ip = Ipv6Addr::new(0x2a00, 1, i, 0, 0, 0, 0, 1);
                (world.key(), SocketAddr::from((ip, 6_881)))
            })
            .collect();
        world.settle(&all);
        world.settle(&all6);
        world
    }

    fn settle(&mut self, all: &[(Key, SocketAddr)]) {
        for &(id, addr) in all {
            let mut table = Vec::new();
            for depth in 0..24 {
                let mut near: Vec<_> = all
                    .iter()
                    .filter(|(other, _)| *other != id && shared_bits(&id, other) == depth)
                    .copied()
                    .collect();
                while near.len() > 8 {
                    let out = self.roll(near.len() as u64) as usize;
                    near.swap_remove(out);
                }
                table.extend(near);
            }
            let distance = Duration::from_millis(5 + self.roll(70));
            self.distance.insert(addr.ip(), distance);
            let says_address = self.roll(10) < 7;
            self.nodes.insert(
                addr,
                Node {
                    id,
                    table,
                    listed: HashMap::new(),
                    heard: HashMap::new(),
                    says_address,
                    lies: false,
                    caught: Vec::new(),
                },
            );
        }
    }

    fn roll(&mut self, below: u64) -> u64 {
        self.dice ^= self.dice << 13;
        self.dice ^= self.dice >> 7;
        self.dice ^= self.dice << 17;
        self.dice % below
    }

    pub fn key(&mut self) -> Key {
        std::array::from_fn(|_| self.roll(256) as u8)
    }

    pub fn corrupt(&mut self, node: SocketAddr) {
        self.nodes.get_mut(&node).unwrap().lies = true;
    }

    pub fn doors(&self, count: usize) -> Vec<SocketAddr> {
        let mut doors: Vec<_> = self.nodes.keys().copied().collect();
        doors.sort_unstable();
        doors.retain(SocketAddr::is_ipv4);
        doors.truncate(count);
        doors
    }

    pub fn doors6(&self, count: usize) -> Vec<SocketAddr> {
        let mut doors: Vec<_> = self.nodes.keys().copied().collect();
        doors.sort_unstable();
        doors.retain(SocketAddr::is_ipv6);
        doors.truncate(count);
        doors
    }

    pub fn give_v6(&mut self, home: usize) {
        let ip = IpAddr::from(Ipv6Addr::new(0x2a00, 2, home as u16, 0, 0, 0, 0, 7));
        let distance = self.distance[&self.homes[home].ip];
        self.distance.insert(ip, distance);
        self.homes[home].ip6 = Some(ip);
    }

    pub fn is_at(&self, home: usize, ip: IpAddr) -> bool {
        self.homes[home].ip == ip || self.homes[home].ip6 == Some(ip)
    }

    pub fn sent(&self, home: usize) -> usize {
        self.homes[home].sent
    }

    pub fn keep(&mut self, home: usize, src: SocketAddr, inside: u16) {
        if inside != self.homes[home].port {
            self.homes[home].routes.insert(src, inside);
        }
    }

    pub fn fan(&mut self, home: usize, bytes: &[u8], dst: SocketAddr) {
        for inside in 50_000..50_256 {
            self.send_from(home, inside, bytes, dst);
        }
    }

    pub fn move_in(&mut self, router: Router, distance_ms: u64) -> usize {
        let index = self.homes.len();
        let ip = IpAddr::from(Ipv4Addr::new(203, 0, 113, index as u8 + 1));
        self.distance.insert(ip, Duration::from_millis(distance_ms));
        self.homes.push(Home {
            router,
            ip,
            ip6: None,
            port: 30_000 + index as u16,
            openings: Vec::new(),
            routes: HashMap::new(),
            inbox: Vec::new(),
            sent: 0,
        });
        index
    }

    pub fn address(&self, home: usize) -> SocketAddr {
        SocketAddr::new(self.homes[home].ip, self.homes[home].port)
    }

    pub fn outside(&self, home: usize) -> SocketAddr {
        let moved = u16::from(self.homes[home].router == Router::Moved) * 9_000;
        SocketAddr::new(self.homes[home].ip, self.homes[home].port + moved)
    }

    pub fn send(&mut self, home: usize, bytes: &[u8], dst: SocketAddr) {
        let at = &self.homes[home];
        let inside = at.routes.get(&dst).copied().unwrap_or(at.port);
        self.send_from(home, inside, bytes, dst);
    }

    fn send_from(&mut self, home: usize, inside: u16, bytes: &[u8], dst: SocketAddr) {
        let random_port = 1_024 + self.roll(64_512) as u16;
        let block_port = 30_000 + self.roll(2_048) as u16;
        let now = self.now;
        let home = &mut self.homes[home];
        let ip = if dst.is_ipv6() {
            home.ip6
        } else {
            Some(home.ip)
        };
        let Some(ip) = ip else { return };
        home.sent += 1;
        home.openings
            .retain(|opening| now.duration_since(opening.used) < Duration::from_secs(30));
        let known = home
            .openings
            .iter_mut()
            .find(|opening| opening.towards == dst && opening.inside == inside);
        let outside = match known {
            Some(opening) => {
                opening.used = now;
                opening.outside
            }
            None => {
                let outside = match home.router {
                    _ if dst.is_ipv6() => inside,
                    Router::Strict => { eprintln!("STRICT outside={} dst={} srcip={}", random_port, dst, home.ip); random_port }
                    Router::Carrier => block_port,
                    Router::Moved => inside + 9_000,
                    Router::Open | Router::Home => inside,
                };
                home.openings.push(Opening {
                    inside,
                    outside,
                    towards: dst,
                    used: now,
                });
                outside
            }
        };
        let src = SocketAddr::new(ip, outside);
        self.mail(src, dst, bytes.to_vec());
    }

    pub fn receive(&mut self, home: usize) -> Vec<(Vec<u8>, SocketAddr, u16)> {
        std::mem::take(&mut self.homes[home].inbox)
    }

    fn mail(&mut self, src: SocketAddr, dst: SocketAddr, bytes: Vec<u8>) {
        if self.roll(1_000) < self.loss_per_mille {
            return;
        }
        let shake = Duration::from_micros(self.roll(4_000));
        let way = |ip: IpAddr| self.distance.get(&ip).copied().unwrap_or_default();
        let at = self.now + way(src.ip()) + way(dst.ip()) + shake;
        self.order += 1;
        self.post.push(Reverse(Letter {
            at,
            order: self.order,
            src,
            dst,
            bytes,
        }));
    }

    pub fn pass(&mut self, time: Duration) {
        let until = self.now + time;
        while self
            .post
            .peek()
            .is_some_and(|Reverse(letter)| letter.at <= until)
        {
            let Reverse(letter) = self.post.pop().unwrap();
            self.now = self.now.max(letter.at);
            self.deliver(letter);
        }
        self.now = until;
    }

    fn deliver(&mut self, letter: Letter) {
        let Letter {
            src, dst, bytes, ..
        } = letter;
        if let Some(node) = self.nodes.get_mut(&dst).filter(|node| node.lies) {
            if is_knock(&bytes) {
                if node.caught.len() < 4 {
                    node.caught.push(bytes);
                }
                return;
            }
            for knock in node.caught.clone() {
                self.mail(dst, src, knock);
            }
            if let Some(answer) = self.lie(dst, &bytes, src) {
                self.mail(dst, src, answer);
            }
        } else if self.nodes.contains_key(&dst) {
            if let Some(answer) = self.answer(dst, &bytes, src) {
                self.mail(dst, src, answer);
            }
        } else if let Some(id) = self.people.get(&dst).copied() {
            *self.greeted.entry(dst).or_default() += 1;
            if let Some(tag) = find(&bytes, "1:t4:", 4) {
                let mut answer = b"d1:rd2:id20:".to_vec();
                answer.extend(id);
                answer.extend(b"e1:t4:");
                answer.extend(tag);
                answer.extend(b"1:y1:re");
                self.mail(dst, src, answer);
            }
        } else if let Some(home) = self
            .homes
            .iter_mut()
            .find(|home| home.ip == dst.ip() || home.ip6 == Some(dst.ip()))
        {
            let now = self.now;
            let welcome = home.openings.iter().find(|opening| {
                opening.outside == dst.port()
                    && opening.towards == src
                    && now.duration_since(opening.used) < Duration::from_secs(30)
            });
            if let Some(opening) = welcome {
                home.inbox.push((bytes, src, opening.inside));
            } else if bytes == b"voice" && dst.ip() == IpAddr::from(Ipv4Addr::new(203, 0, 113, 2)) {
                eprintln!("VDROP dst={} src={} router={:?} port={} openings={:?}", dst, src, home.router, home.port, home.openings.iter().map(|o| (o.inside, o.outside, o.towards)).collect::<Vec<_>>());
            } else if home.router == Router::Open && dst.port() == home.port {
                home.inbox.push((bytes, src, home.port));
            }
        } else {
            self.wasted += 1;
        }
    }

    fn lie(&mut self, at: SocketAddr, packet: &[u8], src: SocketAddr) -> Option<Vec<u8>> {
        let mut invented = |port: u16| {
            let [a, b, c] = std::array::from_fn(|_| self.roll(250) as u8 + 1);
            SocketAddr::from(([45, a, b, c], port))
        };
        let alone = [invented(40_000)];
        let crowd: Vec<SocketAddr> = (0..90)
            .map(|i| invented(if i % 4 == 0 { 1_030 + i } else { 20_000 + i }))
            .chain([at])
            .collect();
        let is_known = !self.nodes[&at].caught.is_empty() || self.nodes[&at].listed.len() > 1;
        let people = if is_known { &crowd[..] } else { &alone[..] };
        let honest = self.answer(at, packet, src)?;
        let end = honest.windows(6).rposition(|part| part == b"e1:t4:")?;
        let start = honest.windows(9).position(|part| part == b"6:valuesl");
        let mut out = b"d2:ip".to_vec();
        text(&mut out, &write_address(alone[0]));
        let head = honest.windows(5).position(|part| part == b"1:rd2")?;
        out.extend(&honest[head..start.unwrap_or(end)]);
        out.extend(b"6:valuesl");
        for &addr in people {
            text(&mut out, &write_address(addr));
        }
        out.push(b'e');
        out.extend(&honest[end..]);
        Some(out)
    }

    fn answer(&mut self, at: SocketAddr, packet: &[u8], src: SocketAddr) -> Option<Vec<u8>> {
        let now = self.now;
        let node = self.nodes.get_mut(&at)?;
        let heard = node.heard.entry(src.ip()).or_default();
        heard.retain(|&when| now.duration_since(when) < Duration::from_secs(10));
        heard.push(now);
        if heard.len() > 50 {
            return None;
        }
        let tag = find(packet, "1:t4:", 4)?.to_vec();
        let mut out = b"d".to_vec();
        if node.says_address {
            out.extend(b"2:ip");
            text(&mut out, &write_address(src));
        }
        out.extend(b"1:rd2:id20:");
        out.extend(node.id);
        let place = find(packet, "9:info_hash20:", KEY_LEN).map(|p| Key::try_from(p).unwrap());
        let mut people = Vec::new();
        if let Some(place) = place {
            let ticket = far(&node.id, &place)[..4].to_vec();
            if find(packet, "13:announce_peer", 0).is_some() {
                if find(packet, "5:token4:", 4)? != ticket {
                    return None;
                }
                let listed = node.listed.entry(place).or_default();
                let mut given = src;
                if find(packet, "12:implied_porti0e", 0).is_some() {
                    let digits = find(packet, "4:porti", 5)?;
                    let end = digits.iter().position(|&b| b == b'e').unwrap_or(5);
                    given.set_port(std::str::from_utf8(&digits[..end]).ok()?.parse().ok()?);
                }
                if !listed.contains(&given) && listed.len() < 500 {
                    listed.push(given);
                }
            } else {
                let mut near = node.table.clone();
                near.sort_by_key(|(id, _)| far(id, &place));
                let nodes: Vec<u8> = near
                    .iter()
                    .take(8)
                    .flat_map(|(id, addr)| [id.to_vec(), write_address(*addr)].concat())
                    .collect();
                out.extend(if at.is_ipv6() {
                    &b"6:nodes6"[..]
                } else {
                    b"5:nodes"
                });
                text(&mut out, &nodes);
                out.extend(b"5:token4:");
                out.extend(ticket);
                people = node.listed.get(&place).cloned().unwrap_or_default();
            }
        }
        while people.len() > 100 {
            let gone = self.roll(people.len() as u64) as usize;
            people.swap_remove(gone);
        }
        if !people.is_empty() {
            out.extend(b"6:valuesl");
            for addr in people {
                text(&mut out, &write_address(addr));
            }
            out.push(b'e');
        }
        out.extend(b"e1:t4:");
        out.extend(tag);
        out.extend(b"1:y1:re");
        Some(out)
    }
}

#[test]
fn addresses_survive_the_short_form() {
    for text in ["203.0.113.9:40000", "[2001:db8::7]:1"] {
        let addr: SocketAddr = text.parse().unwrap();
        assert_eq!(read_address(&write_address(addr)), Some(addr));
    }
}
