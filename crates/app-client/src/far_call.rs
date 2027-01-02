use super::*;
use core_net::door::Door;
use core_net::far::{
    FarGuest, FarHost, Introductions, Invitation, is_knock, is_public, minutes_now, read_address,
    write_address,
};
use core_net::wire::way_out_v4;
use std::net::{IpAddr, ToSocketAddrs};

const JOIN_LIMIT: Duration = Duration::from_secs(30);
const REPLY_SHOWN_LIMIT: Duration = Duration::from_secs(120);
const REPLY_SENT_LIMIT: Duration = Duration::from_secs(300);
const OFFER_EVERY: Duration = Duration::from_millis(400);
const READY_LIMIT: Duration = Duration::from_secs(8);
const REPLY_AFTER: Duration = Duration::from_secs(3);
const DOOR_LIMIT: Duration = Duration::from_secs(4);
const JUDGE_STRICT_AFTER: Duration = Duration::from_secs(4);
const GUEST_ANSWERS_WITHIN: Duration = Duration::from_secs(20);
const FAN_KEPT_FOR: Duration = Duration::from_secs(45);
const PATH_IS_ALIVE: Duration = Duration::from_secs(3);
const LOOK_AGAIN: Duration = Duration::from_millis(250);
const HELLOS_MS: [u64; 3] = [0, 1_000, 3_000];
const INVITATION_MINUTES: u32 = 120;
const MOST_INVITATIONS: usize = 5;
const MOST_LETTER_BYTES: usize = 1_100;
const ENTRIES: [&str; 6] = [
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "dht.libtorrent.org:25401",
    "router.utorrent.com:6881",
    "dht.aelitis.com:6881",
    "router.silotis.us:6881",
];

const REPLY_TAKEN: &str = "Reply accepted. Connecting to your guest...";
const REPLY_REFUSED: &str = "That is not a reply to one of your invitations.";
const REPLY_UNANSWERED: &str = "Your guest did not answer. Ask for a new reply.";
const BOTH_STRICT: &str =
    "Both networks block direct calls, often because of a VPN. One of you needs another network.";
const NO_ANSWER: &str =
    "No answer. The call may be over, or a network blocks direct calls. Ask your host.";
const SAME_ADDRESS: &str = "No answer. You and your host share one internet address, for example one VPN server. Use another VPN server, or the short code on the same Wi-Fi.";
const HOST_STRICT: &str =
    "Your network blocks many direct calls, often because of a VPN. Some guests may not get in.";
const NO_DOOR: &str =
    "No way in was found on your network. Your guest's reply may still connect you.";
const NO_STRANGERS: &str =
    "The strangers' computers have not answered yet. Your guest's reply may still connect you.";
const ENOUGH: &str = "You already have five open invitations. This is the newest. One invitation works for everyone.";
const MAYBE_ENDED: &str = "No answer. This invitation seems to have ended. Ask for a new one.";
const LAST_ENDED: &str = "Your last invitation has ended. You can make a new one.";

static KNOWN_MACHINES: std::sync::Mutex<Vec<SocketAddr>> = std::sync::Mutex::new(Vec::new());

enum Help {
    Entries(Vec<SocketAddr>),
    Door(Door),
    NoMoreDoors,
}

#[derive(Default, PartialEq)]
struct Shown {
    text: String,
    left: String,
    note: &'static str,
}

#[derive(Default)]
pub(super) struct Far {
    pub(super) hosts: Vec<FarHost>,
    pub(super) guest: Option<FarGuest>,
    helps: Vec<Receiver<Help>>,
    door: Option<Door>,
    door_tried: bool,
    asked_at: Option<Instant>,
    is_quick: bool,
    has_enough: bool,
    agreed: bool,
    comes_back: bool,
    pub(super) next_offer: Option<Instant>,
    offers: usize,
    is_strict: bool,
    shown: Option<Shown>,
    looked_at: Option<Instant>,
    reply_shown: usize,
    reply_sent: bool,
    reply_taken: Option<(Instant, usize)>,
    fanned_at: Option<Instant>,
    way_back: Option<(Invitation, bool)>,
    hellos: Vec<(Instant, SocketAddr)>,
    path_heard: HashMap<u16, Instant>,
    second_paths: HashMap<u16, SocketAddr>,
    pub(super) introduced: Vec<(u16, SocketAddr)>,
    secret: Option<[u8; 32]>,
    inherited: Vec<Invitation>,
    meeting: Option<Introductions>,
}

fn may_open_doors() -> bool {
    !cfg!(test)
}

fn own_port(rt: &ActiveRuntime) -> u16 {
    rt.socket.local_addr().map_or(0, |addr| addr.port())
}

pub(super) fn secret_for(rt: &ActiveRuntime, slot_id: &[u8; 8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut valid = rt.far.hosts.iter().filter(|host| host.is_valid());
    let host = valid.find(|host| host.invitation().slot_id() == *slot_id)?;
    Some(Zeroizing::new(host.invitation().join_secret().to_vec()))
}

pub(super) fn may_use_code(rt: &ActiveRuntime, slot_id: &[u8; 8], src: SocketAddr) -> bool {
    let is_near = || {
        let own = way_out_v4().map(|own| own.octets());
        let there = match src.ip() {
            IpAddr::V4(ip) => Some(ip.octets()),
            IpAddr::V6(_) => None,
        };
        !is_public(src)
            || own
                .zip(there)
                .is_some_and(|(own, there)| own[..2] == there[..2])
    };
    rt.session.accepts_code_attempt(slot_id)
        && (rt.far.hosts.is_empty()
            || src == rt.configured_relay
            || rt.session.organizer_rejoin_slot_id() == Some(*slot_id)
            || rt.session.return_pin(slot_id).is_some()
            || is_near())
}

fn ask_for_help(rt: &mut ActiveRuntime, entries: bool, door: bool) {
    let (tell, help) = channel();
    rt.far.helps.push(help);
    if entries {
        if let Ok(known) = KNOWN_MACHINES.lock() {
            let _ = tell.send(Help::Entries(known.clone()));
        }
        let names = std::env::var("HUSH_FAR_ENTRIES").unwrap_or_else(|_| ENTRIES.join(" "));
        for name in names.split_whitespace().map(str::to_owned) {
            let tell = tell.clone();
            std::thread::spawn(move || {
                if let Ok(found) = name.to_socket_addrs() {
                    let _ = tell.send(Help::Entries(found.collect()));
                }
            });
        }
    }
    if door {
        rt.far.door_tried = false;
        let port = own_port(rt);
        std::thread::spawn(move || {
            if let Some(own) = way_out_v4() {
                let tell = tell.clone();
                Door::open(own, port, move |door| {
                    let _ = tell.send(Help::Door(door));
                });
            }
            let _ = tell.send(Help::NoMoreDoors);
        });
    }
}

pub(super) fn invite(rt: &mut ActiveRuntime, with_strangers: bool, now: Instant) {
    if !rt.is_group_host || rt.zero_trace {
        return;
    }
    if rt.far.hosts.len() >= MOST_INVITATIONS {
        let ended = rt.far.hosts.iter().position(|host| !host.is_valid());
        let Some(ended) = ended else {
            rt.far.has_enough = true;
            rt.far.shown = Some(Shown::default());
            rt.far.looked_at = None;
            return;
        };
        rt.far.hosts.remove(ended);
    }
    rt.far.has_enough = false;
    rt.socket.add_v6();
    let invitation = Invitation::new(minutes_now() + INVITATION_MINUTES);
    let mut host = FarHost::new(invitation, Vec::new(), own_port(rt));
    if let Some(own) = rt.socket.own_v6() {
        host.add_own_address(own);
    }
    if let Some(door) = rt.far.door.as_ref().filter(|door| door.leads_here()) {
        host.add_own_address(door.outside);
    }
    rt.far.hosts.push(host);
    rt.far.is_quick = with_strangers;
    rt.far.agreed |= with_strangers;
    rt.far.asked_at = Some(now);
    rt.far.shown = None;
    let is_fresh = rt.far.door.as_ref().is_some_and(Door::is_fresh);
    let door = !is_fresh && may_open_doors();
    rt.far.door_tried = !door;
    if with_strangers || door {
        ask_for_help(rt, with_strangers, door);
    }
}

fn time_left(ends_at: u32) -> String {
    let minutes = ends_at.saturating_sub(minutes_now());
    let (hours, rest) = (minutes / 60, minutes % 60);
    let word = |count: u32, one: &str| {
        let end = if count == 1 { "" } else { "s" };
        format!("{count} {one}{end}")
    };
    match (hours, rest) {
        (0, rest) => word(rest, "minute"),
        (1, 59) => word(2, "hour"),
        (hours, 0) => word(hours, "hour"),
        (hours, rest) => format!("{} {}", word(hours, "hour"), word(rest, "minute")),
    }
}

fn show_invitation(rt: &mut ActiveRuntime, ui: &CallUi, now: Instant) {
    let recently = |at: Instant| now.duration_since(at) < LOOK_AGAIN;
    if rt.far.asked_at.is_none() && rt.far.looked_at.is_some_and(recently) {
        return;
    }
    rt.far.looked_at = Some(now);
    let Some(host) = rt.far.hosts.last() else {
        return;
    };
    if let Some(asked_at) = rt.far.asked_at {
        let is_ready = if rt.far.is_quick {
            host.is_ready()
        } else {
            rt.far.door_tried
        };
        if !is_ready && now.duration_since(asked_at) < READY_LIMIT {
            return;
        }
        rt.far.asked_at = None;
        rt.far.shown = Some(Shown::default());
    }
    let Some(before) = &rt.far.shown else { return };
    if !host.is_valid() {
        rt.far.shown = None;
        ui.update(|ui| {
            ui.set_invite_state(0);
            ui.set_invite_text("".into());
            ui.set_invite_note(LAST_ENDED.into());
        });
        return;
    }
    if host.is_ready()
        && let Ok(mut known) = KNOWN_MACHINES.lock()
        && known.is_empty()
    {
        *known = host.known_machines();
    }
    let invitation = host.invitation();
    let note = if rt.far.has_enough {
        ENOUGH
    } else if host.router_is_strict() {
        HOST_STRICT
    } else if rt.far.is_quick && invitation.drawers.is_empty() {
        NO_STRANGERS
    } else if invitation.host.is_empty() && invitation.drawers.is_empty() {
        NO_DOOR
    } else {
        ""
    };
    let shown = Shown {
        text: invitation.write(),
        left: time_left(invitation.ends_at),
        note,
    };
    if *before == shown {
        return;
    }
    let is_new = before.text != shown.text;
    let (text, left) = (shown.text.clone(), shown.left.clone());
    rt.far.shown = Some(shown);
    ui.update(move |ui| {
        if is_new {
            ui.set_invite_copied(false);
        }
        if ui.get_invite_state() != 0 {
            ui.set_invite_state(2);
        }
        ui.set_invite_text(text.into());
        ui.set_invite_left(left.into());
        ui.set_invite_note(note.into());
    });
}

pub(super) fn take_reply(rt: &mut ActiveRuntime, ui: &CallUi, text: &str, now: Instant) {
    let mut hosts = rt.far.hosts.iter_mut().rev();
    let taken = hosts.any(|host| host.take_reply(text, now));
    rt.far.reply_taken = taken.then_some((now, rt.remote_order.len()));
    let note = if taken { REPLY_TAKEN } else { REPLY_REFUSED };
    ui.update(move |ui| ui.set_reply_note(note.into()));
}

fn follow_reply(rt: &mut ActiveRuntime, ui: &CallUi, now: Instant) {
    let Some((at, people)) = rt.far.reply_taken else {
        return;
    };
    let note = if rt.remote_order.len() > people {
        ""
    } else if now.duration_since(at) >= GUEST_ANSWERS_WITHIN {
        REPLY_UNANSWERED
    } else {
        return;
    };
    rt.far.reply_taken = None;
    ui.update(move |ui| ui.set_reply_note(note.into()));
}

pub(super) fn reply_was_sent(rt: &mut ActiveRuntime) {
    rt.far.reply_sent = true;
}

fn show_reply(rt: &mut ActiveRuntime, ui: &CallUi, now: Instant) {
    let (Some(guest), Some(plan)) = (&rt.far.guest, &rt.join_plan) else {
        return;
    };
    let waited = now.duration_since(plan.step_started);
    let is_time = if rt.far.agreed {
        waited >= REPLY_AFTER
    } else {
        waited >= REPLY_AFTER / 3 && (rt.far.door_tried || waited >= DOOR_LIMIT)
    };
    let known = guest.own_addresses().len();
    if !is_time || known <= rt.far.reply_shown || !guest.doors(now).is_empty() {
        return;
    }
    if let Some(reply) = guest.reply() {
        rt.far.reply_shown = known;
        ui.update(move |ui| {
            ui.set_far_reply_copied(false);
            ui.set_far_reply(reply.into());
        });
    }
}

pub(super) fn limit(rt: &ActiveRuntime) -> Option<Duration> {
    rt.far.guest.as_ref()?;
    Some(if rt.far.reply_sent {
        REPLY_SENT_LIMIT
    } else if rt.far.reply_shown > 0 && !rt.far.agreed {
        REPLY_SHOWN_LIMIT
    } else {
        JOIN_LIMIT
    })
}

pub(super) fn gives_up(rt: &ActiveRuntime, now: Instant) -> Option<&'static str> {
    let guest = rt.far.guest.as_ref().filter(|_| !rt.far.comes_back)?;
    let waited = now.duration_since(rt.join_plan.as_ref()?.step_started);
    (waited >= JUDGE_STRICT_AFTER && guest.cannot_meet()).then_some(BOTH_STRICT)
}

pub(super) fn why_not(rt: &ActiveRuntime) -> Option<&'static str> {
    let guest = rt.far.guest.as_ref()?;
    Some(if guest.shares_address_with_host() {
        SAME_ADDRESS
    } else if !rt.far.comes_back && guest.invitation().ends_at <= minutes_now() {
        MAYBE_ENDED
    } else {
        NO_ANSWER
    })
}

pub(super) fn send_offer(rt: &mut ActiveRuntime, now: Instant) -> bool {
    let (Some(guest), Some(plan)) = (&rt.far.guest, &mut rt.join_plan) else {
        return false;
    };
    if rt.far.next_offer.is_none_or(|at| now >= at) {
        let mut hosts = guest.doors(now);
        if rt.far.offers == 0 {
            hosts.extend(&guest.invitation().host);
        }
        for host in hosts {
            send_control(&rt.socket, &rt.relay_link, &plan.offer, host);
        }
        rt.far.next_offer = Some(now + OFFER_EVERY);
        rt.far.offers += 1;
        plan.last_offer_sent = now;
    }
    !rt.far.comes_back
}

fn take_help(rt: &mut ActiveRuntime) {
    let mut came = Vec::new();
    rt.far.helps.retain(|help| {
        loop {
            match help.try_recv() {
                Ok(help) => came.push(help),
                Err(why) => return why == TryRecvError::Empty,
            }
        }
    });
    for help in came {
        match help {
            Help::Entries(entries) => {
                let has_v6 = rt.socket.own_v6().is_some();
                if rt.far.is_quick
                    && let Some(host) = rt.far.hosts.last_mut()
                {
                    host.add_entries(entries.into_iter().filter(|addr| has_v6 || addr.is_ipv4()));
                }
            }
            Help::Door(door) => {
                rt.far.door_tried = true;
                if door.leads_here() {
                    for host in &mut rt.far.hosts {
                        host.add_own_address(door.outside);
                    }
                    if let Some(guest) = &mut rt.far.guest {
                        guest.add_own_address(door.outside);
                    }
                }
                rt.far.door = Some(match rt.far.door.take() {
                    Some(old) => old.joined_by(door),
                    None => door,
                });
            }
            Help::NoMoreDoors => rt.far.door_tried = true,
        }
    }
}

fn meet(rt: &mut ActiveRuntime, now: Instant) {
    rt.far.meeting.take_if(|meeting| meeting.is_over(now));
    let Some(meeting) = &mut rt.far.meeting else {
        return;
    };
    let mut send = |packet: &[u8], to: SocketAddr| {
        let _ = rt.socket.send_to(packet, to);
    };
    meeting.speak(now, &mut send);
    if let Some((packet, to)) = meeting.fan(now) {
        rt.socket.fan_out(&packet, to);
        rt.far.fanned_at = Some(now);
    }
}

fn hear_introduced(rt: &mut ActiveRuntime, packet: &[u8], src: SocketAddr, now: Instant) -> bool {
    let mut answers = Vec::new();
    let mut send = |packet: &[u8], _: SocketAddr| answers.push(packet.to_vec());
    let meeting = rt.far.meeting.as_mut();
    let Some(id) = meeting.and_then(|meeting| meeting.hear(packet, src, &mut send)) else {
        return false;
    };
    note_path(rt, id, src, now);
    for answer in answers {
        let _ = rt.socket.send_to(&answer, src);
    }
    true
}

fn fold_the_fan(rt: &mut ActiveRuntime, now: Instant) {
    let old = |at: Instant| now.duration_since(at) >= FAN_KEPT_FOR;
    if rt.far.fanned_at.is_some_and(old) {
        rt.far.fanned_at = None;
        rt.socket.fold();
    }
}

pub(super) fn speak(rt: &mut ActiveRuntime, ui: &CallUi, now: Instant) {
    if rt.zero_trace {
        return;
    }
    meet(rt, now);
    fold_the_fan(rt, now);
    let far = &rt.far;
    if far.hosts.is_empty() && far.guest.is_none() && far.hellos.is_empty() {
        return;
    }
    take_help(rt);
    show_invitation(rt, ui, now);
    follow_reply(rt, ui, now);
    show_reply(rt, ui, now);
    say_hello_on_the_other_path(rt, now);
    let mut out = Vec::new();
    let mut send = |packet: &[u8], to: SocketAddr| out.push((packet.to_vec(), to));
    let mut fans = Vec::new();
    for host in &mut rt.far.hosts {
        host.speak(now, &mut send);
        fans.extend(host.fan(now));
    }
    if let Some(guest) = &mut rt.far.guest
        && rt.join_plan.is_some()
    {
        guest.speak(now, &mut send);
        fans.extend(guest.fan(now));
    }
    for (packet, to) in out {
        let _ = rt.socket.send_to(&packet, to);
    }
    fans.retain(|(_, to)| rt.direct_peers.values().all(|peer| peer != to));
    for (packet, to) in fans {
        rt.socket.fan_out(&packet, to);
        rt.far.fanned_at = Some(now);
    }
}

pub(super) fn hear(rt: &mut ActiveRuntime, packet: &[u8], src: SocketAddr, now: Instant) -> bool {
    if rt.zero_trace {
        return false;
    }
    if hear_introduced(rt, packet, src, now) {
        return true;
    }
    let mut out = Vec::new();
    let mut send = |packet: &[u8], to: SocketAddr| out.push((packet.to_vec(), to));
    let mut heard = false;
    for host in &mut rt.far.hosts {
        heard |= host.hear(packet, src, now, &mut send);
    }
    if let Some(guest) = &mut rt.far.guest {
        let before = guest.doors(now).len();
        heard |= guest.hear(packet, src, now, &mut send);
        if guest.doors(now).len() > before {
            rt.far.next_offer = None;
        }
    }
    if heard && is_knock(packet) {
        rt.socket.keep(src);
    }
    for (packet, to) in out {
        let _ = rt.socket.send_to(&packet, to);
    }
    heard
}

pub(super) fn arrived(rt: &mut ActiveRuntime, now: Instant) {
    if let Some(guest) = rt.far.guest.take() {
        let host = guest.invitation().host.iter().copied();
        let path = rt.direct_peers.values().next().copied();
        let others = host.filter(|addr| path.is_some_and(|path| path.is_ipv4() != addr.is_ipv4()));
        rt.far.hellos = others
            .flat_map(|addr| HELLOS_MS.map(|ms| (now + Duration::from_millis(ms), addr)))
            .collect();
        rt.far.is_strict = guest.router_is_strict();
        rt.far.way_back = Some((guest.invitation().clone(), rt.far.agreed));
    }
    rt.far.reply_shown = 0;
    if rt.far.fanned_at.take().is_some() {
        rt.socket.fold();
    }
}

fn say_hello_on_the_other_path(rt: &mut ActiveRuntime, now: Instant) {
    if rt.far.guest.is_some() || rt.session.live_key().is_none() {
        return;
    }
    let (due, later) = std::mem::take(&mut rt.far.hellos)
        .into_iter()
        .partition::<Vec<_>, _>(|(at, _)| now >= *at);
    rt.far.hellos = later;
    for (_, addr) in due {
        let seq = next_repair_seq(rt, 2);
        let room_id = rt.session.room_id;
        let Ok(hello) = rt.v3.seal_media_checked(room_id, 0, 11, seq, &[2]) else {
            continue;
        };
        {
            let _ = rt.socket.send_to(&hello, addr);
        }
    }
}

pub(super) fn note_path(rt: &mut ActiveRuntime, id: u16, src: SocketAddr, now: Instant) {
    if rt.zero_trace {
        return;
    }
    if rt.socket.is_fanned() {
        rt.socket.keep(src);
    }
    let alive = |at: &Instant| now.duration_since(*at) < PATH_IS_ALIVE;
    if let Some(current) = rt.direct_peers.get(&id)
        && current.is_ipv4() != src.is_ipv4()
        && rt.far.path_heard.get(&id).is_some_and(alive)
    {
        rt.far.second_paths.insert(id, src);
        return;
    }
    rt.far.path_heard.insert(id, now);
    rt.direct_peers.insert(id, src);
}

pub(super) fn forget_path(rt: &mut ActiveRuntime, id: u16) {
    rt.far.path_heard.remove(&id);
    rt.far.second_paths.remove(&id);
}

pub(super) fn way_back(rt: &mut ActiveRuntime) -> Option<(Invitation, bool)> {
    let mut hosts = rt.far.hosts.iter().rev();
    let Some(host) = hosts.find(|host| !host.invitation().drawers.is_empty()) else {
        return rt.far.way_back.take();
    };
    let mut invitation = host.invitation().clone();
    invitation.host.clear();
    Some((invitation, rt.far.agreed))
}

pub(super) fn route_back(code: &PinCode) -> Option<(Invitation, bool, JoinRoute)> {
    let last = LAST_MEETING.lock().ok()?;
    let last = last.as_ref()?;
    let known = last
        .codes
        .iter()
        .any(|known| known.as_str() == code.as_str());
    let (invitation, agreed) = last.invitation.as_ref().filter(|_| known)?;
    let route = JoinRoute {
        slot_id: last.slot_id,
        secret: Zeroizing::new(last.secret.to_vec()),
    };
    Some((invitation.clone(), *agreed, route))
}

pub(super) fn start_joining(
    network: CallNetwork,
    invitation: Invitation,
    with_strangers: bool,
    way_back: Option<JoinRoute>,
    profile: Arc<CallProfile>,
    now: Instant,
) -> Option<Box<ActiveRuntime>> {
    if network.zero_trace {
        return None;
    }
    let comes_back = way_back.is_some();
    let route = way_back.unwrap_or_else(|| JoinRoute {
        slot_id: invitation.slot_id(),
        secret: Zeroizing::new(invitation.join_secret().to_vec()),
    });
    let mut rt = start_guest(network, vec![route], profile, now)?;
    rt.socket.add_v6();
    let mut guest = FarGuest::new(invitation, with_strangers, own_port(&rt), now);
    if let Some(own) = rt.socket.own_v6() {
        guest.add_own_address(own);
    }
    rt.far.guest = Some(guest);
    rt.far.agreed = with_strangers;
    rt.far.comes_back = comes_back;
    let door = !with_strangers && may_open_doors();
    rt.far.door_tried = !door;
    if door {
        ask_for_help(&mut rt, false, true);
    }
    Some(rt)
}

fn best_pair(a: &[SocketAddr], b: &[SocketAddr]) -> Option<(SocketAddr, SocketAddr)> {
    let of = |all: &[SocketAddr], is_v6: bool| all.iter().copied().find(|x| x.is_ipv6() == is_v6);
    [true, false]
        .into_iter()
        .find_map(|is_v6| Some((of(a, is_v6)?, of(b, is_v6)?)))
        .or_else(|| Some((*a.first()?, *b.first()?)))
}

pub(super) fn introductions(rt: &ActiveRuntime) -> Vec<(SocketAddr, Vec<u8>)> {
    if !rt.is_group_host {
        return Vec::new();
    }
    let outside = rt.far.hosts.iter().rev().find_map(FarHost::outside_v4);
    let seen_from = |addr: SocketAddr, there: SocketAddr| match outside {
        Some(outside) if is_public(there) && !is_public(addr) => {
            SocketAddr::new(outside, addr.port())
        }
        _ => addr,
    };
    let everyone: Vec<(u16, Vec<SocketAddr>)> = rt
        .remote_order
        .iter()
        .filter_map(|id| {
            let mut paths = vec![*rt.direct_peers.get(id)?];
            paths.extend(rt.far.second_paths.get(id));
            Some((*id, paths))
        })
        .collect();
    let mut order = rt.remote_order.clone();
    order.sort_unstable();
    let next = &order[..order.len().min(2)];
    let invitations = rt.far.hosts.iter().map(|host| {
        let mut invitation = host.invitation().clone();
        invitation.host.clear();
        invitation
    });
    let invitations: Vec<Vec<u8>> = invitations
        .filter(|invitation| !invitation.drawers.is_empty())
        .map(|invitation| invitation.pack())
        .collect();
    let secret = Introductions::new_secret();
    let mut letters = Vec::new();
    for (id, mine) in &everyone {
        let mut letter = secret.to_vec();
        for (other, theirs) in &everyone {
            if other != id
                && (next.contains(id) || next.contains(other))
                && let Some((there, addr)) = best_pair(mine, theirs)
            {
                let address = write_address(seen_from(addr, there));
                letter.extend(other.to_be_bytes());
                letter.push(address.len() as u8);
                letter.extend(address);
            }
        }
        for invitation in invitations.iter().filter(|_| next.contains(id)) {
            if letter.len() + invitation.len() < MOST_LETTER_BYTES {
                letter.extend([0, 0, invitation.len() as u8]);
                letter.extend(invitation);
            }
        }
        letters.push((mine[0], letter));
    }
    letters
}

pub(super) fn note_introduction(rt: &mut ActiveRuntime, mut letter: &[u8]) {
    rt.far.introduced.clear();
    rt.far.inherited.clear();
    rt.far.secret = None;
    let Some((secret, entries)) = letter.split_first_chunk() else {
        return;
    };
    rt.far.secret = Some(*secret);
    letter = entries;
    while let Some((&[high, low, len], rest)) = letter.split_first_chunk() {
        let Some((content, rest)) = rest.split_at_checked(usize::from(len)) else {
            return;
        };
        letter = rest;
        match u16::from_be_bytes([high, low]) {
            0 if rt.far.inherited.len() < MOST_INVITATIONS => {
                rt.far.inherited.extend(Invitation::unpack(content));
            }
            id if id != 0 && rt.far.introduced.len() < MOST_PEOPLE => {
                let address = read_address(content).map(|addr| (id, addr));
                rt.far.introduced.extend(address);
            }
            _ => return,
        }
    }
}

pub(super) fn meet_introduced(rt: &mut ActiveRuntime, now: Instant) {
    if rt.zero_trace {
        return;
    }
    let host = rt.group_host;
    let mine = rt.is_group_host;
    let introduced: Vec<(u16, SocketAddr)> = rt
        .far
        .introduced
        .iter()
        .filter(|(id, _)| rt.remote_order.contains(id) && (mine || *id == host))
        .copied()
        .collect();
    if !introduced.is_empty() {
        if introduced.iter().any(|(_, addr)| addr.is_ipv6()) {
            rt.socket.add_v6();
        }
        rt.far.path_heard.clear();
        rt.far.second_paths.clear();
        rt.direct_peers = introduced.iter().copied().collect();
        let own_id = rt.session.local_sender_id;
        let is_strict = rt.far.is_strict;
        rt.far.meeting = rt
            .far
            .secret
            .take()
            .map(|secret| Introductions::new(secret, own_id, introduced, is_strict, now));
    }
    let inherited = std::mem::take(&mut rt.far.inherited);
    if mine && rt.far.agreed {
        let port = own_port(rt);
        rt.far.hosts.extend(
            inherited
                .into_iter()
                .map(|invitation| FarHost::take_over(invitation, port, rt.far.is_strict, now)),
        );
    }
    rt.meta_burst_remaining = 3;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_left_is_said_in_plain_words() {
        for (minutes, words) in [
            (120, "2 hours"),
            (119, "2 hours"),
            (118, "1 hour 58 minutes"),
            (61, "1 hour 1 minute"),
            (60, "1 hour"),
            (45, "45 minutes"),
            (1, "1 minute"),
        ] {
            let now = minutes_now();
            let said = time_left(now + minutes);
            assert!(said == words || minutes_now() != now, "{minutes}: {said}");
        }
    }
}
