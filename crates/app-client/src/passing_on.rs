use super::*;

const REQUEST_GAP: Duration = Duration::from_millis(200);
const PASSED_KEPT_FOR: Duration = Duration::from_millis(1_000);
const MOST_PASSED_KEPT: usize = 1_200;

struct PassedPiece {
    sender: u16,
    stream: u8,
    frame_id: u32,
    index: u16,
    packet: Vec<u8>,
    at: Instant,
}

#[derive(Default)]
pub(super) struct PassingOn {
    pieces: VecDeque<PassedPiece>,
    requested_at: HashMap<u8, Instant>,
}

pub(super) fn pass_on(
    rt: &mut ActiveRuntime,
    header: MediaV3Header,
    src: SocketAddr,
    packet: &[u8],
    plain: &[u8],
    now: Instant,
) {
    if !rt.is_group_host || rt.direct_peers.is_empty() {
        return;
    }
    let sender = header.sender_id;
    let is_big = rt.remote_order.len() >= BIG_GROUP;
    match (header.media_kind, plain) {
        (11, &[1, _, _, _, _, high, low]) => {
            pass_to(rt, u16::from_be_bytes([high, low]), sender, src, packet);
        }
        (12, &[stream, high, low, ref wanted @ ..]) => {
            let from = u16::from_be_bytes([high, low]);
            if from != rt.session.local_sender_id && !answer(rt, sender, (from, stream), wanted) {
                pass_to(rt, from, sender, src, packet);
            }
        }
        (8, &[stream, ..]) => {
            let requested_at = &mut rt.passing_on.requested_at;
            let lately = |at: &Instant| now.duration_since(*at) < REQUEST_GAP;
            if !requested_at.get(&stream).is_some_and(lately) {
                requested_at.insert(stream, now);
                forward_lan_media(rt, sender, src, packet);
            }
        }
        (9 | 10, _) if is_big || rt.host_line.is_in_trouble(now) => {}
        (stream @ (1 | 7), &[a, b, c, d, high, low, ..]) => {
            let old = |piece: &PassedPiece| now.duration_since(piece.at) > PASSED_KEPT_FOR;
            let pieces = &mut rt.passing_on.pieces;
            while pieces.len() >= MOST_PASSED_KEPT || pieces.front().is_some_and(old) {
                pieces.pop_front();
            }
            pieces.push_back(PassedPiece {
                sender,
                stream,
                frame_id: u32::from_be_bytes([a, b, c, d]),
                index: u16::from_be_bytes([high, low]),
                packet: packet.to_vec(),
                at: now,
            });
            forward_lan_media(rt, sender, src, packet);
        }
        _ => forward_lan_media(rt, sender, src, packet),
    }
}

fn pass_to(rt: &ActiveRuntime, to: u16, sender: u16, src: SocketAddr, packet: &[u8]) {
    match rt.direct_peers.get(&to) {
        _ if to == rt.session.local_sender_id => {}
        Some(&there) if there != src => {
            note_sent(rt, packet);
            let _ = rt.socket.send_to(packet, there);
        }
        Some(_) => {}
        None => forward_lan_media(rt, sender, src, packet),
    }
}

fn answer(rt: &ActiveRuntime, to: u16, (from, stream): (u16, u8), wanted: &[u8]) -> bool {
    let Some(&there) = rt.direct_peers.get(&to) else {
        return false;
    };
    let mut has_all = true;
    for &[a, b, c, d, high, low] in wanted.as_chunks::<6>().0.iter().take(MOST_WANTED) {
        let (frame_id, index) = (
            u32::from_be_bytes([a, b, c, d]),
            u16::from_be_bytes([high, low]),
        );
        let mut found = false;
        for piece in rt.passing_on.pieces.iter().filter(|piece| {
            (piece.sender, piece.stream, piece.frame_id) == (from, stream, frame_id)
                && (index == WHOLE_PICTURE || piece.index == index)
        }) {
            found = true;
            note_sent(rt, &piece.packet);
            let _ = rt.socket.send_to(&piece.packet, there);
        }
        has_all &= found;
    }
    has_all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{ONE_CALL_AT_A_TIME, Side};
    use std::net::{Ipv4Addr, UdpSocket};

    #[test]
    fn requests_go_only_where_they_are_needed() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let me = host.rt.session.local_sender_id;
        let ids = [2, 3, 4].map(|id| if id == me { 5 } else { id });
        let sockets = ids.map(|_| {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        });
        let there = [0, 1, 2].map(|i| sockets[i].local_addr().unwrap());
        host.rt.direct_peers = ids.into_iter().zip(there).collect();
        let now = Instant::now();
        let mut pass = |from: usize, kind: u8, plain: &[u8], later_ms: u64| {
            let header = MediaV3Header {
                room_id: 1,
                epoch: 1,
                sender_id: ids[from],
                stream_tier: 0,
                media_kind: kind,
                seq_num: 1,
            };
            let packet = [&header.to_bytes()[..], plain].concat();
            let now = now + Duration::from_millis(later_ms);
            pass_on(&mut host.rt, header, there[from], &packet, plain, now);
            std::thread::sleep(Duration::from_millis(20));
            [0, 1, 2].map(|i| {
                let mut buffer = [0; 256];
                let mut count = 0;
                while sockets[i].recv_from(&mut buffer).is_ok() {
                    count += 1;
                }
                count
            })
        };
        let [high, low] = ids[2].to_be_bytes();
        let piece = |index: u8| [0, 0, 0, 9, 0, index, 1, 2, 3];
        assert_eq!(pass(2, 1, &piece(0), 0), [1, 1, 0]);
        assert_eq!(pass(2, 1, &piece(1), 0), [1, 1, 0]);
        assert_eq!(
            pass(0, 12, &[1, high, low, 0, 0, 0, 9, 0, 1], 10),
            [1, 0, 0]
        );
        assert_eq!(
            pass(1, 12, &[1, high, low, 0, 0, 0, 9, 255, 255], 10),
            [0, 2, 0]
        );
        assert_eq!(
            pass(0, 12, &[1, high, low, 0, 0, 0, 8, 0, 1], 10),
            [0, 0, 1]
        );
        assert_eq!(pass(0, 11, &[1, 0, 0, 0, 7, high, low], 10), [0, 0, 1]);
        assert_eq!(pass(0, 8, &[1], 10), [0, 1, 1]);
        assert_eq!(pass(1, 8, &[1], 100), [0, 0, 0]);
        assert_eq!(pass(1, 8, &[1], 230), [1, 0, 1]);
        assert_eq!(pass(0, 9, &[5; 20], 240), [0, 1, 1]);
        assert_eq!(pass(0, 0, &[5; 20], 240), [0, 1, 1]);
    }
}
