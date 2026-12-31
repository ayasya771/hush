use crate::{FrameReassembler, MediaError, is_h264_keyframe};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

pub const WHOLE_PICTURE: u16 = u16::MAX;
const MOST_HELD: usize = 16;
const SURELY_MISSING: Duration = Duration::from_millis(8);
const MOST_REQUESTS: u8 = 3;
pub const NEAR: Duration = Duration::from_millis(90);
const REORDER_ROOM: Duration = Duration::from_millis(30);
const WORTH_ASKING_FOR: Duration = Duration::from_millis(400);

struct Request {
    times: u8,
    at: Instant,
}

#[derive(Default)]
pub struct PictureLine {
    pieces: FrameReassembler,
    next: Option<u32>,
    newest: u32,
    held: BTreeMap<u32, Vec<u8>>,
    waiting_since: Option<Instant>,
    ready: Vec<(u32, Vec<u8>)>,
    requests: HashMap<(u32, u16), Request>,
}

impl PictureLine {
    pub fn hear_piece(&mut self, packet: &[u8], now: Instant) -> Result<(), MediaError> {
        let frame_id = packet.first_chunk().map(|id| u32::from_be_bytes(*id));
        if let Some(frame_id) = frame_id {
            self.notice(frame_id);
        }
        if let Some((frame_id, picture)) = self.pieces.push_chunk(packet, now)? {
            self.finish(frame_id, picture, now);
        }
        Ok(())
    }

    pub fn hear_spare(&mut self, packet: &[u8], now: Instant) {
        if let Some((frame_id, picture)) = self.pieces.push_spare(packet, now) {
            self.notice(frame_id);
            self.finish(frame_id, picture, now);
        }
    }

    fn notice(&mut self, frame_id: u32) {
        if frame_id <= 2 && self.newest > 10 {
            self.next = None;
            self.newest = 0;
            self.held.clear();
            self.requests.clear();
            self.waiting_since = None;
        }
        self.newest = self.newest.max(frame_id);
    }

    fn finish(&mut self, frame_id: u32, picture: Vec<u8>, now: Instant) {
        self.requests.retain(|&(id, _), _| id != frame_id);
        match self.next {
            Some(next) if frame_id < next => return,
            Some(next) if frame_id > next && !is_h264_keyframe(&picture) => {
                self.held.insert(frame_id, picture);
                self.waiting_since.get_or_insert(now);
            }
            _ => self.let_through(frame_id, picture),
        }
        if self.held.is_empty() {
            self.waiting_since = None;
        }
    }

    fn let_through(&mut self, frame_id: u32, picture: Vec<u8>) {
        self.held.retain(|&id, _| id > frame_id);
        self.ready.push((frame_id, picture));
        let mut next = frame_id.wrapping_add(1);
        while let Some(picture) = self.held.remove(&next) {
            self.ready.push((next, picture));
            next = next.wrapping_add(1);
        }
        self.next = Some(next);
        self.requests.retain(|&(id, _), _| id >= next);
    }

    pub fn ready(&mut self, round_trip: Option<Duration>, now: Instant) -> Vec<(u32, Vec<u8>)> {
        let patience = match round_trip {
            Some(time) if time <= NEAR => time + REORDER_ROOM,
            _ => REORDER_ROOM,
        };
        let tired = self
            .waiting_since
            .is_some_and(|since| now.duration_since(since) >= patience);
        if (tired || self.held.len() > MOST_HELD)
            && let Some((frame_id, picture)) = self.held.pop_first()
        {
            self.let_through(frame_id, picture);
            self.waiting_since = (!self.held.is_empty()).then_some(now);
        }
        std::mem::take(&mut self.ready)
    }

    pub fn wanted(&mut self, round_trip: Option<Duration>, now: Instant) -> Vec<(u32, u16)> {
        let Some(round_trip) = round_trip.filter(|&time| time <= NEAR) else {
            return Vec::new();
        };
        let Some(next) = self.next else {
            return Vec::new();
        };
        let mut missing = self.pieces.missing_since(SURELY_MISSING, now);
        missing.retain(|&(id, _)| id >= next);
        for id in next..self.newest {
            if !self.held.contains_key(&id) && !self.pieces.has_begun(id) {
                missing.push((id, WHOLE_PICTURE));
            }
        }
        let again = round_trip.mul_f32(1.3).max(Duration::from_millis(20));
        self.requests
            .retain(|_, request| now.duration_since(request.at) < WORTH_ASKING_FOR);
        missing.retain(|&wanted| {
            let request = self.requests.entry(wanted).or_insert(Request {
                times: 0,
                at: now - again,
            });
            let due = request.times < MOST_REQUESTS && now.duration_since(request.at) >= again;
            if due {
                request.times += 1;
                request.at = now;
            }
            due
        });
        missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk_compressed_frame;
    use crate::repair::{spare_pieces, spares_needed};
    use std::collections::VecDeque;

    const FRAME: Duration = Duration::from_millis(33);
    const STEP: Duration = Duration::from_millis(3);

    fn picture(id: u32) -> Vec<u8> {
        let full = id % 300 == 1;
        let kind = if full { 0x65 } else { 0x41 };
        let length = if full {
            30_000
        } else {
            1_200 + (id as usize * 7_919) % 3_400
        };
        let mut bytes = vec![0, 0, 0, 1, kind];
        bytes.extend((0..length).map(|i| (i as u32).wrapping_mul(id) as u8 | 1));
        bytes
    }

    struct Line {
        dice: u64,
        per_mille: u64,
        bursts: bool,
        losing: bool,
    }

    impl Line {
        fn loses(&mut self) -> bool {
            self.dice ^= self.dice << 13;
            self.dice ^= self.dice >> 7;
            self.dice ^= self.dice << 17;
            let roll = (self.dice % 1_000_000) as f64 / 1_000_000.0;
            let lost = self.per_mille as f64 / 1_000.0;
            let chance = match (self.bursts, self.losing) {
                (false, _) => lost,
                (true, true) => 2.0 / 3.0,
                (true, false) => lost / (1.0 - lost) / 3.0,
            };
            self.losing = roll < chance;
            self.losing
        }
    }

    struct Watched {
        broken: f64,
        extra_data: f64,
        slowest: Duration,
    }

    fn watch(per_mille: u64, bursts: bool, one_way: Duration, repair: bool) -> Watched {
        let mut line = Line {
            dice: 0x9e37_79b9_7f4a_7c15,
            per_mille,
            bursts,
            losing: false,
        };
        let begin = Instant::now();
        let round_trip = one_way * 2;
        let mut receiver = PictureLine::default();
        let mut post: VecDeque<(Instant, bool, Vec<u8>)> = VecDeque::new();
        let mut asked: VecDeque<(Instant, (u32, u16))> = VecDeque::new();
        let mut kept: HashMap<(u32, u16), Vec<u8>> = HashMap::new();
        let (mut plain, mut extra, mut shown) = (0usize, 0usize, 0u32);
        let mut slowest = Duration::ZERO;
        let frames = 1_500u32;
        let mut expected = 1;
        let mut id = 0;
        for step in 0..(frames * 11 + 300) {
            let now = begin + STEP * step;
            if step % 11 == 0 && id < frames {
                id += 1;
                let whole = picture(id);
                let pieces = chunk_compressed_frame(id, &whole);
                let bare: Vec<&[u8]> = pieces.iter().map(|piece| &piece[8..]).collect();
                let loss = (per_mille * 10) as u16;
                let spares = spares_needed(
                    bare.len(),
                    loss,
                    is_h264_keyframe(&whole),
                    one_way < NEAR / 2,
                );
                let spares = spare_pieces(id, &bare, if repair { spares } else { 0 });
                plain += pieces.iter().map(Vec::len).sum::<usize>();
                extra += spares.iter().map(Vec::len).sum::<usize>();
                for (index, piece) in pieces.into_iter().enumerate() {
                    kept.insert((id, index as u16), piece.clone());
                    if !line.loses() {
                        post.push_back((now + one_way, false, piece));
                    }
                }
                for spare in spares {
                    if !line.loses() {
                        post.push_back((now + one_way, true, spare));
                    }
                }
            }
            while asked.front().is_some_and(|&(at, _)| at <= now) {
                let (_, (frame_id, index)) = asked.pop_front().unwrap();
                let all = kept
                    .iter()
                    .filter(|((id, i), _)| {
                        *id == frame_id && (index == WHOLE_PICTURE || *i == index)
                    })
                    .map(|(_, piece)| piece.clone());
                for piece in all.collect::<Vec<_>>() {
                    extra += piece.len();
                    if !line.loses() {
                        post.push_back((now + one_way, false, piece));
                    }
                }
            }
            post.make_contiguous().sort_by_key(|(at, ..)| *at);
            while post.front().is_some_and(|&(at, ..)| at <= now) {
                let (_, spare, packet) = post.pop_front().unwrap();
                if spare {
                    receiver.hear_spare(&packet, now);
                } else {
                    receiver.hear_piece(&packet, now).unwrap();
                }
            }
            if repair {
                for wanted in receiver.wanted(Some(round_trip), now) {
                    if !line.loses() {
                        asked.push_back((now + one_way, wanted));
                    }
                }
            }
            for (frame_id, whole) in receiver.ready(Some(round_trip), now) {
                assert!(whole == picture(frame_id), "{frame_id}");
                assert!(frame_id >= expected, "{frame_id} after {expected}");
                expected = frame_id + 1;
                shown += 1;
                let made = begin + FRAME * (frame_id - 1);
                slowest = slowest.max(now.duration_since(made).saturating_sub(one_way));
            }
        }
        Watched {
            broken: f64::from(frames - shown) * 100.0 / f64::from(frames),
            extra_data: extra as f64 * 100.0 / plain as f64,
            slowest,
        }
    }

    #[test]
    fn pictures_arrive_whole_on_a_bad_line() {
        for (way, most) in [(5, 0.2), (125, 1.0)] {
            for (per_mille, bursts) in [
                (0, false),
                (10, false),
                (50, false),
                (150, false),
                (50, true),
            ] {
                let one_way = Duration::from_millis(way);
                let before = watch(per_mille, bursts, one_way, false);
                let after = watch(per_mille, bursts, one_way, true);
                println!(
                    "pictures, {way} ms away, {}% lost{}: {:.2}% missing, was {:.2}%; \
                     {:.0}% more data, slowest {:?} late",
                    per_mille / 10,
                    if bursts { " in bursts" } else { "" },
                    after.broken,
                    before.broken,
                    after.extra_data,
                    after.slowest
                );
                let most = if bursts { 6.0 } else { most };
                assert!(after.broken <= most, "{per_mille} per mille, {way} ms");
                assert!(per_mille > 0 || after.extra_data < 1.0);
            }
        }
    }

    #[test]
    fn a_full_picture_ends_every_wait() {
        let now = Instant::now();
        let mut line = PictureLine::default();
        let send = |line: &mut PictureLine, id: u32| {
            for piece in chunk_compressed_frame(id, &picture(id)) {
                line.hear_piece(&piece, now).unwrap();
            }
        };
        send(&mut line, 298);
        send(&mut line, 300);
        assert_eq!(line.ready(None, now).len(), 1);
        send(&mut line, 301);
        let ids: Vec<u32> = line.ready(None, now).iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, [301]);
        send(&mut line, 299);
        assert!(line.ready(None, now).is_empty());
        send(&mut line, 303);
        assert!(line.ready(None, now).is_empty());
        let later = now + REORDER_ROOM;
        assert_eq!(line.ready(None, later).len(), 1);
        assert!(
            line.wanted(Some(Duration::from_millis(200)), later)
                .is_empty()
        );
        send(&mut line, 1);
        assert_eq!(line.ready(None, later).len(), 1);
    }
}
