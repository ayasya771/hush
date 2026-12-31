use crate::{EncodedVideoPacket, VIDEO_CHUNK_HEADER_LEN, is_h264_keyframe};

const MOST_PIECES: usize = 200;
const MOST_SPARES: usize = 40;
const HEADER: usize = 12;
const PIECES_PER_SPARE_WHEN_CLEAN: usize = 12;

const fn powers() -> [u8; 510] {
    let mut table = [0u8; 510];
    let mut value: u16 = 1;
    let mut i = 0;
    while i < 255 {
        table[i] = value as u8;
        table[i + 255] = value as u8;
        value <<= 1;
        if value & 0x100 != 0 {
            value ^= 0x11d;
        }
        i += 1;
    }
    table
}

const fn logarithms(powers: &[u8; 510]) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 255 {
        table[powers[i] as usize] = i as u8;
        i += 1;
    }
    table
}

static POWER: [u8; 510] = powers();
static LOGARITHM: [u8; 256] = logarithms(&powers());

fn times(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    POWER[usize::from(LOGARITHM[usize::from(a)]) + usize::from(LOGARITHM[usize::from(b)])]
}

fn inverse(a: u8) -> u8 {
    POWER[255 - usize::from(LOGARITHM[usize::from(a)])]
}

fn weight(spare: usize, piece: usize) -> u8 {
    inverse((255 - spare) as u8 ^ piece as u8)
}

fn add_times(out: &mut [u8], data: &[u8], factor: u8) {
    if factor == 0 {
        return;
    }
    let mut low = [0u8; 16];
    let mut high = [0u8; 16];
    for i in 0..16u8 {
        low[usize::from(i)] = times(factor, i);
        high[usize::from(i)] = times(factor, i << 4);
    }
    for (out, &byte) in out.iter_mut().zip(data) {
        *out ^= low[usize::from(byte & 15)] ^ high[usize::from(byte >> 4)];
    }
}

pub fn spares_needed(pieces: usize, loss_bps: u16, full_picture: bool, near: bool) -> usize {
    if pieces == 0 || pieces > MOST_PIECES {
        return 0;
    }
    if loss_bps == 0 {
        return usize::from(full_picture) * pieces.div_ceil(PIECES_PER_SPARE_WHEN_CLEAN);
    }
    let lost = (f64::from(loss_bps) / 10_000.0 * 1.3 + 0.004).min(0.4);
    let allowed = match (full_picture, near) {
        (true, _) => 0.001,
        (false, true) => 0.05,
        (false, false) => 0.004,
    };
    let most = (pieces + 1).min(MOST_SPARES);
    (1..most)
        .find(|&spares| chance_of_more_lost(pieces + spares, spares, lost) <= allowed)
        .unwrap_or(most)
}

fn chance_of_more_lost(sent: usize, spares: usize, lost: f64) -> f64 {
    let mut exactly = (1.0 - lost).powi(sent as i32);
    let mut at_most = exactly;
    for gone in 1..=spares {
        exactly *= (sent - gone + 1) as f64 / gone as f64 * lost / (1.0 - lost);
        at_most += exactly;
    }
    1.0 - at_most
}

pub fn spares_for(encoded: &EncodedVideoPacket, loss_bps: u16, near: bool) -> Vec<Vec<u8>> {
    let split = |piece: &'_ Vec<u8>| piece.len() > VIDEO_CHUNK_HEADER_LEN;
    let Some(id) = encoded.chunks.first().and_then(|piece| piece.first_chunk()) else {
        return Vec::new();
    };
    if !encoded.chunks.iter().all(split) {
        return Vec::new();
    }
    let bare: Vec<&[u8]> = encoded
        .chunks
        .iter()
        .map(|piece| &piece[VIDEO_CHUNK_HEADER_LEN..])
        .collect();
    let count = spares_needed(bare.len(), loss_bps, is_h264_keyframe(bare[0]), near);
    spare_pieces(u32::from_be_bytes(*id), &bare, count)
}

pub fn spare_pieces(frame_id: u32, pieces: &[&[u8]], spares: usize) -> Vec<Vec<u8>> {
    let spares = spares.min(MOST_SPARES);
    if pieces.is_empty() || pieces.len() > MOST_PIECES {
        return Vec::new();
    }
    let total: usize = pieces.iter().map(|piece| piece.len()).sum();
    let longest = pieces[0].len();
    (0..spares)
        .map(|spare| {
            let mut packet = Vec::with_capacity(HEADER + longest);
            packet.extend(frame_id.to_be_bytes());
            packet.extend((pieces.len() as u16).to_be_bytes());
            packet.extend((spare as u16).to_be_bytes());
            packet.extend((total as u32).to_be_bytes());
            packet.resize(HEADER + longest, 0);
            for (index, piece) in pieces.iter().enumerate() {
                add_times(&mut packet[HEADER..], piece, weight(spare, index));
            }
            packet
        })
        .collect()
}

pub struct Spare {
    pub frame_id: u32,
    pub pieces: usize,
    pub number: usize,
    pub total: usize,
    pub bytes: Vec<u8>,
}

impl Spare {
    pub fn read(packet: &[u8]) -> Option<Self> {
        let (header, bytes) = packet.split_at_checked(HEADER)?;
        let word = |at: usize| usize::from(u16::from_be_bytes([header[at], header[at + 1]]));
        let long = |at: usize| {
            u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        let spare = Self {
            frame_id: long(0),
            pieces: word(4),
            number: word(6),
            total: long(8) as usize,
            bytes: bytes.to_vec(),
        };
        let fits = (1..=MOST_PIECES).contains(&spare.pieces)
            && spare.number < MOST_SPARES
            && spare.total > (spare.pieces - 1) * bytes.len()
            && spare.total <= spare.pieces * bytes.len();
        fits.then_some(spare)
    }
}

pub fn rebuild(pieces: &mut [Option<Vec<u8>>], spares: &[Spare]) -> bool {
    let missing: Vec<usize> = (0..pieces.len())
        .filter(|&index| pieces[index].is_none())
        .collect();
    if missing.is_empty() {
        return true;
    }
    let Some(first) = spares
        .first()
        .filter(|_| spares.len() >= missing.len() && spares[0].pieces == pieces.len())
    else {
        return false;
    };
    let (length, total) = (first.bytes.len(), first.total);
    let last = pieces.len() - 1;
    let size = |index: usize| {
        if index == last {
            total - last * length
        } else {
            length
        }
    };
    let odd = pieces
        .iter()
        .enumerate()
        .any(|(index, piece)| piece.as_ref().is_some_and(|p| p.len() != size(index)));
    let count = missing.len();
    let same = spares[..count].iter().all(|spare| {
        spare.bytes.len() == length && spare.total == total && spare.pieces == first.pieces
    });
    if odd || !same {
        return false;
    }
    let mut sums: Vec<Vec<u8>> = Vec::with_capacity(count);
    let mut rows: Vec<Vec<u8>> = Vec::with_capacity(count);
    for spare in &spares[..count] {
        let mut sum = spare.bytes.clone();
        for (index, piece) in pieces.iter().enumerate() {
            if let Some(piece) = piece {
                add_times(&mut sum, piece, weight(spare.number, index));
            }
        }
        sums.push(sum);
        let row = missing.iter().map(|&index| weight(spare.number, index));
        rows.push(row.collect());
    }
    for column in 0..count {
        let Some(pivot) = (column..count).find(|&row| rows[row][column] != 0) else {
            return false;
        };
        rows.swap(column, pivot);
        sums.swap(column, pivot);
        let scale = inverse(rows[column][column]);
        for value in rows[column].iter_mut().chain(&mut sums[column]) {
            *value = times(*value, scale);
        }
        let (row, sum) = (rows[column].clone(), sums[column].clone());
        for other in (0..count).filter(|&other| other != column) {
            let factor = rows[other][column];
            add_times(&mut rows[other], &row, factor);
            add_times(&mut sums[other], &sum, factor);
        }
    }
    for (&index, mut piece) in missing.iter().zip(sums) {
        piece.truncate(size(index));
        pieces[index] = Some(piece);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture(length: usize, seed: u32) -> Vec<u8> {
        let mut value = seed | 1;
        (0..length)
            .map(|_| {
                value ^= value << 13;
                value ^= value >> 17;
                value ^= value << 5;
                value as u8
            })
            .collect()
    }

    fn survives(length: usize, piece: usize, spares: usize, lost: &[usize]) -> bool {
        let whole = picture(length, length as u32);
        let pieces: Vec<&[u8]> = whole.chunks(piece).collect();
        let packets = spare_pieces(7, &pieces, spares);
        assert_eq!(packets.len(), spares);
        let mut got: Vec<Option<Vec<u8>>> = pieces
            .iter()
            .enumerate()
            .map(|(i, piece)| (!lost.contains(&i)).then(|| piece.to_vec()))
            .collect();
        let kept: Vec<Spare> = packets
            .iter()
            .enumerate()
            .filter(|(i, _)| !lost.contains(&(pieces.len() + i)))
            .map(|(_, packet)| Spare::read(packet).unwrap())
            .collect();
        let rebuilt = rebuild(&mut got, &kept);
        if rebuilt {
            let joined: Vec<u8> = got.into_iter().flatten().flatten().collect();
            assert!(joined == whole, "{length} {lost:?}");
        }
        rebuilt
    }

    #[test]
    fn any_pieces_may_be_lost_as_long_as_enough_are_left() {
        for length in [1, 99, 100, 101, 250, 399, 400, 500] {
            let pieces = usize::div_ceil(length, 100);
            for spares in 0..4 {
                for pattern in 0u32..1 << (pieces + spares) {
                    let lost: Vec<usize> = (0..pieces + spares)
                        .filter(|i| pattern >> i & 1 == 1)
                        .collect();
                    let enough = lost.len() <= spares || lost.iter().all(|&i| i >= pieces);
                    let whole = survives(length, 100, spares, &lost);
                    assert_eq!(whole, enough, "{length} {lost:?}");
                }
            }
        }
    }

    #[test]
    fn a_large_picture_survives_the_loss_of_a_third() {
        let every_third: Vec<usize> = (0..60).step_by(3).collect();
        assert!(survives(44_321, 1_120, 20, &every_third));
        let in_a_row: Vec<usize> = (150..190).collect();
        assert!(survives(200 * 90 - 5, 90, 40, &in_a_row));
    }

    #[test]
    fn more_loss_asks_for_more_spares() {
        assert_eq!(spares_needed(3, 0, false, false), 0);
        assert_eq!(spares_needed(30, 0, true, false), 3);
        assert_eq!(spares_needed(0, 500, true, false), 0);
        assert_eq!(spares_needed(500, 500, true, false), 0);
        let mut before = 1;
        for loss in [50, 100, 300, 500, 1_000, 1_500, 3_000] {
            let spares = spares_needed(12, loss, false, false);
            assert!((before..=13).contains(&spares), "{loss}: {spares}");
            before = spares;
        }
        let spares = spares_needed(16, 1_500, true, false);
        assert!(chance_of_more_lost(16 + spares, spares, 0.15) < 0.001);
        assert!(chance_of_more_lost(16, 0, 0.15) > 0.9);
    }

    #[test]
    fn damaged_spares_are_refused() {
        let whole = picture(900, 3);
        let pieces: Vec<&[u8]> = whole.chunks(200).collect();
        let packet = spare_pieces(1, &pieces, 1).remove(0);
        assert!((0..=HEADER).all(|cut| Spare::read(&packet[..cut]).is_none()));
        for at in [4, 6, 8] {
            let mut bad = packet.clone();
            bad[at] = 255;
            assert!(Spare::read(&bad).is_none(), "{at}");
        }
        let mut got: Vec<Option<Vec<u8>>> = pieces.iter().map(|p| Some(p.to_vec())).collect();
        got[1] = None;
        got[2] = Some(vec![0; 10]);
        assert!(!rebuild(&mut got, &[Spare::read(&packet).unwrap()]));
        let mut fewer: Vec<Option<Vec<u8>>> = vec![None; 3];
        assert!(!rebuild(&mut fewer, &[Spare::read(&packet).unwrap()]));
    }
}
