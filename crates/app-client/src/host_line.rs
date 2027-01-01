use std::collections::HashMap;
use std::time::{Duration, Instant};

const REPORT_COUNTS_FOR: Duration = Duration::from_millis(2_500);
const FIRST_PART: f32 = 0.3;
const SMOOTHED_OVER: f32 = 0.8;
const TROUBLE: f32 = 0.03;
const SURELY_FULL: f32 = 0.15;
const TROUBLE_LASTS: Duration = Duration::from_millis(1_500);
const TROUBLE_LASTS_AFTER_RAISING: Duration = Duration::from_millis(500);
const JUDGE_AFTER: Duration = Duration::from_millis(2_500);
const OBEY_LIMIT: Duration = Duration::from_secs(8);
const RAISE_EVERY: Duration = Duration::from_secs(4);
const FIRST_RAISES: Duration = Duration::from_millis(1_500);
const USUAL_FOR: Duration = Duration::from_secs(90);
const MOST_USUAL: f32 = 0.35;
const FIRST_KNOWN_FOR: Duration = Duration::from_secs(60);
const LONGEST_KNOWN: Duration = Duration::from_secs(960);
const FIRST_FAR_CAMERAS: usize = 2;
const PART_USED: f32 = 0.88;
const LOADS_KEPT: usize = 3;
const FILLING: Duration = Duration::from_millis(200);
const SURELY_FILLING: Duration = Duration::from_millis(400);
const SAMPLES_TO_BELIEVE: u8 = 3;
const LEAST_DELAY_KEPT_FOR: Duration = Duration::from_secs(15);
const DOUBTED_KNOWN_FOR: Duration = Duration::from_secs(20);
const WATCHED_FOR: Duration = Duration::from_secs(10);
const TROUBLE_REMEMBERED: Duration = Duration::from_secs(4);
const RECEIVED_MARGIN: f32 = 1.1;
const LEAST_BELIEVED: f32 = 0.7;

#[derive(Clone, Copy, Default)]
pub struct Load {
    pub video_kbps: f32,
    pub other_kbps: f32,
}

struct Lowered {
    from: usize,
    loss: f32,
}

struct Carries {
    kbps: f32,
    until: Instant,
    known_for: Duration,
    is_sure: bool,
}

struct Report {
    newest: f32,
    smooth: f32,
    received_kbps: f32,
    at: Instant,
}

struct Delay {
    least: [Duration; 2],
    since: Instant,
    newest: Duration,
    at: Instant,
    low_at: Instant,
    high: u8,
}

impl Delay {
    fn queue(&self) -> Duration {
        self.newest.saturating_sub(self.least[0].min(self.least[1]))
    }
}

#[derive(Default)]
pub struct HostLine {
    reports: HashMap<u16, Report>,
    delays: HashMap<u16, Delay>,
    was_severe: bool,
    loads: Vec<Load>,
    camera_kbps: f32,
    allowed: Option<usize>,
    changed_at: Option<Instant>,
    raised_at: Option<Instant>,
    troubled_since: Option<Instant>,
    troubled_at: Option<Instant>,
    received: Vec<f32>,
    lowered: Option<Lowered>,
    before_filling: Option<usize>,
    carries: Option<Carries>,
    usual: Option<(f32, Instant)>,
}

impl HostLine {
    pub fn hear(&mut self, peer_id: u16, loss_bps: u16, received_kbps: u32, now: Instant) {
        let newest = f32::from(loss_bps.min(10_000)) / 10_000.0;
        let (old, part) = match self.reports.get(&peer_id) {
            Some(before) => {
                let time = now.duration_since(before.at).as_secs_f32();
                (before.smooth, 1.0 - (-time / SMOOTHED_OVER).exp())
            }
            None => (0.0, FIRST_PART),
        };
        let report = Report {
            newest,
            smooth: old + (newest.min(SURELY_FULL) - old) * part,
            received_kbps: received_kbps as f32,
            at: now,
        };
        self.reports.insert(peer_id, report);
    }

    pub fn hear_delay(&mut self, peer_id: u16, time: Duration, now: Instant) {
        let delay = self.delays.entry(peer_id).or_insert(Delay {
            least: [time; 2],
            since: now,
            newest: time,
            at: now,
            low_at: now,
            high: 0,
        });
        if now.duration_since(delay.since) >= LEAST_DELAY_KEPT_FOR {
            delay.least = [time, delay.least[0]];
            delay.since = now;
        }
        delay.least[0] = delay.least[0].min(time);
        (delay.newest, delay.at) = (time, now);
        let queue = delay.queue();
        if queue < FILLING / 2 {
            delay.low_at = now;
        }
        delay.high = if queue < FILLING {
            0
        } else {
            delay
                .high
                .saturating_add(1 + u8::from(queue >= SURELY_FILLING))
        };
    }

    pub fn is_watching(&self, now: Instant) -> bool {
        self.changed_at
            .is_none_or(|at| now.duration_since(at) < WATCHED_FOR)
            || self.delays.values().any(|delay| delay.high > 0)
    }

    fn filling(&mut self, now: Instant) -> Option<f32> {
        self.delays
            .retain(|_, delay| now.duration_since(delay.at) < REPORT_COUNTS_FOR);
        let mut all: Vec<&Delay> = self.delays.values().collect();
        all.sort_unstable_by_key(|delay| (delay.high >= SAMPLES_TO_BELIEVE, delay.queue()));
        let middle = all.get(all.len().saturating_sub(1) / 2)?;
        if middle.high < SAMPLES_TO_BELIEVE {
            return None;
        }
        let time = now.duration_since(middle.low_at).as_secs_f32().max(0.25);
        let growth = middle.queue().as_secs_f32() / time;
        Some(growth / (1.0 + growth))
    }

    pub fn allowed(&self) -> Option<usize> {
        self.allowed
    }

    pub fn is_full(&self, now: Instant) -> bool {
        self.carries
            .as_ref()
            .is_some_and(|line| line.is_sure && now < line.until)
    }

    pub fn is_in_trouble(&self, now: Instant) -> bool {
        let lately = |at: Instant| now.duration_since(at) < TROUBLE_REMEMBERED;
        let is_usual = |(_, at): (f32, Instant)| now.duration_since(at) < USUAL_FOR;
        self.is_full(now)
            || !self.usual.is_some_and(is_usual) && self.troubled_at.is_some_and(lately)
    }

    pub fn is_told_again(&self, on_air: usize) -> bool {
        self.lowered.is_some() && self.allowed.is_some_and(|allowed| on_air > allowed)
    }

    fn middle_losses(&mut self, now: Instant) -> [f32; 2] {
        self.reports
            .retain(|_, report| now.duration_since(report.at) < REPORT_COUNTS_FOR);
        let parts: [fn(&Report) -> f32; 2] = [|report| report.smooth, |report| report.newest];
        parts.map(|part| {
            let mut losses: Vec<f32> = self.reports.values().map(part).collect();
            losses.sort_unstable_by(f32::total_cmp);
            let middle = losses.len().saturating_sub(1) / 2;
            losses.get(middle).copied().unwrap_or(0.0)
        })
    }

    fn note_load(&mut self, load: Load, on_air: usize) -> Load {
        if self.loads.len() >= LOADS_KEPT {
            self.loads.remove(0);
        }
        self.loads.push(load);
        if on_air > 0 && load.video_kbps > 0.0 {
            let each = load.video_kbps / on_air as f32;
            self.camera_kbps = if self.camera_kbps > 0.0 {
                self.camera_kbps * 0.7 + each * 0.3
            } else {
                each
            };
        }
        let most = |part: fn(&Load) -> f32| self.loads.iter().map(part).fold(0.0, f32::max);
        Load {
            video_kbps: most(|load| load.video_kbps),
            other_kbps: most(|load| load.other_kbps),
        }
    }

    pub fn steer(
        &mut self,
        most: usize,
        on_air: usize,
        load: Load,
        is_far: bool,
        now: Instant,
    ) -> bool {
        let before = self.allowed;
        let long_over = |line: &mut Carries| now >= line.until + line.known_for;
        self.carries.take_if(long_over);
        let [mut loss, newest] = self.middle_losses(now);
        let load = self.note_load(load, on_air);
        if self.received.len() >= LOADS_KEPT {
            self.received.remove(0);
        }
        let received = self.reports.values().map(|report| report.received_kbps);
        self.received.push(received.sum());
        let changed_at = *self.changed_at.get_or_insert(now);
        let first = if is_far { FIRST_FAR_CAMERAS } else { most };
        let allowed = self.allowed.unwrap_or(first).min(most);
        let waited = now.duration_since(changed_at);
        if let Some((usual, at)) = &mut self.usual
            && loss >= *usual / 3.0
        {
            *at = now;
        }
        let usual = self
            .usual
            .filter(|(_, at)| now.duration_since(*at) < USUAL_FOR)
            .map_or(0.0, |(usual, _)| usual);
        let probes = waited < OBEY_LIMIT && self.carries.as_ref().is_some_and(|line| line.is_sure);
        let severe = newest >= usual + SURELY_FULL;
        let severe_again = std::mem::replace(&mut self.was_severe, severe) && severe;
        if probes || severe_again {
            loss = loss.max(newest);
        }
        let real_loss = loss;
        let filling = self.filling(now);
        if let Some(follows) = filling {
            let is_quiet = loss < usual + TROUBLE;
            if is_quiet && allowed == 0 && self.lowered.is_some() && waited >= JUDGE_AFTER {
                self.delays.clear();
                self.carries = None;
                self.lowered = None;
                self.allowed = Some(self.before_filling.take().unwrap_or(most).min(most));
                self.changed_at = Some(now);
                return self.allowed != before;
            }
            if is_quiet {
                self.before_filling.get_or_insert(allowed);
            }
            loss = loss.max(follows).max(usual + TROUBLE);
        }
        let mut next = allowed;
        if severe || loss >= usual + TROUBLE {
            self.troubled_at = Some(now);
        }
        if loss >= usual + TROUBLE {
            let since = *self.troubled_since.get_or_insert(now);
            let lately = |at: Instant| now.duration_since(at) < OBEY_LIMIT;
            let patience = if self.raised_at.is_some_and(lately) {
                TROUBLE_LASTS_AFTER_RAISING
            } else {
                TROUBLE_LASTS
            };
            let lasts = now.duration_since(since) >= patience;
            let is_real = probes || severe_again || lasts || filling.is_some();
            let obeyed = on_air <= allowed || waited >= OBEY_LIMIT;
            let is_time = if self.lowered.is_none() {
                is_real
            } else {
                obeyed && waited >= JUDGE_AFTER
            };
            if is_time {
                next = self.lower(allowed, load, [loss, real_loss], now);
            }
        } else {
            self.troubled_since = None;
            self.before_filling = None;
            if self.lowered.is_some()
                && let Some(line) = &mut self.carries
            {
                line.is_sure = true;
            }
            let wait = if self.carries.is_some() {
                RAISE_EVERY
            } else {
                FIRST_RAISES
            };
            let fits = self
                .carries
                .as_ref()
                .filter(|line| now < line.until)
                .is_none_or(|line| {
                    let cameras = (allowed + 1) as f32 * self.camera_kbps;
                    load.other_kbps + cameras <= line.kbps * PART_USED
                });
            if waited >= wait {
                self.lowered = None;
                let lately = |at: Instant| now.duration_since(at) < TROUBLE_REMEMBERED;
                if allowed < most && fits && !self.troubled_at.is_some_and(lately) {
                    next = allowed + 1;
                }
            }
        }
        if next != allowed {
            self.changed_at = Some(now);
        }
        if next > allowed {
            self.raised_at = Some(now);
        }
        self.allowed = Some(next);
        self.allowed != before
    }

    fn lower(
        &mut self,
        allowed: usize,
        load: Load,
        [loss, real_loss]: [f32; 2],
        now: Instant,
    ) -> usize {
        self.changed_at = Some(now);
        let only_waits = real_loss < TROUBLE;
        let helped = only_waits
            || self.lowered.as_ref().is_none_or(|lowered| {
                loss < lowered.loss * 0.7 || 1.0 - loss > (1.0 - lowered.loss) * 1.3
            });
        if !helped {
            let from = self.lowered.take().map_or(allowed, |lowered| lowered.from);
            self.usual = Some(((real_loss * 1.3).min(MOST_USUAL), now));
            self.delays.clear();
            self.carries = None;
            return from;
        }
        let mut kbps = (load.video_kbps + load.other_kbps) * (1.0 - loss);
        let received = self.received.iter().copied().fold(0.0, f32::max);
        if received > 0.0 {
            kbps = (received * RECEIVED_MARGIN).clamp(kbps * LEAST_BELIEVED, kbps);
        }
        let known_for = match &self.carries {
            Some(line) if kbps < line.kbps * 1.2 => (line.known_for * 2).min(LONGEST_KNOWN),
            _ if only_waits => DOUBTED_KNOWN_FOR,
            _ => FIRST_KNOWN_FOR,
        };
        self.carries = Some(Carries {
            kbps,
            until: now + known_for,
            known_for,
            is_sure: self.lowered.is_some(),
        });
        self.lowered = Some(Lowered {
            from: allowed,
            loss,
        });
        let left = (kbps * PART_USED - load.other_kbps).max(0.0);
        let fit = if self.camera_kbps > 0.0 {
            (left / self.camera_kbps) as usize
        } else {
            0
        };
        fit.min(allowed.saturating_sub(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Outcome {
        settled: usize,
        troubled: Duration,
        changes: usize,
    }

    fn call(people: usize, line_mbit: f32, other_loss: f32, seconds: u64) -> Outcome {
        let start = Instant::now();
        let step = Duration::from_millis(500);
        let mut line = HostLine::default();
        let (mut now, mut allowed) = (start, FIRST_FAR_CAMERAS);
        let (mut troubled, mut changes) = (Duration::ZERO, 0);
        let mut told = vec![0.0];
        let mut spent = vec![0u32; people + 1];
        while now < start + Duration::from_secs(seconds) {
            let copies = (people - 1) as f32;
            let camera = if people >= 6 { 200.0 } else { 450.0 };
            let load = Load {
                video_kbps: copies * allowed as f32 * camera,
                other_kbps: copies * 180.0,
            };
            let sent = load.video_kbps + load.other_kbps;
            let full = (1.0 - line_mbit * 1_000.0 / sent).max(0.0);
            let received = sent * (1.0 - full) / copies;
            for peer in 1..people as u16 {
                let lost = (told[told.len() - 1] * 10_000.0) as u16;
                line.hear(peer, lost, received as u32, now);
            }
            told.push(1.0 - (1.0 - full) * (1.0 - other_loss));
            changes += usize::from(line.steer(people, allowed, load, true, now));
            allowed = line.allowed().unwrap();
            if now > start + Duration::from_secs(20) {
                spent[allowed] += 1;
            }
            troubled += if full > 0.02 { step } else { Duration::ZERO };
            now += step;
        }
        let settled = (0..=people).max_by_key(|&count| spent[count]).unwrap();
        println!(
            "{people} people, {line_mbit} Mbit/s, {other_loss} lost elsewhere: {settled} cameras, line full for {troubled:?}, {changes} changes"
        );
        Outcome {
            settled,
            troubled,
            changes,
        }
    }

    #[test]
    fn a_fast_line_soon_shows_every_camera() {
        for people in [3, 5, 9] {
            let outcome = call(people, 100.0, 0.0, 120);
            assert_eq!(outcome.settled, people);
            assert_eq!(outcome.troubled, Duration::ZERO);
        }
    }

    #[test]
    fn a_slow_line_keeps_speech_whole_and_shows_what_fits() {
        for (people, line, fits) in [(4, 3.0, 1), (8, 5.0, 2), (9, 8.0, 4), (9, 1.6, 0)] {
            let outcome = call(people, line, 0.0, 600);
            let shown = outcome.settled;
            assert!(shown <= fits && shown + 1 >= fits, "{shown} cameras");
            assert!(outcome.troubled <= Duration::from_secs(8));
            assert!(outcome.changes < 30, "{} changes", outcome.changes);
        }
    }

    #[test]
    fn a_line_that_fills_up_is_noticed_before_packets_get_lost() {
        for (people, line_mbit, fits) in [(4, 3.0, 1), (8, 5.0, 2), (9, 8.0, 4), (3, 1.0, 0)] {
            let start = Instant::now();
            let mut line = HostLine::default();
            let (mut allowed, mut queue) = (FIRST_FAR_CAMERAS, 0.0f32);
            let (mut lossy, mut slow, mut shown, mut waits) = (0, 0, 0, 0.0);
            let steps = 4 * 600;
            for step in 0..steps {
                let now = start + Duration::from_millis(250 * step);
                let copies = (people - 1) as f32;
                let camera = if people >= 6 { 200.0 } else { 450.0 };
                let load = Load {
                    video_kbps: copies * allowed as f32 * camera,
                    other_kbps: copies * 100.0,
                };
                let sent = load.video_kbps + load.other_kbps;
                let wanted = queue + (sent / (line_mbit * 1_000.0) - 1.0) * 0.25;
                let lost = if wanted > 0.7 {
                    1.0 - line_mbit * 1_000.0 / sent
                } else {
                    0.0
                };
                let shake = Duration::from_millis(step * 37 % 60);
                for peer in 1..people as u16 {
                    let received = if queue > 0.0 {
                        line_mbit * 1_000.0
                    } else {
                        sent
                    };
                    line.hear(
                        peer,
                        (lost * 10_000.0) as u16,
                        (received / copies) as u32,
                        now,
                    );
                    let time = Duration::from_millis(140) + Duration::from_secs_f32(queue);
                    line.hear_delay(peer, time + shake, now);
                }
                queue = wanted.clamp(0.0, 0.7);
                lossy += u32::from(lost > 0.02);
                slow += u32::from(queue > 0.4);
                shown += allowed;
                waits += queue / steps as f32;
                if step % 2 == 0 {
                    line.steer(people, allowed, load, true, now);
                    allowed = line.allowed().unwrap();
                }
            }
            let shown = shown as f32 / steps as f32;
            println!(
                "{people} people, {line_mbit} Mbit/s: {shown:.1} cameras on average, {} s with loss, {} s more than 400 ms late, {waits:.3} s on average",
                lossy as f32 / 4.0,
                slow as f32 / 4.0
            );
            assert!(lossy <= 8 && slow <= 48 && waits < 0.06);
            assert!((shown - fits as f32).abs() < 1.2);
        }
    }

    #[test]
    fn a_longer_way_or_a_short_wait_does_not_switch_cameras_off_for_long() {
        let start = Instant::now();
        let mut line = HostLine::default();
        let load = Load {
            video_kbps: 1_800.0,
            other_kbps: 200.0,
        };
        let mut fewer = 0;
        for step in 0..1_600_u64 {
            let now = start + Duration::from_millis(250 * step);
            let way = if step < 800 { 60 } else { 420 };
            let spike = if step % 90 == 50 { 600 } else { 0 };
            for peer in 1..4 {
                line.hear(peer, 0, 600, now);
                line.hear_delay(
                    peer,
                    Duration::from_millis(way + spike + step * 31 % 40),
                    now,
                );
            }
            if step % 2 == 0 {
                line.steer(4, 4, load, false, now);
                assert!(
                    step > 800 || line.allowed() == Some(4),
                    "after {step} steps"
                );
                fewer += u32::from(line.allowed() != Some(4));
            }
        }
        println!("fewer cameras for {} s after the way got longer", fewer / 2);
        assert!(fewer <= 40);
    }

    #[test]
    fn heavy_loss_that_fewer_cameras_do_not_cure_never_counts_as_a_full_line() {
        let start = Instant::now();
        let mut line = HostLine::default();
        let load = Load {
            video_kbps: 4_000.0,
            other_kbps: 1_500.0,
        };
        for step in 0..240_u64 {
            let now = start + Duration::from_millis(250 * step);
            for peer in 1..8 {
                line.hear(peer, 1_700 + (step * 389 % 500) as u16, 600, now);
            }
            if step % 2 == 0 {
                let on_air = line.allowed().unwrap_or(2);
                line.steer(8, on_air, load, true, now);
                assert!(!line.is_full(now), "after {step} steps");
            }
        }
        assert_eq!(line.allowed(), Some(8));
    }

    #[test]
    fn an_impossible_loss_report_is_survived() {
        let start = Instant::now();
        let mut line = HostLine::default();
        let load = Load {
            video_kbps: 1_800.0,
            other_kbps: 360.0,
        };
        for step in 0..8 {
            let now = start + Duration::from_millis(500) * step;
            line.hear(1, u16::MAX, 900, now);
            line.hear(2, u16::MAX, 900, now);
            line.steer(3, 2, load, true, now);
        }
        assert!(line.allowed().is_some());
    }

    #[test]
    fn a_short_hiccup_changes_nothing() {
        let start = Instant::now();
        let mut line = HostLine::default();
        let load = Load {
            video_kbps: 2_700.0,
            other_kbps: 360.0,
        };
        for step in 0..2_400_u64 {
            let now = start + Duration::from_millis(250 * step);
            for peer in 1..3_u64 {
                let hiccup = step % (30 + peer) == 0 || (400..403).contains(&(step % 800));
                let lost = match step % 700 {
                    300 => 6_000,
                    301 => 3_000,
                    _ => u16::from(hiccup) * 500,
                };
                line.hear(peer as u16, lost, 1_500, now);
            }
            if step % 2 == 0 {
                line.steer(3, 3, load, false, now);
                assert_eq!(line.allowed(), Some(3), "after {step} steps");
                assert!(!line.is_full(now));
            }
        }
    }

    #[test]
    fn loss_that_is_not_the_hosts_fault_leaves_the_cameras_on() {
        for lost in [0.05, 0.15] {
            let outcome = call(8, 100.0, lost, 600);
            assert_eq!(outcome.settled, 8);
            assert!(outcome.changes < 14, "{} changes", outcome.changes);
        }
    }
}
