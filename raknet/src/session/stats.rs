use std::collections::VecDeque;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BUCKET_MS: u64 = 100;
const BUCKETS: usize = 10;
const PING_HISTORY: usize = 5;

#[derive(Clone, Debug, Default, PartialEq)]
/// Traffic and latency figures for one session, from [`RakSession::stats`](crate::prelude::RakSession::stats).
///
/// Byte counts are whole datagrams as sent or received on the socket. The per-second figures cover
/// the last second in 100 ms steps.
pub struct RakSessionStats {
    /// Bytes sent since the session started.
    pub bytes_sent: u64,
    /// Bytes received since the session started.
    pub bytes_received: u64,
    /// Bytes of reliable data retransmitted after a loss or timeout.
    pub bytes_resent: u64,
    /// Messages accepted for sending.
    pub messages_sent: u64,
    /// Messages delivered to the application.
    pub messages_received: u64,

    /// Bytes sent over the last second.
    pub bytes_sent_per_second: u64,
    /// Bytes received over the last second.
    pub bytes_received_per_second: u64,
    /// Bytes retransmitted over the last second.
    pub bytes_resent_per_second: u64,
    /// Messages accepted for sending over the last second.
    pub messages_sent_per_second: u64,
    /// Messages delivered over the last second.
    pub messages_received_per_second: u64,

    /// Share of the data sent over the last second that was a retransmission, `0.0..=1.0`.
    pub packet_loss_last_second: f32,
    /// Share of all data sent that was a retransmission, `0.0..=1.0`.
    pub packet_loss_total: f32,

    /// The most recent round trip of a connected ping.
    pub ping: Option<Duration>,
    /// The mean of the last 5 round trips.
    pub average_ping: Option<Duration>,
    /// The shortest round trip seen.
    pub lowest_ping: Option<Duration>,

    /// Frames, whole messages or fragments of split ones, waiting in the send queues.
    pub queued_frames: usize,
    /// Bytes waiting in the send queues or sent and not yet acknowledged.
    pub queued_bytes: usize,
}

#[derive(Clone, Debug, Default)]
struct Counter {
    total: u64,
    buckets: [(u64, u64); BUCKETS],
}

impl Counter {
    fn add(&mut self, now: SystemTime, value: u64) {
        self.total += value;
        let index = bucket(now);
        let slot = &mut self.buckets[(index % BUCKETS as u64) as usize];
        if slot.0 != index {
            *slot = (index, 0);
        }
        slot.1 += value;
    }

    fn last_second(&self, now: SystemTime) -> u64 {
        let index = bucket(now);
        self.buckets
            .iter()
            .filter(|(at, _)| *at <= index && index - *at < BUCKETS as u64)
            .map(|(_, value)| value)
            .sum()
    }
}

fn bucket(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        / BUCKET_MS
}

fn ratio(part: u64, whole: u64) -> f32 {
    match whole {
        0 => 0.0,
        _ => (part as f64 / whole as f64).min(1.0) as f32,
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Stats {
    bytes_sent: Counter,
    bytes_received: Counter,
    bytes_resent: Counter,
    frame_bytes_sent: Counter,
    new_bytes_sent: Counter,
    messages_sent: Counter,
    messages_received: Counter,
    pings: VecDeque<Duration>,
    lowest_ping: Option<Duration>,
}

impl Stats {
    pub(crate) fn sent(&mut self, now: SystemTime, bytes: usize) {
        self.bytes_sent.add(now, bytes as u64);
    }

    pub(crate) fn received(&mut self, now: SystemTime, bytes: usize) {
        self.bytes_received.add(now, bytes as u64);
    }

    pub(crate) fn frames_sent(&mut self, now: SystemTime, bytes: usize) {
        self.frame_bytes_sent.add(now, bytes as u64);
    }

    pub(crate) fn new_frames_sent(&mut self, now: SystemTime, bytes: usize) {
        self.new_bytes_sent.add(now, bytes as u64);
    }

    pub(crate) fn new_bytes_last_second(&self, now: SystemTime) -> u64 {
        self.new_bytes_sent.last_second(now)
    }

    pub(crate) fn resent(&mut self, now: SystemTime, bytes: usize) {
        self.bytes_resent.add(now, bytes as u64);
    }

    pub(crate) fn message_sent(&mut self, now: SystemTime) {
        self.messages_sent.add(now, 1);
    }

    pub(crate) fn message_received(&mut self, now: SystemTime) {
        self.messages_received.add(now, 1);
    }

    pub(crate) fn ping(&mut self, rtt: Duration) {
        if self.pings.len() == PING_HISTORY {
            self.pings.pop_front();
        }
        self.pings.push_back(rtt);
        self.lowest_ping = Some(self.lowest_ping.map_or(rtt, |lowest| lowest.min(rtt)));
    }

    pub(crate) fn snapshot(
        &self,
        now: SystemTime,
        queued_frames: usize,
        queued_bytes: usize,
    ) -> RakSessionStats {
        let average_ping = (!self.pings.is_empty())
            .then(|| self.pings.iter().sum::<Duration>() / self.pings.len() as u32);
        RakSessionStats {
            bytes_sent: self.bytes_sent.total,
            bytes_received: self.bytes_received.total,
            bytes_resent: self.bytes_resent.total,
            messages_sent: self.messages_sent.total,
            messages_received: self.messages_received.total,

            bytes_sent_per_second: self.bytes_sent.last_second(now),
            bytes_received_per_second: self.bytes_received.last_second(now),
            bytes_resent_per_second: self.bytes_resent.last_second(now),
            messages_sent_per_second: self.messages_sent.last_second(now),
            messages_received_per_second: self.messages_received.last_second(now),

            packet_loss_last_second: ratio(
                self.bytes_resent.last_second(now),
                self.frame_bytes_sent.last_second(now),
            ),
            packet_loss_total: ratio(self.bytes_resent.total, self.frame_bytes_sent.total),

            ping: self.pings.back().copied(),
            average_ping,
            lowest_ping: self.lowest_ping,

            queued_frames,
            queued_bytes,
        }
    }
}
