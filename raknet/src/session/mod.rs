pub mod config;
pub mod congestion_controller;
pub mod error;
pub mod input;
pub mod output;
mod ranges;
pub mod state;
pub mod stats;

use crate::protocol::codec::{RakCodec, RakCodecHelper};
use crate::protocol::packets::ack::Ack;
use crate::protocol::packets::connected_ping::ConnectedPing;
use crate::protocol::packets::connected_pong::ConnectedPong;
use crate::protocol::packets::disconnect::Disconnect;
use crate::protocol::packets::frame_set::FrameSet;
use crate::protocol::types::frame::Frame;
use crate::sans::Sans;
use crate::session::congestion_controller::{RakCongestionController, RakCongestionSnapshot};
use crate::session::error::RakSessionError;
use crate::session::input::RakSessionInput;
use crate::session::output::{RakDisconnectReason, RakReceipt, RakSessionOutput};
use crate::session::stats::{RakSessionStats, Stats};
use crate::types::priority::RakPriority;
use crate::types::reliability::RakReliability;
use crate::types::send::RakSendOptions;
use crate::util::constants::{
    DGRAM_HEADER_SIZE, DGRAM_MTU_OVERHEAD, MAX_MTU_SIZE, MIN_MTU_SIZE, UDP_HEADER_SIZE,
};
use crate::util::socket_addr::get_overhead;
use crate::util::{flags, packet_id, u24};
use bytes::Bytes;
use config::RakSessionConfig;
use state::RakSessionState;
use std::cmp::{Reverse, min};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::mem::take;
use std::net::{AddrParseError, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::debug;

#[derive(Default, Copy, Clone, Debug, Ord, PartialOrd, Eq, PartialEq, Hash)]
/// Identifier of a session, unique within the `RakServer` that created it.
pub struct RakSessionId(pub u64);

impl RakSessionId {
    pub fn increment(&mut self) -> RakSessionId {
        let old = *self;
        self.0 += 1;
        old
    }
}

const DATAGRAM_WINDOW: usize = 2048;
const MAX_SPLIT_COUNT: u32 = 8192;
const MAX_OUTBOUND_SPLIT_COUNT: usize = 512;

enum ReliableArrival {
    New,
    Duplicate,
    OverBudget,
}

#[derive(Clone, Debug)]
/// One connected peer: reliability, ordering, splitting, acknowledgements and congestion control. Sans-io, driven through `Sans::handle` and `Sans::poll`.
pub struct RakSession {
    pub id: RakSessionId,
    pub addr: SocketAddr,
    pub state: RakSessionState,
    pub guid: u64,
    pub mtu: u16,
    config: RakSessionConfig,

    last_tick: SystemTime,
    last_ping: SystemTime,
    last_recv: SystemTime,
    last_pong: SystemTime,
    closing_since: Option<SystemTime>,

    congestion_controller: RakCongestionController,
    bandwidth_limited: bool,

    queue: VecDeque<(Bytes, SocketAddr)>,

    sequences_recv: HashSet<u32>,
    sequences_lost: HashSet<u32>,

    outbound_seq: u32,
    outbound_spl: u16,
    pub(crate) outbound_rel: u32,
    outbound_queue: [VecDeque<Frame>; 4],
    outbound_cache: HashMap<u32, FrameSet>,
    outbound_bytes: usize,
    outbound_resend: BinaryHeap<(Reverse<SystemTime>, u32)>,
    outbound_ord_idx: [u32; 32],
    outbound_seq_idx: [u32; 32],

    receipts_reliable: HashMap<u32, u32>,
    receipts_unreliable: HashMap<u32, (SystemTime, Vec<u32>)>,
    unreliable_in_flight: HashMap<u32, usize>,

    inbound_seq: u32,
    inbound_rel_base: u32,
    inbound_rel_ahead: Vec<ranges::Range>,
    inbound_spl_queue: HashMap<u16, HashMap<u32, Frame>>,
    inbound_spl_bytes: usize,
    inbound_spl_last: HashMap<u16, SystemTime>,
    inbound_ord_queue: HashMap<u8, HashMap<u32, Frame>>,
    inbound_ord_bytes: usize,
    inbound_ord_idx: [u32; 32],
    inbound_seq_idx: [u32; 32],
    inbound_progress: u64,
    inbound_deferred: bool,
    inbound_stall: Option<(SystemTime, u64)>,

    output: VecDeque<RakSessionOutput>,

    stats: Stats,
    clock: SystemTime,
}

/// [`RakSession`] in a serializable form, so a session can be moved to another process
/// and resumed there.
///
/// Times are milliseconds from [`RakSessionSnapshot::epoch_ms`], and the queues are
/// `Vec`s, since `SystemTime`, `VecDeque` and `BinaryHeap` have no `Facet` impl. Pending
/// output is not carried - drain it with `poll()` before taking a snapshot.
#[derive(Clone, Debug, facet::Facet)]
pub struct RakSessionSnapshot {
    pub id: u64,
    /// Text form: facet-json cannot construct a `SocketAddr` on the way back in.
    pub addr: String,
    pub state: RakSessionState,
    pub guid: u64,
    pub mtu: u16,
    pub config: RakSessionConfig,

    /// Wall clock the offsets below are measured from.
    pub epoch_ms: u64,
    pub last_tick_ms: u64,
    pub last_ping_ms: u64,
    pub last_recv_ms: u64,
    pub last_pong_ms: u64,

    pub congestion_controller: RakCongestionSnapshot,

    pub queue: Vec<(Bytes, String)>,

    pub sequences_recv: HashSet<u32>,
    pub sequences_lost: HashSet<u32>,

    pub outbound_seq: u32,
    pub outbound_spl: u16,
    pub outbound_rel: u32,
    pub outbound_queue: Vec<Vec<Frame>>,
    pub outbound_cache: Vec<(u32, FrameSet)>,
    pub outbound_resend: Vec<(u64, u32)>,
    pub outbound_ord_idx: [u32; 32],
    pub outbound_seq_idx: [u32; 32],

    pub receipts_reliable: Vec<(u32, u32)>,
    pub receipts_unreliable: Vec<(u32, u64, Vec<u32>)>,

    pub inbound_seq: u32,
    pub inbound_rel_base: u32,
    pub inbound_rel_ahead: Vec<(u32, u32)>,
    pub inbound_spl_queue: Vec<(u16, Vec<(u32, Frame)>)>,
    pub inbound_ord_queue: Vec<(u8, Vec<(u32, Frame)>)>,
    pub inbound_ord_idx: [u32; 32],
    pub inbound_seq_idx: [u32; 32],
}

impl RakSession {
    /// Captures this session's protocol state.
    pub fn snapshot(&self) -> RakSessionSnapshot {
        let epoch = UNIX_EPOCH;
        RakSessionSnapshot {
            id: self.id.0,
            addr: self.addr.to_string(),
            state: self.state,
            guid: self.guid,
            mtu: self.mtu,
            config: self.config.clone(),

            epoch_ms: 0,
            last_tick_ms: millis_since(epoch, self.last_tick),
            last_ping_ms: millis_since(epoch, self.last_ping),
            last_recv_ms: millis_since(epoch, self.last_recv),
            last_pong_ms: millis_since(epoch, self.last_pong),

            congestion_controller: self.congestion_controller.snapshot(epoch),

            queue: self
                .queue
                .iter()
                .map(|(bytes, addr)| (bytes.clone(), addr.to_string()))
                .collect(),

            sequences_recv: self.sequences_recv.clone(),
            sequences_lost: self.sequences_lost.clone(),

            outbound_seq: self.outbound_seq,
            outbound_spl: self.outbound_spl,
            outbound_rel: self.outbound_rel,
            outbound_queue: self
                .outbound_queue
                .iter()
                .map(|q| q.iter().cloned().collect())
                .collect(),
            outbound_cache: self.outbound_cache.clone().into_iter().collect(),
            outbound_resend: self
                .outbound_resend
                .iter()
                .map(|(at, seq)| (millis_since(epoch, at.0), *seq))
                .collect(),
            outbound_ord_idx: self.outbound_ord_idx,
            outbound_seq_idx: self.outbound_seq_idx,

            receipts_reliable: self.receipts_reliable.clone().into_iter().collect(),
            receipts_unreliable: self
                .receipts_unreliable
                .iter()
                .map(|(seq, (deadline, ids))| (*seq, millis_since(epoch, *deadline), ids.clone()))
                .collect(),

            inbound_seq: self.inbound_seq,
            inbound_rel_base: self.inbound_rel_base,
            inbound_rel_ahead: self.inbound_rel_ahead.clone(),
            inbound_spl_queue: flatten_nested(&self.inbound_spl_queue),
            inbound_ord_queue: flatten_nested(&self.inbound_ord_queue),
            inbound_ord_idx: self.inbound_ord_idx,
            inbound_seq_idx: self.inbound_seq_idx,
        }
    }

    /// Rebuilds a session from [`RakSession::snapshot`].
    pub fn restore(snapshot: RakSessionSnapshot) -> Result<Self, AddrParseError> {
        let epoch = UNIX_EPOCH + Duration::from_millis(snapshot.epoch_ms);
        let at = |offset: u64| epoch + Duration::from_millis(offset);

        let mut outbound_queue: [VecDeque<Frame>; 4] = Default::default();
        for (channel, frames) in snapshot.outbound_queue.into_iter().enumerate().take(4) {
            outbound_queue[channel] = frames.into();
        }

        let outbound_cache: HashMap<u32, FrameSet> = snapshot.outbound_cache.into_iter().collect();
        let outbound_bytes = outbound_queue
            .iter()
            .flatten()
            .map(Frame::size_hint)
            .chain(outbound_cache.values().map(FrameSet::size_hint))
            .sum();

        let inbound_spl_queue = rebuild_nested(snapshot.inbound_spl_queue);
        let inbound_spl_bytes = payload_bytes(&inbound_spl_queue);
        let inbound_spl_last = inbound_spl_queue
            .keys()
            .map(|&split_id| (split_id, at(snapshot.last_recv_ms)))
            .collect();
        let inbound_ord_queue = rebuild_nested(snapshot.inbound_ord_queue);
        let inbound_ord_bytes = payload_bytes(&inbound_ord_queue);

        let queue = snapshot
            .queue
            .into_iter()
            .map(|(bytes, addr)| Ok((bytes, addr.parse()?)))
            .collect::<Result<VecDeque<_>, AddrParseError>>()?;

        Ok(Self {
            id: RakSessionId(snapshot.id),
            addr: snapshot.addr.parse()?,
            state: snapshot.state,
            guid: snapshot.guid,
            mtu: snapshot.mtu,
            config: snapshot.config,

            last_tick: at(snapshot.last_tick_ms),
            last_ping: at(snapshot.last_ping_ms),
            last_recv: at(snapshot.last_recv_ms),
            last_pong: at(snapshot.last_pong_ms),
            closing_since: (snapshot.state == RakSessionState::Closing).then(SystemTime::now),

            congestion_controller: RakCongestionController::restore(
                snapshot.congestion_controller,
                epoch,
            ),
            bandwidth_limited: false,

            queue,

            sequences_recv: snapshot.sequences_recv,
            sequences_lost: snapshot.sequences_lost,

            outbound_seq: snapshot.outbound_seq,
            outbound_spl: snapshot.outbound_spl,
            outbound_rel: snapshot.outbound_rel,
            outbound_queue,
            outbound_cache,
            outbound_bytes,
            outbound_resend: snapshot
                .outbound_resend
                .into_iter()
                .map(|(offset, seq)| (Reverse(at(offset)), seq))
                .collect(),
            outbound_ord_idx: snapshot.outbound_ord_idx,
            outbound_seq_idx: snapshot.outbound_seq_idx,

            receipts_reliable: snapshot.receipts_reliable.into_iter().collect(),
            receipts_unreliable: snapshot
                .receipts_unreliable
                .into_iter()
                .map(|(seq, deadline, ids)| (seq, (at(deadline), ids)))
                .collect(),
            unreliable_in_flight: HashMap::new(),

            inbound_seq: snapshot.inbound_seq,
            inbound_rel_base: snapshot.inbound_rel_base,
            inbound_rel_ahead: snapshot.inbound_rel_ahead,
            inbound_spl_queue,
            inbound_spl_bytes,
            inbound_spl_last,
            inbound_ord_queue,
            inbound_ord_bytes,
            inbound_ord_idx: snapshot.inbound_ord_idx,
            inbound_seq_idx: snapshot.inbound_seq_idx,
            inbound_progress: 0,
            inbound_deferred: false,
            inbound_stall: None,

            output: VecDeque::new(),

            stats: Stats::default(),
            clock: at(snapshot.last_tick_ms),
        })
    }
}

fn payload_bytes<K>(map: &HashMap<K, HashMap<u32, Frame>>) -> usize {
    map.values().flat_map(HashMap::values).map(frame_cost).sum()
}

fn split_reliability(reliability: RakReliability) -> RakReliability {
    match reliability {
        RakReliability::Unreliable => RakReliability::Reliable,
        RakReliability::UnreliableSequenced => RakReliability::ReliableSequenced,
        val => val,
    }
}

fn frame_cost(frame: &Frame) -> usize {
    size_of::<Frame>() + frame.payload.len()
}

fn millis_since(epoch: SystemTime, at: SystemTime) -> u64 {
    at.duration_since(epoch).unwrap_or_default().as_millis() as u64
}

/// JSON object keys are strings, so maps keyed by an integer are carried as pairs.
fn flatten_nested<K: Copy + Eq + std::hash::Hash>(
    map: &HashMap<K, HashMap<u32, Frame>>,
) -> Vec<(K, Vec<(u32, Frame)>)> {
    map.iter()
        .map(|(key, inner)| (*key, inner.clone().into_iter().collect()))
        .collect()
}

fn rebuild_nested<K: Eq + std::hash::Hash>(
    pairs: Vec<(K, Vec<(u32, Frame)>)>,
) -> HashMap<K, HashMap<u32, Frame>> {
    pairs
        .into_iter()
        .map(|(key, inner)| (key, inner.into_iter().collect()))
        .collect()
}

impl Sans for RakSession {
    type Input = RakSessionInput;
    type Output = RakSessionOutput;
    type Error = RakSessionError;

    fn handle(&mut self, msg: Self::Input) -> Result<(), Self::Error> {
        if matches!(self.state, RakSessionState::Disconnected) {
            return Err(RakSessionError::Closed);
        }
        self.clock = msg.time();

        match msg {
            RakSessionInput::Datagram(buf, now) => {
                self.last_recv = now;
                self.stats.received(now, buf.len());

                let Some(&b) = buf.first() else {
                    return Ok(());
                };

                let mut cursor = Cursor::new(buf.as_ref());
                match b {
                    _ if b & flags::VALID == 0 => debug!(
                        "received unknown online packet {:#04X} from {}",
                        b, self.addr
                    ),
                    _ if b & (flags::ACK | flags::NACK) != 0 => {
                        self.handle_ack(&mut cursor, now)?
                    }
                    _ => self.handle_frame_set(&mut cursor, now)?,
                }
            }
            RakSessionInput::Send(buf, options, now) => match buf.first() {
                None => return Err(RakSessionError::EmptyMessage),
                Some(&id) if packet_id::RESERVED.contains(&id) => {
                    return Err(RakSessionError::ReservedPacketId(id));
                }
                Some(_) => self.queue_send(buf, options, now)?,
            },
            #[cfg(feature = "unchecked")]
            RakSessionInput::SendUnchecked(buf, options, now) => {
                self.send_unchecked(buf, options, now)?
            }
            RakSessionInput::Update(now) => self.handle_timeout(now)?,
            RakSessionInput::Disconnect(now) => self.close(now)?,
            RakSessionInput::DisconnectNow(now) => {
                self.send_queue(now)?;
                self.flush();
                self.disconnect(true, RakDisconnectReason::Requested, now)?
            }
        }
        Ok(())
    }

    fn poll(&mut self) -> Option<Self::Output> {
        self.output.pop_front()
    }
}

impl RakSession {
    pub fn new<F>(id: RakSessionId, addr: SocketAddr, guid: u64, mtu: u16, conf: F) -> Self
    where
        F: FnOnce(&mut RakSessionConfig),
    {
        let mtu = mtu.clamp(MIN_MTU_SIZE, MAX_MTU_SIZE) - UDP_HEADER_SIZE - get_overhead(&addr);
        let mut config = RakSessionConfig::default();
        conf(&mut config);

        let now = SystemTime::now();

        Self {
            id,
            addr,
            guid,
            mtu,
            config,

            last_tick: now,
            last_ping: now,
            last_recv: now,
            last_pong: now,
            closing_since: None,

            state: RakSessionState::Connected,
            congestion_controller: RakCongestionController::new(mtu as usize),
            bandwidth_limited: false,

            sequences_recv: HashSet::new(),
            sequences_lost: HashSet::new(),

            queue: VecDeque::new(),

            outbound_seq: 0,
            outbound_spl: 0,
            outbound_rel: 0,
            outbound_queue: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            outbound_cache: HashMap::new(),
            outbound_bytes: 0,
            outbound_resend: BinaryHeap::new(),
            outbound_ord_idx: [0; 32],
            outbound_seq_idx: [0; 32],

            receipts_reliable: HashMap::new(),
            receipts_unreliable: HashMap::new(),
            unreliable_in_flight: HashMap::new(),

            inbound_seq: 0,
            inbound_rel_base: 0,
            inbound_rel_ahead: Vec::new(),
            inbound_spl_queue: HashMap::new(),
            inbound_spl_bytes: 0,
            inbound_spl_last: HashMap::new(),
            inbound_ord_queue: HashMap::new(),
            inbound_ord_bytes: 0,
            inbound_ord_idx: [0; 32],
            inbound_seq_idx: [0; 32],
            inbound_progress: 0,
            inbound_deferred: false,
            inbound_stall: None,

            output: VecDeque::new(),

            stats: Stats::default(),
            clock: now,
        }
    }

    pub fn get_addr(self) -> SocketAddr {
        self.addr
    }

    pub fn get_state(&self) -> RakSessionState {
        self.state
    }

    pub fn rtt(&self) -> Duration {
        self.congestion_controller.rtt()
    }

    pub fn outbound_bytes(&self) -> usize {
        self.outbound_bytes
    }

    /// Traffic and latency figures, with per-second values measured up to `now`.
    pub fn stats(&self, now: SystemTime) -> RakSessionStats {
        let queued_frames = self.outbound_queue.iter().map(VecDeque::len).sum();
        self.stats.snapshot(now, queued_frames, self.outbound_bytes)
    }

    pub fn send_capacity(&self) -> usize {
        let queued: usize = self
            .outbound_queue
            .iter()
            .flatten()
            .map(Frame::size_hint)
            .sum();
        self.congestion_controller
            .transmission_bandwidth()
            .saturating_sub(queued)
    }

    pub(crate) fn send_unchecked(
        &mut self,
        buf: Bytes,
        options: RakSendOptions,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        if buf.is_empty() {
            return Err(RakSessionError::EmptyMessage);
        }
        self.queue_send(buf, options, now)
    }

    fn queue_send(
        &mut self,
        buf: Bytes,
        options: RakSendOptions,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        if self.state == RakSessionState::Closing {
            return Err(RakSessionError::Closed);
        }
        if options.channel as usize >= self.outbound_ord_idx.len() {
            return Err(RakSessionError::OrderChannelExceeded(options.channel));
        }
        if buf.len() > self.max_message_len() {
            return Err(RakSessionError::MessageSizeExceeded(buf.len()));
        }
        let mut frame = Frame::new(options.reliability, buf);
        frame.order_channel = options.channel;
        frame.receipt = options.receipt;
        if self.outbound_bytes + self.outbound_cost(&frame)
            > self.config.max_outbound_bytes as usize
        {
            debug!(
                "closing session with {}, queued outbound bytes would exceed max_outbound_bytes",
                self.addr
            );
            if let Some(id) = options.receipt {
                self.output
                    .push_back(RakSessionOutput::Receipt(RakReceipt::Lost(id)));
            }
            self.disconnect(true, RakDisconnectReason::OutboundBytesExceeded, now)?;
            return Ok(());
        }
        self.stats.message_sent(now);
        self.send_frame(frame, options.priority, now)?;
        Ok(())
    }

    pub fn max_message_len(&self) -> usize {
        let split_limit = MAX_OUTBOUND_SPLIT_COUNT * (self.mtu - DGRAM_MTU_OVERHEAD) as usize;
        usize::try_from(self.config.max_queued_bytes)
            .unwrap_or(0)
            .min(split_limit)
            .max(self.mtu as usize)
    }

    fn handle_timeout(&mut self, now: SystemTime) -> Result<(), RakSessionError> {
        if now >= self.last_recv + self.config.timeout {
            debug!(
                "detected stale connection from {}, disconnecting...",
                self.addr
            );

            self.disconnect(true, RakDisconnectReason::Timeout, now)?;
            return Ok(());
        }

        if self.evict_stale_splits(now) {
            debug!(
                "closing session with {}, a split never completed",
                self.addr
            );
            return self.disconnect(true, RakDisconnectReason::Timeout, now);
        }

        if self.inbound_stalled(now) {
            debug!(
                "closing session with {}, a reliable gap was never filled",
                self.addr
            );
            return self.disconnect(true, RakDisconnectReason::Timeout, now);
        }

        self.expire_unreliable_receipts(now);

        if self.state == RakSessionState::Closing {
            return self.update_closing(now);
        }

        if self.config.autoflush && now >= self.last_tick + self.config.autoflush_interval_ms {
            self.tick(now)?;

            self.last_tick = now;
        }

        if now >= self.last_ping + Duration::from_millis(2000) {
            let ping = ConnectedPing {
                timestamp: now.duration_since(UNIX_EPOCH)?.as_millis() as u64,
            };

            let reliability = RakReliability::Unreliable;
            let priority = RakPriority::Immediate;
            self.send_unchecked(
                ping.serialized()?,
                RakSendOptions::new(reliability, priority),
                now,
            )?;

            self.last_ping = now;
        }

        let mut next = min(
            self.last_ping + Duration::from_millis(2000),
            self.last_recv + self.config.timeout,
        );
        if self.config.autoflush {
            next = min(next, self.last_tick + self.config.autoflush_interval_ms);
        }
        if let Some(deadline) = self.receipts_unreliable.values().map(|(d, _)| *d).min() {
            next = min(next, deadline);
        }

        let duration = next.duration_since(now).unwrap_or(Duration::from_secs(0));

        self.output.push_back(RakSessionOutput::Wait(duration));
        Ok(())
    }

    fn close(&mut self, now: SystemTime) -> Result<(), RakSessionError> {
        if self.state == RakSessionState::Closing {
            return Ok(());
        }

        self.state = RakSessionState::Closing;
        self.closing_since = Some(now);
        self.last_tick = now;
        self.tick(now)?;

        if self.nothing_left_to_send() {
            return self.disconnect(true, RakDisconnectReason::Requested, now);
        }

        self.output
            .push_back(RakSessionOutput::Wait(self.config.autoflush_interval_ms));
        Ok(())
    }

    fn nothing_left_to_send(&self) -> bool {
        self.queue.is_empty()
            && self.outbound_cache.is_empty()
            && self.receipts_unreliable.is_empty()
            && self.outbound_queue.iter().all(VecDeque::is_empty)
    }

    fn update_closing(&mut self, now: SystemTime) -> Result<(), RakSessionError> {
        let deadline = self.closing_since.unwrap_or(now) + self.config.close_timeout;

        self.tick(now)?;
        self.last_tick = now;

        if self.nothing_left_to_send() || now >= deadline {
            return self.disconnect(true, RakDisconnectReason::Requested, now);
        }

        let next = min(
            min(deadline, self.last_recv + self.config.timeout),
            now + self.config.autoflush_interval_ms,
        );
        let duration = next.duration_since(now).unwrap_or(Duration::ZERO);

        self.output.push_back(RakSessionOutput::Wait(duration));
        Ok(())
    }

    fn evict_stale_splits(&mut self, now: SystemTime) -> bool {
        let last = &self.inbound_spl_last;
        let timeout = self.config.timeout;
        let mut freed = 0;
        let mut stale = false;
        self.inbound_spl_queue.retain(|split_id, fragments| {
            let fresh = last.get(split_id).is_some_and(|&at| now < at + timeout);
            if !fresh {
                freed += fragments.values().map(frame_cost).sum::<usize>();
                stale = true;
            }
            fresh
        });
        let queue = &self.inbound_spl_queue;
        self.inbound_spl_last
            .retain(|split_id, _| queue.contains_key(split_id));
        self.inbound_spl_bytes = self.inbound_spl_bytes.saturating_sub(freed);

        if freed > 0 {
            debug!(
                "evicted {} bytes of stale partial splits from {}",
                freed, self.addr
            );
        }
        stale
    }

    pub fn tick(&mut self, now: SystemTime) -> Result<(), RakSessionError> {
        if matches!(self.state, RakSessionState::Disconnected) {
            return Ok(());
        }

        let received = self.sequences_recv.drain().collect();
        self.queue_acks(received, false)?;
        let lost = self.sequences_lost.drain().collect();
        self.queue_acks(lost, true)?;

        self.send_stale(now)?;
        self.send_queue(now)?;
        self.flush();
        Ok(())
    }

    fn queue_acks(&mut self, sequences: Vec<u32>, is_nack: bool) -> Result<(), RakSessionError> {
        for ack in Ack::split(sequences, is_nack, self.mtu as usize) {
            self.queue.push_back((ack.serialized()?, self.addr));
        }
        Ok(())
    }

    fn send_stale(&mut self, now: SystemTime) -> Result<(), RakSessionError> {
        let mut pending = Vec::new();

        let mut bandwidth = self.congestion_controller.retransmission_bandwidth();

        while let Some(&(Reverse(sent), seq)) = self.outbound_resend.peek() {
            if sent > now {
                break;
            }

            let Some(set) = self.outbound_cache.get(&seq) else {
                self.outbound_resend.pop();
                continue;
            };

            let size = set.size_hint();
            if size > bandwidth {
                break;
            }
            bandwidth -= size;

            self.outbound_resend.pop();

            self.congestion_controller
                .resent(self.outbound_seq, self.bandwidth_limited);

            let mut set = self.outbound_cache.remove(&seq).expect("unreachable");
            self.outbound_bytes = self.outbound_bytes.saturating_sub(set.size_hint());
            self.lose_unreliable_receipts(seq);
            set.frames.retain(|f| f.reliability.is_reliable());
            self.stats.resent(now, set.size_hint());
            set.sequence = self.outbound_seq;
            self.outbound_seq = u24::add(self.outbound_seq, 1);
            self.congestion_controller.resent_as(seq, set.sequence);
            pending.push(set);
        }

        for set in pending {
            self.send_frame_set(set, false, false, now)?;
        }
        Ok(())
    }

    fn drop_stale_unreliable(&mut self, now: SystemTime) {
        let Some(timeout) = self.config.unreliable_timeout else {
            return;
        };
        let cutoff = millis_since(UNIX_EPOCH, now).saturating_sub(timeout.as_millis() as u64);
        let mut dropped_bytes = 0;
        let mut lost = Vec::new();
        for queue in &mut self.outbound_queue {
            queue.retain(|f| {
                let stale = !f.reliability.is_reliable() && f.queued_ms < cutoff;
                if stale {
                    dropped_bytes += f.size_hint();
                    lost.extend(f.receipt);
                }
                !stale
            });
        }
        self.outbound_bytes = self.outbound_bytes.saturating_sub(dropped_bytes);
        for id in lost {
            self.output
                .push_back(RakSessionOutput::Receipt(RakReceipt::Lost(id)));
        }
    }

    fn send_queue(&mut self, now: SystemTime) -> Result<(), RakSessionError> {
        self.drop_stale_unreliable(now);
        let mut bandwidth = self.congestion_controller.transmission_bandwidth();
        let mut allowance = self
            .config
            .max_outgoing_bytes_per_second
            .map(|limit| limit.saturating_sub(self.stats.new_bytes_last_second(now)) as usize);
        let oldest_reliable = self.oldest_unacked_reliable();
        let window = self.reliable_window();

        let mut frames = Vec::new();
        for queue in &mut self.outbound_queue {
            while let Some(frame) = queue.pop_front_if(|f| {
                f.size_hint() <= bandwidth
                    && allowance != Some(0)
                    && within_reliable_window(f, oldest_reliable, window)
            }) {
                bandwidth -= frame.size_hint();
                if let Some(left) = allowance.as_mut() {
                    *left = left.saturating_sub(frame.size_hint());
                }
                self.outbound_bytes = self.outbound_bytes.saturating_sub(frame.size_hint());
                frames.push(frame);
            }
        }
        self.bandwidth_limited = self.outbound_queue.iter().any(|queue| !queue.is_empty());

        if frames.is_empty() {
            return Ok(());
        };

        let sets = self.make_sets(frames)?;
        for set in sets {
            self.send_frame_set(set, false, true, now)?;
        }
        Ok(())
    }

    fn oldest_unacked_reliable(&self) -> Option<u32> {
        let cached = self.outbound_cache.values().flat_map(|set| &set.frames);
        let queued = self.outbound_queue.iter().flatten();
        cached
            .chain(queued)
            .filter(|f| f.reliability.is_reliable())
            .map(|f| f.reliable_index)
            .max_by_key(|&index| u24::distance(index, self.outbound_rel))
    }

    fn make_sets(&mut self, frames: Vec<Frame>) -> Result<Vec<FrameSet>, RakSessionError> {
        let mut sets = Vec::new();

        let max = (self.mtu - DGRAM_HEADER_SIZE) as usize;

        let mut batch = Vec::new();
        let mut size = DGRAM_HEADER_SIZE as usize;

        for frame in frames {
            let frame_size = frame.size_hint();

            if frame_size > max {
                return Err(RakSessionError::FrameSizeExceeded(frame_size));
            }

            if size + frame_size > max {
                let continuous_send = batch.iter().any(Frame::is_split);

                sets.push(FrameSet {
                    sequence: self.outbound_seq,
                    frames: take(&mut batch),
                    continuous_send,
                    needs_b_and_as: true,
                    is_pair: false,
                });
                self.outbound_seq = u24::add(self.outbound_seq, 1);

                size = DGRAM_HEADER_SIZE as usize;
            }

            size += frame_size;
            batch.push(frame);
        }

        if !batch.is_empty() {
            let continuous_send = batch.iter().any(Frame::is_split);

            sets.push(FrameSet {
                sequence: self.outbound_seq,
                frames: batch,
                continuous_send,
                needs_b_and_as: true,
                is_pair: false,
            });
            self.outbound_seq = u24::add(self.outbound_seq, 1);
        }

        Ok(sets)
    }

    fn send_frame_set(
        &mut self,
        frameset: FrameSet,
        immediate: bool,
        first_send: bool,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        let buf = frameset.serialized()?;

        self.stats.frames_sent(now, frameset.size_hint());
        if first_send {
            self.stats.new_frames_sent(now, frameset.size_hint());
        }
        match immediate {
            true => {
                self.stats.sent(now, buf.len());
                self.output
                    .push_back(RakSessionOutput::Datagram(buf, self.addr));
            }
            false => {
                self.queue.push_back((buf, self.addr));
            }
        }

        let unreliable_receipts: Vec<u32> = frameset
            .frames
            .iter()
            .filter(|f| !f.reliability.is_reliable())
            .filter_map(|f| f.receipt)
            .collect();
        if !unreliable_receipts.is_empty() {
            let deadline = now + self.congestion_controller.retransmission_timeout();
            self.receipts_unreliable
                .insert(frameset.sequence, (deadline, unreliable_receipts));
        }

        let reliable = frameset.frames.iter().any(|f| f.reliability.is_reliable());
        if reliable {
            let resend = now + self.congestion_controller.retransmission_timeout();

            if first_send {
                self.congestion_controller
                    .sent(frameset.sequence, frameset.size_hint(), now);
            }
            self.outbound_resend
                .push((Reverse(resend), frameset.sequence));
            self.outbound_bytes += frameset.size_hint();
            self.outbound_cache.insert(frameset.sequence, frameset);
        } else {
            if self.unreliable_in_flight.len() >= DATAGRAM_WINDOW {
                let newest = frameset.sequence;
                self.unreliable_in_flight
                    .retain(|&seq, _| u24::distance(seq, newest) < DATAGRAM_WINDOW as i32);
            }
            self.unreliable_in_flight
                .insert(frameset.sequence, frameset.size_hint());
        }
        Ok(())
    }

    fn flush(&mut self) {
        for (buf, addr) in self.queue.drain(..) {
            self.stats.sent(self.clock, buf.len());
            self.output.push_back(RakSessionOutput::Datagram(buf, addr));
        }
    }

    fn outbound_cost(&self, frame: &Frame) -> usize {
        let max_size = (self.mtu - DGRAM_MTU_OVERHEAD) as usize;
        let mut header = Frame::new(frame.reliability, Bytes::new());
        header.order_channel = frame.order_channel;
        let fragments = match frame.size_hint() > max_size {
            true => {
                header.reliability = split_reliability(frame.reliability);
                header.split_size = 2;
                frame.payload.len().div_ceil(max_size)
            }
            false => 1,
        };
        frame.payload.len() + fragments * (header.size_hint() + DGRAM_HEADER_SIZE as usize)
    }

    fn send_frame(
        &mut self,
        frame: Frame,
        priority: RakPriority,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        let max_size = (self.mtu - DGRAM_MTU_OVERHEAD) as usize;

        let order_channel = frame.order_channel;
        let receipt = frame.receipt;
        let queued_ms = millis_since(UNIX_EPOCH, now);

        let mut reliability = frame.reliability;
        let mut split_id = 0;

        let payloads = if frame.size_hint() > max_size {
            reliability = split_reliability(reliability);
            split_id = self.outbound_spl;
            self.outbound_spl = self.outbound_spl.wrapping_add(1);

            let split_size = frame.payload.len().div_ceil(max_size);

            let mut payloads = Vec::with_capacity(split_size);
            for i in 0..split_size {
                let start = i * max_size;
                let end = min(start + max_size, frame.payload.len());

                payloads.push(frame.payload.slice(start..end));
            }
            payloads
        } else {
            vec![frame.payload]
        };

        let mut ord_idx = 0;
        let mut seq_idx = 0;
        if frame.reliability.is_sequenced() {
            ord_idx = self.outbound_ord_idx[order_channel as usize];
            seq_idx = {
                let r = &mut self.outbound_seq_idx[order_channel as usize];
                let val = *r;
                *r = u24::add(val, 1);
                val
            };
        } else if frame.reliability.is_ordered() {
            ord_idx = {
                let r = &mut self.outbound_ord_idx[order_channel as usize];
                let val = *r;
                *r = u24::add(val, 1);
                val
            };
            self.outbound_seq_idx[order_channel as usize] = 0;
        }

        let split_size = payloads.len();
        let frames: Vec<Frame> = payloads
            .into_iter()
            .enumerate()
            .map(|(i, payload)| Frame {
                reliability,
                payload,
                reliable_index: match reliability.is_reliable() {
                    true => {
                        let val = self.outbound_rel;
                        self.outbound_rel = u24::add(val, 1);
                        val
                    }
                    false => 0,
                },
                sequence_index: seq_idx,
                order_index: ord_idx,
                order_channel,
                split_size: if split_size > 1 { split_size as u32 } else { 0 },
                split_id,
                split_index: i as u32,
                receipt,
                queued_ms,
            })
            .collect();

        if let Some(id) = receipt
            && reliability.is_reliable()
        {
            *self.receipts_reliable.entry(id).or_default() += frames.len() as u32;
        }

        match priority {
            RakPriority::Immediate => {
                self.outbound_bytes += frames.iter().map(Frame::size_hint).sum::<usize>();
                self.outbound_queue[priority as usize].extend(frames);
                self.send_queue(now)?;
                self.flush();
            }
            _ => self.queue_frames(frames, priority, now)?,
        }
        Ok(())
    }

    fn queue_frames(
        &mut self,
        frames: Vec<Frame>,
        priority: RakPriority,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        match priority {
            RakPriority::Immediate => {
                let sets = self.make_sets(frames)?;
                for set in sets {
                    self.send_frame_set(set, true, true, now)?;
                }
            }
            _ => {
                self.outbound_bytes += frames.iter().map(Frame::size_hint).sum::<usize>();
                self.outbound_queue[priority as usize].extend(frames);
            }
        }
        Ok(())
    }

    fn handle_ack(
        &mut self,
        buf: &mut Cursor<&[u8]>,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        let ack = Ack::deserialize(buf)?;

        for seq in ack.sequences {
            match ack.is_nack {
                true => {
                    self.unreliable_in_flight.remove(&seq);
                    self.lose_unreliable_receipts(seq);
                }
                false => {
                    if let Some(size) = self.unreliable_in_flight.remove(&seq) {
                        self.congestion_controller
                            .grow(seq, size, self.bandwidth_limited);
                    }
                    if let Some((_, ids)) = self.receipts_unreliable.remove(&seq) {
                        for id in ids {
                            self.output
                                .push_back(RakSessionOutput::Receipt(RakReceipt::Acked(id)));
                        }
                    }
                }
            }
            let Some(set) = self.outbound_cache.remove(&seq) else {
                continue;
            };
            self.outbound_bytes = self.outbound_bytes.saturating_sub(set.size_hint());
            match ack.is_nack {
                true => {
                    self.congestion_controller
                        .lost(set.sequence, set.size_hint());
                    let reliable: Vec<Frame> = set
                        .frames
                        .into_iter()
                        .filter(|f| f.reliability.is_reliable())
                        .collect();
                    self.stats
                        .resent(now, reliable.iter().map(Frame::size_hint).sum());
                    self.queue_frames(reliable, RakPriority::Immediate, now)?;
                    self.congestion_controller.nacked(self.bandwidth_limited);
                }
                false => {
                    self.congestion_controller.acked(
                        now,
                        set.sequence,
                        set.size_hint(),
                        self.bandwidth_limited,
                    );
                    for id in set
                        .frames
                        .iter()
                        .filter(|f| f.reliability.is_reliable())
                        .filter_map(|f| f.receipt)
                    {
                        self.ack_reliable_receipt(id);
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_frame_set(
        &mut self,
        buf: &mut Cursor<&[u8]>,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        let set = FrameSet::deserialize(buf)?;

        let ahead = u24::distance(self.inbound_seq, set.sequence);
        if ahead >= DATAGRAM_WINDOW as i32 {
            debug!(
                "dropping FrameSet {} from {}, too far ahead of {}",
                set.sequence, self.addr, self.inbound_seq
            );
            return Ok(());
        }

        if !self.sequences_recv.insert(set.sequence) {
            debug!(
                "received duplicate FrameSet {} from {}",
                set.sequence, self.addr
            );
            return Ok(());
        }

        self.sequences_lost.remove(&set.sequence);

        if ahead < 0 {
            debug!(
                "received out of order FrameSet {} from {}, expected {}",
                set.sequence, self.addr, self.inbound_seq
            );
        } else {
            let mut missing = self.inbound_seq;
            while missing != set.sequence && self.sequences_lost.len() < DATAGRAM_WINDOW {
                self.sequences_lost.insert(missing);
                missing = u24::add(missing, 1);
            }
            self.inbound_seq = u24::add(set.sequence, 1);
        }

        self.inbound_deferred = false;
        for frame in set.frames {
            if matches!(self.state, RakSessionState::Disconnected) {
                break;
            }
            self.handle_frame(frame, now)?;
        }
        if self.inbound_deferred {
            self.sequences_recv.remove(&set.sequence);
        }
        self.refresh_stall(now);
        Ok(())
    }

    fn refresh_stall(&mut self, now: SystemTime) {
        let waiting = !self.inbound_rel_ahead.is_empty() || self.inbound_ord_bytes > 0;
        self.inbound_stall = match (waiting, self.inbound_stall) {
            (false, _) => None,
            (true, Some((since, progress))) if progress == self.inbound_progress => {
                Some((since, progress))
            }
            (true, _) => Some((now, self.inbound_progress)),
        };
    }

    fn inbound_stalled(&mut self, now: SystemTime) -> bool {
        self.refresh_stall(now);
        self.inbound_stall
            .is_some_and(|(since, _)| now >= since + self.config.timeout)
    }

    fn handle_frame(&mut self, frame: Frame, now: SystemTime) -> Result<(), RakSessionError> {
        let cost = self.admission_cost(&frame);
        if cost > 0 && self.exceeds_queued_bytes(cost) {
            debug!(
                "deferring frame {} from {}, buffering it would exceed max_queued_bytes",
                frame.reliable_index, self.addr
            );
            self.inbound_deferred = true;
            return Ok(());
        }

        if frame.reliability.is_reliable() {
            match self.track_reliable(frame.reliable_index) {
                ReliableArrival::New => {}
                ReliableArrival::Duplicate => {
                    debug!(
                        "received duplicate reliable frame {} from {}",
                        frame.reliable_index, self.addr
                    );
                    return Ok(());
                }
                ReliableArrival::OverBudget => {
                    debug!(
                        "closing session with {}, tracking reliable frame {} would exceed max_queued_bytes",
                        self.addr, frame.reliable_index
                    );
                    return self.disconnect(true, RakDisconnectReason::ProtocolViolation, now);
                }
            }
        }

        let max_channels = (self.config.ordering_channels as usize).min(self.inbound_ord_idx.len());
        if (frame.reliability.is_ordered() || frame.reliability.is_sequenced())
            && frame.order_channel as usize >= max_channels
        {
            debug!(
                "received frame with out of range order channel {} from {}",
                frame.order_channel, self.addr
            );
            return Ok(());
        }

        match frame.is_split() {
            true => self.handle_split_frame(frame, now)?,
            false => self.handle_full_frame(frame, now)?,
        }
        Ok(())
    }

    fn admission_cost(&self, frame: &Frame) -> usize {
        let mut cost = 0;

        if frame.reliability.is_reliable() {
            let ahead = u24::distance(self.inbound_rel_base, frame.reliable_index);
            let seen = ahead < 0
                || (ahead > 0
                    && ranges::contains(
                        &self.inbound_rel_ahead,
                        self.inbound_rel_base,
                        frame.reliable_index,
                    ));
            if seen {
                return 0;
            }
            if ahead > 0 {
                cost += size_of::<ranges::Range>();
            }
        }

        let max_channels = (self.config.ordering_channels as usize).min(self.inbound_ord_idx.len());
        let buffered = frame.reliability.is_ordered() || frame.reliability.is_sequenced();
        if buffered && frame.order_channel as usize >= max_channels {
            return cost;
        }

        if frame.is_split() {
            if self.split_violation(frame).is_some() {
                return 0;
            }
            let fragments = self.inbound_spl_queue.get(&frame.split_id);
            let held = fragments.map_or(0, HashMap::len);
            let duplicate = fragments.is_some_and(|f| f.contains_key(&frame.split_index));
            if !duplicate && held + 1 < frame.split_size as usize {
                cost += frame_cost(frame);
            }
        } else if frame.reliability.is_ordered() {
            let channel = frame.order_channel as usize;
            if u24::distance(self.inbound_ord_idx[channel], frame.order_index) > 0 {
                cost += frame_cost(frame);
            }
        }
        cost
    }

    fn reliable_window(&self) -> i32 {
        self.config.reliable_window.clamp(1, 1 << 22)
    }

    fn track_reliable(&mut self, index: u32) -> ReliableArrival {
        let ahead = u24::distance(self.inbound_rel_base, index);
        if ahead < 0 {
            return ReliableArrival::Duplicate;
        }
        if ahead == 0 {
            self.inbound_progress += 1;
            let next = u24::add(self.inbound_rel_base, 1);
            self.inbound_rel_base = ranges::take_contiguous(&mut self.inbound_rel_ahead, next);
            return ReliableArrival::New;
        }
        if self.exceeds_queued_bytes(size_of::<ranges::Range>()) {
            return ReliableArrival::OverBudget;
        }
        match ranges::insert(&mut self.inbound_rel_ahead, self.inbound_rel_base, index) {
            true => ReliableArrival::New,
            false => ReliableArrival::Duplicate,
        }
    }

    fn handle_full_frame(&mut self, frame: Frame, now: SystemTime) -> Result<(), RakSessionError> {
        let channel = frame.order_channel as usize;

        if frame.reliability.is_sequenced() {
            if u24::distance(self.inbound_seq_idx[channel], frame.sequence_index) < 0
                || u24::distance(self.inbound_ord_idx[channel], frame.order_index) < 0
            {
                debug!(
                    "dropped stale sequenced frame on channel {} from {}",
                    frame.order_channel, self.addr
                );
                return Ok(());
            }

            self.inbound_seq_idx[channel] = u24::add(frame.sequence_index, 1);

            return self.handle_packet(frame.payload, now);
        }

        if frame.reliability.is_ordered() {
            let ahead = u24::distance(self.inbound_ord_idx[channel], frame.order_index);

            if ahead == 0 {
                self.inbound_progress += 1;
                self.inbound_seq_idx[channel] = 0;
                self.inbound_ord_idx[channel] = u24::add(frame.order_index, 1);

                self.handle_packet(frame.payload, now)?;

                let mut idx = self.inbound_ord_idx[channel];

                let mut packets = Vec::new();
                {
                    let unord_queue = self
                        .inbound_ord_queue
                        .entry(frame.order_channel)
                        .or_default();
                    while let Some(unord_frame) = unord_queue.remove(&idx) {
                        self.inbound_ord_bytes = self
                            .inbound_ord_bytes
                            .saturating_sub(frame_cost(&unord_frame));
                        packets.push(unord_frame.payload);

                        idx = u24::add(idx, 1);
                    }
                }
                self.inbound_ord_idx[channel] = idx;

                for packet in packets {
                    self.handle_packet(packet, now)?;
                }
                return Ok(());
            }

            if ahead > 0 {
                if self.exceeds_queued_bytes(frame_cost(&frame)) {
                    debug!(
                        "closing session with {}, buffered ordered bytes would exceed max_queued_bytes",
                        self.addr
                    );
                    return self.disconnect(true, RakDisconnectReason::ProtocolViolation, now);
                }

                self.inbound_ord_bytes += frame_cost(&frame);
                if let Some(replaced) = self
                    .inbound_ord_queue
                    .entry(frame.order_channel)
                    .or_default()
                    .insert(frame.order_index, frame)
                {
                    self.inbound_ord_bytes =
                        self.inbound_ord_bytes.saturating_sub(frame_cost(&replaced));
                }
            }
            return Ok(());
        }

        self.handle_packet(frame.payload, now)?;
        Ok(())
    }

    fn handle_split_frame(&mut self, frame: Frame, now: SystemTime) -> Result<(), RakSessionError> {
        if frame.split_index >= frame.split_size {
            debug!(
                "received split frame with out of range index {} (size {}) from {}",
                frame.split_index, frame.split_size, self.addr
            );
            return Ok(());
        }

        if let Some(reason) = self.split_violation(&frame) {
            debug!("closing session with {}, {}", self.addr, reason);
            return self.disconnect(true, RakDisconnectReason::ProtocolViolation, now);
        }

        if self.exceeds_queued_bytes(frame_cost(&frame)) {
            debug!(
                "closing session with {}, buffered split bytes would exceed max_queued_bytes",
                self.addr
            );
            return self.disconnect(true, RakDisconnectReason::ProtocolViolation, now);
        }

        let split_id = frame.split_id;
        let split_size = frame.split_size;

        let fragments = self.inbound_spl_queue.entry(split_id).or_default();
        if fragments.contains_key(&frame.split_index) {
            return Ok(());
        }
        self.inbound_spl_bytes += frame_cost(&frame);
        fragments.insert(frame.split_index, frame);
        self.inbound_spl_last.insert(split_id, now);

        if fragments.len() as u32 != split_size {
            return Ok(());
        }

        self.inbound_spl_last.remove(&split_id);
        let Some(mut fragments) = self.inbound_spl_queue.remove(&split_id) else {
            return Ok(());
        };
        let buffered: usize = fragments.values().map(|f| f.payload.len()).sum();
        let cost: usize = fragments.values().map(frame_cost).sum();
        self.inbound_spl_bytes = self.inbound_spl_bytes.saturating_sub(cost);

        let mut payload = Vec::with_capacity(buffered);
        let mut whole = None;
        for i in 0..split_size {
            let Some(fragment) = fragments.remove(&i) else {
                return Ok(());
            };
            payload.extend_from_slice(&fragment.payload);
            whole.get_or_insert(fragment);
        }
        let Some(mut whole) = whole else {
            return Ok(());
        };

        whole.payload = payload.into();
        whole.split_size = 0;
        whole.split_id = 0;
        whole.split_index = 0;

        self.handle_full_frame(whole, now)
    }

    fn exceeds_queued_bytes(&self, additional: usize) -> bool {
        self.inbound_spl_bytes
            + self.inbound_ord_bytes
            + self.inbound_rel_ahead.len() * size_of::<ranges::Range>()
            + additional
            > self.config.max_queued_bytes as usize
    }

    fn split_violation(&self, frame: &Frame) -> Option<&'static str> {
        if !frame.reliability.is_reliable() {
            return Some("unreliable split fragment");
        }
        if frame.payload.is_empty() {
            return Some("empty split fragment");
        }
        if frame.split_size > MAX_SPLIT_COUNT {
            return Some("split count exceeds the maximum");
        }
        self.inbound_spl_queue
            .get(&frame.split_id)?
            .values()
            .next()
            .is_some_and(|f| f.split_size != frame.split_size)
            .then_some("split count changed mid-split")
    }

    fn handle_packet(&mut self, buf: Bytes, now: SystemTime) -> Result<(), RakSessionError> {
        let Some(&b) = buf.first() else {
            return Ok(());
        };

        let mut cursor = Cursor::new(buf.as_ref());
        match b {
            packet_id::CONNECTED_PING => self.handle_connected_ping(&mut cursor, now)?,
            packet_id::CONNECTED_PONG => self.handle_connected_pong(&mut cursor, now)?,
            packet_id::DISCONNECT => self.handle_disconnect(&mut cursor, now)?,
            packet_id::DETECT_LOST_CONNECTIONS if buf.len() == 1 => {}
            _ => {
                self.stats.message_received(now);
                self.output.push_back(RakSessionOutput::Packet(buf));
            }
        };
        Ok(())
    }

    fn handle_connected_ping(
        &mut self,
        buf: &mut Cursor<&[u8]>,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        let ping = ConnectedPing::deserialize(buf)?;

        let pong = ConnectedPong {
            ping_timestamp: ping.timestamp,
            timestamp: now.duration_since(UNIX_EPOCH)?.as_millis() as u64,
        };

        let reliability = RakReliability::Unreliable;
        let priority = RakPriority::Immediate;
        _ = self.send_unchecked(
            pong.serialized()?,
            RakSendOptions::new(reliability, priority),
            now,
        );
        Ok(())
    }

    fn handle_connected_pong(
        &mut self,
        buf: &mut Cursor<&[u8]>,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        let pong = ConnectedPong::deserialize(buf)?;

        if let Ok(rtt) = now.duration_since(UNIX_EPOCH + Duration::from_millis(pong.ping_timestamp))
        {
            self.stats.ping(rtt);
        }

        if UNIX_EPOCH + Duration::from_millis(pong.ping_timestamp) >= self.last_ping {
            self.last_pong = now;
        }
        Ok(())
    }

    fn handle_disconnect(
        &mut self,
        buf: &mut Cursor<&[u8]>,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        Disconnect::deserialize(buf)?;

        debug!("session closed by {}", self.addr);

        self.disconnect(false, RakDisconnectReason::Remote, now)?;
        Ok(())
    }

    fn ack_reliable_receipt(&mut self, id: u32) {
        let Some(remaining) = self.receipts_reliable.get_mut(&id) else {
            return;
        };
        *remaining = remaining.saturating_sub(1);
        if *remaining == 0 {
            self.receipts_reliable.remove(&id);
            self.output
                .push_back(RakSessionOutput::Receipt(RakReceipt::Acked(id)));
        }
    }

    fn lose_unreliable_receipts(&mut self, seq: u32) {
        if let Some((_, ids)) = self.receipts_unreliable.remove(&seq) {
            for id in ids {
                self.output
                    .push_back(RakSessionOutput::Receipt(RakReceipt::Lost(id)));
            }
        }
    }

    fn expire_unreliable_receipts(&mut self, now: SystemTime) {
        let mut expired: Vec<u32> = self
            .receipts_unreliable
            .iter()
            .filter(|(_, (deadline, _))| *deadline <= now)
            .map(|(seq, _)| *seq)
            .collect();
        expired.sort_unstable();
        for seq in expired {
            self.lose_unreliable_receipts(seq);
        }
    }

    fn disconnect(
        &mut self,
        send: bool,
        reason: RakDisconnectReason,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        if matches!(self.state, RakSessionState::Disconnected) {
            return Err(RakSessionError::Closed);
        }

        if send {
            let disconnect = Disconnect;

            let frame = Frame::new(RakReliability::ReliableOrdered, disconnect.serialized()?);

            self.send_frame(frame, RakPriority::Immediate, now)?;
        }

        self.state = RakSessionState::Disconnected;

        let mut lost: Vec<u32> = self
            .receipts_reliable
            .drain()
            .map(|(id, _)| id)
            .chain(
                self.receipts_unreliable
                    .drain()
                    .flat_map(|(_, (_, ids))| ids),
            )
            .chain(
                self.outbound_queue
                    .iter()
                    .flatten()
                    .filter(|f| !f.reliability.is_reliable())
                    .filter_map(|f| f.receipt),
            )
            .collect();
        lost.sort_unstable();
        lost.dedup();
        for id in lost {
            self.output
                .push_back(RakSessionOutput::Receipt(RakReceipt::Lost(id)));
        }

        self.output
            .push_back(RakSessionOutput::Disconnected(self.id, reason));

        Ok(())
    }
}

fn within_reliable_window(frame: &Frame, oldest: Option<u32>, window: i32) -> bool {
    match oldest {
        Some(oldest) if frame.reliability.is_reliable() => {
            u24::distance(oldest, frame.reliable_index) < window
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::packets::ack::MAX_ACK_ENTRIES;
    use crate::util::constants::RELIABLE_WINDOW;
    use crate::util::constants::SESSION_TIMEOUT;

    #[test]
    fn sends_reject_empty_messages_and_reserved_ids() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );
        let send = |session: &mut RakSession, buf: &[u8]| {
            session.handle(RakSessionInput::Send(
                Bytes::copy_from_slice(buf),
                RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
                SystemTime::now(),
            ))
        };

        assert!(matches!(
            send(&mut session, &[]),
            Err(RakSessionError::EmptyMessage)
        ));
        for id in [0x00, 0x15, 0x85] {
            assert!(matches!(
                send(&mut session, &[id, 1, 2]),
                Err(RakSessionError::ReservedPacketId(got)) if got == id
            ));
        }
        assert!(send(&mut session, &[0x86]).is_ok());
        assert!(send(&mut session, &[0xFE, 1, 2]).is_ok());
    }

    #[cfg(feature = "unchecked")]
    #[test]
    fn unchecked_sends_accept_reserved_ids_but_not_empty_messages() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );
        let send = |session: &mut RakSession, buf: &[u8]| {
            session.handle(RakSessionInput::SendUnchecked(
                Bytes::copy_from_slice(buf),
                RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
                SystemTime::now(),
            ))
        };

        assert!(matches!(
            send(&mut session, &[]),
            Err(RakSessionError::EmptyMessage)
        ));
        assert!(send(&mut session, &[0x1B, 1, 2]).is_ok());
        assert!(send(&mut session, &[0xFE, 1, 2]).is_ok());
    }

    #[test]
    fn a_snapshot_round_trips_through_json_and_resumes_where_it_left_off() {
        let mut session = RakSession::new(
            RakSessionId(42),
            "127.0.0.1:19132".parse().unwrap(),
            0xDEAD_BEEF,
            MAX_MTU_SIZE,
            |_| {},
        );

        let now = SystemTime::now();
        session
            .handle(RakSessionInput::Send(
                Bytes::from_static(b"\xFEhello"),
                RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
                now,
            ))
            .unwrap();
        while session.poll().is_some() {}

        let before_seq = session.outbound_rel;
        assert!(
            before_seq > 0,
            "sending a reliable frame should advance outbound_rel"
        );

        let json = facet_json::to_string(&session.snapshot()).expect("snapshot must serialize");
        let mut resumed =
            RakSession::restore(facet_json::from_str(&json).expect("snapshot must deserialize"))
                .expect("a snapshot's own address must parse");

        assert_eq!(resumed.id, session.id);
        assert_eq!(resumed.addr, session.addr);
        assert_eq!(resumed.guid, session.guid);
        assert_eq!(resumed.outbound_rel, before_seq);

        resumed
            .handle(RakSessionInput::Send(
                Bytes::from_static(b"\xFEworld"),
                RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
                now,
            ))
            .unwrap();
        assert_eq!(resumed.outbound_rel, before_seq + 1);
    }

    /// JSON has no infinity, and an unmeasured RTT is infinite - it must not come back
    /// as zero.
    #[test]
    fn an_unmeasured_rtt_survives_a_json_round_trip() {
        let session = RakSession::new(
            RakSessionId(1),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );

        let json = facet_json::to_string(&session.snapshot()).unwrap();
        let resumed = RakSession::restore(facet_json::from_str(&json).unwrap()).unwrap();

        assert_eq!(
            resumed.congestion_controller.retransmission_timeout(),
            session.congestion_controller.retransmission_timeout()
        );
    }

    #[test]
    fn out_of_range_order_channel_does_not_panic() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );

        let mut frame = Frame::new(RakReliability::ReliableOrdered, Bytes::copy_from_slice(&[]));
        frame.order_channel = u8::MAX;

        session.handle_frame(frame, SystemTime::now()).unwrap();
    }

    #[test]
    fn max_message_len_is_the_outbound_split_limit() {
        let session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );

        assert_eq!(
            session.max_message_len(),
            MAX_OUTBOUND_SPLIT_COUNT * (session.mtu - DGRAM_MTU_OVERHEAD) as usize
        );
    }

    #[test]
    fn max_message_len_is_at_least_one_unsplit_frame() {
        let session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |conf| conf.max_queued_bytes = 4,
        );

        assert_eq!(session.max_message_len(), session.mtu as usize);
    }

    #[test]
    fn honors_configured_ordering_channels() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |conf| conf.ordering_channels = 4,
        );

        let mut frame = Frame::new(
            RakReliability::ReliableOrdered,
            Bytes::copy_from_slice(&[1]),
        );
        frame.order_channel = 4;

        session.handle_frame(frame, SystemTime::now()).unwrap();

        assert_eq!(session.inbound_ord_idx[4], 0);
    }

    #[test]
    fn sends_use_the_requested_ordering_channel() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );
        let send = |session: &mut RakSession, channel: u8| {
            session.handle(RakSessionInput::Send(
                Bytes::copy_from_slice(&[0xFE]),
                RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Normal)
                    .channel(channel),
                SystemTime::now(),
            ))
        };

        send(&mut session, 3).unwrap();
        send(&mut session, 3).unwrap();
        send(&mut session, 31).unwrap();

        assert_eq!(session.outbound_ord_idx[0], 0);
        assert_eq!(session.outbound_ord_idx[3], 2);
        assert_eq!(session.outbound_ord_idx[31], 1);
        assert!(matches!(
            send(&mut session, 32),
            Err(RakSessionError::OrderChannelExceeded(32))
        ));
    }

    #[test]
    fn priority_routes_to_separate_queues() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );

        let now = SystemTime::now();
        session
            .send_frame(
                Frame::new(RakReliability::Unreliable, Bytes::copy_from_slice(&[1])),
                RakPriority::Low,
                now,
            )
            .unwrap();
        session
            .send_frame(
                Frame::new(RakReliability::Unreliable, Bytes::copy_from_slice(&[2])),
                RakPriority::High,
                now,
            )
            .unwrap();

        assert_eq!(session.outbound_queue[RakPriority::High as usize].len(), 1);
        assert_eq!(session.outbound_queue[RakPriority::Low as usize].len(), 1);
    }

    #[test]
    fn queued_frames_reduce_the_send_capacity() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );
        let before = session.send_capacity();

        session
            .send_frame(
                Frame::new(RakReliability::Unreliable, vec![0; 100].into()),
                RakPriority::Low,
                SystemTime::now(),
            )
            .unwrap();

        assert!(session.send_capacity() < before);
    }

    #[test]
    fn rejects_out_of_range_split_index() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );

        let mut frame = Frame::new(RakReliability::Reliable, Bytes::copy_from_slice(&[1, 2, 3]));
        frame.split_size = 2;
        frame.split_index = 5;
        frame.split_id = 1;

        session.handle_frame(frame, SystemTime::now()).unwrap();

        assert!(session.inbound_spl_queue.is_empty());
    }

    #[test]
    fn split_frame_exceeding_max_queued_bytes_is_deferred() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |conf| conf.max_queued_bytes = 4,
        );

        let mut frame = Frame::new(RakReliability::Reliable, vec![0u8; 8].into());
        frame.split_size = 2;
        frame.split_index = 0;
        frame.split_id = 1;

        session
            .handle(datagram_at(0, vec![frame], SystemTime::now()))
            .unwrap();

        assert!(session.inbound_spl_queue.is_empty());
        assert_deferred(&session, 0);
    }

    #[test]
    fn disconnect_reason_matches_cause() {
        let mut session = RakSession::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            MAX_MTU_SIZE,
            |_| {},
        );

        session
            .handle(RakSessionInput::Disconnect(SystemTime::now()))
            .unwrap();

        let reason = session
            .output
            .iter()
            .find_map(|out| match out {
                RakSessionOutput::Disconnected(_, reason) => Some(*reason),
                _ => None,
            })
            .unwrap();

        assert_eq!(reason, RakDisconnectReason::Requested);
    }

    fn session(id: u64, port: u16) -> RakSession {
        RakSession::new(
            RakSessionId(id),
            SocketAddr::from(([127, 0, 0, 1], port)),
            id,
            MAX_MTU_SIZE,
            |_| {},
        )
    }

    fn deliver(from: &mut RakSession, to: &mut RakSession, now: SystemTime) {
        let datagrams: Vec<Bytes> = std::iter::from_fn(|| from.poll())
            .filter_map(|out| match out {
                RakSessionOutput::Datagram(buf, _) => Some(buf),
                _ => None,
            })
            .collect();
        for buf in datagrams {
            to.handle(RakSessionInput::Datagram(buf, now)).unwrap();
        }
    }

    fn packets(session: &mut RakSession) -> Vec<Bytes> {
        std::iter::from_fn(|| session.poll())
            .filter_map(|out| match out {
                RakSessionOutput::Packet(buf) => Some(buf),
                _ => None,
            })
            .collect()
    }

    fn datagram(sequence: u32, frames: Vec<Frame>) -> RakSessionInput {
        let set = FrameSet::new(sequence, frames, false, true, false);

        RakSessionInput::Datagram(set.serialized().unwrap(), SystemTime::now())
    }

    fn unreliable(byte: u8) -> Vec<Frame> {
        vec![Frame::new(
            RakReliability::Unreliable,
            Bytes::copy_from_slice(&[0xFE, byte]),
        )]
    }

    #[test]
    fn datagram_gap_within_window_is_nacked() {
        let mut session = session(0, 1);

        session.handle(datagram(0, unreliable(0))).unwrap();
        session.handle(datagram(3, unreliable(3))).unwrap();

        assert_eq!(session.sequences_lost, HashSet::from([1, 2]));
        assert_eq!(session.inbound_seq, 4);
    }

    #[test]
    fn datagram_beyond_window_is_dropped() {
        let mut session = session(0, 1);

        session
            .handle(datagram(DATAGRAM_WINDOW as u32 * 50, unreliable(0)))
            .unwrap();

        assert!(
            session.sequences_lost.is_empty(),
            "a datagram far ahead must not mark {} sequences lost",
            session.sequences_lost.len()
        );
        assert_eq!(session.inbound_seq, 0);
        assert!(packets(&mut session).is_empty());
    }

    #[test]
    fn late_datagram_does_not_move_inbound_seq_backwards() {
        let mut session = session(0, 1);

        session.handle(datagram(0, unreliable(0))).unwrap();
        session.handle(datagram(5, unreliable(5))).unwrap();
        session.handle(datagram(3, unreliable(3))).unwrap();

        assert_eq!(session.inbound_seq, 6);
        assert_eq!(session.sequences_lost, HashSet::from([1, 2, 4]));
        assert_eq!(packets(&mut session).len(), 3);
    }

    #[test]
    fn lost_sequences_stay_bounded_under_repeated_gaps() {
        let mut session = session(0, 1);

        let step = DATAGRAM_WINDOW as u32 - 1;
        for i in 1..=16 {
            session.handle(datagram(i * step, unreliable(0))).unwrap();
        }

        assert!(session.sequences_lost.len() <= DATAGRAM_WINDOW);
    }

    fn disconnect_reason(session: &RakSession) -> Option<RakDisconnectReason> {
        session.output.iter().find_map(|out| match out {
            RakSessionOutput::Disconnected(_, reason) => Some(*reason),
            _ => None,
        })
    }

    #[test]
    fn ordered_frame_far_ahead_is_buffered() {
        let mut session = session(0, 1);

        session
            .handle_frame(
                ordered_payload(RELIABLE_WINDOW as u32 * 8, &[0xFE]),
                SystemTime::now(),
            )
            .unwrap();

        assert_eq!(session.inbound_ord_queue[&0].len(), 1);
        assert_eq!(session.state, RakSessionState::Connected);
    }

    #[test]
    fn reliable_indexes_ahead_are_charged_to_the_byte_budget() {
        let mut session = session(0, 1);
        session.config.max_queued_bytes = size_of::<ranges::Range>() as i32;
        let now = SystemTime::now();

        for (sequence, index) in [(0, 5), (1, 7)] {
            let mut frame = Frame::new(RakReliability::Reliable, Bytes::copy_from_slice(&[0xFE]));
            frame.reliable_index = index;
            session
                .handle(datagram_at(sequence, vec![frame], now))
                .unwrap();
        }

        assert_eq!(session.inbound_rel_ahead, vec![(5, 1)]);
        assert_deferred(&session, 1);
    }

    #[test]
    fn the_send_gate_follows_the_window_it_is_given() {
        let mut frame = Frame::new(RakReliability::Reliable, Bytes::copy_from_slice(&[0xFE]));
        frame.reliable_index = RELIABLE_WINDOW as u32;

        assert!(!within_reliable_window(&frame, Some(0), RELIABLE_WINDOW));
        assert!(within_reliable_window(&frame, Some(0), 2 * RELIABLE_WINDOW));
    }

    #[test]
    fn a_late_duplicate_is_ignored_after_the_window_moves_on() {
        let mut session = session(0, 1);
        let now = SystemTime::now();
        let reliable = |index: u32| {
            let mut frame = Frame::new(RakReliability::Reliable, Bytes::copy_from_slice(&[0xFE]));
            frame.reliable_index = index;
            frame
        };

        for index in 0..3 * RELIABLE_WINDOW as u32 {
            session.handle_frame(reliable(index), now).unwrap();
        }
        let delivered = packets(&mut session).len();
        session.handle_frame(reliable(1), now).unwrap();

        assert_eq!(delivered, 3 * RELIABLE_WINDOW as usize);
        assert!(packets(&mut session).is_empty());
        assert_eq!(session.state, RakSessionState::Connected);
    }

    #[test]
    fn ordered_frames_ahead_are_delivered_once_the_gap_fills() {
        let mut session = session(0, 1);
        let now = SystemTime::now();
        let last = RELIABLE_WINDOW as u32 - 1;

        for index in 1..=last {
            session
                .handle_frame(ordered_payload(index, &[0xFE]), now)
                .unwrap();
        }
        assert_eq!(session.state, RakSessionState::Connected);
        assert_eq!(session.inbound_ord_idx[0], 0);

        session
            .handle_frame(ordered_payload(0, &[0xFE]), now)
            .unwrap();

        assert_eq!(session.inbound_ord_idx[0], last + 1);
        assert!(session.inbound_ord_queue[&0].is_empty());
        assert_eq!(session.state, RakSessionState::Connected);
    }

    fn sequenced(sequence_index: u32, payload: &[u8]) -> Frame {
        let mut frame = Frame::new(
            RakReliability::UnreliableSequenced,
            Bytes::copy_from_slice(payload),
        );
        frame.sequence_index = sequence_index;
        frame
    }

    #[test]
    fn stale_sequenced_frame_is_dropped() {
        let mut session = session(0, 1);
        let now = SystemTime::now();

        session.handle_frame(sequenced(5, &[0xFE, 1]), now).unwrap();
        session.handle_frame(sequenced(3, &[0xFE, 2]), now).unwrap();
        session.handle_frame(sequenced(6, &[0xFE, 3]), now).unwrap();

        let delivered = packets(&mut session);
        assert_eq!(
            delivered,
            vec![
                Bytes::copy_from_slice(&[0xFE, 1]),
                Bytes::copy_from_slice(&[0xFE, 3])
            ],
            "a sequenced frame older than the last delivered one must be dropped"
        );
    }

    fn fragment(split_id: u16, split_size: u32, split_index: u32, payload: &[u8]) -> Frame {
        let mut frame = Frame::new(RakReliability::Reliable, Bytes::copy_from_slice(payload));
        frame.reliable_index = split_id as u32 * 2 + split_index;
        frame.split_id = split_id;
        frame.split_size = split_size;
        frame.split_index = split_index;
        frame
    }

    fn assert_deferred(session: &RakSession, sequence: u32) {
        assert_eq!(session.state, RakSessionState::Connected);
        assert_eq!(disconnect_reason(session), None);
        assert!(!session.sequences_recv.contains(&sequence));
    }

    fn assert_closed_for_violation(session: &RakSession) {
        assert_eq!(session.state, RakSessionState::Disconnected);
        assert_eq!(
            disconnect_reason(session),
            Some(RakDisconnectReason::ProtocolViolation)
        );
    }

    #[test]
    fn split_count_above_limit_closes_the_session() {
        let mut session = session(0, 1);

        session
            .handle_frame(
                fragment(1, MAX_SPLIT_COUNT + 1, 0, &[0xFE]),
                SystemTime::now(),
            )
            .unwrap();

        assert!(session.inbound_spl_queue.is_empty());
        assert_closed_for_violation(&session);
    }

    #[test]
    fn unreliable_split_fragment_closes_the_session() {
        let mut session = session(0, 1);
        let mut frame = fragment(1, 2, 0, &[0xFE]);
        frame.reliability = RakReliability::Unreliable;

        session.handle_frame(frame, SystemTime::now()).unwrap();

        assert!(session.inbound_spl_queue.is_empty());
        assert_closed_for_violation(&session);
    }

    #[test]
    fn interleaved_splits_within_the_window_are_reassembled() {
        let mut session = session(0, 1);
        let now = SystemTime::now();
        let splits = RELIABLE_WINDOW as u16 / 2;

        for split_index in 0..2 {
            for split_id in 0..splits {
                session
                    .handle_frame(fragment(split_id, 2, split_index, &[0xFE]), now)
                    .unwrap();
            }
        }

        assert_eq!(packets(&mut session).len(), splits as usize);
        assert_eq!(disconnect_reason(&session), None);
    }

    #[test]
    fn empty_split_fragment_closes_the_session() {
        let mut session = session(0, 1);

        session
            .handle_frame(fragment(1, 2, 0, &[]), SystemTime::now())
            .unwrap();

        assert!(session.inbound_spl_queue.is_empty());
        assert_closed_for_violation(&session);
    }

    #[test]
    fn split_size_mismatch_closes_the_session() {
        let mut session = session(0, 1);

        let now = SystemTime::now();
        session
            .handle_frame(fragment(1, 3, 0, &[0xFE]), now)
            .unwrap();
        session
            .handle_frame(fragment(1, 2, 1, &[0xFF]), now)
            .unwrap();

        assert_closed_for_violation(&session);
    }

    #[test]
    fn completed_split_is_delivered_and_releases_its_byte_budget() {
        let mut session = session(0, 1);
        session.config.max_queued_bytes = (2 * size_of::<Frame>() + 16) as i32;

        let now = SystemTime::now();
        session
            .handle_frame(fragment(1, 2, 0, &[0xFE, 1]), now)
            .unwrap();
        session
            .handle_frame(fragment(1, 2, 1, &[2, 3]), now)
            .unwrap();
        session
            .handle_frame(fragment(2, 2, 0, &[0xFE, 4, 5, 6]), now)
            .unwrap();

        assert_eq!(
            packets(&mut session),
            vec![Bytes::copy_from_slice(&[0xFE, 1, 2, 3])]
        );
        assert_eq!(session.inbound_spl_queue[&2].len(), 1);
    }

    #[test]
    fn counters_wrap_at_24_bits_in_both_directions() {
        let near_top = u24::MASK - 1;

        let mut sender = session(1, 1);
        sender.outbound_seq = near_top;
        sender.outbound_rel = near_top;
        sender.outbound_ord_idx[0] = near_top;

        let mut receiver = session(2, 2);
        receiver.inbound_seq = near_top;
        receiver.inbound_rel_base = near_top;
        receiver.inbound_ord_idx[0] = near_top;

        let now = SystemTime::now();
        for i in 0..4u8 {
            sender
                .handle(RakSessionInput::Send(
                    Bytes::copy_from_slice(&[0xFE, i]),
                    RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
                    now,
                ))
                .unwrap();
            deliver(&mut sender, &mut receiver, now);
        }

        let received = packets(&mut receiver);
        let expected: Vec<Bytes> = (0..4u8)
            .map(|i| Bytes::copy_from_slice(&[0xFE, i]))
            .collect();
        assert_eq!(
            received, expected,
            "every packet across the wrap must arrive in order"
        );
        assert_eq!(sender.outbound_seq, 2);
        assert_eq!(sender.outbound_rel, 2);
        assert_eq!(sender.outbound_ord_idx[0], 2);
        assert_eq!(receiver.inbound_ord_idx[0], 2);
        assert_eq!(receiver.inbound_rel_base, 2);
    }

    fn outbound_acks(session: &mut RakSession) -> Vec<Bytes> {
        std::iter::from_fn(|| session.poll())
            .filter_map(|out| match out {
                RakSessionOutput::Datagram(buf, _) if buf[0] & (flags::ACK | flags::NACK) != 0 => {
                    Some(buf)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn outbound_acks_fit_the_mtu() {
        let mut session = session(0, 1);

        let received: Vec<u32> = (0..DATAGRAM_WINDOW as u32).map(|i| i * 2).collect();
        for &sequence in &received {
            session.handle(datagram(sequence, unreliable(0))).unwrap();
        }
        session.tick(SystemTime::now()).unwrap();

        let mut acked = Vec::new();
        let mut nacked = Vec::new();
        for buf in outbound_acks(&mut session) {
            assert!(
                buf.len() <= session.mtu as usize,
                "an ACK of {} bytes exceeds the {} byte MTU",
                buf.len(),
                session.mtu
            );
            let ack = Ack::deserialize(&mut buf.as_ref()).unwrap();
            match ack.is_nack {
                true => nacked.extend(ack.sequences),
                false => acked.extend(ack.sequences),
            }
        }
        acked.sort_unstable();
        nacked.sort_unstable();

        assert_eq!(acked, received);
        assert_eq!(nacked.len(), DATAGRAM_WINDOW - 1);
    }

    #[test]
    fn outbound_acks_respect_the_entry_cap() {
        let mut session = session(0, 1);

        let received = MAX_ACK_ENTRIES as u32 * 2 + 1;
        for sequence in 0..received {
            session.handle(datagram(sequence, unreliable(0))).unwrap();
        }
        session.tick(SystemTime::now()).unwrap();

        let mut acked = Vec::new();
        for buf in outbound_acks(&mut session) {
            let ack = Ack::deserialize(&mut buf.as_ref());
            assert!(
                ack.is_ok(),
                "every outbound ACK must decode under the entry cap, got {ack:?}"
            );
            acked.extend(ack.unwrap().sequences);
        }
        acked.sort_unstable();

        assert_eq!(acked, (0..received).collect::<Vec<_>>());
    }

    fn ordered_payload(order_index: u32, payload: &[u8]) -> Frame {
        let mut frame = Frame::new(
            RakReliability::ReliableOrdered,
            Bytes::copy_from_slice(payload),
        );
        frame.order_index = order_index;
        frame.reliable_index = order_index;
        frame
    }

    #[test]
    fn ordered_frames_ahead_are_delivered_in_order_across_counter_wraparound() {
        let mut session = session(0, 1);
        let start = 0x00FF_FFFF - 200;
        session.inbound_ord_idx[0] = start;
        session.inbound_rel_base = start;
        let now = SystemTime::now();
        let ahead = RELIABLE_WINDOW as u32 - 1;

        for offset in 1..=ahead {
            let index = u24::add(start, offset);
            session
                .handle_frame(ordered_payload(index, &[0xFE]), now)
                .unwrap();
        }
        assert_eq!(session.inbound_ord_idx[0], start);

        session
            .handle_frame(ordered_payload(start, &[0xFE]), now)
            .unwrap();

        assert_eq!(session.inbound_ord_idx[0], u24::add(start, ahead + 1));
        assert!(session.inbound_ord_queue[&0].is_empty());
        assert_eq!(session.state, RakSessionState::Connected);
    }

    #[test]
    fn ordered_frames_beyond_max_queued_bytes_are_deferred() {
        let mut session = session(0, 1);
        session.config.max_queued_bytes = 4;

        session
            .handle(datagram_at(
                0,
                vec![ordered_payload(1, &[0xFE, 1, 2, 3, 4])],
                SystemTime::now(),
            ))
            .unwrap();

        assert!(session.inbound_ord_queue.values().all(HashMap::is_empty));
        assert!(session.inbound_rel_ahead.is_empty());
        assert_deferred(&session, 0);
    }

    #[test]
    fn a_deferred_frame_is_delivered_when_it_is_retransmitted_under_budget() {
        let mut session = session(0, 1);
        session.config.max_queued_bytes = 4;
        let now = SystemTime::now();
        let ahead = || vec![ordered_payload(1, &[0xFE, 1, 2, 3, 4])];

        session.handle(datagram_at(0, ahead(), now)).unwrap();
        session.config.max_queued_bytes = crate::util::constants::MAX_QUEUED_BYTES;
        session.handle(datagram_at(1, ahead(), now)).unwrap();
        session
            .handle(datagram_at(2, vec![ordered_payload(0, &[0xFE])], now))
            .unwrap();

        assert!(session.sequences_recv.contains(&1));
        assert_eq!(
            packets(&mut session),
            vec![
                Bytes::copy_from_slice(&[0xFE]),
                Bytes::copy_from_slice(&[0xFE, 1, 2, 3, 4])
            ]
        );
    }

    #[test]
    fn a_head_frame_in_a_deferred_datagram_still_progresses() {
        let mut session = session(0, 1);
        session.config.max_queued_bytes = size_of::<ranges::Range>() as i32;
        let now = SystemTime::now();
        let datagram = || {
            vec![
                ordered_payload(2, &[0xFE, 2, 2, 2, 2]),
                ordered_payload(0, &[0xFE]),
            ]
        };

        session.handle(datagram_at(0, datagram(), now)).unwrap();
        assert_eq!(packets(&mut session), vec![Bytes::copy_from_slice(&[0xFE])]);
        assert_deferred(&session, 0);

        session.config.max_queued_bytes = crate::util::constants::MAX_QUEUED_BYTES;
        session.handle(datagram_at(1, datagram(), now)).unwrap();
        session
            .handle(datagram_at(2, vec![ordered_payload(1, &[0xFE, 1])], now))
            .unwrap();

        assert_eq!(
            packets(&mut session),
            vec![
                Bytes::copy_from_slice(&[0xFE, 1]),
                Bytes::copy_from_slice(&[0xFE, 2, 2, 2, 2])
            ]
        );
        assert!(session.sequences_recv.contains(&1));
    }

    #[test]
    fn ordered_queue_shares_the_byte_budget_with_split_reassembly() {
        let mut session = session(0, 1);
        session.config.max_queued_bytes = (2 * size_of::<Frame>() + 4) as i32;

        let now = SystemTime::now();
        session
            .handle_frame(fragment(1, 2, 0, &[0xFE, 1, 2]), now)
            .unwrap();
        session
            .handle(datagram_at(0, vec![ordered_payload(1, &[0xFE, 1])], now))
            .unwrap();

        assert!(session.inbound_ord_queue.values().all(HashMap::is_empty));
        assert_deferred(&session, 0);
    }

    #[test]
    fn delivered_ordered_frames_release_their_byte_budget() {
        let mut session = session(0, 1);
        session.config.max_queued_bytes = (size_of::<Frame>() + 16) as i32;

        let now = SystemTime::now();
        session
            .handle_frame(ordered_payload(1, &[0xFE, 1, 2]), now)
            .unwrap();
        session
            .handle_frame(ordered_payload(0, &[0xFE]), now)
            .unwrap();
        session
            .handle_frame(ordered_payload(3, &[0xFE, 3, 4]), now)
            .unwrap();

        assert_eq!(session.state, RakSessionState::Connected);
        assert_eq!(packets(&mut session).len(), 2);
        assert_eq!(session.inbound_ord_queue[&0].len(), 1);
    }

    fn datagram_at(sequence: u32, frames: Vec<Frame>, now: SystemTime) -> RakSessionInput {
        let RakSessionInput::Datagram(buf, _) = datagram(sequence, frames) else {
            unreachable!()
        };
        RakSessionInput::Datagram(buf, now)
    }

    #[test]
    fn partial_split_idle_for_the_session_timeout_closes_the_session() {
        let mut session = session(0, 1);
        let start = SystemTime::now();

        session
            .handle(datagram_at(0, vec![fragment(1, 2, 0, &[0xFE, 1])], start))
            .unwrap();
        session
            .handle(datagram_at(1, unreliable(0), start + SESSION_TIMEOUT / 2))
            .unwrap();
        session
            .handle(RakSessionInput::Update(
                start + SESSION_TIMEOUT + Duration::from_millis(1),
            ))
            .unwrap();

        assert_eq!(session.state, RakSessionState::Disconnected);
        assert_eq!(
            disconnect_reason(&session),
            Some(RakDisconnectReason::Timeout)
        );
    }

    fn gap_frames(reliable_index: u32, order_index: u32) -> Vec<Frame> {
        let mut frame = ordered_payload(order_index, &[0xFE]);
        frame.reliable_index = reliable_index;
        vec![frame]
    }

    fn update_after(session: &mut RakSession, at: SystemTime) {
        session.handle(RakSessionInput::Update(at)).unwrap();
    }

    #[test]
    fn a_reliable_gap_never_filled_closes_the_session() {
        let mut session = session(0, 1);
        let start = SystemTime::now();

        session
            .handle(datagram_at(0, gap_frames(1, 1), start))
            .unwrap();
        session
            .handle(datagram_at(1, unreliable(0), start + SESSION_TIMEOUT / 2))
            .unwrap();
        update_after(
            &mut session,
            start + SESSION_TIMEOUT + Duration::from_millis(1),
        );

        assert_eq!(
            disconnect_reason(&session),
            Some(RakDisconnectReason::Timeout)
        );
    }

    #[test]
    fn a_gap_that_keeps_moving_is_kept() {
        let mut session = session(0, 1);
        let start = SystemTime::now();

        session
            .handle(datagram_at(0, gap_frames(2, 2), start))
            .unwrap();
        session
            .handle(datagram_at(
                1,
                gap_frames(0, 0),
                start + SESSION_TIMEOUT / 2,
            ))
            .unwrap();
        update_after(
            &mut session,
            start + SESSION_TIMEOUT + Duration::from_millis(1),
        );

        assert_eq!(disconnect_reason(&session), None);
        assert_eq!(session.state, RakSessionState::Connected);
    }

    #[test]
    fn an_order_gap_with_contiguous_reliable_indexes_closes_the_session() {
        let mut session = session(0, 1);
        let start = SystemTime::now();

        session
            .handle(datagram_at(0, gap_frames(0, 5), start))
            .unwrap();
        session
            .handle(datagram_at(1, unreliable(0), start + SESSION_TIMEOUT / 2))
            .unwrap();
        update_after(
            &mut session,
            start + SESSION_TIMEOUT + Duration::from_millis(1),
        );

        assert!(session.inbound_rel_ahead.is_empty());
        assert_eq!(
            disconnect_reason(&session),
            Some(RakDisconnectReason::Timeout)
        );
    }

    #[test]
    fn a_filled_gap_does_not_leave_a_stall_behind() {
        let mut session = session(0, 1);
        let start = SystemTime::now();

        session
            .handle(datagram_at(0, gap_frames(1, 1), start))
            .unwrap();
        session
            .handle(datagram_at(
                1,
                gap_frames(0, 0),
                start + SESSION_TIMEOUT / 2,
            ))
            .unwrap();
        session
            .handle(datagram_at(2, unreliable(0), start + SESSION_TIMEOUT))
            .unwrap();
        update_after(&mut session, start + SESSION_TIMEOUT + SESSION_TIMEOUT / 2);

        assert_eq!(disconnect_reason(&session), None);
    }

    #[test]
    fn a_base_fragment_that_never_fits_the_budget_times_out_instead_of_hanging() {
        let mut session = session(0, 1);
        session.config.max_queued_bytes =
            (size_of::<Frame>() + 1 + size_of::<ranges::Range>()) as i32;
        let start = SystemTime::now();
        let mut head = fragment(1, 2, 0, &[0xFE]);
        head.reliable_index = 0;

        session
            .handle(datagram_at(0, gap_frames(1, 1), start))
            .unwrap();
        session
            .handle(datagram_at(1, vec![head], start + SESSION_TIMEOUT / 2))
            .unwrap();
        assert_deferred(&session, 1);
        update_after(
            &mut session,
            start + SESSION_TIMEOUT + Duration::from_millis(1),
        );

        assert_eq!(
            disconnect_reason(&session),
            Some(RakDisconnectReason::Timeout)
        );
    }

    #[test]
    fn partial_split_receiving_fragments_is_kept() {
        let mut session = session(0, 1);
        let start = SystemTime::now();

        session
            .handle(datagram_at(0, vec![fragment(1, 3, 0, &[0xFE])], start))
            .unwrap();
        session
            .handle(datagram_at(
                1,
                vec![fragment(1, 3, 1, &[1])],
                start + SESSION_TIMEOUT / 2,
            ))
            .unwrap();
        session
            .handle(RakSessionInput::Update(
                start + SESSION_TIMEOUT + Duration::from_millis(1),
            ))
            .unwrap();

        assert_eq!(session.inbound_spl_queue[&1].len(), 2);
        assert_eq!(session.inbound_spl_bytes, 2 * size_of::<Frame>() + 2);
    }

    #[test]
    fn large_sends_split_into_datagrams_within_the_mtu() {
        let reliabilities = [
            RakReliability::Unreliable,
            RakReliability::UnreliableSequenced,
            RakReliability::Reliable,
            RakReliability::ReliableOrdered,
            RakReliability::ReliableSequenced,
        ];
        let now = SystemTime::now();

        for mtu in crate::util::constants::MTU_SIZES {
            for reliability in reliabilities {
                let mut session = RakSession::new(
                    RakSessionId(0),
                    "[::1]:19132".parse().unwrap(),
                    0,
                    mtu,
                    |_| {},
                );
                for priority in [RakPriority::Immediate, RakPriority::Normal] {
                    session
                        .handle(RakSessionInput::Send(
                            vec![0xFE; 64 * 1024].into(),
                            RakSendOptions::new(reliability, priority),
                            now,
                        ))
                        .unwrap();
                }
                session.tick(now).unwrap();

                let max = session.mtu as usize;
                for out in std::iter::from_fn(|| session.poll()) {
                    if let RakSessionOutput::Datagram(buf, _) = out {
                        assert!(
                            buf.len() <= max,
                            "{reliability:?} at mtu {mtu} sent {} bytes",
                            buf.len()
                        );
                    }
                }
            }
        }
    }

    fn drain_outputs(session: &mut RakSession) -> Vec<RakSessionOutput> {
        std::iter::from_fn(|| session.poll()).collect()
    }

    fn datagrams_of(outputs: &[RakSessionOutput]) -> Vec<Bytes> {
        outputs
            .iter()
            .filter_map(|out| match out {
                RakSessionOutput::Datagram(buf, _) => Some(buf.clone()),
                _ => None,
            })
            .collect()
    }

    fn payloads_of(outputs: &[RakSessionOutput]) -> Vec<Bytes> {
        datagrams_of(outputs)
            .iter()
            .filter(|buf| buf[0] & flags::VALID != 0 && buf[0] & (flags::ACK | flags::NACK) == 0)
            .flat_map(|buf| {
                FrameSet::deserialize(&mut Cursor::new(buf.as_ref()))
                    .unwrap()
                    .frames
            })
            .map(|frame| frame.payload)
            .collect()
    }

    fn disconnect_reason_of(outputs: &[RakSessionOutput]) -> Option<RakDisconnectReason> {
        outputs.iter().find_map(|out| match out {
            RakSessionOutput::Disconnected(_, reason) => Some(*reason),
            _ => None,
        })
    }

    #[test]
    fn close_sends_queued_data_and_waits_for_ack() {
        let mut a = session(1, 1);
        let mut b = session(2, 2);
        let t0 = SystemTime::now();
        let payload: Bytes = vec![0xFE, 1, 2, 3].into();

        a.handle(RakSessionInput::Send(
            payload.clone(),
            RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Normal),
            t0,
        ))
        .unwrap();
        a.handle(RakSessionInput::Disconnect(t0)).unwrap();

        let outputs = drain_outputs(&mut a);
        assert!(
            payloads_of(&outputs).contains(&payload),
            "queued payload was not sent"
        );
        assert_eq!(disconnect_reason_of(&outputs), None);
        assert_eq!(a.state, RakSessionState::Closing);

        for buf in datagrams_of(&outputs) {
            b.handle(RakSessionInput::Datagram(buf, t0)).unwrap();
        }
        b.tick(t0).unwrap();
        deliver(&mut b, &mut a, t0);

        a.handle(RakSessionInput::Update(t0 + Duration::from_millis(20)))
            .unwrap();
        let outputs = drain_outputs(&mut a);
        assert!(
            payloads_of(&outputs)
                .iter()
                .any(|payload| payload.first() == Some(&0x15)),
            "disconnect notice was not sent"
        );
        assert_eq!(
            disconnect_reason_of(&outputs),
            Some(RakDisconnectReason::Requested)
        );
    }

    #[test]
    fn close_gives_up_after_close_timeout() {
        let mut a = session(1, 1);
        let t0 = SystemTime::now();

        a.handle(RakSessionInput::Send(
            vec![0xFE, 1].into(),
            RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Normal),
            t0,
        ))
        .unwrap();
        a.handle(RakSessionInput::Disconnect(t0)).unwrap();
        drain_outputs(&mut a);

        a.handle(RakSessionInput::Update(t0 + Duration::from_secs(4)))
            .unwrap();
        assert_eq!(disconnect_reason_of(&drain_outputs(&mut a)), None);

        a.handle(RakSessionInput::Update(t0 + Duration::from_millis(5001)))
            .unwrap();
        assert_eq!(
            disconnect_reason_of(&drain_outputs(&mut a)),
            Some(RakDisconnectReason::Requested)
        );
    }

    #[test]
    fn close_resends_unacknowledged_data() {
        let mut a = session(1, 1);
        let t0 = SystemTime::now();
        let payload: Bytes = vec![0xFE, 9, 9].into();

        a.handle(RakSessionInput::Send(
            payload.clone(),
            RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
            t0,
        ))
        .unwrap();
        a.handle(RakSessionInput::Disconnect(t0)).unwrap();
        drain_outputs(&mut a);

        let result = a.handle(RakSessionInput::Update(t0 + Duration::from_millis(2100)));

        assert!(result.is_ok(), "update while closing failed: {result:?}");
        assert!(payloads_of(&drain_outputs(&mut a)).contains(&payload));
    }

    fn receipts(outputs: &[RakSessionOutput]) -> Vec<RakReceipt> {
        outputs
            .iter()
            .filter_map(|out| match out {
                RakSessionOutput::Receipt(receipt) => Some(*receipt),
                _ => None,
            })
            .collect()
    }

    fn send_with_receipt(
        session: &mut RakSession,
        payload: Bytes,
        reliability: RakReliability,
        id: u32,
        now: SystemTime,
    ) {
        session
            .handle(RakSessionInput::Send(
                payload,
                RakSendOptions::new(reliability, RakPriority::Immediate).receipt(id),
                now,
            ))
            .unwrap();
    }

    #[test]
    fn a_split_reliable_receipt_is_acked_once_every_fragment_is() {
        let mut a = session(1, 1);
        let mut b = session(2, 2);
        let now = SystemTime::now();
        let payload: Bytes = vec![0xFE; 4000].into();

        send_with_receipt(
            &mut a,
            payload.clone(),
            RakReliability::ReliableOrdered,
            7,
            now,
        );

        let mut delivered = Vec::new();
        let mut acked = Vec::new();
        for _ in 0..20 {
            a.tick(now).unwrap();
            let outputs = drain_outputs(&mut a);
            let got = receipts(&outputs);
            if !got.is_empty() {
                assert_eq!(delivered, vec![payload.clone()]);
            }
            acked.extend(got);
            for buf in datagrams_of(&outputs) {
                b.handle(RakSessionInput::Datagram(buf, now)).unwrap();
            }
            delivered.extend(packets(&mut b));
            b.tick(now).unwrap();
            deliver(&mut b, &mut a, now);
        }

        assert_eq!(delivered, vec![payload]);
        assert_eq!(acked, vec![RakReceipt::Acked(7)]);
    }

    #[test]
    fn an_unreliable_receipt_is_acked_with_its_datagram() {
        let mut a = session(1, 1);
        let mut b = session(2, 2);
        let now = SystemTime::now();

        send_with_receipt(
            &mut a,
            vec![0xFE, 1].into(),
            RakReliability::Unreliable,
            3,
            now,
        );
        deliver(&mut a, &mut b, now);
        b.tick(now).unwrap();
        deliver(&mut b, &mut a, now);

        assert_eq!(receipts(&drain_outputs(&mut a)), vec![RakReceipt::Acked(3)]);
    }

    #[test]
    fn an_unacknowledged_unreliable_receipt_is_lost_after_the_retransmission_timeout() {
        let mut a = session(1, 1);
        let now = SystemTime::now();

        send_with_receipt(
            &mut a,
            vec![0xFE, 1].into(),
            RakReliability::Unreliable,
            3,
            now,
        );
        drain_outputs(&mut a);
        a.handle(RakSessionInput::Update(now)).unwrap();
        assert!(receipts(&drain_outputs(&mut a)).is_empty());

        a.handle(RakSessionInput::Update(now + Duration::from_secs(10)))
            .unwrap();
        assert_eq!(receipts(&drain_outputs(&mut a)), vec![RakReceipt::Lost(3)]);
    }

    #[test]
    fn a_nacked_unreliable_receipt_is_lost_and_not_resent() {
        let mut a = session(1, 1);
        let mut b = session(2, 2);
        let now = SystemTime::now();

        send_with_receipt(
            &mut a,
            vec![0xFE, 1].into(),
            RakReliability::Unreliable,
            3,
            now,
        );
        drain_outputs(&mut a);
        send_with_receipt(
            &mut a,
            vec![0xFE, 2].into(),
            RakReliability::Unreliable,
            4,
            now,
        );
        deliver(&mut a, &mut b, now);
        b.tick(now).unwrap();
        deliver(&mut b, &mut a, now);

        let outputs = drain_outputs(&mut a);
        let mut got = receipts(&outputs);
        got.sort_by_key(|r| match r {
            RakReceipt::Acked(id) | RakReceipt::Lost(id) => *id,
        });
        assert_eq!(got, vec![RakReceipt::Lost(3), RakReceipt::Acked(4)]);
        assert!(datagrams_of(&outputs).is_empty());
    }

    #[test]
    fn pending_receipts_are_lost_when_the_session_closes() {
        let mut a = session(1, 1);
        let now = SystemTime::now();

        send_with_receipt(
            &mut a,
            vec![0xFE, 1].into(),
            RakReliability::Reliable,
            9,
            now,
        );
        send_with_receipt(
            &mut a,
            vec![0xFE, 2].into(),
            RakReliability::Unreliable,
            8,
            now,
        );
        drain_outputs(&mut a);
        a.handle(RakSessionInput::DisconnectNow(now)).unwrap();

        let outputs = drain_outputs(&mut a);
        assert_eq!(
            receipts(&outputs),
            vec![RakReceipt::Lost(8), RakReceipt::Lost(9)]
        );
        assert!(matches!(
            outputs.last(),
            Some(RakSessionOutput::Disconnected(..))
        ));
    }

    #[test]
    fn unreliable_messages_past_the_timeout_are_dropped_before_sending() {
        let mut a = session(1, 1);
        a.config.unreliable_timeout = Some(Duration::from_millis(100));
        let t0 = SystemTime::now();
        let queue = |a: &mut RakSession, reliability, byte: u8, id: u32| {
            a.handle(RakSessionInput::Send(
                vec![0xFE, byte].into(),
                RakSendOptions::new(reliability, RakPriority::Normal).receipt(id),
                t0,
            ))
            .unwrap();
        };
        queue(&mut a, RakReliability::Unreliable, 1, 1);
        queue(&mut a, RakReliability::Reliable, 2, 2);

        a.tick(t0 + Duration::from_millis(200)).unwrap();
        let outputs = drain_outputs(&mut a);

        assert_eq!(receipts(&outputs), vec![RakReceipt::Lost(1)]);
        let sent: Vec<Bytes> = frames_of(&datagrams_of(&outputs))
            .into_iter()
            .map(|f| f.payload)
            .collect();
        assert_eq!(sent, vec![Bytes::from_static(&[0xFE, 2])]);
    }

    #[test]
    fn unreliable_messages_within_the_timeout_are_sent() {
        let mut a = session(1, 1);
        a.config.unreliable_timeout = Some(Duration::from_millis(100));
        let t0 = SystemTime::now();
        a.handle(RakSessionInput::Send(
            vec![0xFE, 1].into(),
            RakSendOptions::new(RakReliability::Unreliable, RakPriority::Normal),
            t0,
        ))
        .unwrap();

        a.tick(t0 + Duration::from_millis(50)).unwrap();

        assert_eq!(frames_of(&datagrams_of(&drain_outputs(&mut a))).len(), 1);
    }

    #[test]
    fn stats_count_traffic_messages_and_ping() {
        let mut a = session(1, 1);
        let mut b = session(2, 2);
        let t0 = SystemTime::now();

        for byte in 0..3u8 {
            a.handle(RakSessionInput::Send(
                vec![0xFE, byte].into(),
                RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
                t0,
            ))
            .unwrap();
        }
        deliver(&mut a, &mut b, t0);
        assert_eq!(packets(&mut b).len(), 3);

        let ping_at = t0 + Duration::from_millis(2100);
        a.handle(RakSessionInput::Update(ping_at)).unwrap();
        deliver(&mut a, &mut b, ping_at);
        b.tick(ping_at).unwrap();
        deliver(&mut b, &mut a, ping_at + Duration::from_millis(40));

        let sent = a.stats(t0);
        assert_eq!(sent.messages_sent_per_second, 3);
        assert!(sent.bytes_sent_per_second > 0);

        let later = a.stats(ping_at + Duration::from_millis(40));
        assert_eq!(later.messages_sent, 4);
        assert_eq!(later.messages_sent_per_second, 1);
        let ping = later.ping.unwrap();
        assert!(
            (Duration::from_millis(40)..Duration::from_millis(41)).contains(&ping),
            "{ping:?}"
        );
        assert_eq!(later.average_ping, Some(ping));
        assert_eq!(later.lowest_ping, Some(ping));

        let received = b.stats(t0);
        assert_eq!(received.messages_received, 3);
        assert!(received.bytes_received_per_second > 0);
        assert!(received.bytes_received > received.bytes_received_per_second);
    }

    #[test]
    fn resends_count_as_packet_loss() {
        let mut a = session(1, 1);
        let t0 = SystemTime::now();
        a.handle(RakSessionInput::Send(
            vec![0xFE, 1].into(),
            RakSendOptions::new(RakReliability::Reliable, RakPriority::Immediate),
            t0,
        ))
        .unwrap();
        drain_outputs(&mut a);

        let resend_at = t0 + Duration::from_secs(5);
        a.handle(RakSessionInput::Update(resend_at)).unwrap();

        let stats = a.stats(resend_at);
        assert!(stats.bytes_resent > 0);
        assert!(stats.packet_loss_total > 0.0);
        assert!(stats.packet_loss_last_second > 0.0);
    }

    #[test]
    fn queued_unreliable_receipts_are_lost_when_the_session_closes() {
        let mut a = session(1, 1);
        let now = SystemTime::now();
        a.handle(RakSessionInput::Send(
            vec![0xFE, 1].into(),
            RakSendOptions::new(RakReliability::Unreliable, RakPriority::Low).receipt(5),
            now,
        ))
        .unwrap();

        a.handle(RakSessionInput::DisconnectNow(now)).unwrap();

        let got = receipts(&drain_outputs(&mut a));
        assert_eq!(got.iter().filter(|r| **r == RakReceipt::Lost(5)).count(), 1);
    }

    #[test]
    fn the_timeout_is_configurable() {
        let mut a = session(1, 1);
        a.config.timeout = Duration::from_secs(2);
        let t0 = SystemTime::now();

        a.handle(RakSessionInput::Update(t0 + Duration::from_millis(1900)))
            .unwrap();
        assert_eq!(disconnect_reason(&a), None);

        a.handle(RakSessionInput::Update(t0 + Duration::from_millis(2100)))
            .unwrap();
        assert_eq!(disconnect_reason(&a), Some(RakDisconnectReason::Timeout));
    }

    #[test]
    fn legacy_keepalives_are_not_delivered() {
        let mut session = session(1, 1);
        let now = SystemTime::now();
        let keepalive = Frame::new(
            RakReliability::Reliable,
            Bytes::from_static(&[packet_id::DETECT_LOST_CONNECTIONS]),
        );

        session.handle(datagram(0, vec![keepalive])).unwrap();
        session.tick(now).unwrap();

        assert!(packets(&mut session).is_empty());
    }

    #[test]
    fn the_outgoing_bandwidth_limit_holds_new_messages_for_a_second() {
        let mut a = session(1, 1);
        a.config.max_outgoing_bytes_per_second = Some(1000);
        let t0 = SystemTime::now();
        for byte in 0..10u8 {
            let mut payload = vec![0xFE; 400];
            payload[1] = byte;
            a.handle(RakSessionInput::Send(
                payload.into(),
                RakSendOptions::new(RakReliability::Unreliable, RakPriority::Normal),
                t0,
            ))
            .unwrap();
        }
        let sent_by = |a: &mut RakSession, at: SystemTime| {
            a.tick(at).unwrap();
            frames_of(&datagrams_of(&drain_outputs(a))).len()
        };

        assert_eq!(sent_by(&mut a, t0), 3);
        assert_eq!(sent_by(&mut a, t0 + Duration::from_millis(500)), 0);
        assert_eq!(sent_by(&mut a, t0 + Duration::from_millis(1100)), 3);
    }

    #[test]
    fn out_of_range_mtus_are_clamped() {
        let addr: SocketAddr = "[::1]:1".parse().unwrap();
        let small = RakSession::new(RakSessionId(0), addr, 0, 0, |_| {});
        let large = RakSession::new(RakSessionId(0), addr, 0, u16::MAX, |_| {});
        let min = RakSession::new(RakSessionId(0), addr, 0, MIN_MTU_SIZE, |_| {});
        let max = RakSession::new(RakSessionId(0), addr, 0, MAX_MTU_SIZE, |_| {});

        assert_eq!(small.max_message_len(), min.max_message_len());
        assert_eq!(large.max_message_len(), max.max_message_len());
    }

    #[test]
    fn receipt_reliabilities_on_the_wire_read_as_their_base() {
        assert_eq!(RakReliability::try_from(5), Ok(RakReliability::Unreliable));
        assert_eq!(RakReliability::try_from(6), Ok(RakReliability::Reliable));
        assert_eq!(
            RakReliability::try_from(7),
            Ok(RakReliability::ReliableOrdered)
        );
    }

    #[test]
    fn acks_of_unreliable_datagrams_open_the_window() {
        let mut a = session(1, 1);
        let mut b = session(2, 2);
        let mut now = SystemTime::now();
        let mut payload = vec![0u8; 1024];
        payload[0] = 0xFE;
        let payload = Bytes::from(payload);
        for _ in 0..300 {
            a.handle(RakSessionInput::Send(
                payload.clone(),
                RakSendOptions::new(RakReliability::Unreliable, RakPriority::Normal),
                now,
            ))
            .unwrap();
        }

        let mut delivered = 0;
        for _ in 0..60 {
            now += Duration::from_millis(10);
            a.handle(RakSessionInput::Update(now)).unwrap();
            deliver(&mut a, &mut b, now);
            b.handle(RakSessionInput::Update(now)).unwrap();
            while let Some(output) = b.poll() {
                match output {
                    RakSessionOutput::Packet(_) => delivered += 1,
                    RakSessionOutput::Datagram(buf, _) => {
                        a.handle(RakSessionInput::Datagram(buf, now)).unwrap()
                    }
                    _ => {}
                }
            }
        }

        assert_eq!(delivered, 300);
    }

    #[test]
    fn frame_headers_count_against_max_outbound_bytes() {
        let mut session = session(1, 1);
        session.config.max_outbound_bytes = 10_000;
        let mut payload = vec![0u8; 9_990];
        payload[0] = 0xFE;

        session
            .handle(RakSessionInput::Send(
                payload.into(),
                RakSendOptions::new(RakReliability::Reliable, RakPriority::Normal),
                SystemTime::now(),
            ))
            .unwrap();

        assert!(session.outbound_bytes() <= 10_000);
        assert_eq!(
            disconnect_reason(&session),
            Some(RakDisconnectReason::OutboundBytesExceeded)
        );
    }

    #[test]
    fn unacknowledged_sends_beyond_max_outbound_bytes_close_the_session() {
        let mut session = session(0, 1);
        session.config.max_outbound_bytes = 64 * 1024;
        let now = SystemTime::now();

        for _ in 0..100 {
            let send = RakSessionInput::Send(
                vec![0xFE; 1024].into(),
                RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Normal),
                now,
            );
            if session.handle(send).is_err() {
                break;
            }
            session.tick(now).unwrap();
        }

        assert_eq!(session.state, RakSessionState::Disconnected);
        assert_eq!(
            disconnect_reason(&session),
            Some(RakDisconnectReason::OutboundBytesExceeded)
        );
    }

    #[test]
    fn immediate_ordered_sends_stay_inside_the_unacked_reliable_window() {
        let mut session = session(0, 1);
        let now = SystemTime::now();

        for _ in 0..(RELIABLE_WINDOW as usize + 2000) {
            let send = RakSessionInput::Send(
                vec![0xFE].into(),
                RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
                now,
            );
            session.handle(send).unwrap();
        }

        let oldest = session.oldest_unacked_reliable().unwrap();
        let sent = session
            .outbound_cache
            .values()
            .flat_map(|set| &set.frames)
            .map(|frame| u24::distance(oldest, frame.reliable_index))
            .max()
            .unwrap();

        assert!(sent < RELIABLE_WINDOW);
        assert!(!session.outbound_queue[0].is_empty());
    }

    #[test]
    fn a_lost_ordered_message_during_a_burst_is_recovered_without_closing_the_session() {
        for first_index in [0, u24::MASK - 100] {
            let mut a = session(0, 1);
            let mut b = session(1, 2);
            let now = SystemTime::now();
            for _ in 0..3000 {
                a.handle(RakSessionInput::Send(
                    Bytes::copy_from_slice(&[0xfe]),
                    RakSendOptions::new(RakReliability::Reliable, RakPriority::Normal),
                    now,
                ))
                .unwrap();
            }
            for _ in 0..100 {
                a.tick(now).unwrap();
                deliver(&mut a, &mut b, now);
                packets(&mut b);
                b.tick(now).unwrap();
                deliver(&mut b, &mut a, now);
                if a.outbound_bytes() == 0 {
                    break;
                }
            }
            assert_eq!(a.outbound_bytes(), 0);
            a.outbound_ord_idx[0] = first_index;
            b.inbound_ord_idx[0] = first_index;
            let total = RELIABLE_WINDOW as usize + 1000;
            for index in 0..total {
                let mut message = vec![0xfe];
                message.extend_from_slice(&(index as u32).to_le_bytes());
                a.handle(RakSessionInput::Send(
                    message.into(),
                    RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Normal),
                    now,
                ))
                .unwrap();
            }

            let mut withheld = Vec::new();
            let mut highest = 0;
            for _ in 0..500 {
                a.tick(now).unwrap();
                for datagram in datagrams_of(&drain_outputs(&mut a)) {
                    let frames = frames_of(std::slice::from_ref(&datagram));
                    if frames.iter().any(|f| f.order_index == first_index) {
                        withheld.push(datagram);
                        continue;
                    }
                    for frame in frames {
                        highest = highest.max(u24::distance(first_index, frame.order_index));
                    }
                    b.handle(RakSessionInput::Datagram(datagram, now)).unwrap();
                    assert_eq!(b.get_state(), RakSessionState::Connected);
                }
                b.tick(now).unwrap();
                deliver(&mut b, &mut a, now);
            }
            assert!(
                highest > RELIABLE_WINDOW - 100,
                "burst never filled the window"
            );
            assert!(highest < RELIABLE_WINDOW);
            assert!(packets(&mut b).is_empty());

            for datagram in withheld {
                b.handle(RakSessionInput::Datagram(datagram, now)).unwrap();
            }
            let mut received = packets(&mut b);
            for _ in 0..500 {
                b.tick(now).unwrap();
                deliver(&mut b, &mut a, now);
                a.tick(now).unwrap();
                deliver(&mut a, &mut b, now);
                received.extend(packets(&mut b));
                if received.len() == total {
                    break;
                }
            }
            assert_eq!(received.len(), total);
            for (index, message) in received.iter().enumerate() {
                assert_eq!(&message[1..], &(index as u32).to_le_bytes());
            }
        }
    }

    fn send(session: &mut RakSession, len: usize, now: SystemTime) -> Result<(), RakSessionError> {
        session.handle(RakSessionInput::Send(
            vec![0xFE; len].into(),
            RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Normal),
            now,
        ))
    }

    #[test]
    fn a_max_size_send_reaches_our_own_receiver() {
        let mut a = session(0, 1);
        let mut b = session(1, 2);
        let now = SystemTime::now();

        let len = a.max_message_len();
        send(&mut a, len, now).unwrap();

        let mut received = Vec::new();
        let mut reason = None;
        for step in 0..10_000 {
            let now = now + Duration::from_millis(step * 10);
            a.tick(now).unwrap();
            deliver(&mut a, &mut b, now);
            b.tick(now).unwrap();
            let outputs = drain_outputs(&mut b);
            reason = reason.or(disconnect_reason_of(&outputs));
            for buf in datagrams_of(&outputs) {
                a.handle(RakSessionInput::Datagram(buf, now)).unwrap();
            }
            received.extend(outputs.into_iter().filter_map(|out| match out {
                RakSessionOutput::Packet(buf) => Some(buf),
                _ => None,
            }));
            if !received.is_empty() || b.state == RakSessionState::Disconnected {
                break;
            }
        }

        assert_eq!(reason, None);
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].len(), len);
    }

    #[test]
    fn sends_over_max_message_len_are_refused() {
        let mut session = session(0, 1);
        let now = SystemTime::now();
        let len = session.max_message_len() + 1;

        assert!(matches!(
            send(&mut session, len, now),
            Err(RakSessionError::MessageSizeExceeded(n)) if n == len
        ));
        assert_eq!(session.outbound_bytes(), 0);
        assert_ne!(session.state, RakSessionState::Disconnected);
        send(&mut session, len - 1, now).unwrap();
    }

    fn sequences_of(outputs: &[RakSessionOutput]) -> Vec<u32> {
        datagrams_of(outputs)
            .iter()
            .filter(|buf| buf[0] & flags::VALID != 0 && buf[0] & (flags::ACK | flags::NACK) == 0)
            .map(|buf| {
                FrameSet::deserialize(&mut Cursor::new(buf.as_ref()))
                    .unwrap()
                    .sequence
            })
            .collect()
    }

    #[test]
    fn resends_use_a_fresh_sequence_number() {
        let mut a = session(0, 1);
        let now = SystemTime::now();

        send(&mut a, 16, now).unwrap();
        a.tick(now).unwrap();
        let first = sequences_of(&drain_outputs(&mut a));
        let queued = a.outbound_bytes();

        let later = now + Duration::from_secs(5);
        a.tick(later).unwrap();
        let resent = sequences_of(&drain_outputs(&mut a));

        assert_eq!(first.len(), 1);
        assert_eq!(resent.len(), 1);
        assert_ne!(resent[0], first[0]);
        assert_eq!(a.outbound_bytes(), queued);
    }

    #[test]
    fn acks_of_resent_datagrams_do_not_sample_the_rtt() {
        let mut a = session(0, 1);
        let mut b = session(1, 2);
        let now = SystemTime::now();

        send(&mut a, 16, now).unwrap();
        a.tick(now).unwrap();
        drain_outputs(&mut a);

        let later = now + Duration::from_secs(5);
        a.tick(later).unwrap();
        deliver(&mut a, &mut b, later);
        b.tick(later).unwrap();
        deliver(&mut b, &mut a, later);

        assert_eq!(a.outbound_bytes(), 0);
        assert_eq!(a.rtt(), Duration::ZERO);
    }

    fn frames_of(datagrams: &[Bytes]) -> Vec<Frame> {
        datagrams
            .iter()
            .filter(|buf| buf[0] & flags::VALID != 0 && buf[0] & (flags::ACK | flags::NACK) == 0)
            .flat_map(|buf| {
                FrameSet::deserialize(&mut Cursor::new(buf.as_ref()))
                    .unwrap()
                    .frames
            })
            .collect()
    }

    #[test]
    fn reliable_sends_stop_at_the_unacked_window_past_the_oldest_unacknowledged() {
        let mut a = session(0, 1);
        let mut b = session(1, 2);
        let now = SystemTime::now();

        for _ in 0..6000 {
            a.handle(RakSessionInput::Send(
                Bytes::copy_from_slice(&[0xFE]),
                RakSendOptions::new(RakReliability::Reliable, RakPriority::Normal),
                now,
            ))
            .unwrap();
        }

        let mut highest = 0;
        for _ in 0..500 {
            a.tick(now).unwrap();
            let mut datagrams = datagrams_of(&drain_outputs(&mut a));
            datagrams.retain(|buf| {
                !frames_of(std::slice::from_ref(buf))
                    .iter()
                    .any(|f| f.reliable_index == 0)
            });
            for frame in frames_of(&datagrams) {
                highest = highest.max(frame.reliable_index);
            }
            for buf in datagrams {
                b.handle(RakSessionInput::Datagram(buf, now)).unwrap();
            }
            b.tick(now).unwrap();
            deliver(&mut b, &mut a, now);
        }

        assert!(
            highest >= RELIABLE_WINDOW as u32 - 100,
            "the window never filled: {highest}"
        );
        assert!(
            highest < RELIABLE_WINDOW as u32,
            "sent reliable index {highest} with index 0 unacknowledged"
        );
    }

    #[test]
    fn acknowledged_sends_release_outbound_bytes() {
        let mut a = session(0, 1);
        let mut b = session(1, 2);
        let now = SystemTime::now();

        a.handle(RakSessionInput::Send(
            vec![0xFE; 1024].into(),
            RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Normal),
            now,
        ))
        .unwrap();
        assert!(a.outbound_bytes() >= 1024);

        a.tick(now).unwrap();
        deliver(&mut a, &mut b, now);
        b.tick(now).unwrap();
        deliver(&mut b, &mut a, now);

        assert_eq!(a.outbound_bytes(), 0);
    }
}
