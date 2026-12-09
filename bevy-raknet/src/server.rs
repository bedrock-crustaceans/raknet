use crate::socket::{self, MAX_DATAGRAMS_PER_TICK, MAX_QUEUED_PACKETS};
use bevy_app::prelude::*;
use bevy_ecs::prelude::*;
use raknet::prelude::{RakServer as RakServerIntl, RakSession as RakSessionIntl, *};
use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, SystemTime};
use tracing::debug;

/// Drives a [`RakServer`] resource in `PreUpdate` and writes [`RakServerEvent`]s.
///
/// Nothing runs until a `RakServer` resource is inserted.
pub struct RakServerPlugin;

impl Plugin for RakServerPlugin {
    fn build(&self, app: &mut App) {
        app.add_message::<RakServerEvent>();
        app.add_systems(
            PreUpdate,
            Self::update
                .in_set(RakServerSet)
                .run_if(resource_exists::<RakServer>),
        );
    }
}

impl RakServerPlugin {
    fn update(mut server: ResMut<RakServer>, mut events: MessageWriter<RakServerEvent>) {
        server.update();

        while let Some(event) = server.next_event() {
            events.write(event);
        }
    }
}

/// The `PreUpdate` set that updates the [`RakServer`].
///
/// Systems in `Update` and later already see the frame's events and packets. Order
/// against this set only for systems you add to `PreUpdate` yourself.
#[derive(SystemSet, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RakServerSet;

/// Session events of a [`RakServer`].
#[derive(Message, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RakServerEvent {
    /// A client finished connecting.
    SessionConnected {
        /// The new session.
        id: RakSessionId,
        /// The client's address.
        addr: SocketAddr,
        /// The client's guid.
        guid: u64,
    },
    /// A session closed. Messages it sent before closing can still be read.
    SessionDisconnected {
        /// The closed session.
        id: RakSessionId,
        /// Why the session closed.
        reason: RakDisconnectReason,
    },
    /// The outcome of a message sent with a receipt id.
    Receipt {
        /// The session the message was sent on.
        id: RakSessionId,
        /// The outcome.
        receipt: RakReceipt,
    },
}

/// A RakNet server over a non-blocking UDP socket, driven by [`RakServerPlugin`].
#[derive(Resource)]
pub struct RakServer {
    intl: RakServerIntl,
    socket: UdpSocket,
    sessions: HashMap<RakSessionId, RakSessionIntl>,
    received: VecDeque<(RakSessionId, Bytes)>,
    queued: HashMap<RakSessionId, usize>,
    events: VecDeque<RakServerEvent>,
    wakes: HashMap<RakSessionId, SystemTime>,
    buffer: Box<[u8]>,
}

impl RakServer {
    /// Binds to `addr` and starts accepting connections once updated.
    pub fn new<T>(addr: SocketAddr, conf: T) -> std::io::Result<Self>
    where
        T: FnOnce(&mut RakServerConfig),
    {
        let mut config = RakServerConfig::default();
        conf(&mut config);

        let socket = socket::bind(addr)?;
        let addr = socket.local_addr()?;

        Ok(Self {
            socket,
            buffer: vec![0; config.max_mtu_size as usize].into_boxed_slice(),
            sessions: HashMap::new(),
            received: VecDeque::new(),
            queued: HashMap::new(),
            events: VecDeque::new(),
            wakes: HashMap::new(),
            intl: RakServerIntl::new(config, addr),
        })
    }

    /// The address the socket is bound to.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Sets the message returned to unconnected pings.
    pub fn set_message<T>(&mut self, val: T)
    where
        T: Into<Bytes>,
    {
        let _ = self.intl.handle(RakServerInput::SetMessage(val.into()));
    }

    /// Sets how many sessions may be open at once.
    pub fn set_max_connections(&mut self, val: usize) {
        let _ = self.intl.handle(RakServerInput::SetMaxConnections(val));
    }

    /// Bans `range`, a single address or a [`RakIpRange`], for `duration`: its connection attempts and pings get a ban notice, and everything else it sends is dropped. `Duration::MAX` bans permanently.
    pub fn block(&mut self, range: impl Into<RakIpRange>, duration: Duration) {
        let _ = self.intl.handle(RakServerInput::Block(
            range.into(),
            duration,
            SystemTime::now(),
        ));
    }

    /// Lifts a ban set with [`block`](Self::block) on the same range.
    pub fn unblock(&mut self, range: impl Into<RakIpRange>) {
        let _ = self.intl.handle(RakServerInput::Unblock(range.into()));
    }

    /// Queues a message on session `id`, on ordering channel `0`. Its first byte is its id, and ids `0x00..=0x85`
    /// are reserved for RakNet.
    pub fn send<T>(
        &mut self,
        id: RakSessionId,
        buf: T,
        reliability: RakReliability,
        priority: RakPriority,
    ) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        self.send_with(id, buf, RakSendOptions::new(reliability, priority))
    }

    /// Like [`send`](Self::send), with explicit [`RakSendOptions`] such as an ordering channel.
    pub fn send_with<T>(
        &mut self,
        id: RakSessionId,
        buf: T,
        options: RakSendOptions,
    ) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        let now = SystemTime::now();
        self.send_input(id, RakSessionInput::Send(buf.into(), options, now), now)
    }

    /// Like [`send_with`](Self::send_with), but skips the reserved id check (`0x00..=0x85`).
    #[cfg(feature = "unchecked")]
    #[cfg_attr(docsrs, doc(cfg(feature = "unchecked")))]
    pub fn send_unchecked<T>(
        &mut self,
        id: RakSessionId,
        buf: T,
        options: RakSendOptions,
    ) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        let now = SystemTime::now();
        self.send_input(
            id,
            RakSessionInput::SendUnchecked(buf.into(), options, now),
            now,
        )
    }

    fn send_input(
        &mut self,
        id: RakSessionId,
        input: RakSessionInput,
        now: SystemTime,
    ) -> Result<(), RakSessionError> {
        let Some(session) = self.sessions.get_mut(&id) else {
            return Err(RakSessionError::Closed);
        };

        session.handle(input)?;
        self.drain(id, now);
        Ok(())
    }

    /// Queues a message on every session, ignoring sessions that refuse it.
    pub fn broadcast<T>(&mut self, buf: T, reliability: RakReliability, priority: RakPriority)
    where
        T: Into<Bytes>,
    {
        self.broadcast_with(buf, RakSendOptions::new(reliability, priority));
    }

    /// Like [`broadcast`](Self::broadcast), with explicit [`RakSendOptions`].
    pub fn broadcast_with<T>(&mut self, buf: T, options: RakSendOptions)
    where
        T: Into<Bytes>,
    {
        let buf: Bytes = buf.into();
        let now = SystemTime::now();

        for id in self.session_ids() {
            let input = RakSessionInput::Send(buf.clone(), options.clone(), now);
            if let Err(e) = self.send_input(id, input, now) {
                debug!("broadcast skipped session {id:?}: {e}");
            }
        }
    }

    /// Takes the next received message and the session it came from.
    ///
    /// Up to 4096 messages are held per session. A session whose messages are not read is
    /// closed.
    pub fn recv(&mut self) -> Option<(RakSessionId, Bytes)> {
        let (id, buf) = self.received.pop_front()?;
        if let Some(count) = self.queued.get_mut(&id) {
            *count -= 1;
            if *count == 0 {
                self.queued.remove(&id);
            }
        }
        Some((id, buf))
    }

    /// Starts closing session `id`. Keep updating until
    /// [`RakServerEvent::SessionDisconnected`] arrives so queued data is sent and
    /// acknowledged.
    pub fn disconnect(&mut self, id: RakSessionId) {
        let now = SystemTime::now();
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };

        if let Err(e) = session.handle(RakSessionInput::Disconnect(now)) {
            debug!("server failed to start disconnecting {id:?}: {e}");
        }
        self.drain(id, now);
    }

    /// The open sessions.
    pub fn sessions(&self) -> impl Iterator<Item = RakSessionId> + '_ {
        self.sessions.keys().copied()
    }

    /// The address of session `id`.
    pub fn addr(&self, id: RakSessionId) -> Option<SocketAddr> {
        self.sessions.get(&id).map(|session| session.addr)
    }

    /// The round-trip time of session `id`.
    pub fn rtt(&self, id: RakSessionId) -> Option<Duration> {
        self.sessions.get(&id).map(RakSessionIntl::rtt)
    }

    /// How many more bytes session `id` accepts before sends start failing.
    pub fn send_capacity(&self, id: RakSessionId) -> Option<usize> {
        self.sessions.get(&id).map(RakSessionIntl::send_capacity)
    }

    /// The largest message session `id` accepts.
    pub fn max_message_len(&self, id: RakSessionId) -> Option<usize> {
        self.sessions.get(&id).map(RakSessionIntl::max_message_len)
    }

    /// Traffic and latency figures for session `id`.
    pub fn stats(&self, id: RakSessionId) -> Option<RakSessionStats> {
        self.sessions
            .get(&id)
            .map(|session| session.stats(SystemTime::now()))
    }

    /// How long until a session next needs [`update`](Self::update). `None` when there are
    /// no sessions. Calling `update` earlier is always fine.
    pub fn next_timeout(&self) -> Option<Duration> {
        let now = SystemTime::now();
        self.wakes
            .values()
            .map(|at| at.duration_since(now).unwrap_or(Duration::ZERO))
            .min()
    }

    fn next_event(&mut self) -> Option<RakServerEvent> {
        self.events.pop_front()
    }

    /// Reads pending datagrams, accepts connections, and advances every session.
    /// [`RakServerPlugin`] calls this every frame; calling it more often is fine.
    pub fn update(&mut self) {
        let now = SystemTime::now();

        for _ in 0..MAX_DATAGRAMS_PER_TICK {
            let Some((len, addr)) = socket::recv(&self.socket, &mut self.buffer) else {
                break;
            };
            let input =
                RakServerInput::Datagram(Bytes::copy_from_slice(&self.buffer[..len]), addr, now);
            if let Err(e) = self.intl.handle(input) {
                debug!("server failed to handle a datagram from {addr}: {e}");
            }
        }

        if let Err(e) = self.intl.handle(RakServerInput::Update(now)) {
            debug!("server failed to update: {e}");
        }

        while let Some(output) = self.intl.poll() {
            match output {
                RakServerOutput::SocketDatagram(buf, addr) => {
                    socket::send(&self.socket, &buf, addr)
                }
                RakServerOutput::SessionDatagram(buf, id) => match self.sessions.get_mut(&id) {
                    Some(session) => {
                        if let Err(e) = session.handle(RakSessionInput::Datagram(buf, now)) {
                            debug!("session {id:?} failed to handle a datagram: {e}");
                        }
                    }
                    None => debug!("no session found with id {id:?}"),
                },
                RakServerOutput::SessionConnected(session) => {
                    self.events.push_back(RakServerEvent::SessionConnected {
                        id: session.id,
                        addr: session.addr,
                        guid: session.guid,
                    });
                    self.sessions.insert(session.id, *session);
                }
            }
        }

        for id in self.session_ids() {
            if let Some(session) = self.sessions.get_mut(&id)
                && let Err(e) = session.handle(RakSessionInput::Update(now))
            {
                debug!("session {id:?} failed to update: {e}");
            }
            self.drain(id, now);
        }
    }

    fn session_ids(&self) -> Vec<RakSessionId> {
        self.sessions.keys().copied().collect()
    }

    fn drain(&mut self, id: RakSessionId, now: SystemTime) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };

        let mut reason = None;
        loop {
            let mut overflowed = false;
            while let Some(output) = session.poll() {
                match output {
                    RakSessionOutput::Datagram(buf, addr) => socket::send(&self.socket, &buf, addr),
                    RakSessionOutput::Packet(buf) => {
                        let count = self.queued.entry(id).or_default();
                        if *count < MAX_QUEUED_PACKETS {
                            *count += 1;
                            self.received.push_back((id, buf));
                        } else {
                            overflowed = true;
                        }
                    }
                    RakSessionOutput::Disconnected(_, r) => reason = Some(r),
                    RakSessionOutput::Wait(duration) => {
                        self.wakes.insert(id, now + duration);
                    }
                    RakSessionOutput::Receipt(receipt) => {
                        self.events
                            .push_back(RakServerEvent::Receipt { id, receipt });
                    }
                }
            }

            if !overflowed || reason.is_some() {
                break;
            }

            debug!("closing session {id:?}, its messages are not being read");
            if let Err(e) = session.handle(RakSessionInput::DisconnectNow(now)) {
                debug!("server failed to close session {id:?}: {e}");
                break;
            }
        }

        if let Some(reason) = reason {
            self.sessions.remove(&id);
            self.wakes.remove(&id);
            let _ = self.intl.handle(RakServerInput::RemoveSession(id, now));
            self.events
                .push_back(RakServerEvent::SessionDisconnected { id, reason });
        }
    }
}

impl Drop for RakServer {
    fn drop(&mut self) {
        let now = SystemTime::now();

        for session in self.sessions.values_mut() {
            let _ = session.handle(RakSessionInput::DisconnectNow(now));

            while let Some(output) = session.poll() {
                if let RakSessionOutput::Datagram(buf, addr) = output {
                    socket::send(&self.socket, &buf, addr);
                }
            }
        }
    }
}
