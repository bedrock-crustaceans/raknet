use crate::socket::{self, MAX_DATAGRAMS_PER_TICK, MAX_QUEUED_PACKETS};
use bevy_app::prelude::*;
use bevy_ecs::prelude::*;
use raknet::prelude::{RakClient as RakClientIntl, RakSession as RakSessionIntl, *};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, SystemTime};
use tracing::debug;

const MAX_QUEUED_PONGS: usize = 256;
const PONG_WINDOW: Duration = Duration::from_secs(5);

/// Drives a [`RakClient`] resource in `PreUpdate` and writes [`RakClientEvent`]s.
///
/// Nothing runs until a `RakClient` resource is inserted.
pub struct RakClientPlugin;

impl Plugin for RakClientPlugin {
    fn build(&self, app: &mut App) {
        app.add_message::<RakClientEvent>();
        app.add_systems(
            PreUpdate,
            Self::update
                .in_set(RakClientSet)
                .run_if(resource_exists::<RakClient>),
        );
    }
}

impl RakClientPlugin {
    fn update(mut client: ResMut<RakClient>, mut events: MessageWriter<RakClientEvent>) {
        client.update();

        while let Some(event) = client.next_event() {
            events.write(event);
        }
    }
}

/// The `PreUpdate` set that updates the [`RakClient`].
///
/// Systems in `Update` and later already see the frame's events and packets. Order
/// against this set only for systems you add to `PreUpdate` yourself.
#[derive(SystemSet, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RakClientSet;

/// Connection events of a [`RakClient`].
#[derive(Message, Debug)]
pub enum RakClientEvent {
    /// The connection started by [`RakClient::connect`] succeeded.
    Connected,
    /// The connection started by [`RakClient::connect`] failed.
    ConnectFailed {
        /// Why the attempt failed.
        error: RakClientError,
    },
    /// The connected session closed.
    Disconnected {
        /// Why the session closed.
        reason: RakDisconnectReason,
    },
    /// The outcome of a message sent with a receipt id.
    Receipt(RakReceipt),
}

/// A RakNet client over non-blocking UDP sockets, driven by [`RakClientPlugin`].
#[derive(Resource)]
pub struct RakClient {
    intl: RakClientIntl,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    session: Option<RakSessionIntl>,
    received: VecDeque<Bytes>,
    pongs: VecDeque<(SocketAddr, Bytes, SystemTime)>,
    last_ping: Option<SystemTime>,
    events: VecDeque<RakClientEvent>,
    intl_wake: Option<SystemTime>,
    session_wake: Option<SystemTime>,
    buffer: Box<[u8]>,
}

impl RakClient {
    /// Binds to every interface on `RakClientConfig::local_port`, over IPv4 and, where
    /// available, IPv6.
    pub fn new<T>(conf: T) -> std::io::Result<Self>
    where
        T: FnOnce(&mut RakClientConfig),
    {
        let mut config = RakClientConfig::default();
        conf(&mut config);

        let v4 = socket::bind((Ipv4Addr::UNSPECIFIED, config.local_port).into())?;
        let v6 = socket::bind((Ipv6Addr::UNSPECIFIED, config.local_port).into()).ok();
        Ok(Self::with_sockets(Some(v4), v6, config))
    }

    /// Binds to `addr` only, ignoring `RakClientConfig::local_port`. Servers of the other
    /// address family are then unreachable.
    pub fn bind<T>(addr: SocketAddr, conf: T) -> std::io::Result<Self>
    where
        T: FnOnce(&mut RakClientConfig),
    {
        let mut config = RakClientConfig::default();
        conf(&mut config);

        let socket = socket::bind(addr)?;
        Ok(match addr {
            SocketAddr::V4(_) => Self::with_sockets(Some(socket), None, config),
            SocketAddr::V6(_) => Self::with_sockets(None, Some(socket), config),
        })
    }

    fn with_sockets(v4: Option<UdpSocket>, v6: Option<UdpSocket>, config: RakClientConfig) -> Self {
        Self {
            buffer: vec![0; config.max_mtu_size as usize].into_boxed_slice(),
            v4,
            v6,
            session: None,
            received: VecDeque::new(),
            pongs: VecDeque::new(),
            last_ping: None,
            events: VecDeque::new(),
            intl_wake: None,
            session_wake: None,
            intl: RakClientIntl::new(config),
        }
    }

    /// Starts connecting to `addr`. The outcome arrives as [`RakClientEvent::Connected`]
    /// or [`RakClientEvent::ConnectFailed`].
    ///
    /// Fails if a connection is already open or in progress, or if no bound socket can
    /// reach `addr`.
    pub fn connect(&mut self, addr: SocketAddr) -> Result<(), RakClientError> {
        self.socket_for(addr)
            .ok_or(RakClientError::UnreachableAddress(addr))?;

        let now = SystemTime::now();
        self.intl.handle(RakClientInput::Connect(addr, now))?;
        self.flush(now);
        Ok(())
    }

    /// Sends an unconnected ping to `addr`, which may be a broadcast address. Replies are
    /// read with [`recv_pong`](Self::recv_pong).
    ///
    /// Ignored while connecting or connected. Fails if no bound socket can reach `addr`.
    pub fn ping(&mut self, addr: SocketAddr) -> Result<(), RakClientError> {
        self.socket_for(addr)
            .ok_or(RakClientError::UnreachableAddress(addr))?;

        let now = SystemTime::now();
        self.intl.handle(RakClientInput::Ping(addr, now))?;
        self.last_ping = Some(now);
        self.flush(now);
        Ok(())
    }

    /// The address of the IPv4 socket, or of the IPv6 socket when there is no IPv4 one.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self.v4.as_ref().or(self.v6.as_ref()) {
            Some(socket) => socket.local_addr(),
            None => Err(std::io::ErrorKind::NotConnected.into()),
        }
    }

    /// Whether a connection attempt is in progress.
    pub fn is_connecting(&self) -> bool {
        self.intl.is_connecting()
    }

    /// Whether a session is open.
    pub fn is_connected(&self) -> bool {
        self.session.is_some()
    }

    /// The round-trip time of the open session.
    pub fn rtt(&self) -> Option<Duration> {
        self.session.as_ref().map(RakSessionIntl::rtt)
    }

    /// How many more bytes the open session accepts before sends start failing.
    pub fn send_capacity(&self) -> Option<usize> {
        self.session.as_ref().map(RakSessionIntl::send_capacity)
    }

    /// The largest message the open session accepts.
    pub fn max_message_len(&self) -> Option<usize> {
        self.session.as_ref().map(RakSessionIntl::max_message_len)
    }

    /// Traffic and latency figures for the open session.
    pub fn stats(&self) -> Option<RakSessionStats> {
        self.session
            .as_ref()
            .map(|session| session.stats(SystemTime::now()))
    }

    /// Queues a message on the open session, on ordering channel `0`. Its first byte is its id, and ids
    /// `0x00..=0x85` are reserved for RakNet.
    pub fn send<T>(
        &mut self,
        buf: T,
        reliability: RakReliability,
        priority: RakPriority,
    ) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        self.send_with(buf, RakSendOptions::new(reliability, priority))
    }

    /// Like [`send`](Self::send), with explicit [`RakSendOptions`] such as an ordering channel.
    pub fn send_with<T>(&mut self, buf: T, options: RakSendOptions) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        let input = RakSessionInput::Send(buf.into(), options, SystemTime::now());
        self.send_input(input)
    }

    /// Like [`send_with`](Self::send_with), but skips the reserved id check (`0x00..=0x85`).
    #[cfg(feature = "unchecked")]
    #[cfg_attr(docsrs, doc(cfg(feature = "unchecked")))]
    pub fn send_unchecked<T>(
        &mut self,
        buf: T,
        options: RakSendOptions,
    ) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        let input = RakSessionInput::SendUnchecked(buf.into(), options, SystemTime::now());
        self.send_input(input)
    }

    fn send_input(&mut self, input: RakSessionInput) -> Result<(), RakSessionError> {
        let Some(session) = self.session.as_mut() else {
            return Err(RakSessionError::Closed);
        };

        session.handle(input)?;
        self.drain_session(SystemTime::now());
        Ok(())
    }

    /// Takes the next received message.
    ///
    /// Up to 4096 messages are held. A session whose messages are not read is closed.
    pub fn recv(&mut self) -> Option<Bytes> {
        self.received.pop_front()
    }

    /// Takes the next ping reply: the server's address, its advertised message, and its
    /// timestamp.
    pub fn recv_pong(&mut self) -> Option<(SocketAddr, Bytes, SystemTime)> {
        self.pongs.pop_front()
    }

    /// Starts closing the session. Keep updating until [`RakClientEvent::Disconnected`]
    /// arrives so queued data is sent and acknowledged.
    pub fn disconnect(&mut self) {
        let Some(session) = self.session.as_mut() else {
            return;
        };

        if let Err(e) = session.handle(RakSessionInput::Disconnect(SystemTime::now())) {
            debug!("client failed to start disconnecting: {e}");
        }
        self.drain_session(SystemTime::now());
    }

    /// How long until the client next needs [`update`](Self::update), as requested by the
    /// connection attempt and the session.
    pub fn next_timeout(&self) -> Option<Duration> {
        let now = SystemTime::now();
        [self.intl_wake, self.session_wake]
            .into_iter()
            .flatten()
            .map(|at| at.duration_since(now).unwrap_or(Duration::ZERO))
            .min()
    }

    fn next_event(&mut self) -> Option<RakClientEvent> {
        self.events.pop_front()
    }

    /// Reads pending datagrams and advances the connection attempt and the session.
    /// [`RakClientPlugin`] calls this every frame; calling it more often is fine.
    pub fn update(&mut self) {
        let now = SystemTime::now();

        for v6 in [false, true] {
            for _ in 0..MAX_DATAGRAMS_PER_TICK {
                let socket = if v6 { &self.v6 } else { &self.v4 };
                let Some(socket) = socket.as_ref() else {
                    break;
                };
                let Some((len, addr)) = socket::recv(socket, &mut self.buffer) else {
                    break;
                };
                let buf = Bytes::copy_from_slice(&self.buffer[..len]);
                self.handle_intl(RakClientInput::Datagram(buf, addr, now));
            }
        }

        self.handle_intl(RakClientInput::Update(now));
        self.flush(now);

        if let Some(session) = self.session.as_mut()
            && let Err(e) = session.handle(RakSessionInput::Update(now))
        {
            debug!("client failed to update its session: {e}");
        }
        self.drain_session(now);
    }

    fn socket_for(&self, addr: SocketAddr) -> Option<&UdpSocket> {
        match addr {
            SocketAddr::V4(_) => self.v4.as_ref(),
            SocketAddr::V6(_) => self.v6.as_ref(),
        }
    }

    fn send_datagram(v4: &Option<UdpSocket>, v6: &Option<UdpSocket>, buf: &[u8], addr: SocketAddr) {
        let socket = match addr {
            SocketAddr::V4(_) => v4,
            SocketAddr::V6(_) => v6,
        };
        match socket {
            Some(socket) => socket::send(socket, buf, addr),
            None => debug!("no bound socket can reach {addr}"),
        }
    }

    fn handle_intl(&mut self, input: RakClientInput) {
        let connecting = self.intl.is_connecting();
        if let Err(error) = self.intl.handle(input) {
            if connecting && !self.intl.is_connecting() {
                self.events
                    .push_back(RakClientEvent::ConnectFailed { error });
            } else {
                debug!("client failed to handle input: {error}");
            }
        }
    }

    fn flush(&mut self, now: SystemTime) {
        while let Some(output) = self.intl.poll() {
            match output {
                RakClientOutput::SocketDatagram(buf, addr) => {
                    Self::send_datagram(&self.v4, &self.v6, &buf, addr);
                }
                RakClientOutput::SessionDatagram(buf) => {
                    if let Some(session) = self.session.as_mut()
                        && let Err(e) = session.handle(RakSessionInput::Datagram(buf, now))
                    {
                        debug!("client session failed to handle a datagram: {e}");
                    }
                }
                RakClientOutput::SessionConnected(session) => {
                    self.session = Some(*session);
                    self.events.push_back(RakClientEvent::Connected);
                }
                RakClientOutput::Wait(duration) => self.intl_wake = Some(now + duration),
                RakClientOutput::Pong(addr, msg, time) => {
                    let expected = self
                        .last_ping
                        .is_some_and(|at| now.duration_since(at).unwrap_or_default() < PONG_WINDOW);
                    if expected {
                        if self.pongs.len() == MAX_QUEUED_PONGS {
                            self.pongs.pop_front();
                        }
                        self.pongs.push_back((addr, msg, time));
                    }
                }
            }
        }

        self.drain_session(now);
    }

    fn drain_session(&mut self, now: SystemTime) {
        let Some(session) = self.session.as_mut() else {
            return;
        };

        let mut reason = None;
        loop {
            let mut overflowed = false;
            while let Some(output) = session.poll() {
                match output {
                    RakSessionOutput::Datagram(buf, addr) => {
                        Self::send_datagram(&self.v4, &self.v6, &buf, addr);
                    }
                    RakSessionOutput::Packet(buf) if self.received.len() < MAX_QUEUED_PACKETS => {
                        self.received.push_back(buf);
                    }
                    RakSessionOutput::Packet(_) => overflowed = true,
                    RakSessionOutput::Disconnected(_, r) => reason = Some(r),
                    RakSessionOutput::Wait(duration) => self.session_wake = Some(now + duration),
                    RakSessionOutput::Receipt(receipt) => {
                        self.events.push_back(RakClientEvent::Receipt(receipt));
                    }
                }
            }

            if !overflowed || reason.is_some() {
                break;
            }

            debug!("closing the client session, its messages are not being read");
            if let Err(e) = session.handle(RakSessionInput::DisconnectNow(now)) {
                debug!("client failed to close its session: {e}");
                break;
            }
        }

        if let Some(reason) = reason {
            self.session = None;
            self.session_wake = None;
            let _ = self.intl.handle(RakClientInput::Disconnect);
            self.events
                .push_back(RakClientEvent::Disconnected { reason });
        }
    }
}

impl Drop for RakClient {
    fn drop(&mut self) {
        let Some(session) = self.session.as_mut() else {
            return;
        };

        let _ = session.handle(RakSessionInput::DisconnectNow(SystemTime::now()));

        while let Some(output) = session.poll() {
            if let RakSessionOutput::Datagram(buf, addr) = output {
                Self::send_datagram(&self.v4, &self.v6, &buf, addr);
            }
        }
    }
}
