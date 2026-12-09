pub mod config;
pub mod error;
pub mod input;
pub mod output;
pub mod state;

use crate::client::config::RakClientConfig;
use crate::client::error::RakClientError;
use crate::client::input::RakClientInput;
use crate::client::output::RakClientOutput;
use crate::client::state::RakClientState;
use crate::prelude::{
    RakPriority, RakReliability, RakSession, RakSessionInput, RakSessionOutput, RakSessionState,
};
use crate::protocol::codec::{RakCodec, RakCodecHelper};
use crate::protocol::packets::connection_request::ConnectionRequest;
use crate::protocol::packets::connection_request_accepted::ConnectionRequestAccepted;
use crate::protocol::packets::new_incoming_connection::NewIncomingConnection;
use crate::protocol::packets::open_connection_reply_1::OpenConnectionReply1;
use crate::protocol::packets::open_connection_reply_2::OpenConnectionReply2;
use crate::protocol::packets::open_connection_request_1::OpenConnectionRequest1;
use crate::protocol::packets::open_connection_request_2::OpenConnectionRequest2;
use crate::protocol::packets::unconnected_ping::UnconnectedPing;
use crate::protocol::packets::unconnected_pong::UnconnectedPong;
use crate::sans::Sans;
use crate::session::RakSessionId;
use crate::types::send::RakSendOptions;
use crate::util::socket_addr::get_overhead;
use crate::util::{constants, packet_id};
use std::cmp::min;
use std::collections::VecDeque;
use std::io::Cursor;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::debug;

const MTU_ATTEMPTS_PER_SIZE: usize = 4;

#[derive(Clone, Debug)]
/// Sans-io client: performs the handshake with a server and then hands off a `RakSession` via `RakClientOutput::SessionConnected`. Also answers pings while idle.
pub struct RakClient {
    config: RakClientConfig,

    state: RakClientState,
    attempts: usize,
    mtu: u16,
    cookie: Option<i32>,
    session: Option<RakSession>,

    connect_started: SystemTime,
    last_attempt: SystemTime,

    output: VecDeque<RakClientOutput>,
}

impl Sans for RakClient {
    type Input = RakClientInput;
    type Output = RakClientOutput;
    type Error = RakClientError;

    fn handle(&mut self, msg: Self::Input) -> Result<(), Self::Error> {
        match msg {
            RakClientInput::Ping(addr, now) => {
                if !matches!(self.state, RakClientState::Unconnected) {
                    return Ok(());
                }

                let ping = UnconnectedPing {
                    timestamp: now.duration_since(UNIX_EPOCH)?.as_millis() as u64,
                    client: self.config.guid,
                    open_connections_only: false,
                };

                self.output
                    .push_back(RakClientOutput::SocketDatagram(ping.serialized()?, addr))
            }
            RakClientInput::Connect(remote, now) => {
                if !matches!(self.state, RakClientState::Unconnected) {
                    return Err(RakClientError::AlreadyConnected);
                }

                self.state = RakClientState::Handshake1(remote);
                self.attempts = 0;
                self.connect_started = now;
                self.last_attempt = now
                    .checked_sub(self.config.conn_attempt_interval)
                    .unwrap_or(now);

                self.handle_timeout(now)?;
            }
            RakClientInput::Datagram(buf, addr, now) => match self.state {
                RakClientState::HandshakeCompleted(remote) => {
                    if remote != addr {
                        return Ok(());
                    }

                    let mut outcome: Option<Result<(), RakClientError>> = None;
                    let mut session_closed = false;
                    match self.session.as_mut() {
                        Some(session) => {
                            session.handle(RakSessionInput::Datagram(buf, now))?;

                            while let Some(msg) = session.poll() {
                                match msg {
                                    RakSessionOutput::Datagram(buf, addr) => self
                                        .output
                                        .push_back(RakClientOutput::SocketDatagram(buf, addr)),
                                    RakSessionOutput::Packet(buf) => {
                                        if let Some(&b) = buf.first() {
                                            let mut cursor = Cursor::new(buf.as_ref());
                                            match b {
                                                packet_id::CONNECTION_REQUEST_ACCEPTED => {
                                                    Self::handle_connection_request_accepted(
                                                        session,
                                                        remote,
                                                        &mut cursor,
                                                        now,
                                                    )?;
                                                    outcome = Some(Ok(()));
                                                }
                                                packet_id::CONNECTION_ATTEMPT_FAILED => {
                                                    session.handle(
                                                        RakSessionInput::DisconnectNow(now),
                                                    )?;
                                                    outcome = Some(Err(
                                                        RakClientError::ConnectionAttemptFailed,
                                                    ));
                                                }
                                                packet_id::INVALID_PASSWORD => {
                                                    outcome =
                                                        Some(Err(RakClientError::InvalidPassword));
                                                    break;
                                                }
                                                _ => {
                                                    debug!(
                                                        "unexpected packet {:02X} received from {} during connection phase",
                                                        b, addr
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    RakSessionOutput::Disconnected(..) => session_closed = true,
                                    RakSessionOutput::Wait(_) | RakSessionOutput::Receipt(_) => {}
                                }
                            }
                        }
                        None => self.output.push_back(RakClientOutput::SessionDatagram(buf)),
                    }

                    if session_closed && outcome.is_none() {
                        return Err(self.abort(RakClientError::ConnectionFailed));
                    }

                    match outcome {
                        Some(Ok(())) => {
                            if let Some(session) = self.session.take() {
                                self.output
                                    .push_back(RakClientOutput::SessionConnected(Box::new(
                                        session,
                                    )));
                            }
                        }
                        Some(Err(e)) => {
                            debug!("connection attempt failed: {e}");
                            return Err(self.abort(e));
                        }
                        None => {}
                    }
                }
                RakClientState::Unconnected => {
                    if let Some(&b) = buf.first() {
                        let mut cursor = Cursor::new(buf.as_ref());
                        if b == packet_id::UNCONNECTED_PONG {
                            let pong = UnconnectedPong::deserialize(&mut cursor)?;

                            self.output.push_back(RakClientOutput::Pong(
                                addr,
                                pong.message,
                                UNIX_EPOCH + Duration::from_millis(pong.timestamp),
                            ))
                        }
                    }
                }
                RakClientState::Handshake1(remote) | RakClientState::Handshake2(remote) => {
                    if remote != addr {
                        return Ok(());
                    }

                    if let Some(&b) = buf.first() {
                        let mut cursor = Cursor::new(buf.as_ref());
                        let replied = match b {
                            packet_id::OPEN_CONNECTION_REPLY_1 => {
                                self.handle_open_connection_reply_1(remote, &mut cursor)
                            }
                            packet_id::OPEN_CONNECTION_REPLY_2 => {
                                self.handle_open_connection_reply_2(remote, &mut cursor, now)
                            }
                            packet_id::INCOMPATIBLE_PROTOCOL => {
                                debug!(
                                    "RakClient connection failed due to incompatible protocol version"
                                );
                                return Err(self.abort(RakClientError::IncompatibleProtocol));
                            }
                            packet_id::ALREADY_CONNECTED => {
                                debug!(
                                    "RakClient connection failed because this IP is already connected"
                                );
                                return Err(self.abort(RakClientError::AlreadyConnected));
                            }
                            packet_id::NO_FREE_INCOMING_CONNECTIONS => {
                                debug!(
                                    "RakClient connection failed because the server has no free connections"
                                );
                                return Err(self.abort(RakClientError::NoFreeIncomingConnections));
                            }
                            packet_id::CONNECTION_BANNED => {
                                debug!("RakClient connection failed because this IP is banned");
                                return Err(self.abort(RakClientError::ConnectionBanned));
                            }
                            packet_id::IP_RECENTLY_CONNECTED => {
                                debug!(
                                    "RakClient connection failed because this IP recently connected"
                                );
                                return Err(self.abort(RakClientError::RecentlyConnected));
                            }
                            _ => Ok(()),
                        };

                        if let Err(
                            e @ (RakClientError::InvalidMtu(_)
                            | RakClientError::SecurityUnsupported),
                        ) = replied
                        {
                            return Err(self.abort(e));
                        }
                        replied?;
                    }
                }
            },
            RakClientInput::Update(now) => self.handle_timeout(now)?,
            RakClientInput::Disconnect => {
                self.state = RakClientState::Unconnected;
                self.session = None;
            }
        }
        Ok(())
    }

    fn poll(&mut self) -> Option<Self::Output> {
        self.output.pop_front()
    }
}

impl RakClient {
    pub fn new(config: RakClientConfig) -> Self {
        Self {
            config,
            state: RakClientState::Unconnected,
            attempts: 0,
            mtu: 0,
            cookie: None,
            session: None,
            connect_started: SystemTime::now(),
            last_attempt: SystemTime::now(),
            output: VecDeque::new(),
        }
    }

    fn abort(&mut self, error: RakClientError) -> RakClientError {
        self.state = RakClientState::Unconnected;
        self.session = None;
        self.output
            .push_back(RakClientOutput::Wait(self.config.conn_attempt_interval));
        error
    }

    pub fn is_connecting(&self) -> bool {
        match self.state {
            RakClientState::Handshake1(_) | RakClientState::Handshake2(_) => true,
            RakClientState::HandshakeCompleted(_) => self.session.is_some(),
            RakClientState::Unconnected => false,
        }
    }

    fn handle_timeout(&mut self, now: SystemTime) -> Result<(), RakClientError> {
        let connected =
            matches!(self.state, RakClientState::HandshakeCompleted(_)) && self.session.is_none();
        if connected || matches!(self.state, RakClientState::Unconnected) {
            self.output
                .push_back(RakClientOutput::Wait(self.config.conn_attempt_interval));

            return Ok(());
        }

        if now >= self.connect_started + self.config.conn_attempt_timeout {
            debug!(
                "RakClient connection failed after {:?}",
                self.config.conn_attempt_timeout
            );
            return Err(self.abort(RakClientError::ConnectionFailed));
        }

        let mut session_wait = None;
        if let (RakClientState::HandshakeCompleted(_), Some(session)) =
            (&self.state, self.session.as_mut())
        {
            session.handle(RakSessionInput::Update(now))?;

            while let Some(msg) = session.poll() {
                match msg {
                    RakSessionOutput::Datagram(buf, addr) => self
                        .output
                        .push_back(RakClientOutput::SocketDatagram(buf, addr)),
                    RakSessionOutput::Wait(duration) => session_wait = Some(duration),
                    RakSessionOutput::Disconnected(..) => {
                        return Err(self.abort(RakClientError::ConnectionFailed));
                    }
                    RakSessionOutput::Packet(_) | RakSessionOutput::Receipt(_) => {}
                }
            }
        }

        let handshaking = matches!(
            self.state,
            RakClientState::Handshake1(_) | RakClientState::Handshake2(_)
        );
        if handshaking && now >= self.last_attempt + self.config.conn_attempt_interval {
            if self.attempts < self.config.conn_attempt_max {
                match self.state {
                    RakClientState::Handshake1(addr) => {
                        self.send_open_connection_request_1(addr)?;
                        self.attempts += 1;
                        self.last_attempt = now;
                    }
                    RakClientState::Handshake2(addr) => {
                        self.send_open_connection_request_2(addr)?;
                        self.attempts += 1;
                        self.last_attempt = now;
                    }
                    _ => {}
                }
            } else {
                debug!(
                    "RakClient connection failed after {} attempts",
                    self.attempts
                );
                return Err(self.abort(RakClientError::ConnectionFailed));
            }
        }

        let timeout = self.connect_started + self.config.conn_attempt_timeout;
        let next = match self.state {
            RakClientState::HandshakeCompleted(_) => match session_wait {
                Some(wait) => min(now + wait, timeout),
                None => timeout,
            },
            _ => min(
                self.last_attempt + self.config.conn_attempt_interval,
                timeout,
            ),
        };

        let duration = next.duration_since(now).unwrap_or(Duration::from_secs(0));

        self.output.push_back(RakClientOutput::Wait(duration));

        Ok(())
    }

    fn send_open_connection_request_1(&mut self, addr: SocketAddr) -> Result<(), RakClientError> {
        let index = (self.attempts / MTU_ATTEMPTS_PER_SIZE).min(constants::MTU_SIZES.len() - 1);
        let mtu = constants::MTU_SIZES[constants::MTU_SIZES.len() - 1 - index]
            .clamp(self.config.min_mtu_size, self.config.max_mtu_size);

        let req = OpenConnectionRequest1 {
            protocol: self.config.protocol,
            mtu: mtu.saturating_sub(constants::UDP_HEADER_SIZE + get_overhead(&addr)),
        };

        self.output
            .push_back(RakClientOutput::SocketDatagram(req.serialized()?, addr));

        Ok(())
    }

    fn handle_open_connection_reply_1(
        &mut self,
        addr: SocketAddr,
        buf: &mut Cursor<&[u8]>,
    ) -> Result<(), RakClientError> {
        let reply = OpenConnectionReply1::deserialize(buf)?;
        if reply.public_key.is_some() {
            debug!("RakClient failed to connect because the server requires security");
            return Err(RakClientError::SecurityUnsupported);
        }

        self.mtu = self.negotiated_mtu(reply.mtu)?;
        self.cookie = reply.cookie;
        self.state = RakClientState::Handshake2(addr);

        self.send_open_connection_request_2(addr)?;

        Ok(())
    }

    fn negotiated_mtu(&self, mtu: u16) -> Result<u16, RakClientError> {
        if mtu < self.config.min_mtu_size.max(constants::MIN_MTU_SIZE) {
            debug!("RakClient refusing server mtu size of {}", mtu);
            return Err(RakClientError::InvalidMtu(mtu));
        }
        Ok(mtu.min(self.config.max_mtu_size))
    }

    fn send_open_connection_request_2(&mut self, addr: SocketAddr) -> Result<(), RakClientError> {
        let req = OpenConnectionRequest2 {
            cookie: self.cookie,
            addr,
            mtu: self.mtu,
            client: self.config.guid,
        };

        self.output
            .push_back(RakClientOutput::SocketDatagram(req.serialized()?, addr));

        Ok(())
    }

    fn handle_open_connection_reply_2(
        &mut self,
        addr: SocketAddr,
        buf: &mut Cursor<&[u8]>,
        now: SystemTime,
    ) -> Result<(), RakClientError> {
        let reply = OpenConnectionReply2::deserialize(buf)?;

        if reply.security {
            debug!("RakClient failed to connect due to security exception");
            return Err(RakClientError::SecurityUnsupported);
        }

        self.mtu = self.negotiated_mtu(reply.mtu)?;
        self.state = RakClientState::HandshakeCompleted(addr);

        debug!(
            "establishing connection to {} with mtu size of {}",
            addr, self.mtu
        );

        let mut session =
            RakSession::new(RakSessionId(0), addr, self.config.guid, self.mtu, |conf| {
                conf.unreliable_timeout = self.config.unreliable_timeout;
                conf.timeout = self.config.session_timeout;
                conf.max_outgoing_bytes_per_second = self.config.max_outgoing_bytes_per_second;
            });

        let req = ConnectionRequest {
            security: false,
            client_timestamp: now.duration_since(UNIX_EPOCH)?.as_millis() as u64,
            client_guid: self.config.guid,
            password: self.config.password.clone(),
        };

        session.send_unchecked(
            req.serialized()?,
            RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
            now,
        )?;

        while let Some(msg) = session.poll() {
            if let RakSessionOutput::Datagram(buf, addr) = msg {
                self.output
                    .push_back(RakClientOutput::SocketDatagram(buf, addr))
            }
        }

        self.session = Some(session);

        Ok(())
    }

    /// Takes over a session from another client, continuing its protocol state rather
    /// than handshaking the peer again.
    pub fn adopt(&mut self, session: RakSession) -> Result<(), RakClientError> {
        if !matches!(self.state, RakClientState::Unconnected) {
            return Err(RakClientError::AlreadyConnected);
        }

        let addr = session.addr;

        self.mtu = session.mtu;
        self.state = RakClientState::HandshakeCompleted(addr);

        debug!("adopting a session with {} at mtu {}", addr, self.mtu);

        self.output
            .push_back(RakClientOutput::SessionConnected(Box::new(session)));

        Ok(())
    }

    fn handle_connection_request_accepted(
        session: &mut RakSession,
        addr: SocketAddr,
        buf: &mut Cursor<&[u8]>,
        now: SystemTime,
    ) -> Result<(), RakClientError> {
        let acc = ConnectionRequestAccepted::deserialize(buf)?;

        session.state = RakSessionState::Connected;

        let incoming = NewIncomingConnection {
            server_address: addr,
            internal_addresses: vec![
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
                10
            ],
            incoming_timestamp: acc.timestamp,
            server_timestamp: now.duration_since(UNIX_EPOCH)?.as_millis() as u64,
        };

        session.send_unchecked(
            incoming.serialized()?,
            RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Immediate),
            now,
        )?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::packets::connection_banned::ConnectionBanned;
    use crate::util::flags;
    use bytes::Bytes;

    fn last_datagram_len(client: &mut RakClient) -> u16 {
        let mut len = 0;
        while let Some(RakClientOutput::SocketDatagram(buf, _)) = client.poll() {
            len = buf.len() as u16;
        }
        len
    }

    fn request_1_len(client: &mut RakClient, addr: SocketAddr, attempts: usize) -> u16 {
        client.attempts = attempts;
        client.send_open_connection_request_1(addr).unwrap();
        last_datagram_len(client)
    }

    #[test]
    fn mtu_negotiation_tries_each_size_four_times_from_the_top() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();

        let lens: Vec<u16> = (0..10)
            .map(|attempts| request_1_len(&mut client, addr, attempts))
            .collect();

        assert_eq!(
            lens,
            [1464, 1464, 1464, 1464, 1172, 1172, 1172, 1172, 372, 372]
        );
    }

    #[test]
    fn request_1_leaves_room_for_the_ip_and_udp_headers() {
        let mut client = RakClient::new(RakClientConfig::default());

        let v4 = request_1_len(&mut client, "127.0.0.1:19132".parse().unwrap(), 0);
        let v6 = request_1_len(&mut client, "[::1]:19132".parse().unwrap(), 0);

        assert_eq!(v4 + 20 + 8, constants::MAX_MTU_SIZE);
        assert_eq!(v6 + 40 + 8, constants::MAX_MTU_SIZE);
    }

    #[test]
    fn overall_connect_timeout_fails_regardless_of_attempts() {
        let mut client = RakClient::new(RakClientConfig {
            conn_attempt_timeout: Duration::from_millis(100),
            conn_attempt_interval: Duration::from_millis(1000),
            conn_attempt_max: 100,
            ..RakClientConfig::default()
        });

        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        let start = SystemTime::now();

        client.handle(RakClientInput::Connect(addr, start)).unwrap();

        let result = client.handle(RakClientInput::Update(start + Duration::from_millis(200)));

        assert!(matches!(result, Err(RakClientError::ConnectionFailed)));
    }

    fn last_wait(client: &mut RakClient) -> Option<Duration> {
        let mut wait = None;
        while let Some(out) = client.poll() {
            if let RakClientOutput::Wait(duration) = out {
                wait = Some(duration);
            }
        }
        wait
    }

    #[test]
    fn connected_client_schedules_a_wait_instead_of_spinning() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        let start = SystemTime::now();

        client.handle(RakClientInput::Connect(addr, start)).unwrap();
        last_wait(&mut client);
        client.state = RakClientState::HandshakeCompleted(addr);

        for elapsed in [Duration::from_secs(2), Duration::from_secs(20)] {
            let result = client.handle(RakClientInput::Update(start + elapsed));
            assert!(
                result.is_ok(),
                "update {elapsed:?} after connecting failed: {result:?}"
            );

            let wait = last_wait(&mut client);
            assert!(
                wait.is_some_and(|w| w > Duration::ZERO),
                "update {elapsed:?} after connecting scheduled {wait:?}"
            );
        }
    }

    #[test]
    fn failed_connect_schedules_a_wait_instead_of_spinning() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        let start = SystemTime::now();

        client.handle(RakClientInput::Connect(addr, start)).unwrap();
        last_wait(&mut client);

        let failed_at = start + client.config.conn_attempt_timeout;
        let result = client.handle(RakClientInput::Update(failed_at));
        assert!(matches!(result, Err(RakClientError::ConnectionFailed)));
        assert!(last_wait(&mut client).is_some_and(|w| w > Duration::ZERO));

        client
            .handle(RakClientInput::Update(failed_at + Duration::from_secs(1)))
            .unwrap();
        assert!(last_wait(&mut client).is_some_and(|w| w > Duration::ZERO));
    }

    #[test]
    fn disconnect_input_allows_reconnect() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();

        client.state = RakClientState::HandshakeCompleted(addr);

        let result = client.handle(RakClientInput::Connect(addr, SystemTime::now()));
        assert!(matches!(result, Err(RakClientError::AlreadyConnected)));
        assert!(matches!(
            client.state,
            RakClientState::HandshakeCompleted(_)
        ));

        client.handle(RakClientInput::Disconnect).unwrap();
        assert!(matches!(client.state, RakClientState::Unconnected));

        client
            .handle(RakClientInput::Connect(addr, SystemTime::now()))
            .unwrap();
        assert!(matches!(client.state, RakClientState::Handshake1(_)));
    }

    fn encoded(packet: impl RakCodec) -> Bytes {
        packet.serialized().unwrap()
    }

    fn reply_1(mtu: u16) -> Bytes {
        encoded(OpenConnectionReply1 {
            guid: 1,
            cookie: None,
            public_key: None,
            mtu,
        })
    }

    fn reply_2(addr: SocketAddr, mtu: u16) -> Bytes {
        encoded(OpenConnectionReply2::new(1, addr, mtu, false))
    }

    #[test]
    fn reply_1_below_the_minimum_mtu_is_rejected() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        client.state = RakClientState::Handshake1(addr);

        let result = client.handle(RakClientInput::Datagram(
            reply_1(20),
            addr,
            SystemTime::now(),
        ));

        assert!(
            matches!(result, Err(RakClientError::InvalidMtu(20))),
            "got {result:?}"
        );
    }

    #[test]
    fn a_ban_notice_fails_the_connect() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        client.state = RakClientState::Handshake1(addr);

        let notice = encoded(ConnectionBanned { guid: 1 });
        let result = client.handle(RakClientInput::Datagram(notice, addr, SystemTime::now()));

        assert!(
            matches!(result, Err(RakClientError::ConnectionBanned)),
            "got {result:?}"
        );
        assert!(!client.is_connecting());
    }

    #[test]
    fn reply_1_with_a_public_key_is_rejected() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        client.state = RakClientState::Handshake1(addr);

        let reply = encoded(OpenConnectionReply1 {
            guid: 1,
            cookie: Some(7),
            public_key: Some([3; 64]),
            mtu: 1400,
        });
        let result = client.handle(RakClientInput::Datagram(reply, addr, SystemTime::now()));

        assert!(
            matches!(result, Err(RakClientError::SecurityUnsupported)),
            "got {result:?}"
        );
        assert!(!client.is_connecting());
    }

    #[test]
    fn reply_2_below_the_minimum_mtu_is_rejected() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        client.state = RakClientState::Handshake2(addr);

        let result = client.handle(RakClientInput::Datagram(
            reply_2(addr, 20),
            addr,
            SystemTime::now(),
        ));

        assert!(
            matches!(result, Err(RakClientError::InvalidMtu(20))),
            "got {result:?}"
        );
        assert!(client.session.is_none());
    }

    #[test]
    fn reply_2_above_the_maximum_mtu_is_clamped() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        client.state = RakClientState::Handshake2(addr);

        client
            .handle(RakClientInput::Datagram(
                reply_2(addr, u16::MAX),
                addr,
                SystemTime::now(),
            ))
            .unwrap();

        assert_eq!(client.mtu, constants::MAX_MTU_SIZE);
        while let Some(out) = client.poll() {
            if let RakClientOutput::SocketDatagram(buf, _) = out {
                assert!(buf.len() <= constants::MAX_MTU_SIZE as usize);
            }
        }
    }

    #[test]
    fn handshake_session_resends_connection_request() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        let t0 = SystemTime::now();

        client.handle(RakClientInput::Connect(addr, t0)).unwrap();
        client
            .handle(RakClientInput::Datagram(reply_1(1200), addr, t0))
            .unwrap();
        client
            .handle(RakClientInput::Datagram(reply_2(addr, 1200), addr, t0))
            .unwrap();
        while client.poll().is_some() {}

        client
            .handle(RakClientInput::Update(t0 + Duration::from_millis(2100)))
            .unwrap();

        let resent = std::iter::from_fn(|| client.poll()).any(|out| {
            matches!(out, RakClientOutput::SocketDatagram(buf, _)
                if buf.first().is_some_and(|b| b & flags::VALID != 0 && b & flags::ACK == 0))
        });
        assert!(
            resent,
            "handshake session never resent the ConnectionRequest"
        );
    }

    #[test]
    fn failed_connect_resets_and_schedules_a_wait() {
        let mut client = RakClient::new(RakClientConfig {
            conn_attempt_timeout: Duration::from_millis(100),
            ..RakClientConfig::default()
        });
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        let start = SystemTime::now();

        client.handle(RakClientInput::Connect(addr, start)).unwrap();
        last_wait(&mut client);

        let result = client.handle(RakClientInput::Update(start + Duration::from_millis(200)));
        assert!(matches!(result, Err(RakClientError::ConnectionFailed)));
        assert!(last_wait(&mut client).is_some(), "no wait after failure");
        assert!(matches!(client.state, RakClientState::Unconnected));
        assert!(!client.is_connecting());

        let again = client.handle(RakClientInput::Update(start + Duration::from_millis(300)));
        assert!(again.is_ok(), "update after failure failed: {again:?}");
    }

    #[test]
    fn incompatible_protocol_resets_state() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        let now = SystemTime::now();

        client.handle(RakClientInput::Connect(addr, now)).unwrap();
        last_wait(&mut client);

        let result = client.handle(RakClientInput::Datagram(
            vec![packet_id::INCOMPATIBLE_PROTOCOL].into(),
            addr,
            now,
        ));

        assert!(matches!(result, Err(RakClientError::IncompatibleProtocol)));
        assert!(matches!(client.state, RakClientState::Unconnected));
        assert!(last_wait(&mut client).is_some());
    }

    #[test]
    fn connect_while_connecting_is_rejected() {
        let mut client = RakClient::new(RakClientConfig::default());
        let addr: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        let now = SystemTime::now();

        client.handle(RakClientInput::Connect(addr, now)).unwrap();
        let result = client.handle(RakClientInput::Connect(addr, now));

        assert!(
            matches!(result, Err(RakClientError::AlreadyConnected)),
            "got {result:?}"
        );
    }
}
