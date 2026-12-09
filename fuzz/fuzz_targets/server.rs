#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use raknet::prelude::*;
use raknet_fuzz::Message;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

const PEERS: [&str; 6] = [
    "10.0.0.1:1000",
    "10.0.0.1:1001",
    "10.0.0.2:1000",
    "10.0.1.3:1000",
    "[2001:db8::1]:1000",
    "[::ffff:10.0.0.1]:1002",
];

#[derive(Arbitrary, Debug)]
struct Input {
    cookies: bool,
    password: Option<Vec<u8>>,
    max_connections: u8,
    max_connections_per_ip: Option<u8>,
    ops: Vec<Op>,
}

#[derive(Arbitrary, Debug)]
enum Op {
    Raw {
        peer: u8,
        data: Vec<u8>,
    },
    Connect {
        peer: u8,
        right_password: bool,
    },
    Ping {
        peer: u8,
    },
    Pump(u8),
    Lose,
    Send {
        peer: u8,
        to_server: bool,
        message: Message,
    },
    Advance(u16),
    Block {
        peer: u8,
        prefix: u8,
        secs: u8,
    },
    Unblock {
        peer: u8,
        prefix: u8,
    },
    SetMaxConnections(u8),
    Disconnect {
        peer: u8,
        server_side: bool,
    },
}

struct Peer {
    client: RakClient,
    session: Option<RakSession>,
}

struct Net {
    server_addr: SocketAddr,
    server: RakServer,
    sessions: HashMap<RakSessionId, RakSession>,
    peers: HashMap<SocketAddr, Peer>,
    wire: VecDeque<(SocketAddr, SocketAddr, Bytes)>,
    now: SystemTime,
}

impl Net {
    fn send(&mut self, from: SocketAddr, to: SocketAddr, buf: Bytes) {
        if self.wire.len() < 4096 {
            self.wire.push_back((from, to, buf));
        }
    }

    fn deliver(&mut self, from: SocketAddr, to: SocketAddr, buf: Bytes) {
        let now = self.now;
        if to == self.server_addr {
            let _ = self.server.handle(RakServerInput::Datagram(buf, from, now));
        } else if let Some(peer) = self.peers.get_mut(&to) {
            let _ = peer.client.handle(RakClientInput::Datagram(buf, from, now));
        }
        self.collect();
    }

    fn collect(&mut self) {
        let now = self.now;
        while let Some(output) = self.server.poll() {
            match output {
                RakServerOutput::SocketDatagram(buf, to) => self.send(self.server_addr, to, buf),
                RakServerOutput::SessionDatagram(buf, id) => {
                    if let Some(session) = self.sessions.get_mut(&id) {
                        let _ = session.handle(RakSessionInput::Datagram(buf, now));
                    }
                }
                RakServerOutput::SessionConnected(session) => {
                    self.sessions.insert(session.id, *session);
                }
            }
        }

        let mut outgoing = Vec::new();
        let mut closed = Vec::new();
        for (&id, session) in &mut self.sessions {
            while let Some(output) = session.poll() {
                match output {
                    RakSessionOutput::Datagram(buf, to) => {
                        outgoing.push((self.server_addr, to, buf))
                    }
                    RakSessionOutput::Disconnected(..) => closed.push(id),
                    _ => {}
                }
            }
        }
        for id in closed {
            self.sessions.remove(&id);
            let _ = self.server.handle(RakServerInput::RemoveSession(id, now));
        }

        for (&addr, peer) in &mut self.peers {
            while let Some(output) = peer.client.poll() {
                match output {
                    RakClientOutput::SocketDatagram(buf, to) => outgoing.push((addr, to, buf)),
                    RakClientOutput::SessionDatagram(buf) => {
                        if let Some(session) = peer.session.as_mut() {
                            let _ = session.handle(RakSessionInput::Datagram(buf, now));
                        }
                    }
                    RakClientOutput::SessionConnected(session) => peer.session = Some(*session),
                    _ => {}
                }
            }
            let mut closed = false;
            if let Some(session) = peer.session.as_mut() {
                while let Some(output) = session.poll() {
                    match output {
                        RakSessionOutput::Datagram(buf, to) => outgoing.push((addr, to, buf)),
                        RakSessionOutput::Disconnected(..) => closed = true,
                        _ => {}
                    }
                }
            }
            if closed {
                peer.session = None;
            }
        }

        for (from, to, buf) in outgoing {
            self.send(from, to, buf);
        }
    }
}

fn peer_addr(peer: u8) -> SocketAddr {
    PEERS[peer as usize % PEERS.len()].parse().unwrap()
}

fuzz_target!(|input: Input| {
    let server_addr: SocketAddr = "10.9.9.9:19132".parse().unwrap();
    let password = Bytes::from(input.password.clone().unwrap_or_default());
    let mut max_connections = input.max_connections as usize;
    let server = RakServer::new(
        RakServerConfig {
            cookies: input.cookies,
            password: password.clone(),
            max_connections,
            max_connections_per_ip: input.max_connections_per_ip.map(usize::from),
            ..Default::default()
        },
        server_addr,
    );
    let mut net = Net {
        server_addr,
        server,
        sessions: HashMap::new(),
        peers: HashMap::new(),
        wire: VecDeque::new(),
        now: SystemTime::now(),
    };

    for op in input.ops {
        let now = net.now;
        match op {
            Op::Raw { peer, data } => net.deliver(peer_addr(peer), server_addr, data.into()),
            Op::Connect {
                peer,
                right_password,
            } => {
                let addr = peer_addr(peer);
                let mut client = RakClient::new(RakClientConfig {
                    password: match right_password {
                        true => password.clone(),
                        false => Bytes::from_static(b"wrong"),
                    },
                    ..Default::default()
                });
                let _ = client.handle(RakClientInput::Connect(server_addr, now));
                net.peers.insert(
                    addr,
                    Peer {
                        client,
                        session: None,
                    },
                );
                net.collect();
            }
            Op::Ping { peer } => {
                if let Some(peer) = net.peers.get_mut(&peer_addr(peer)) {
                    let _ = peer.client.handle(RakClientInput::Ping(server_addr, now));
                }
                net.collect();
            }
            Op::Pump(count) => {
                for _ in 0..count {
                    let Some((from, to, buf)) = net.wire.pop_front() else {
                        break;
                    };
                    net.deliver(from, to, buf);
                }
            }
            Op::Lose => {
                net.wire.pop_front();
            }
            Op::Send {
                peer,
                to_server,
                message,
            } => {
                let addr = peer_addr(peer);
                let send = RakSessionInput::Send(message.bytes(), message.options(), now);
                match to_server {
                    true => {
                        if let Some(session) =
                            net.peers.get_mut(&addr).and_then(|p| p.session.as_mut())
                        {
                            let _ = session.handle(send);
                        }
                    }
                    false => {
                        if let Some(session) = net.sessions.values_mut().find(|s| s.addr == addr) {
                            let _ = session.handle(send);
                        }
                    }
                }
                net.collect();
            }
            Op::Advance(ms) => {
                net.now += Duration::from_millis(ms as u64);
                let now = net.now;
                let _ = net.server.handle(RakServerInput::Update(now));
                for session in net.sessions.values_mut() {
                    let _ = session.handle(RakSessionInput::Update(now));
                }
                for peer in net.peers.values_mut() {
                    let _ = peer.client.handle(RakClientInput::Update(now));
                    if let Some(session) = peer.session.as_mut() {
                        let _ = session.handle(RakSessionInput::Update(now));
                    }
                }
                net.collect();
            }
            Op::Block { peer, prefix, secs } => {
                if let Ok(range) = RakIpRange::new(peer_addr(peer).ip(), prefix) {
                    let _ = net.server.handle(RakServerInput::Block(
                        range,
                        Duration::from_secs(u64::MAX >> (secs % 64)),
                        now,
                    ));
                }
            }
            Op::Unblock { peer, prefix } => {
                if let Ok(range) = RakIpRange::new(peer_addr(peer).ip(), prefix) {
                    let _ = net.server.handle(RakServerInput::Unblock(range));
                }
            }
            Op::SetMaxConnections(max) => {
                max_connections = max_connections.max(max as usize);
                let _ = net
                    .server
                    .handle(RakServerInput::SetMaxConnections(max as usize));
            }
            Op::Disconnect { peer, server_side } => {
                let addr = peer_addr(peer);
                match server_side {
                    true => {
                        if let Some(session) = net.sessions.values_mut().find(|s| s.addr == addr) {
                            let _ = session.handle(RakSessionInput::Disconnect(now));
                        }
                    }
                    false => {
                        if let Some(peer) = net.peers.get_mut(&addr) {
                            let _ = peer.client.handle(RakClientInput::Disconnect);
                            if let Some(session) = peer.session.as_mut() {
                                let _ = session.handle(RakSessionInput::Disconnect(now));
                            }
                        }
                    }
                }
                net.collect();
            }
        }

        assert!(net.sessions.len() <= max_connections);
    }
});
