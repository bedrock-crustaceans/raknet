#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use raknet::prelude::*;
use raknet_fuzz::Message;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

#[derive(Arbitrary, Debug)]
struct Input {
    v6: bool,
    cookies: bool,
    password: bool,
    ops: Vec<Op>,
}

#[derive(Arbitrary, Debug)]
enum Op {
    Pump(u8),
    Lose,
    Duplicate,
    Corrupt { index: u16, xor: u8 },
    Truncate(u16),
    Inject { from_server: bool, data: Vec<u8> },
    Send { to_server: bool, message: Message },
    Ping,
    Advance(u16),
    Disconnect { server_side: bool },
}

fuzz_target!(|input: Input| {
    let (server_addr, client_addr, stranger): (SocketAddr, SocketAddr, SocketAddr) = match input.v6
    {
        true => (
            "[2001:db8::1]:19132".parse().unwrap(),
            "[2001:db8::2]:5000".parse().unwrap(),
            "[2001:db8::3]:19132".parse().unwrap(),
        ),
        false => (
            "10.0.0.1:19132".parse().unwrap(),
            "10.0.0.2:5000".parse().unwrap(),
            "10.0.0.3:19132".parse().unwrap(),
        ),
    };
    let password = match input.password {
        true => Bytes::from_static(b"secret"),
        false => Bytes::new(),
    };
    let mut server = RakServer::new(
        RakServerConfig {
            cookies: input.cookies,
            password: password.clone(),
            ..Default::default()
        },
        server_addr,
    );
    let mut client = RakClient::new(RakClientConfig {
        password,
        ..Default::default()
    });
    let mut client_session: Option<RakSession> = None;
    let mut server_session: Option<RakSession> = None;
    let mut to_client: VecDeque<Bytes> = VecDeque::new();
    let mut now = SystemTime::now();
    let _ = client.handle(RakClientInput::Connect(server_addr, now));

    for op in input.ops {
        match op {
            Op::Pump(count) => {
                for _ in 0..count {
                    let Some(buf) = to_client.pop_front() else {
                        break;
                    };
                    let _ = client.handle(RakClientInput::Datagram(buf, server_addr, now));
                }
            }
            Op::Lose => {
                to_client.pop_front();
            }
            Op::Duplicate => {
                if let Some(buf) = to_client.front().cloned() {
                    to_client.push_back(buf);
                }
            }
            Op::Corrupt { index, xor } => {
                if let Some(buf) = to_client.front_mut()
                    && !buf.is_empty()
                {
                    let mut bytes = buf.to_vec();
                    let i = index as usize % bytes.len();
                    bytes[i] ^= xor;
                    *buf = bytes.into();
                }
            }
            Op::Truncate(len) => {
                if let Some(buf) = to_client.front_mut() {
                    *buf = buf.slice(..(len as usize).min(buf.len()));
                }
            }
            Op::Inject { from_server, data } => {
                let from = if from_server { server_addr } else { stranger };
                let _ = client.handle(RakClientInput::Datagram(data.into(), from, now));
            }
            Op::Send { to_server, message } => {
                let session = match to_server {
                    true => client_session.as_mut(),
                    false => server_session.as_mut(),
                };
                if let Some(session) = session {
                    let _ = session.handle(RakSessionInput::Send(
                        message.bytes(),
                        message.options(),
                        now,
                    ));
                }
            }
            Op::Ping => {
                let _ = client.handle(RakClientInput::Ping(server_addr, now));
            }
            Op::Advance(ms) => {
                now += Duration::from_millis(ms as u64);
                let _ = client.handle(RakClientInput::Update(now));
                let _ = server.handle(RakServerInput::Update(now));
                for session in [client_session.as_mut(), server_session.as_mut()]
                    .into_iter()
                    .flatten()
                {
                    let _ = session.handle(RakSessionInput::Update(now));
                }
            }
            Op::Disconnect { server_side } => match server_side {
                true => {
                    if let Some(session) = server_session.as_mut() {
                        let _ = session.handle(RakSessionInput::Disconnect(now));
                    }
                }
                false => {
                    let _ = client.handle(RakClientInput::Disconnect);
                    if let Some(session) = client_session.as_mut() {
                        let _ = session.handle(RakSessionInput::Disconnect(now));
                    }
                }
            },
        }

        let mut to_server = Vec::new();
        while let Some(output) = client.poll() {
            match output {
                RakClientOutput::SocketDatagram(buf, to) if to == server_addr => {
                    to_server.push(buf)
                }
                RakClientOutput::SessionDatagram(buf) => {
                    if let Some(session) = client_session.as_mut() {
                        let _ = session.handle(RakSessionInput::Datagram(buf, now));
                    }
                }
                RakClientOutput::SessionConnected(session) => client_session = Some(*session),
                _ => {}
            }
        }
        if let Some(session) = client_session.as_mut() {
            while let Some(output) = session.poll() {
                match output {
                    RakSessionOutput::Datagram(buf, _) => to_server.push(buf),
                    RakSessionOutput::Disconnected(..) => {}
                    _ => {}
                }
            }
        }
        for buf in to_server {
            let _ = server.handle(RakServerInput::Datagram(buf, client_addr, now));
        }
        while let Some(output) = server.poll() {
            match output {
                RakServerOutput::SocketDatagram(buf, _) => to_client.push_back(buf),
                RakServerOutput::SessionDatagram(buf, _) => {
                    if let Some(session) = server_session.as_mut() {
                        let _ = session.handle(RakSessionInput::Datagram(buf, now));
                    }
                }
                RakServerOutput::SessionConnected(session) => server_session = Some(*session),
            }
        }
        let mut closed = false;
        if let Some(session) = server_session.as_mut() {
            while let Some(output) = session.poll() {
                match output {
                    RakSessionOutput::Datagram(buf, _) => to_client.push_back(buf),
                    RakSessionOutput::Disconnected(id, _) => {
                        let _ = server.handle(RakServerInput::RemoveSession(id, now));
                        closed = true;
                    }
                    _ => {}
                }
            }
        }
        if closed {
            server_session = None;
        }
        to_client.truncate(4096);
    }
});
