use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use raknet::prelude::*;
use std::hint::black_box;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

fn pair() -> (RakSession, RakSession) {
    let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
    (
        RakSession::new(RakSessionId(0), b, 2, constants::MAX_MTU_SIZE, |_| {}),
        RakSession::new(RakSessionId(1), a, 1, constants::MAX_MTU_SIZE, |_| {}),
    )
}

fn pump(from: &mut RakSession, to: &mut RakSession, now: SystemTime) -> usize {
    let mut delivered = 0;
    while let Some(output) = from.poll() {
        if let RakSessionOutput::Datagram(buf, _) = output {
            let _ = to.handle(RakSessionInput::Datagram(buf, now));
        }
    }
    while let Some(output) = to.poll() {
        if let RakSessionOutput::Packet(_) = output {
            delivered += 1;
        }
    }
    delivered
}

fn transfer(count: usize, payload: &Bytes, reliability: RakReliability) {
    let (mut a, mut b) = pair();
    let mut now = SystemTime::now();
    let options = RakSendOptions::new(reliability, RakPriority::Normal);
    for _ in 0..count {
        a.handle(RakSessionInput::Send(payload.clone(), options, now))
            .unwrap();
    }

    let mut delivered = 0;
    while delivered < count {
        now += Duration::from_millis(10);
        a.handle(RakSessionInput::Update(now)).unwrap();
        delivered += pump(&mut a, &mut b, now);
        b.handle(RakSessionInput::Update(now)).unwrap();
        pump(&mut b, &mut a, now);
    }
    black_box(delivered);
}

fn message(len: usize) -> Bytes {
    let mut buf = vec![0u8; len];
    buf[0] = 0xFE;
    buf.into()
}

fn session_transfer(c: &mut Criterion) {
    let cases = [
        (
            "reliable_ordered_64b",
            1000,
            64,
            RakReliability::ReliableOrdered,
        ),
        ("unreliable_1kb", 1000, 1024, RakReliability::Unreliable),
        (
            "reliable_ordered_split_256kb",
            4,
            256 * 1024,
            RakReliability::ReliableOrdered,
        ),
    ];

    let mut group = c.benchmark_group("session_transfer");
    for (name, count, len, reliability) in cases {
        let payload = message(len);
        group.throughput(Throughput::Bytes((count * len) as u64));
        group.bench_function(name, |bench| {
            bench.iter(|| transfer(count, &payload, reliability))
        });
    }
    group.finish();
}

fn decode_datagram(c: &mut Criterion) {
    let (mut a, _) = pair();
    let now = SystemTime::now();
    let options = RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::Normal);
    for _ in 0..20 {
        a.handle(RakSessionInput::Send(message(64), options, now))
            .unwrap();
    }
    a.handle(RakSessionInput::Update(now + Duration::from_millis(10)))
        .unwrap();
    let datagram = std::iter::from_fn(|| a.poll())
        .find_map(|output| match output {
            RakSessionOutput::Datagram(buf, _) => Some(buf),
            _ => None,
        })
        .unwrap();

    let mut group = c.benchmark_group("session_receive");
    group.throughput(Throughput::Bytes(datagram.len() as u64));
    group.bench_function("frame_set_20x64b", |bench| {
        bench.iter_batched(
            || pair().1,
            |mut session| {
                session
                    .handle(RakSessionInput::Datagram(datagram.clone(), now))
                    .unwrap();
                while session.poll().is_some() {}
            },
            BatchSize::SmallInput,
        )
    });
    group.finish();
}

fn handshake(c: &mut Criterion) {
    let server_addr: SocketAddr = "10.0.0.1:19132".parse().unwrap();
    let client_addr: SocketAddr = "10.0.0.2:50000".parse().unwrap();

    c.bench_function("handshake", |bench| {
        bench.iter(|| {
            let mut now = SystemTime::now();
            let mut server = RakServer::new(RakServerConfig::default(), server_addr);
            let mut client = RakClient::new(RakClientConfig::default());
            let mut client_session: Option<RakSession> = None;
            let mut server_session: Option<RakSession> = None;
            client
                .handle(RakClientInput::Connect(server_addr, now))
                .unwrap();

            for _ in 0..100 {
                let mut to_server = Vec::new();
                let mut to_client = Vec::new();
                while let Some(output) = client.poll() {
                    match output {
                        RakClientOutput::SocketDatagram(buf, _) => to_server.push(buf),
                        RakClientOutput::SessionDatagram(buf) => {
                            if let Some(session) = client_session.as_mut() {
                                let _ = session.handle(RakSessionInput::Datagram(buf, now));
                            }
                        }
                        RakClientOutput::SessionConnected(session) => {
                            client_session = Some(*session)
                        }
                        _ => {}
                    }
                }
                while let Some(output) = server.poll() {
                    match output {
                        RakServerOutput::SocketDatagram(buf, _) => to_client.push(buf),
                        RakServerOutput::SessionDatagram(buf, _) => {
                            if let Some(session) = server_session.as_mut() {
                                let _ = session.handle(RakSessionInput::Datagram(buf, now));
                            }
                        }
                        RakServerOutput::SessionConnected(session) => {
                            server_session = Some(*session)
                        }
                    }
                }
                for (session, outbox) in [
                    (client_session.as_mut(), &mut to_server),
                    (server_session.as_mut(), &mut to_client),
                ] {
                    if let Some(session) = session {
                        while let Some(output) = session.poll() {
                            if let RakSessionOutput::Datagram(buf, _) = output {
                                outbox.push(buf);
                            }
                        }
                    }
                }
                if client_session.is_some() && server_session.is_some() {
                    break;
                }
                for buf in to_server {
                    let _ = server.handle(RakServerInput::Datagram(buf, client_addr, now));
                }
                for buf in to_client {
                    let _ = client.handle(RakClientInput::Datagram(buf, server_addr, now));
                }
                now += Duration::from_millis(10);
                let _ = client.handle(RakClientInput::Update(now));
                let _ = server.handle(RakServerInput::Update(now));
                for session in [client_session.as_mut(), server_session.as_mut()]
                    .into_iter()
                    .flatten()
                {
                    let _ = session.handle(RakSessionInput::Update(now));
                }
            }
            assert!(client_session.is_some() && server_session.is_some());
            black_box((client_session, server_session));
        })
    });
}

criterion_group!(benches, session_transfer, decode_datagram, handshake);
criterion_main!(benches);
