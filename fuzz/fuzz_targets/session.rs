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
    mtu: u16,
    v6: bool,
    budget: u16,
    reliable_window: u16,
    unreliable_timeout: Option<u16>,
    rate_limit: Option<u16>,
    ops: Vec<Op>,
}

#[derive(Arbitrary, Debug)]
enum Op {
    Inject { to_b: bool, data: Vec<u8> },
    Deliver { to_b: bool, count: u8 },
    Lose { to_b: bool },
    Duplicate { to_b: bool },
    Reorder { to_b: bool },
    Send { from_b: bool, message: Message },
    Advance(u16),
    Disconnect { b: bool, immediate: bool },
}

struct Side {
    session: RakSession,
    inbox: VecDeque<Bytes>,
}

fuzz_target!(|input: Input| {
    let (a, b): (SocketAddr, SocketAddr) = match input.v6 {
        true => ("[::1]:1".parse().unwrap(), "[::1]:2".parse().unwrap()),
        false => (
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        ),
    };
    let budget = 1024 + input.budget as i32 * 64;
    let configure = |conf: &mut RakSessionConfig| {
        conf.max_queued_bytes = budget;
        conf.max_outbound_bytes = budget;
        conf.reliable_window = input.reliable_window as i32;
        conf.unreliable_timeout = input
            .unreliable_timeout
            .map(|ms| Duration::from_millis(ms as u64));
        conf.max_outgoing_bytes_per_second = input.rate_limit.map(|kb| kb as u64 * 64);
    };
    let mut sides = [
        Side {
            session: RakSession::new(RakSessionId(0), b, 2, input.mtu, configure),
            inbox: VecDeque::new(),
        },
        Side {
            session: RakSession::new(RakSessionId(1), a, 1, input.mtu, configure),
            inbox: VecDeque::new(),
        },
    ];
    let mut now = SystemTime::now();

    for op in input.ops {
        match op {
            Op::Inject { to_b, data } => {
                let _ = sides[to_b as usize]
                    .session
                    .handle(RakSessionInput::Datagram(data.into(), now));
            }
            Op::Deliver { to_b, count } => {
                let side = &mut sides[to_b as usize];
                for _ in 0..count {
                    let Some(buf) = side.inbox.pop_front() else {
                        break;
                    };
                    let _ = side.session.handle(RakSessionInput::Datagram(buf, now));
                }
            }
            Op::Lose { to_b } => {
                sides[to_b as usize].inbox.pop_front();
            }
            Op::Duplicate { to_b } => {
                let inbox = &mut sides[to_b as usize].inbox;
                if let Some(buf) = inbox.front().cloned() {
                    inbox.push_back(buf);
                }
            }
            Op::Reorder { to_b } => {
                let inbox = &mut sides[to_b as usize].inbox;
                if let Some(buf) = inbox.pop_front() {
                    inbox.push_back(buf);
                }
            }
            Op::Send { from_b, message } => {
                let _ = sides[from_b as usize].session.handle(RakSessionInput::Send(
                    message.bytes(),
                    message.options(),
                    now,
                ));
            }
            Op::Advance(ms) => {
                now += Duration::from_millis(ms as u64);
                for side in &mut sides {
                    let _ = side.session.handle(RakSessionInput::Update(now));
                }
            }
            Op::Disconnect { b, immediate } => {
                let input = match immediate {
                    true => RakSessionInput::DisconnectNow(now),
                    false => RakSessionInput::Disconnect(now),
                };
                let _ = sides[b as usize].session.handle(input);
            }
        }

        for from in 0..2 {
            assert!(sides[from].session.outbound_bytes() <= budget as usize);
            while let Some(output) = sides[from].session.poll() {
                if let RakSessionOutput::Datagram(buf, _) = output {
                    let inbox = &mut sides[1 - from].inbox;
                    if inbox.len() < 4096 {
                        inbox.push_back(buf);
                    }
                }
            }
        }
    }
});
