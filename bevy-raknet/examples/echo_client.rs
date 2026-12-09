use bevy_app::{AppExit, ScheduleRunnerPlugin, prelude::*};
use bevy_ecs::prelude::*;
use bevy_raknet::prelude::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const SERVER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 7777);
const ECHO: u8 = 0x86;
const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

#[derive(Resource)]
struct Pinger {
    next: u32,
    sent: Option<Instant>,
}

fn main() -> std::io::Result<()> {
    let mut client = RakClient::bind(LOCAL, |_| {})?;
    client.connect(SERVER).map_err(std::io::Error::other)?;
    println!("connecting to {SERVER}");

    App::new()
        .add_plugins((
            ScheduleRunnerPlugin::run_loop(Duration::from_millis(10)),
            RakClientPlugin,
        ))
        .insert_resource(client)
        .insert_resource(Pinger {
            next: 0,
            sent: None,
        })
        .add_systems(Update, (on_event, send, receive).chain())
        .run();

    Ok(())
}

fn on_event(mut events: MessageReader<RakClientEvent>, mut exit: MessageWriter<AppExit>) {
    for event in events.read() {
        match event {
            RakClientEvent::Connected => println!("connected"),
            RakClientEvent::ConnectFailed { error } => {
                println!("could not connect: {error}");
                exit.write(AppExit::error());
            }
            RakClientEvent::Disconnected { reason } => {
                println!("disconnected: {reason:?}");
                exit.write(AppExit::Success);
            }
            RakClientEvent::Receipt(_) => {}
        }
    }
}

fn send(mut client: ResMut<RakClient>, mut pinger: ResMut<Pinger>) {
    if !client.is_connected()
        || pinger
            .sent
            .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
    {
        return;
    }

    let packet = [&[ECHO], &pinger.next.to_be_bytes()[..]].concat();
    if client
        .send(
            packet,
            RakReliability::ReliableOrdered,
            RakPriority::Immediate,
        )
        .is_ok()
    {
        pinger.sent = Some(Instant::now());
        pinger.next += 1;
    }
}

fn receive(mut client: ResMut<RakClient>, pinger: Res<Pinger>) {
    while let Some(packet) = client.recv() {
        let Some(n) = packet
            .get(1..5)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
        else {
            continue;
        };
        let rtt = pinger.sent.map(|at| at.elapsed()).unwrap_or_default();
        println!("echo {n} after {rtt:?}");
    }
}
