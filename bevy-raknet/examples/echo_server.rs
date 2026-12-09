use bevy_app::{ScheduleRunnerPlugin, prelude::*};
use bevy_ecs::prelude::*;
use bevy_raknet::prelude::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

const ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 7777);

fn main() -> std::io::Result<()> {
    let server = RakServer::new(ADDR, |config| {
        config.message = Bytes::from_static(b"bevy-raknet echo server");
    })?;
    println!("listening on {}", server.local_addr()?);

    App::new()
        .add_plugins((
            ScheduleRunnerPlugin::run_loop(Duration::from_millis(10)),
            RakServerPlugin,
        ))
        .insert_resource(server)
        .add_systems(Update, (log_sessions, echo))
        .run();

    Ok(())
}

fn log_sessions(mut events: MessageReader<RakServerEvent>) {
    for event in events.read() {
        match event {
            RakServerEvent::SessionConnected { id, addr, .. } => {
                println!("{id:?} connected from {addr}")
            }
            RakServerEvent::SessionDisconnected { id, reason } => {
                println!("{id:?} disconnected: {reason:?}")
            }
            RakServerEvent::Receipt { .. } => {}
        }
    }
}

fn echo(mut server: ResMut<RakServer>) {
    while let Some((id, packet)) = server.recv() {
        let _ = server.send(
            id,
            packet,
            RakReliability::ReliableOrdered,
            RakPriority::Immediate,
        );
    }
}
