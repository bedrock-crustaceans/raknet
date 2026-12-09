use bevy_app::prelude::*;
use bevy_ecs::prelude::*;
use bevy_raknet::prelude::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::thread::sleep;
use std::time::{Duration, Instant};

const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const MESSAGE: u8 = 0x86;
const DEADLINE: Duration = Duration::from_secs(10);

#[derive(Resource, Default)]
struct ServerLog(Vec<RakServerEvent>);

#[derive(Resource, Default)]
struct ClientLog(Vec<ClientSeen>);

#[derive(Debug, PartialEq)]
enum ClientSeen {
    Connected,
    ConnectFailed(String),
    Disconnected,
    Receipt(RakReceipt),
}

fn record_server(mut events: MessageReader<RakServerEvent>, mut log: ResMut<ServerLog>) {
    log.0.extend(events.read().copied());
}

fn record_client(mut events: MessageReader<RakClientEvent>, mut log: ResMut<ClientLog>) {
    log.0.extend(events.read().map(|event| match event {
        RakClientEvent::Connected => ClientSeen::Connected,
        RakClientEvent::ConnectFailed { error } => ClientSeen::ConnectFailed(error.to_string()),
        RakClientEvent::Disconnected { .. } => ClientSeen::Disconnected,
        RakClientEvent::Receipt(receipt) => ClientSeen::Receipt(*receipt),
    }));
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

fn server_app() -> App {
    server_app_with(|_| {})
}

fn server_app_with(configure: impl FnOnce(&mut RakServerConfig)) -> App {
    let mut app = App::new();
    app.add_plugins(RakServerPlugin)
        .insert_resource(RakServer::new(LOOPBACK, configure).unwrap())
        .init_resource::<ServerLog>()
        .add_systems(Update, (record_server, echo));
    app
}

fn client_app() -> App {
    client_app_with(|_| {})
}

fn client_app_with(configure: impl FnOnce(&mut RakClientConfig)) -> App {
    let mut app = App::new();
    app.add_plugins(RakClientPlugin)
        .insert_resource(RakClient::bind(LOOPBACK, configure).unwrap())
        .init_resource::<ClientLog>()
        .add_systems(Update, record_client);
    app
}

fn tick_until(
    server: &mut App,
    client: &mut App,
    mut done: impl FnMut(&mut App, &mut App) -> bool,
) {
    let start = Instant::now();
    while !done(server, client) {
        assert!(start.elapsed() < DEADLINE, "timed out");
        server.update();
        client.update();
        sleep(Duration::from_millis(2));
    }
}

fn connect() -> (App, App) {
    let mut server = server_app();
    let mut client = client_app();
    let addr = server.world().resource::<RakServer>().local_addr().unwrap();
    client
        .world_mut()
        .resource_mut::<RakClient>()
        .connect(addr)
        .unwrap();

    tick_until(&mut server, &mut client, |server, client| {
        let connected = client
            .world()
            .resource::<ClientLog>()
            .0
            .contains(&ClientSeen::Connected);
        let accepted = server
            .world()
            .resource::<ServerLog>()
            .0
            .iter()
            .any(|e| matches!(e, RakServerEvent::SessionConnected { .. }));
        connected && accepted
    });

    (server, client)
}

#[test]
fn connects_and_echoes() {
    let (mut server, mut client) = connect();
    let client_addr = client.world().resource::<RakClient>().local_addr().unwrap();

    let connected = server
        .world()
        .resource::<ServerLog>()
        .0
        .iter()
        .find_map(|e| match e {
            RakServerEvent::SessionConnected { addr, .. } => Some(*addr),
            _ => None,
        });
    assert_eq!(connected, Some(client_addr));

    client
        .world_mut()
        .resource_mut::<RakClient>()
        .send(
            vec![MESSAGE, b'h', b'i'],
            RakReliability::ReliableOrdered,
            RakPriority::Immediate,
        )
        .unwrap();

    let mut echoed = None;
    tick_until(&mut server, &mut client, |_, client| {
        echoed = echoed
            .take()
            .or_else(|| client.world_mut().resource_mut::<RakClient>().recv());
        echoed.is_some()
    });
    assert_eq!(echoed.as_deref(), Some(&[MESSAGE, b'h', b'i'][..]));

    let stats = client.world().resource::<RakClient>().stats().unwrap();
    assert!(stats.messages_sent >= 1);
    assert!(stats.messages_received >= 1);
    assert!(stats.bytes_received > 0);
}

#[test]
fn ordered_packets_arrive_in_order() {
    let (mut server, mut client) = connect();

    let sent: Vec<Bytes> = (0u32..64)
        .map(|i| [&[MESSAGE], &i.to_be_bytes()[..]].concat().into())
        .collect();
    for packet in &sent {
        client
            .world_mut()
            .resource_mut::<RakClient>()
            .send(
                packet.clone(),
                RakReliability::ReliableOrdered,
                RakPriority::Immediate,
            )
            .unwrap();
    }

    let mut received = Vec::new();
    tick_until(&mut server, &mut client, |_, client| {
        let mut rak = client.world_mut().resource_mut::<RakClient>();
        while let Some(packet) = rak.recv() {
            received.push(packet);
        }
        received.len() == sent.len()
    });
    assert_eq!(received, sent);
}

#[test]
fn receipts_are_reported_on_both_sides() {
    let (mut server, mut client) = connect();
    let id = server
        .world()
        .resource::<ServerLog>()
        .0
        .iter()
        .find_map(|e| match e {
            RakServerEvent::SessionConnected { id, .. } => Some(*id),
            _ => None,
        })
        .unwrap();

    let options = RakSendOptions::new(RakReliability::Reliable, RakPriority::Immediate);
    client
        .world_mut()
        .resource_mut::<RakClient>()
        .send_with(vec![MESSAGE, 1], options.clone().receipt(42))
        .unwrap();
    server
        .world_mut()
        .resource_mut::<RakServer>()
        .send_with(id, vec![MESSAGE, 2], options.receipt(7))
        .unwrap();

    tick_until(&mut server, &mut client, |server, client| {
        let client_acked = client
            .world()
            .resource::<ClientLog>()
            .0
            .contains(&ClientSeen::Receipt(RakReceipt::Acked(42)));
        let server_acked =
            server
                .world()
                .resource::<ServerLog>()
                .0
                .contains(&RakServerEvent::Receipt {
                    id,
                    receipt: RakReceipt::Acked(7),
                });
        client_acked && server_acked
    });
}

fn connect_with_passwords(
    server_password: &'static [u8],
    client_password: &'static [u8],
) -> (App, App) {
    let mut server =
        server_app_with(|config| config.password = Bytes::from_static(server_password));
    let mut client =
        client_app_with(|config| config.password = Bytes::from_static(client_password));
    let addr = server.world().resource::<RakServer>().local_addr().unwrap();
    client
        .world_mut()
        .resource_mut::<RakClient>()
        .connect(addr)
        .unwrap();
    tick_until(&mut server, &mut client, |_, client| {
        client
            .world()
            .resource::<ClientLog>()
            .0
            .iter()
            .any(|e| matches!(e, ClientSeen::Connected | ClientSeen::ConnectFailed(_)))
    });
    (server, client)
}

#[test]
fn a_matching_password_connects() {
    let (_, client) = connect_with_passwords(b"secret", b"secret");
    assert_eq!(
        client.world().resource::<ClientLog>().0,
        vec![ClientSeen::Connected]
    );
}

#[test]
fn a_wrong_password_is_refused() {
    let (server, client) = connect_with_passwords(b"secret", b"guess");
    assert_eq!(
        client.world().resource::<ClientLog>().0,
        vec![ClientSeen::ConnectFailed(
            RakClientError::InvalidPassword.to_string()
        )]
    );
    assert!(server.world().resource::<ServerLog>().0.is_empty());
    assert!(!client.world().resource::<RakClient>().is_connecting());
}

#[test]
fn client_disconnect_reaches_server() {
    let (mut server, mut client) = connect();

    client.world_mut().resource_mut::<RakClient>().disconnect();

    tick_until(&mut server, &mut client, |server, client| {
        let left = server
            .world()
            .resource::<ServerLog>()
            .0
            .iter()
            .any(|e| matches!(e, RakServerEvent::SessionDisconnected { .. }));
        let closed = client
            .world()
            .resource::<ClientLog>()
            .0
            .contains(&ClientSeen::Disconnected);
        left && closed
    });

    assert_eq!(server.world().resource::<RakServer>().sessions().count(), 0);
    assert!(!client.world().resource::<RakClient>().is_connected());
}

#[test]
fn server_disconnect_reaches_client() {
    let (mut server, mut client) = connect();

    let id = server
        .world()
        .resource::<RakServer>()
        .sessions()
        .next()
        .unwrap();
    server
        .world_mut()
        .resource_mut::<RakServer>()
        .disconnect(id);

    tick_until(&mut server, &mut client, |_, client| {
        client
            .world()
            .resource::<ClientLog>()
            .0
            .contains(&ClientSeen::Disconnected)
    });

    assert!(!client.world().resource::<RakClient>().is_connected());
}

#[test]
fn connecting_to_a_silent_port_reports_failure() {
    let silent = std::net::UdpSocket::bind(LOOPBACK).unwrap();
    let silent_addr = silent.local_addr().unwrap();

    let mut client = App::new();
    client
        .add_plugins(RakClientPlugin)
        .insert_resource(
            RakClient::bind(LOOPBACK, |config| {
                config.conn_attempt_timeout = Duration::from_millis(500);
                config.conn_attempt_interval = Duration::from_millis(100);
            })
            .unwrap(),
        )
        .init_resource::<ClientLog>()
        .add_systems(Update, record_client);
    client
        .world_mut()
        .resource_mut::<RakClient>()
        .connect(silent_addr)
        .unwrap();

    let start = Instant::now();
    while !client
        .world()
        .resource::<ClientLog>()
        .0
        .iter()
        .any(|e| matches!(e, ClientSeen::ConnectFailed(_)))
    {
        assert!(start.elapsed() < DEADLINE, "timed out");
        client.update();
        sleep(Duration::from_millis(2));
    }
    assert!(!client.world().resource::<RakClient>().is_connecting());
}

#[test]
fn connecting_across_address_families_fails_up_front() {
    let mut client = RakClient::bind(LOOPBACK, |_| {}).unwrap();
    let v6: SocketAddr = "[::1]:7777".parse().unwrap();

    assert!(matches!(
        client.connect(v6),
        Err(RakClientError::UnreachableAddress(addr)) if addr == v6
    ));
    assert!(!client.is_connecting());
}

#[test]
fn reserved_ids_are_refused() {
    let (_server, mut client) = connect();

    let result = client.world_mut().resource_mut::<RakClient>().send(
        vec![0x15],
        RakReliability::ReliableOrdered,
        RakPriority::Immediate,
    );
    assert!(matches!(
        result,
        Err(RakSessionError::ReservedPacketId(0x15))
    ));
}

#[test]
fn a_session_whose_messages_are_not_read_is_closed() {
    let mut server = App::new();
    server
        .add_plugins(RakServerPlugin)
        .insert_resource(RakServer::new(LOOPBACK, |_| {}).unwrap())
        .init_resource::<ServerLog>()
        .add_systems(Update, record_server);
    let mut client = client_app();
    let addr = server.world().resource::<RakServer>().local_addr().unwrap();
    client
        .world_mut()
        .resource_mut::<RakClient>()
        .connect(addr)
        .unwrap();

    tick_until(&mut server, &mut client, |_, client| {
        client.world().resource::<RakClient>().is_connected()
    });

    let mut sent = 0;
    tick_until(&mut server, &mut client, |server, client| {
        let mut rak = client.world_mut().resource_mut::<RakClient>();
        while sent < 5000
            && rak
                .send(
                    vec![MESSAGE],
                    RakReliability::ReliableOrdered,
                    RakPriority::Immediate,
                )
                .is_ok()
        {
            sent += 1;
        }
        server
            .world()
            .resource::<ServerLog>()
            .0
            .iter()
            .any(|e| matches!(e, RakServerEvent::SessionDisconnected { .. }))
    });

    let reason = server
        .world()
        .resource::<ServerLog>()
        .0
        .iter()
        .find_map(|e| match e {
            RakServerEvent::SessionDisconnected { reason, .. } => Some(*reason),
            _ => None,
        });
    assert!(
        matches!(reason, Some(RakDisconnectReason::Requested)),
        "{reason:?}"
    );
    assert_eq!(server.world().resource::<RakServer>().sessions().count(), 0);
}
