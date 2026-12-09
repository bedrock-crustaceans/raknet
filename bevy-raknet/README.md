# bevy-raknet

RakNet client and server plugins for Bevy.

The plugins drive a `RakServer` or `RakClient` resource in `PreUpdate` over non-blocking UDP
sockets. Sessions run on the sans-io [`raknet`](../raknet) crate, so there is no async runtime and
no background thread. Only `bevy_app` and `bevy_ecs` are required, so headless servers work.

Early days: the API may still change between minor versions.

## Installation

```toml
[dependencies]
bevy-raknet = { git = "https://github.com/bedrock-crustaceans/raknet", tag = "v0.1.0" }
bevy_app = "0.20"
bevy_ecs = "0.20"
```

| bevy | bevy-raknet |
|------|-------------|
| 0.20 | 0.1         |

The minimum supported Rust version is 1.95.

## Server

```rust no_run
use bevy_app::{ScheduleRunnerPlugin, prelude::*};
use bevy_ecs::prelude::*;
use bevy_raknet::prelude::*;
use std::time::Duration;

#[derive(Component)]
struct Player(RakSessionId);

fn main() -> std::io::Result<()> {
    App::new()
        .add_plugins((ScheduleRunnerPlugin::run_loop(Duration::from_millis(10)), RakServerPlugin))
        .insert_resource(RakServer::new("0.0.0.0:7777".parse().unwrap(), |config| {
            config.message = Bytes::from_static(b"my server");
        })?)
        .add_systems(Update, (on_connect, echo))
        .run();
    Ok(())
}

fn on_connect(mut events: MessageReader<RakServerEvent>, mut commands: Commands) {
    for event in events.read() {
        if let RakServerEvent::SessionConnected { id, .. } = event {
            commands.spawn(Player(*id));
        }
    }
}

fn echo(mut server: ResMut<RakServer>) {
    while let Some((id, packet)) = server.recv() {
        let _ = server.send(id, packet, RakReliability::ReliableOrdered, RakPriority::Immediate);
    }
}
```

## Client

```rust no_run
use bevy_app::{ScheduleRunnerPlugin, prelude::*};
use bevy_ecs::prelude::*;
use bevy_raknet::prelude::*;
use std::time::Duration;

const HELLO: u8 = 0x86;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut client = RakClient::new(|_| {})?;
    client.connect("127.0.0.1:7777".parse()?)?;

    App::new()
        .add_plugins((ScheduleRunnerPlugin::run_loop(Duration::from_millis(10)), RakClientPlugin))
        .insert_resource(client)
        .add_systems(Update, (on_event, receive))
        .run();
    Ok(())
}

fn on_event(mut events: MessageReader<RakClientEvent>, mut client: ResMut<RakClient>) {
    for event in events.read() {
        match event {
            RakClientEvent::Connected => {
                let _ = client.send(vec![HELLO], RakReliability::ReliableOrdered, RakPriority::Immediate);
            }
            RakClientEvent::ConnectFailed { error } => println!("could not connect: {error}"),
            RakClientEvent::Disconnected { reason } => println!("disconnected: {reason:?}"),
            RakClientEvent::Receipt(_) => {}
        }
    }
}

fn receive(mut client: ResMut<RakClient>) {
    while let Some(packet) = client.recv() {
        println!("received {} bytes", packet.len());
    }
}
```

## How it works

- The plugins update their resource in `PreUpdate`, so systems in `Update` see the frame's
  events and messages without any ordering. `RakServerSet` and `RakClientSet` only matter for
  systems you add to `PreUpdate` yourself.
- `RakClient::new` binds to every IPv4 interface and, where available, every IPv6 one.
  `RakClient::bind` binds one address, and `connect` fails up front for servers of the other
  address family.
- `disconnect` starts a graceful close: keep the app running until the `Disconnected` event so
  queued messages are delivered. Dropping the resource closes sessions immediately.
- Up to 4096 received messages are held per session. A session whose messages are not read with
  `recv` is closed.
- `RakClient::ping` sends an unconnected ping, to a broadcast address too, and
  `RakClient::recv_pong` returns the replies, carrying each server's `RakServerConfig::message`.

## Message ids

As in RakNet, the first byte of a message is its id, and ids `0x00..=0x85` are reserved for
RakNet itself. Sending an empty message or one that starts with a reserved id fails with
`RakSessionError::EmptyMessage` or `RakSessionError::ReservedPacketId`. Number your own messages
from `0x86` up.

The `unchecked` feature adds `send_unchecked`, which skips the reserved id check.

## Sending options

`send` uses ordering channel 0. `send_with` takes a `RakSendOptions` for the rest:

```rust no_run
# use bevy_raknet::prelude::*;
# fn send(client: &mut RakClient) -> Result<(), RakSessionError> {
let options = RakSendOptions::new(RakReliability::ReliableOrdered, RakPriority::High)
    .channel(3)
    .receipt(42);
client.send_with(vec![0x86, 1], options)?;
# Ok(())
# }
```

- Ordered and sequenced messages are ordered independently on each of the 32 channels. Nothing
  picks a channel for you.
- A message sent with a receipt id produces a `Receipt` event, `RakReceipt::Acked(42)` once the
  peer acknowledged it or `RakReceipt::Lost(42)` if it was not delivered.

## Connections

- `RakServerConfig::password` and `RakClientConfig::password` must match, or the connect fails
  with `RakClientError::InvalidPassword`.
- `RakServer::block` bans an IP; its connection attempts fail with
  `RakClientError::ConnectionBanned`.
- `unreliable_timeout` on either config drops unreliable messages that waited too long to be sent.
- `stats` returns a session's traffic, packet loss and ping.

## Examples

```bash
cargo run -p bevy-raknet --example echo_server
cargo run -p bevy-raknet --example echo_client
```

Both bind to localhost only.

## License

Apache-2.0
