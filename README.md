<br />
<div align="center">

# RakNet

A RakNet transport library written in Rust.

[![rust][rust_badge_url]][rust_url]
[![transport][transport_badge_url]][transport_url]
[![license][license_badge_url]][license_url]

</div>

<!-- BADGES -->
[transport_badge_url]: https://img.shields.io/badge/transport-raknet-black?style=flat-square
[transport_url]: https://github.com/facebookarchive/RakNet

[rust_badge_url]: https://img.shields.io/badge/rust-2024-%23D34516?style=flat-square&logo=rust&logoColor=%23D34516&labelColor=white
[rust_url]: https://rust-lang.org/

[license_badge_url]: https://img.shields.io/github/license/bedrock-crustaceans/raknet?style=flat-square
[license_url]: https://github.com/bedrock-crustaceans/raknet/blob/main/LICENSE
<!-- BADGES -->

### Crates

- **[`raknet`](https://github.com/bedrock-crustaceans/raknet/tree/main/raknet)** - a pure sans-io implementation (client, server, and session).
- **[`raknet-tokio`](https://github.com/bedrock-crustaceans/raknet/tree/main/raknet-tokio)** - an async tokio wrapper over the sans-io crate.
- **[`bevy-raknet`](https://github.com/bedrock-crustaceans/raknet/tree/main/bevy-raknet)** - a Bevy plugin wrapping the sans-io crate directly.

### Installation

```toml
[dependencies]
raknet = "0.1"          # sans-io core
raknet-tokio = "0.1"    # tokio client and server
bevy-raknet = "0.1"     # Bevy plugins
```

### Usage

Tokio server:

```rust
let mut server = RakServer::new(addr, |config| {
    config.guid = 123456789;
    config.message = Bytes::from_static(b"my server message");
});
server.start().await?;

loop {
    let mut session = server.accept().await?;
    tokio::spawn(async move {
        while let Ok(packet) = session.recv().await {
            let _ = session
                .send(packet, RakReliability::ReliableOrdered, RakPriority::Immediate)
                .await;
        }
    });
}
```

Bevy server (see [`bevy-raknet`](https://github.com/bedrock-crustaceans/raknet/tree/main/bevy-raknet) for complete examples):

```rust
app.add_plugins(RakServerPlugin)
    .insert_resource(RakServer::new(addr, |_| {})?)
    .add_systems(Update, (on_connect, echo));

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

### Development

```sh
cargo test --workspace --all-features
cargo bench -p raknet
cargo deny check
```

Fuzzing needs nightly Rust and [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz), and runs best on Linux:

```sh
cargo +nightly fuzz run session   # two sessions exchanging arbitrary datagrams and sends
cargo +nightly fuzz run server    # handshakes, bans and arbitrary datagrams from several peers
cargo +nightly fuzz run client    # a client fed arbitrary replies
```
