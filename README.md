# quietbox-core

The engine behind quietbox, a tool for getting past DPI-based site blocking. A
Rust workspace of three library crates, with no UI and nothing
platform-specific.

- `core-engine`: builds the split, fake and otherwise altered TCP and UDP (QUIC)
  packets that confuse DPI boxes. Option names follow [zapret](https://github.com/bol-van/zapret);
  the implementation is our own. Also has a proxy mode that works on streams
  instead of packets.
- `dns-resolver`: DNS over HTTPS, TLS and plain UDP/TCP, a local stub, and a
  benchmark that spots poisoned answers.
- `blockcheck`: finds out which sites are blocked and which strategy opens them
  fastest.

## What goes where

- This repo: the engine only. It is stateless: no config files, no OS paths, no
  country presets, no user settings.
- [quietbox-common](https://github.com/quietbox-dpi/quietbox-common): the config
  format and the list of sites to test.
- [quietbox-desktop](https://github.com/quietbox-dpi/quietbox-desktop): the
  Linux app, the background service, firewall rules and packet queue.

## Build and test

    cargo build
    cargo test
    cargo clippy --all-targets -- -D warnings

To try the DNS benchmark and blockcheck on your own connection (no root needed):

    cargo run -p blockcheck --example scan -- discord.com roblox.com

## Notes

- The other repos pull this one in through git and pin it in their `Cargo.lock`.
  They see a change only after it is pushed and they run `cargo update`.
- `Profile` and `Strategy` are saved in users' config files. Changing how they
  serialize, or rejecting a flag that used to parse, breaks existing configs.
- The desktop app translates error messages by matching their text, so rewording
  one here breaks its translation there.
- The code is not formatted with rustfmt. Running `cargo fmt` rewrites almost
  every file.
