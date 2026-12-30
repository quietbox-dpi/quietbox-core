# quietbox-core

English · [Türkçe](README.tr.md) · [Русский](README.ru.md)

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

- This repo: the engine, and the configuration file the apps share.
- [quietbox-common](https://github.com/quietbox-dpi/quietbox-common): the blocked sites to test, one TOML file.
- The app repos: UI, background service, firewall rules.

## Build and test

    cargo test
    cargo clippy --all-targets -- -D warnings

To try the DNS benchmark and blockcheck on your own connection (no root needed):

    cargo run -p blockcheck --example scan -- discord.com roblox.com

## Notes

- The apps' CI and releases build the newest pushed commit of this repo. Nothing to bump there.
- `Config`, `Profile` and `Strategy` are users' config files. Renaming a key, or rejecting a flag that used to parse,
  breaks existing ones.
- The apps translate error messages by matching their text, so rewording one here breaks its translation there.
- Don't run `cargo fmt`, it would rewrite almost every file.
