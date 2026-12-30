# Commands

- Test: `cargo test --all-targets`
- Lint: `cargo clippy --all-targets` (currently free of warnings, keep it so)
- Try the DNS benchmark and blockcheck on the real network: `cargo run -p blockcheck --example scan -- discord.com roblox.com`

# Conventions

- Commits: use Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `chore:`, `style:`, `test:`) with an imperative, lowercase subject, e.g. `feat: add category-based blockcheck probes`.
- The engine, blockcheck, DNS and the configuration file every app shares (`core-engine/src/config.rs`). No UI, and no OS paths: `load` and `save` take one. Blocked sites belong in `../quietbox-common/sites.toml`.
- Error messages stay in English. The apps translate them by matching their text (`crates/ui-slint/src/i18n.rs` in the desktop app), so rewording one breaks its translation.
- When changing packet or desync behaviour, check the zapret C source in `/home/slideglide/Belgeler/zapret/nfq/` (`desync.c`, `darkmagic.c`, `protocol.c`) instead of relying on memory.
- Comments: keep the ones that say *why* (DPI/ISP quirks, packet offsets, checksums, `// SAFETY:`). Do not narrate obvious code.

# Gotchas

- Do not run `cargo fmt`: the code does not follow rustfmt, and it would rewrite almost every file.
- The apps use this repo through git. Their CI and releases always build its newest pushed commit, so a breaking change here breaks them until they are adapted. Locally, run `cargo update core-engine quietbox-common` in the app.
- Saved user configs contain `Profile` and `Strategy`. Changing their serde format, or rejecting a flag that used to parse, makes existing configs fail to load.
- Older installed background services read the same config file, so keep existing keys and their meaning.
