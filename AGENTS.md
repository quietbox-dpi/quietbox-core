# Commands

- Test: `cargo test --all-targets`
- Lint: `cargo clippy --all-targets` (currently free of warnings, keep it so)
- Try the DNS benchmark and blockcheck on the real network: `cargo run -p blockcheck --example scan -- discord.com roblox.com`

# Conventions

- Commits: use Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `chore:`, `style:`, `test:`) with an imperative, lowercase subject, e.g. `feat: add category-based blockcheck probes` or `refactor: extract shared config to quietbox-common`.
- Stateless engine only. No country or category presets, user toggles, disk I/O or OS config paths: presets and the config schema belong in `../quietbox-common`, paths in the apps.
- Error messages stay in English. The desktop app translates them by matching their text (`crates/ui-slint/src/turkish.rs` there), so rewording one breaks its translation.
- When changing packet or desync behaviour, check the zapret C source in `/home/slideglide/Belgeler/zapret/nfq/` (`desync.c`, `darkmagic.c`, `protocol.c`) instead of relying on memory.
- Comments: keep the ones that say *why* (DPI/ISP quirks, packet offsets, checksums, `// SAFETY:`). Do not narrate obvious code.

# Gotchas

- Do not run `cargo fmt`: the code does not follow rustfmt, and it would rewrite almost every file.
- `quietbox-common` and the app repos use this repo through git, pinned in their `Cargo.lock`. They see a change only after it is pushed and `cargo update` is run there, so say so when a public API change breaks them.
- Saved user configs contain `Profile` and `Strategy`. Changing their serde format, or rejecting a flag that used to parse, makes existing configs fail to load.
