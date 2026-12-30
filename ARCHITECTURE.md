# Architecture

This is the developer map of Merframe. It describes where things live, how data
flows, and what to touch for common changes. It is kept in the repository so it
moves with the code. When the structure changes, update this file in the same
commit. For build/run instructions see the [README](README.md).

## Overview

Merframe is a Rust workspace with a Tauri 2 desktop app:

```
crates/*          Rust library crates (game data, market, world state, logic)
app/src-tauri/    the desktop app binary: Tauri commands, runtime loops, overlays
app/              React + TypeScript front end (Vite, Tailwind, shadcn/ui)
specs/            generated JSON Schema of the Event Feed (committed)
fixtures/         captured EE.log / game data used by tests
research/         background material (e.g. the Portau network)
packaging/        Linux packaging for releases
```

Data flow, end to end:

```
Warframe (memory + EE.log)
  → wf-mem / wf-log / wf-scan        acquisition: process memory, log tailing, scan patterns
  → wf-inventory                     typed inventory model (Mongo-style structures)
  → wf-core                          the heart: SQLite store + all views/derivations
  → app/src-tauri (state + commands) Tauri app state, background loops, overlays, Event Feed
  → app/ (React)                     UI via Tauri IPC
```

External data (WFCD items, world state, warframe.market, Arbitration forecast)
enters through `wf-data`, `wf-worldstate` and `wf-market` and is cached in the
app data directory; see the Privacy section of the README for the exact list of
services.

## The crates

| Crate | Role |
| --- | --- |
| `wf-core` | All game logic and derived views: SQLite `Store` + `Core` facade, inventory views, mastery, foundry, rivens, relic planner, reset checklist, resources, stats, syndicates, price aggregation. Everything the UI displays is computed here. |
| `wf-mem` | Process memory access. Linux: `/proc/<pid>/mem` and `parse_maps`; Windows: ToolHelp/ReadProcessMemory. No game logic. |
| `wf-scan` | Pattern scanning and decoding of memory structures: inventory, relics, kiosk, trades, vendor shops, Portau state, dialogs. Contains `fake` test module for offline tests. |
| `wf-log` | `EE.log` parsing: line parser, event classification, tailing, dedup. Windows adds a `DbgWin` listener. |
| `wf-inventory` | The typed inventory model decoded from memory (equipment, upgrades, recipes, resets progress, riven fingerprints). Depends on `wf-mongo` for Mongo-style types. |
| `wf-mongo` | ObjectId / MongoDate primitives used by the memory structures. |
| `wf-data` | Static game data: items, relics, bounties, Nightwave, syndicates, Helminth table, star chart. Embedded defaults; `fetch` feature adds the WFCD download cache. |
| `wf-market` | warframe.market models and listing logic; `fetch` feature adds the HTTP/WS client, bulk price fetch and rate limiting. |
| `wf-worldstate` | Public world state (fissures, timers, alerts) and cycle arithmetic. |
| `wf-portau` | The Portau move adviser: the embedded neural network (see `research/portau/README.md`). |

Dependencies run strictly downward; `wf-core` does not know about Tauri and
none of the library crates depend on `app/src-tauri`.

## The Tauri layer (`app/src-tauri/src`)

- `lib.rs` — builder wiring: plugins, the navigation guard, `invoke_handler`
  and setup. `main.rs` is only the entry point.
- `state.rs` — `AppState`, the single shared state: settings, the `wf_core`
  `Core` (behind a `Mutex`), market caches, overlays, game status. Accessed via
  the poison-tolerant `lock`/`read`/`write` helpers. Front-end state is
  mirrored by the `publish_state` loop and consumed through `use-listen`.
- `settings.rs` — one big `Settings` struct, persisted with `tauri-plugin-store`;
  every settings tab has its section here, exposed to TS via `ts-rs` bindings.
- `commands/` — the Tauri IPC surface, one module per UI area
  (`app`, `world`, `arbitrations`, `market`, `trades`, `analytics`, `tabs`).
  Commands are thin: resolve `AppState` from the managed `AppStateCell`, then
  compute in `spawn_blocking` against `wf_core::Core` (see the `compute`
  helper in `commands/mod.rs`).
- `runtime/` — background loops that keep state fresh: attaching to the game
  (`attach.rs`, `game/`), the world state and market feeds (`feeds.rs`,
  `market_loop/`), reset checks (`../reset.rs`).
- `overlay/` — in-game overlay windows (relic rewards, rivens, Arbitration,
  Ducatering, Portau, larvling) with per-OS window plumbing.
- `event_feed.rs` — the optional axum HTTP server (SSE at `/events`), bound to
  localhost only, guarded by a Host-header check against DNS rebinding.
  Settings: `EventFeedSettings`. Schema: `specs/sse.schema.json`.
- `market.rs`, `market_bulk.rs`, `market_session.rs`, `auctions.rs` —
  warframe.market session, listing management, bulk price runs, riven auctions.
- `envelope.rs` — typed wrapper for events crossing to the front end /
  Event Feed (`AppEvent`, `CoreEventEnvelope`).

## The front end (`app/src`)

- `pages/` — one folder per tab in the app, mirroring the command modules
  (`world`, `foundry`, `mastery`, `market`, `arbitrations`, ... `settings`).
- `components/` — shared UI (tables, charts, filters, dialogs, overlays).
- `lib/bridge.ts` — the only place that talks Tauri IPC (`invoke`/`listen`).
  Everything else calls functions from `bridge.ts`.
- `stores/`, `hooks/` — Zustand stores and React hooks
  (`use-async-data`, `use-listen`, `use-inventory-view`, ...).
- `types/generated/` — TypeScript types generated from the Rust side with
  `ts-rs` (`pnpm types` in `app/`; committed so the web build needs no cargo).

## Conventions

- Lints: `clippy::all` is deny, `pedantic` warn; `unwrap`, `expect` and
  `panic` are denied workspace-wide (`Cargo.toml`). Handle errors via the
  crate's `Result`/`thiserror` types; in commands, map to `CommandError`.
- Types crossing to the front end are `#[derive(ts_rs::TS)]` behind the
  `bindings` feature; after changing one, run `pnpm types` in `app/` and
  commit the regenerated files (`pnpm types:check` verifies in CI).
- Event Feed payload types derive `schemars::JsonSchema` behind the `schema`
  feature; regenerate `specs/sse.schema.json` with `cargo generate-sse-spec`.
- Tests live next to the code (`#[cfg(test)]` modules) plus TS tests
  (`vitest`) next to their modules; `wf-log` and `wf-scan` use `fixtures/`.
- CI (`.github/workflows/ci.yml`) runs `cargo fmt --all --check`, clippy,
  `cargo test` and the pnpm build/test chain; keep the front end green with
  `pnpm biome check` in `app/`.
- Rust edition 2024, MSRV in `rust-toolchain.toml`; pnpm in `app/`.

## Where to make common changes

- **New UI tab / page**: add a module under `commands/`, register it in the
  `generate_handler!` list in `lib.rs`, compute in `wf-core`, expose types via
  `ts-rs`, then add `pages/<tab>/` and a sidebar entry (`sidebar.rs` /
  `app-sidebar.tsx`).
- **New derived view over inventory** (e.g. a planner): implement it in
  `wf-core` with unit tests, then surface it through a command. The UI layer
  should not contain game logic.
- **New data from memory**: pattern in `wf-scan`, model in `wf-inventory`
  (or `wf-core` if it is derived), loop wiring in `runtime/game/`.
- **New overlay**: `overlay/` module plus an entry in `overlay/mod.rs` and the
  settings section.
- **New external service**: client in the matching crate with a `fetch`
  feature gate; document it in the README Privacy list.
- **New Event Feed event**: add to `FeedEvent` in `event_feed.rs` (with the
  `schema` feature), forward it in `FeedEvent::forwarded`, regenerate the
  SSE spec, and document it in the feed settings page.

## Docs policy

All documentation lives in this repository and moves with the code. User-facing
guides that live in the upstream wiki are linked from the README but anything
needed to develop or extend Merframe belongs here and must be updated with the
change it describes.
