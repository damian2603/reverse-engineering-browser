# Windows Port Decisions

Architecture decisions are append-only. Supersede an entry with a new ADR; do not silently rewrite history.

## ADR-WIN-0001 — Dedicated `windows-port` branch

- **Date:** 2026-12-26
- **Status:** Accepted
- **Context:** The fork was identical to upstream `main` at `3928d9947b1ed11752d992c77c86f64e537eb5ea`. Windows work must not alter the source baseline.
- **Alternatives:** Work directly on `main`; branch from a different historical fork commit; use a WSL-only branch.
- **Decision:** Create `windows-port` from the exact fork `main` SHA. Keep `main` unchanged and use forward-only commits.
- **Trade-offs:** Port work needs explicit upstream comparison/refresh management.
- **Compatibility:** No existing source, protocol or release behavior changed.

## ADR-WIN-0002 — Native local IPC uses Windows Named Pipes

- **Date:** 2026-12-26
- **Status:** Accepted as the implementation direction; details remain subject to tested refinement.
- **Context:** Event broker and artifact receiver currently use authenticated local Unix stream sockets. The Windows port must retain local-only access, byte-stream semantics, bounded I/O and authenticated session identity.
- **Alternatives:** TCP loopback, Windows AF_UNIX sockets, Named Pipes.
- **Decision:** Use local Named Pipes with an explicit current-user DACL, `PIPE_REJECT_REMOTE_CLIENTS`, peer SID validation, the existing session/token hello and overlapped bounded I/O. Do not use TCP or LAN exposure.
- **Trade-offs:** Existing `int` file-descriptor APIs cannot safely represent 64-bit Win32 `HANDLE` values. Introduce a typed cross-platform connection/listener abstraction rather than casting handles or leaking Win32 handles into shared protocol code.
- **Compatibility:** Keep the existing 64-byte hello and event/artifact protocol formats unchanged initially. Pipe transport remains an implementation detail.

## ADR-WIN-0003 — Preserve protocol and evidence formats during platform migration

- **Date:** 2026-12-26
- **Status:** Accepted
- **Context:** Existing recordings and analysis consumers rely on versioned event, artifact, evidence and command contracts.
- **Alternatives:** Fork the wire formats for Windows; normalize platform differences in the backend; keep formats shared and port transport/storage beneath them.
- **Decision:** Preserve protocol versions and evidence bytes unless a demonstrated platform incompatibility requires a documented migration.
- **Trade-offs:** Windows transport and persistence adapters must reproduce current framing, timing, ordering, integrity and failure semantics.
- **Compatibility:** macOS recordings should remain readable by the Windows application and vice versa wherever the current formats are platform-independent.
