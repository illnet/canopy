# canopy

High-concurrency, cache-queue-TTL, key-routed HTTP/SSE offer relay daemon for Mach (`Lure`) tunnels. Drop-in Rust replacement for `tunmaster.ts` built on raw `hyper` 1.x (HTTP/1.1 + HTTP/2 tuned for Cloudflare connection reuse and large SSE pools).

## Design Highlights
- **Zero-lock key lookup**: `ArcSwapOption<KeyMap>` with identity-hashed `u64` `key_id` keys (wait-free reads on hot path).
- **64-way sharded routing & TTL cache**: O(1) per-key shard lookup, zero heap strings on hot path (`u64` key IDs, `[u8; 32]` offer IDs & SHA-256 fingerprints), bounded `mpsc(32)` per-agent queue (`try_send` → `429`), lazy + 5s periodic TTL pruning.
- **Cloudflare-ready HTTP/2 + HTTP/1.1**: `hyper-util` `auto::Builder` with `max_concurrent_streams=1024`, `16 KiB` per-stream window, `20s` HTTP/2 keepalive pings, `10s` SSE `: keepalive` heartbeats, and `SubscriptionGuard` eviction safety on reconnect waves.

## Endpoints (API v1)
- `GET /health` — `200 {"ready":true,"version":"0.1.0","api_version":1}` (or `503` before first key load)
- `POST /v1/offers` — `Authorization: Bearer <TUNMASTER_API_TOKEN>`, max 4 KiB JSON `{"token":"<64-hex>","key_id":"<16-hex>","tunnelIp":"<ip:port>","expires_at":<ms>}` → `202` / `400` / `401` / `404` / `409` / `429` / `503`
- `GET /v1/offers` — `Authorization: Bearer <16-hex key_id>:<64-hex secret>` → SSE stream (`event: offer`, `data: {"tunnelIp":"<ip:port>","token":"<64-hex>"}`)
- `GET /v1/agents` — `Authorization: Bearer <TUNMASTER_API_TOKEN>` → active agent presence list

## Environment Variables
| Variable | Fallback | Default | Description |
|---|---|---|---|
| `CANOPY_HOST` | `TUNMASTER_HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | Bind IP |
| `CANOPY_PORT` | `TUNMASTER_PORT` | `3002` | Bind port |
| `CANOPY_API_TOKEN` | `TUNMASTER_API_TOKEN` | *(required)* | Shared Mach/Luru Bearer token |
| `CANOPY_CONFIG_URL` | `LURU_TUNMASTER_CONFIG_URL` | — | Luru key-feed URL (`GET /api/internal/tunmaster/config`) |
| `CANOPY_CONFIG_TOKEN` | `LURU_TUNMASTER_TOKEN` | — | Bearer token for key-feed URL |
| `CANOPY_KEYS_FILE` | `TUNMASTER_KEYS_FILE` | — | Alternative static JSON key snapshot file (polled every 5s) |

## Build & Docker (linux/amd64)
```bash
cargo test
cargo build --release
docker build --platform linux/amd64 -t canopy:latest .
```
