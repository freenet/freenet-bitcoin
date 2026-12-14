# Epoch-Sharded Block History & Anti-Pre-Mining Beacon (`BitcoinHistoryContract`)

`BitcoinHistoryContract` exposes multi-week to multi-year Bitcoin block-hash
history on Freenet as fixed-size, difficulty-epoch shards (`2,016` blocks per
shard, ~77 KiB each), readable by any application with **no Ghost Key or
credential**.

This document explains **why** it exists, **how** it scales from 14 days to 30,
60, or 365+ days with zero contract re-keys, and **exact wire details** so any
developer or AI coding agent can integrate a reader or extend the horizon
without guesswork.

---

## 1. Why this exists (problem & motivating use cases)

Decentralized Freenet applications often use client-side Proof-of-Work (PoW) as
a permissionless anti-spam and community-signalling primitive (for example,
Fora's 12-day community PoW signals and 30-day public directory activity
rankings).

Without an unpredictable external entropy source, PoW over deterministic future
epochs is vulnerable to **pre-mining attacks**: an adversary with modest
hardware can pre-compute valid PoW ballots days or weeks before an epoch opens,
then flood the contract in one burst.

Bitcoin mainnet block hashes solve this cleanly: no attacker can predict a
future Bitcoin block hash before it is mined, and every client can verify that
a ballot commits to a real block hash mined during the relevant window.

### Why `BitcoinTipContract` alone is not enough

`BitcoinTipContract` retains the highest `TIP_RETAIN = 64` blocks (~10.5 hours
on mainnet) and weighs ~13 KiB. That is ideal for payment confirmation depth and
an instant first screen, but too short for multi-day or multi-week PoW windows:

* A new user (or a returning user who was offline for >10.5 hours) receives
  only the latest 64 blocks from `BitcoinTipContract`.
* Any legitimate vote anchored to a block mined 24 hours ago is outside those
  64 blocks, so a strict verifier would discard valid votes and diverge from
  peers that happened to stay online.

### Why 5,184+ blocks (not 4,320) for 30 real calendar days

Bitcoin targets 144 blocks/day (`30 * 144 = 4,320` nominal blocks in 30 days),
but real block intervals fluctuate between difficulty retargets (every 2,016
blocks):

* **Slower blocks** produce *fewer* blocks in 30 days, so a fixed block count
  covers *more* than 30 days (safe).
* **Faster blocks** during sustained hashrate growth (e.g., 8.3–9.0 min/block
  across two retargets) can produce **4,700–5,100 blocks** in 30 real days.

Adding a ~20% fast-block margin (`36 * 144 = 5,184` blocks) ensures 30 full
real calendar days are always covered.

---

## 2. Why epoch sharding (`2,016` blocks/shard) instead of a larger tip contract

Raising `TIP_RETAIN` inside `freenet-bitcoin-common` would have three drawbacks:

1. **Re-keying existing contracts:** editing `common/` re-keys both
   `BitcoinAddressContract` and `BitcoinTipContract`.
2. **Bloating payment readers:** wallets and stores (like Harvest) that only
   need the latest tip and 6–64 confirmations would pay 200 KiB–1 MiB and
   thousands of WASM Ed25519 verifications instead of ~13 KiB / 64 verifications.
3. **Fixed ceiling:** hardcoding 5,184 blocks would still fail the next app
   needing 60, 90, or 365 days.

Instead, `BitcoinHistoryContract` mirrors `BitcoinAddressContract`'s sharding
pattern:

* **One shard per Bitcoin difficulty epoch:** `epoch = height / 2016`, covering
  `[epoch * 2016 .. (epoch + 1) * 2016)`.
* **36 signed segments of 56 blocks per shard** (`36 * 56 = 2,016` exact):
  * Each block packs `hash (32B, internal LE) || block_time (4B, u32 LE)` = 36
    bytes inside one CBOR byte string (`entries`).
  * **1 Ed25519 signature per 56-block segment** (36 verifications per full
    shard in WASM).
  * **~77 KiB** per completed 14-day shard; **~2.1 KiB** delta for a new live
    block; **~850 bytes** anti-entropy summary.
* **Immutable once complete, zero pruning:** completed past shards never change
  and never prune — eliminating retention-horizon edge cases and letting
  readers cache historical shards permanently.
* **Arbitrary horizon via one bridge config knob (`history_epochs`):**

| Target real-time horizon | Recommended `history_epochs` | Shards read | Min–max blocks covered | Total size (immutable + live) |
| --- | --- | --- | --- | --- |
| **14 real days** | `2` | `E, E-1` | 2,017 – 4,032 | ~154 KiB |
| **30+ real days (default, >= 5,184 blocks)** | **`4`** *(default)* | `E .. E-3` | **6,049 – 8,064** | ~308 KiB *(3 immutable)* |
| **60+ real days (>= 10,368 blocks)** | `7` *(or `6`)* | `E .. E-6` | **12,097 – 14,112** | ~539 KiB *(6 immutable)* |
| **90+ real days** | `8` | `E .. E-7` | 14,113 – 16,128 | ~616 KiB *(7 immutable)* |
| **1 full year (365 days)** | `28` | `E .. E-27` | 54,433 – 56,448 | ~2.1 MiB *(27 immutable)* |

Changing `history_epochs` in `/etc/bitcoin-freenet-bridge.toml` requires **zero
contract code changes, zero WASM rebuild, zero re-key**, and adds **zero bytes**
to readers that only subscribe to 2 or 4 shards.

---

## 3. Exact wire protocol & offline client discovery

A reader needs **only the trusted bridge's 32-byte Ed25519 public key**
(`BridgeId`) — no Ghost Key, no hardcoded contract key, and no WASM bundle.

### Step 1 — Resolve the generation pointer (`freenet-migrate`)

* Frozen pointer contract code hash:
  `8wnAPaSRY1oYZCz723fdwK6BgzL6q8ozP3buVovXnt6v`
* Pointer `app_id`: `b"freenet-bitcoin.history"` (wire constant in
  `freenet-bitcoin-generation::Artifact::History`)
* Pointer parameters: `bridge_pubkey_32_bytes || b"freenet-bitcoin.history"`
* Pointer `ContractInstanceId`: `BLAKE3(pointer_code_hash_32 || pointer_params)`
* Verify the 100-byte `PointerRecord` (`version_be(4) || code_hash(32) ||
  ed25519_sig(64)`) over `b"freenet-pointer/state-v1" || pointer_params ||
  version_be || code_hash` under `bridge_pubkey`.
* Result: `history_code_hash: [u8; 32]`.

### Step 2 — Derive the epoch shard contract IDs offline

Given the current `tip_height` (from `BitcoinTipContract`):

```text
cur_epoch = tip_height / 2016
epochs_needed = [cur_epoch, cur_epoch - 1, ..., cur_epoch - (N - 1)]
```

For each `epoch`, encode `BitcoinHistoryParameters` as CBOR:

```rust
pub struct BitcoinHistoryParameters {
    pub network: BitcoinNetwork,      // e.g. BitcoinNetwork::Bitcoin
    pub trusted_bridges: Vec<BridgeId>, // each BridgeId is a 32-byte CBOR byte string
    pub epoch: u32,
}
```

Then compute:

```text
shard_instance_id = BLAKE3(history_code_hash || CBOR(BitcoinHistoryParameters))
```

### Step 3 — Fetch, verify, and unpack segments

Each shard stores `BitcoinHistoryStateV1` in canonical CBOR:

```rust
pub struct BitcoinHistoryStateV1 {
    pub segments: BTreeMap<u16, SignedHistorySegment>, // keys 0..36
}

pub struct SignedHistorySegment {
    pub bridge: BridgeId,    // 32-byte CBOR byte string
    pub body_cbor: ByteBuf,  // CBOR byte string of HistorySegmentBody
    pub signature: ByteBuf,  // 64-byte CBOR byte string (Ed25519)
}

pub struct HistorySegmentBody {
    pub network: BitcoinNetwork,
    pub epoch: u32,
    pub segment: u16,        // 0..36
    pub as_of_height: u32,   // bridge tip height when signed (>= last block height)
    pub count: u16,          // 1..=56 contiguous blocks
    pub entries: ByteBuf,    // count * 36 bytes
}
```

For each `(slot, seg)`:

1. Confirm `seg.bridge` is in `trusted_bridges`.
2. Verify Ed25519 `seg.signature` over
   `b"freenet-bitcoin/history-segment/v1\0" || seg.body_cbor`.
3. Decode `body: HistorySegmentBody` from `seg.body_cbor` and verify
   `body.network == params.network`, `body.epoch == params.epoch`,
   `body.segment == slot < 36`, `1 <= body.count <= 56`,
   `body.entries.len() == body.count * 36`, and
   `body.as_of_height >= epoch * 2016 + slot * 56 + body.count - 1`.
4. For `i in 0..body.count`:
   * `height = epoch * 2016 + slot * 56 + i`
   * `hash_le = body.entries[i * 36 .. i * 36 + 32]` (internal Bitcoin byte
     order; reverse for block-explorer display hex)
   * `block_time = u32::from_le_bytes(body.entries[i * 36 + 32 .. i * 36 + 36])`

### Step 4 — Recommended application anchoring & fail-open pattern

* **Anchor to `tip - 2` (reorg safety):** when minting a new PoW ballot or
  nonce, commit to the block at `tip_height - 2` so normal 1-block Bitcoin
  reorgs never orphan fresh honest votes.
* **Domain-separate commitments:** derive tags as
  `BLAKE3(app_domain || scope || epoch_or_day || block_hash_le)` so ballots
  cannot be replayed across apps, scopes, or epochs.
* **Fail open if the bridge is offline or stale:** if the latest verified block
  is older than your freshness bound (e.g., 6 hours) or no shards have synced,
  fall back to standard CSPRNG salts and count unanchored ballots rather than
  locking users out.

---

## 4. CRDT merge & anti-entropy properties

* **No pruning:** every shard covers a fixed height range `[epoch*2016 ..
  (epoch+1)*2016)`, so retention-horizon loops cannot occur.
* **Deterministic reorg resolution:** at each segment slot `0..36`, competing
  segments are ordered by `SegmentRank { as_of_height, count, digest16 }`
  (highest wins), followed by full-bytes tie-breaking — provably associative,
  commutative, and idempotent.
* **Minimal deltas:** `HistorySummary` maps `slot -> SegmentRank` (~850 bytes
  for a full epoch). `delta` sends only segments strictly ahead of the peer
  (`~2.1 KiB` per new block; `0` bytes once converged or complete).

---

## 5. Bridge configuration & pruned-node operation

In `/etc/bitcoin-freenet-bridge.toml`, each `[[networks]]` entry supports:

```toml
[[networks]]
network = "Bitcoin"
rpc_url = "http://127.0.0.1:8332"
rpc_cookie_path = "/run/bitcoind-mainnet/rpc.cookie"
# Default: 4 epochs (6,049..=8,064 blocks, guaranteeing >= 5,184 blocks / 30+ real days).
# Set to 6 or 7 for 60+ real days, 28 for ~1 year, or 0 to disable.
history_epochs = 4
```

* **Pruned Bitcoin Core compatible:** the bridge reads only `getblockhash` and
  `getblockheader`, which Bitcoin Core serves from its block-header index back
  to block 0 even with `prune=550` and no `txindex`.
* **Non-blocking backfill:** at most one epoch shard is published per
  observation round (newest epoch first), so even a large `history_epochs`
  never stalls payment or tip observation. Once caught up, steady-state cost is
  zero RPC calls until a new block arrives, and one ~2.1 KiB segment update
  every ~10 minutes.

---

## 6. Trust boundaries

`BitcoinHistoryContract` shares the exact trust boundary documented in
[trust-boundaries.md](trust-boundaries.md): the bridge key in
`trusted_bridges` is trusted to report honest Bitcoin block hashes and
timestamps. Readers that want redundancy across independent operators can
follow multiple bridges' pointers and require agreement or union their verified
block sets.
