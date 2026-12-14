//! Epoch-sharded Bitcoin block-hash history for Freenet applications.
//!
//! # Why this is a separate contract from `BitcoinTipContract`
//!
//! `BitcoinTipContract` retains the highest [`freenet_bitcoin_common::TIP_RETAIN`]
//! (64) blocks (~10.5 hours on mainnet), which is ideal for payment confirmation
//! depth and a lightweight first screen (~13 KiB).
//!
//! Applications that use Bitcoin block hashes as an **anti-pre-mining entropy
//! beacon** (for example, PoW-weighted community signals over 12-day windows or
//! 30-day public directory rankings, or longer 60–365 day audit windows) need
//! thousands of historical block hashes so that a cold-starting client can
//! verify votes cast days or weeks earlier without ever having been online when
//! those blocks were mined.
//!
//! Putting 5,184+ blocks inside `BitcoinTipContract` would:
//!
//! 1. bloat every payment/wallet reader from ~13 KiB to hundreds of kilobytes
//!    or >1 MiB;
//! 2. require modifying `freenet-bitcoin-common`, which re-keys both
//!    `BitcoinAddressContract` and `BitcoinTipContract`; and
//! 3. still bake a single hard ceiling into the contract, failing the next
//!    application that needs 60 or 180 days.
//!
//! # Epoch sharding (`2,016` blocks per shard = 1 Bitcoin difficulty epoch)
//!
//! Each contract instance covers one fixed Bitcoin difficulty epoch:
//! `[epoch * 2016 .. (epoch + 1) * 2016)`.
//!
//! * **Bounded & immutable once complete:** a completed epoch never prunes and
//!   never changes, so anti-entropy deltas are 0 bytes forever and readers
//!   cache past epochs once.
//! * **Compact & fast in WASM:** each 2,016-block epoch is partitioned into 36
//!   segments of 56 blocks (`36 * 56 == 2,016`). Each segment packs
//!   `(block_hash[32] || block_time_le[4])` (36 bytes/block) under one Ed25519
//!   bridge signature. A full shard is ~77 KiB and verifies only 36 signatures
//!   in WASM; a live new block updates a single ~2.1 KiB segment.
//! * **Arbitrary horizon with zero re-key:** a bridge defaults to publishing
//!   [`DEFAULT_HISTORY_EPOCHS`] (4) shards (`E`, `E-1`, `E-2`, `E-3`), which
//!   covers **6,049–8,064 blocks** (42–56 nominal days — always exceeding
//!   5,184 blocks / 30 real calendar days even during sustained +20% fast-block
//!   periods before difficulty retargets). Applications or operators needing
//!   60, 90, or 365 days simply raise `history_epochs` in bridge config and
//!   read more shards, with zero contract changes and zero extra cost to
//!   readers that only need 2 or 4 epochs.
//!
//! # Trust boundary
//!
//! Identical to `BitcoinTipContract`: readers choose `trusted_bridges` in
//! [`BitcoinHistoryParameters`], and every segment is Ed25519-signed by a
//! listed bridge. This crate lives outside `freenet-bitcoin-common` so adding
//! or evolving it never re-keys `BitcoinAddressContract` or
//! `BitcoinTipContract`.

#![deny(unsafe_code)]

use core::cmp::Ordering;
use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use freenet_bitcoin_common::{
    from_cbor, to_cbor, BitcoinNetwork, BlockAnchor, BlockHash, BridgeId,
};
use serde::{Deserialize, Serialize};

pub mod bytes;

pub use bytes::{ByteBuf, Digest16};

/// Blocks per history contract shard: one Bitcoin difficulty retarget epoch
/// (~14 nominal days on mainnet).
pub const EPOCH_BLOCKS: u32 = 2_016;

/// Blocks per signed segment inside an epoch shard.
///
/// Divides [`EPOCH_BLOCKS`] evenly (`2016 / 56 == 36`), so every epoch has
/// identically sized segments with no ragged tail.
pub const SEGMENT_BLOCKS: u32 = 56;

/// Number of segments in one complete epoch shard (`2016 / 56`).
pub const SEGMENTS_PER_EPOCH: u16 = (EPOCH_BLOCKS / SEGMENT_BLOCKS) as u16;

/// Packed byte width per block inside [`HistorySegmentBody::entries`]:
/// `block_hash (32 bytes, internal LE) || block_time (4 bytes, u32 LE)`.
pub const ENTRY_BYTES: usize = 36;

/// Hard serialized CBOR state cap for one epoch shard.
///
/// A complete 36-segment shard encodes to ~77 KiB; 256 KiB leaves ample
/// headroom for CBOR metadata while rejecting oversized payloads early.
pub const MAX_STATE_BYTES: usize = 256 * 1024;

/// Default number of epoch shards published by a bridge (`E`, `E-1`, `E-2`,
/// `E-3`).
///
/// At the start of a new epoch (`1` block in `E`), 4 epochs cover
/// `1 + 3 * 2016 = 6,049` blocks (up to `8,064` at epoch end), guaranteeing
/// **>= 5,184 blocks** (~36 nominal days) at all times — enough to cover a
/// full 30 real calendar days even when hashrate growth pushes block intervals
/// ~15–20% faster than 10 minutes.
pub const DEFAULT_HISTORY_EPOCHS: u32 = 4;

/// Domain-separation prefix for Ed25519 signatures over [`HistorySegmentBody`]
/// CBOR bytes. Wire commitment — never alter.
pub const HISTORY_SEGMENT_DOMAIN: &[u8] = b"freenet-bitcoin/history-segment/v1\0";

/// Domain-separation prefix for 16-byte segment fingerprints.
const SEGMENT_DIGEST_DOMAIN: &[u8] = b"freenet-bitcoin/history-segment-digest/v1\0";

/// Epoch index (`0`-based) containing `height`.
pub const fn epoch_for_height(height: u32) -> u32 {
    height / EPOCH_BLOCKS
}

/// Segment index (`0..SEGMENTS_PER_EPOCH`) within its epoch for `height`.
pub const fn segment_for_height(height: u32) -> u16 {
    ((height % EPOCH_BLOCKS) / SEGMENT_BLOCKS) as u16
}

/// First block height belonging to `epoch`.
pub const fn epoch_start_height(epoch: u32) -> Option<u32> {
    epoch.checked_mul(EPOCH_BLOCKS)
}

/// First block height belonging to `(epoch, segment)`.
pub const fn segment_start_height(epoch: u32, segment: u16) -> Option<u32> {
    if segment >= SEGMENTS_PER_EPOCH {
        return None;
    }
    let base = match epoch_start_height(epoch) {
        Some(b) => b,
        None => return None,
    };
    base.checked_add((segment as u32) * SEGMENT_BLOCKS)
}

/// Parameters identifying one `BitcoinHistoryContract` epoch shard.
///
/// Offline address derivation (matching `BitcoinAddressContract` and
/// `BitcoinTipContract`):
/// `BLAKE3(history_code_hash || CBOR(BitcoinHistoryParameters))`, where
/// `history_code_hash` is resolved from the bridge's `freenet-migrate` pointer
/// for `app_id = b"freenet-bitcoin.history"`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct BitcoinHistoryParameters {
    pub network: BitcoinNetwork,
    pub trusted_bridges: Vec<BridgeId>,
    /// 0-based Bitcoin difficulty epoch (`height / 2016`).
    pub epoch: u32,
}

impl BitcoinHistoryParameters {
    pub fn trusts(&self, bridge: &BridgeId) -> bool {
        self.trusted_bridges.contains(bridge)
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.trusted_bridges.is_empty() {
            return Err("trusted_bridges must not be empty".to_string());
        }
        if epoch_start_height(self.epoch)
            .and_then(|start| start.checked_add(EPOCH_BLOCKS - 1))
            .is_none()
        {
            return Err(format!("epoch {} overflows u32 block height", self.epoch));
        }
        Ok(())
    }
}

/// Compact per-block record stored in a history segment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HistoryBlockEntry {
    /// Block hash in internal (little-endian) byte order, matching
    /// [`BlockHash`] in `freenet-bitcoin-common`.
    pub hash: BlockHash,
    /// Block header timestamp (Unix seconds, u32).
    pub block_time: u32,
}

/// Signed payload for one segment of up to [`SEGMENT_BLOCKS`] (56) contiguous
/// blocks inside an epoch shard.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct HistorySegmentBody {
    pub network: BitcoinNetwork,
    pub epoch: u32,
    /// Segment index `0..36` within `epoch`.
    pub segment: u16,
    /// The signing bridge's best-chain tip height at signing time.
    ///
    /// Orders both partial-segment growth (as new blocks arrive in the active
    /// segment) and reorg replacements (a newer assertion at a higher chain
    /// position supersedes an earlier one).
    pub as_of_height: u32,
    /// Number of contiguous blocks encoded in `entries` (`1..=56`), starting
    /// at `epoch * 2016 + segment * 56`.
    pub count: u16,
    /// Packed `count * 36` bytes: for each `i in 0..count`,
    /// `hash.0 (32B) || block_time.to_le_bytes() (4B)`.
    pub entries: ByteBuf,
}

impl HistorySegmentBody {
    /// Build a segment body from contiguous block entries starting at
    /// `segment_start_height(epoch, segment)`.
    pub fn from_entries(
        network: BitcoinNetwork,
        epoch: u32,
        segment: u16,
        as_of_height: u32,
        blocks: &[HistoryBlockEntry],
    ) -> Result<Self, String> {
        if segment >= SEGMENTS_PER_EPOCH {
            return Err(format!(
                "segment {segment} out of range 0..{SEGMENTS_PER_EPOCH}"
            ));
        }
        if blocks.is_empty() || blocks.len() > SEGMENT_BLOCKS as usize {
            return Err(format!(
                "segment block count {} out of range 1..={SEGMENT_BLOCKS}",
                blocks.len()
            ));
        }
        let start = segment_start_height(epoch, segment)
            .ok_or_else(|| format!("epoch {epoch} segment {segment} overflows u32"))?;
        let last_height = start
            .checked_add((blocks.len() as u32) - 1)
            .ok_or_else(|| "segment end height overflows u32".to_string())?;
        if as_of_height < last_height {
            return Err(format!(
                "as_of_height {as_of_height} cannot be below segment last height {last_height}"
            ));
        }
        let mut raw = Vec::with_capacity(blocks.len() * ENTRY_BYTES);
        for blk in blocks {
            raw.extend_from_slice(&blk.hash.0);
            raw.extend_from_slice(&blk.block_time.to_le_bytes());
        }
        Ok(Self {
            network,
            epoch,
            segment,
            as_of_height,
            count: blocks.len() as u16,
            entries: ByteBuf(raw),
        })
    }

    /// First block height covered by this segment.
    pub fn start_height(&self) -> Option<u32> {
        segment_start_height(self.epoch, self.segment)
    }

    /// Last block height covered by this segment (inclusive).
    pub fn end_height(&self) -> Option<u32> {
        if self.count == 0 {
            return None;
        }
        self.start_height()?.checked_add(u32::from(self.count) - 1)
    }

    /// Look up one block at `height`, returning `None` if outside this segment.
    pub fn block_at(&self, height: u32) -> Option<HistoryBlockEntry> {
        let start = self.start_height()?;
        let offset = height.checked_sub(start)?;
        if offset >= u32::from(self.count) {
            return None;
        }
        let byte_off = (offset as usize).checked_mul(ENTRY_BYTES)?;
        let slice = self.entries.0.get(byte_off..byte_off + ENTRY_BYTES)?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&slice[..32]);
        let block_time = u32::from_le_bytes([slice[32], slice[33], slice[34], slice[35]]);
        Some(HistoryBlockEntry {
            hash: BlockHash(hash),
            block_time,
        })
    }

    /// Iterate `(height, HistoryBlockEntry)` in ascending height order.
    pub fn iter_blocks(&self) -> impl Iterator<Item = (u32, HistoryBlockEntry)> + '_ {
        let start = self.start_height().unwrap_or(0);
        let count = usize::from(self.count);
        (0..count).filter_map(move |i| {
            let h = start.checked_add(i as u32)?;
            Some((h, self.block_at(h)?))
        })
    }

    /// Validate structural invariants against `params`.
    pub fn verify_against(&self, params: &BitcoinHistoryParameters) -> Result<(), String> {
        if self.network != params.network {
            return Err(format!(
                "segment network {:?} does not match contract {:?}",
                self.network, params.network
            ));
        }
        if self.epoch != params.epoch {
            return Err(format!(
                "segment epoch {} does not match contract {}",
                self.epoch, params.epoch
            ));
        }
        if self.segment >= SEGMENTS_PER_EPOCH {
            return Err(format!(
                "segment index {} >= {SEGMENTS_PER_EPOCH}",
                self.segment
            ));
        }
        if self.count == 0 || u32::from(self.count) > SEGMENT_BLOCKS {
            return Err(format!(
                "segment count {} out of range 1..={SEGMENT_BLOCKS}",
                self.count
            ));
        }
        let expected_len = usize::from(self.count) * ENTRY_BYTES;
        if self.entries.0.len() != expected_len {
            return Err(format!(
                "segment entries length {} != expected {expected_len}",
                self.entries.0.len()
            ));
        }
        let last_height = self
            .end_height()
            .ok_or_else(|| "segment height overflows u32".to_string())?;
        if self.as_of_height < last_height {
            return Err(format!(
                "segment as_of_height {} < last covered height {last_height}",
                self.as_of_height
            ));
        }
        Ok(())
    }
}

/// Bridge-signed envelope carrying one [`HistorySegmentBody`].
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SignedHistorySegment {
    pub bridge: BridgeId,
    /// Canonical CBOR bytes of [`HistorySegmentBody`]. Kept raw so signature
    /// verification never depends on re-serialization.
    pub body_cbor: ByteBuf,
    /// 64-byte Ed25519 signature over `HISTORY_SEGMENT_DOMAIN || body_cbor`.
    pub signature: ByteBuf,
}

impl SignedHistorySegment {
    /// Sign a [`HistorySegmentBody`] with the bridge's Ed25519 signing key.
    pub fn sign(key: &SigningKey, body: &HistorySegmentBody) -> Result<Self, String> {
        let body_cbor = to_cbor(body)?;
        let mut msg = Vec::with_capacity(HISTORY_SEGMENT_DOMAIN.len() + body_cbor.len());
        msg.extend_from_slice(HISTORY_SEGMENT_DOMAIN);
        msg.extend_from_slice(&body_cbor);
        let sig = key.sign(&msg);
        Ok(Self {
            bridge: BridgeId(key.verifying_key().to_bytes()),
            body_cbor: ByteBuf(body_cbor),
            signature: ByteBuf(sig.to_bytes().to_vec()),
        })
    }

    /// Decode the inner [`HistorySegmentBody`] without re-verifying the
    /// signature. Prefer [`Self::verify`] on untrusted bytes.
    pub fn body(&self) -> Result<HistorySegmentBody, String> {
        from_cbor(&self.body_cbor.0)
    }

    /// Cryptographically verify bridge trust, Ed25519 signature, and payload
    /// invariants against `params`, returning the decoded body.
    pub fn verify(&self, params: &BitcoinHistoryParameters) -> Result<HistorySegmentBody, String> {
        if !params.trusts(&self.bridge) {
            return Err(format!(
                "history segment signed by untrusted bridge {}",
                self.bridge.to_bs58()
            ));
        }
        let sig_bytes: [u8; 64] =
            self.signature.0.as_slice().try_into().map_err(|_| {
                format!("signature must be 64 bytes, got {}", self.signature.0.len())
            })?;
        let vk = VerifyingKey::from_bytes(&self.bridge.0)
            .map_err(|e| format!("invalid bridge verifying key: {e}"))?;
        let mut msg = Vec::with_capacity(HISTORY_SEGMENT_DOMAIN.len() + self.body_cbor.0.len());
        msg.extend_from_slice(HISTORY_SEGMENT_DOMAIN);
        msg.extend_from_slice(&self.body_cbor.0);
        vk.verify(&msg, &Signature::from_bytes(&sig_bytes))
            .map_err(|e| format!("history segment signature invalid: {e}"))?;

        let body: HistorySegmentBody = from_cbor(&self.body_cbor.0)?;
        body.verify_against(params)?;
        Ok(body)
    }

    /// 16-byte BLAKE3 fingerprint over the full signed envelope.
    pub fn digest(&self) -> Digest16 {
        let mut h = blake3::Hasher::new();
        h.update(SEGMENT_DIGEST_DOMAIN);
        h.update(&self.bridge.0);
        h.update(&(self.body_cbor.0.len() as u32).to_le_bytes());
        h.update(&self.body_cbor.0);
        h.update(&(self.signature.0.len() as u32).to_le_bytes());
        h.update(&self.signature.0);
        let full = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full.as_bytes()[..16]);
        Digest16(out)
    }

    /// Deterministic rank used by both `merge` and `summarize`/`delta` so that
    /// strictly newer segments always win and stale segments are never re-sent.
    pub fn rank(&self, body: &HistorySegmentBody) -> SegmentRank {
        SegmentRank {
            as_of_height: body.as_of_height,
            count: body.count,
            digest: self.digest(),
        }
    }
}

/// Total order rank of a segment at one slot (`greater` wins).
///
/// 1. Higher `as_of_height` wins (newer chain tip: partial segment growth or
///    reorg replacement).
/// 2. Higher `count` wins (at equal `as_of_height`, the fuller segment wins).
/// 3. Higher 128-bit `digest` breaks any remaining tie identically on every
///    peer.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct SegmentRank {
    #[serde(rename = "h")]
    pub as_of_height: u32,
    #[serde(rename = "c")]
    pub count: u16,
    #[serde(rename = "d")]
    pub digest: Digest16,
}

fn segment_precedence(
    a: &SignedHistorySegment,
    a_body: &HistorySegmentBody,
    b: &SignedHistorySegment,
    b_body: &HistorySegmentBody,
) -> Ordering {
    a.rank(a_body)
        .cmp(&b.rank(b_body))
        .then_with(|| a.bridge.cmp(&b.bridge))
        .then_with(|| a.body_cbor.cmp(&b.body_cbor))
        .then_with(|| a.signature.cmp(&b.signature))
}

/// Compact summary exchanged during Freenet anti-entropy reconciliation.
///
/// A full 36-segment epoch summarizes to ~850 bytes (~1% of the ~77 KiB state)
/// and identifies every missing or superseded segment in one round trip.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct HistorySummary {
    pub segments: BTreeMap<u16, SegmentRank>,
}

/// Incremental delta carrying only segments newer than what the peer holds.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct HistoryDelta {
    pub segments: Vec<SignedHistorySegment>,
}

impl HistoryDelta {
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }
}

/// State of one `BitcoinHistoryContract` epoch shard.
///
/// Every map is a `BTreeMap` so identical logical state serializes to identical
/// CBOR bytes on every Freenet peer.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct BitcoinHistoryStateV1 {
    /// Keyed by segment index `0..36` within `params.epoch`.
    pub segments: BTreeMap<u16, SignedHistorySegment>,
}

impl BitcoinHistoryStateV1 {
    /// Decode CBOR and verify that `bytes` is the canonical encoding of this
    /// state (one logical state, one byte representation).
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(format!(
                "history state {} bytes exceeds MAX_STATE_BYTES ({MAX_STATE_BYTES})",
                bytes.len()
            ));
        }
        let st: Self = from_cbor(bytes)?;
        let reencoded = to_cbor(&st)?;
        if reencoded != bytes {
            return Err("history state is not canonically CBOR-encoded".to_string());
        }
        Ok(st)
    }

    /// Construct a verified state from an iterator of signed segments.
    pub fn from_segments(
        params: &BitcoinHistoryParameters,
        segments: impl IntoIterator<Item = SignedHistorySegment>,
    ) -> Result<Self, String> {
        params.verify()?;
        let mut st = Self::default();
        for seg in segments {
            st.insert_verified(params, seg)?;
        }
        st.verify_size()?;
        Ok(st)
    }

    /// Validate every segment in `self` against `params`.
    pub fn verify(&self, params: &BitcoinHistoryParameters) -> Result<(), String> {
        params.verify()?;
        if self.segments.len() > usize::from(SEGMENTS_PER_EPOCH) {
            return Err(format!(
                "segment count {} exceeds SEGMENTS_PER_EPOCH ({SEGMENTS_PER_EPOCH})",
                self.segments.len()
            ));
        }
        for (&slot, seg) in &self.segments {
            if slot >= SEGMENTS_PER_EPOCH {
                return Err(format!("segment key {slot} >= {SEGMENTS_PER_EPOCH}"));
            }
            let body = seg.verify(params)?;
            if body.segment != slot {
                return Err(format!(
                    "segment stored under key {slot} carries body.segment {}",
                    body.segment
                ));
            }
        }
        self.verify_size()
    }

    fn verify_size(&self) -> Result<(), String> {
        let len = to_cbor(self)?.len();
        if len > MAX_STATE_BYTES {
            return Err(format!(
                "history state {len} bytes exceeds MAX_STATE_BYTES ({MAX_STATE_BYTES})"
            ));
        }
        Ok(())
    }

    fn insert_verified(
        &mut self,
        params: &BitcoinHistoryParameters,
        seg: SignedHistorySegment,
    ) -> Result<(), String> {
        let body = seg.verify(params)?;
        let slot = body.segment;
        let replace = match self.segments.get(&slot) {
            None => true,
            Some(existing) => {
                let existing_body = existing.body()?;
                segment_precedence(&seg, &body, existing, &existing_body) == Ordering::Greater
            }
        };
        if replace {
            self.segments.insert(slot, seg);
        }
        Ok(())
    }

    /// Associative, commutative, idempotent merge of two epoch shard states.
    pub fn merge(&mut self, params: &BitcoinHistoryParameters, other: &Self) -> Result<(), String> {
        params.verify()?;
        for (&slot, seg) in &other.segments {
            let body = seg.verify(params)?;
            if body.segment != slot {
                return Err(format!(
                    "incoming segment under key {slot} carries body.segment {}",
                    body.segment
                ));
            }
            let replace = match self.segments.get(&slot) {
                None => true,
                Some(existing) => {
                    let existing_body = existing.body()?;
                    segment_precedence(seg, &body, existing, &existing_body) == Ordering::Greater
                }
            };
            if replace {
                self.segments.insert(slot, seg.clone());
            }
        }
        self.verify_size()
    }

    /// Apply a [`HistoryDelta`] to `self`.
    pub fn apply_delta(
        &mut self,
        params: &BitcoinHistoryParameters,
        delta: &HistoryDelta,
    ) -> Result<(), String> {
        params.verify()?;
        if delta.segments.len() > usize::from(SEGMENTS_PER_EPOCH) {
            return Err(format!(
                "delta segment count {} exceeds SEGMENTS_PER_EPOCH ({SEGMENTS_PER_EPOCH})",
                delta.segments.len()
            ));
        }
        for seg in &delta.segments {
            self.insert_verified(params, seg.clone())?;
        }
        self.verify_size()
    }

    /// Summarize every segment currently held as `slot -> SegmentRank`.
    pub fn summarize(&self) -> HistorySummary {
        let mut out = BTreeMap::new();
        for (&slot, seg) in &self.segments {
            if let Ok(body) = seg.body() {
                out.insert(slot, seg.rank(&body));
            }
        }
        HistorySummary { segments: out }
    }

    /// Produce the minimal delta containing only segments strictly newer than
    /// those summarized in `old`. Returns `None` when the peer is already up to
    /// date or ahead on every slot.
    pub fn delta(&self, old: &HistorySummary) -> Option<HistoryDelta> {
        let mut missing_or_newer = Vec::new();
        for (&slot, seg) in &self.segments {
            let Ok(body) = seg.body() else {
                continue;
            };
            let my_rank = seg.rank(&body);
            let peer_behind = match old.segments.get(&slot) {
                None => true,
                Some(peer_rank) => my_rank > *peer_rank,
            };
            if peer_behind {
                missing_or_newer.push(seg.clone());
            }
        }
        if missing_or_newer.is_empty() {
            None
        } else {
            Some(HistoryDelta {
                segments: missing_or_newer,
            })
        }
    }

    /// Look up one block at `height` in this epoch shard.
    pub fn block_at(&self, epoch: u32, height: u32) -> Option<HistoryBlockEntry> {
        if epoch_for_height(height) != epoch {
            return None;
        }
        let slot = segment_for_height(height);
        let seg = self.segments.get(&slot)?;
        let body = seg.body().ok()?;
        body.block_at(height)
    }

    /// Check whether `anchor` matches the canonical block recorded in this
    /// shard. Returns `None` if `anchor.height` is outside this shard or not
    /// yet populated.
    pub fn anchor_is_canonical(&self, epoch: u32, anchor: &BlockAnchor) -> Option<bool> {
        let entry = self.block_at(epoch, anchor.height)?;
        Some(entry.hash == anchor.hash)
    }

    /// Total number of blocks currently stored across all segments of this
    /// shard (up to [`EPOCH_BLOCKS`] = 2,016).
    pub fn block_count(&self) -> usize {
        self.segments
            .values()
            .filter_map(|s| s.body().ok())
            .map(|b| usize::from(b.count))
            .sum()
    }

    /// True when all 36 segments hold all 56 blocks (`2,016` blocks total).
    pub fn is_complete(&self) -> bool {
        self.segments.len() == usize::from(SEGMENTS_PER_EPOCH)
            && self.block_count() == EPOCH_BLOCKS as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn params(epoch: u32) -> BitcoinHistoryParameters {
        BitcoinHistoryParameters {
            network: BitcoinNetwork::Bitcoin,
            trusted_bridges: vec![BridgeId(key(1).verifying_key().to_bytes())],
            epoch,
        }
    }

    fn hash_at(height: u32, fork: u8) -> BlockHash {
        let mut h = blake3::Hasher::new();
        h.update(&height.to_le_bytes());
        h.update(&[fork]);
        BlockHash(*h.finalize().as_bytes())
    }

    fn make_segment(
        signer: &SigningKey,
        network: BitcoinNetwork,
        epoch: u32,
        segment: u16,
        count: u16,
        as_of_height: u32,
        fork: u8,
    ) -> SignedHistorySegment {
        let start = segment_start_height(epoch, segment).unwrap();
        let blocks: Vec<HistoryBlockEntry> = (0..u32::from(count))
            .map(|i| HistoryBlockEntry {
                hash: hash_at(start + i, fork),
                block_time: 1_700_000_000 + (start + i) * 600,
            })
            .collect();
        let body = HistorySegmentBody::from_entries(network, epoch, segment, as_of_height, &blocks)
            .unwrap();
        SignedHistorySegment::sign(signer, &body).unwrap()
    }

    fn bytes(st: &BitcoinHistoryStateV1) -> Vec<u8> {
        to_cbor(st).unwrap()
    }

    fn merged(
        p: &BitcoinHistoryParameters,
        a: &BitcoinHistoryStateV1,
        b: &BitcoinHistoryStateV1,
    ) -> BitcoinHistoryStateV1 {
        let mut out = a.clone();
        out.merge(p, b).unwrap();
        out
    }

    #[test]
    fn constants_divide_epoch_cleanly_and_default_exceeds_5184_blocks() {
        assert_eq!(EPOCH_BLOCKS % SEGMENT_BLOCKS, 0);
        assert_eq!(u32::from(SEGMENTS_PER_EPOCH) * SEGMENT_BLOCKS, EPOCH_BLOCKS);
        // Worst case: block 0 of current epoch + (DEFAULT_HISTORY_EPOCHS - 1) full past epochs.
        let min_blocks = 1 + (DEFAULT_HISTORY_EPOCHS - 1) * EPOCH_BLOCKS;
        assert!(
            min_blocks >= 5_184,
            "default window must cover >= 5184 blocks (30+ real days with fast-block margin), got {min_blocks}"
        );
    }

    #[test]
    fn merge_laws_hold() {
        let p = params(470);
        let tip = epoch_start_height(470).unwrap() + 1_500;
        let a = BitcoinHistoryStateV1::from_segments(
            &p,
            [
                make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, 0, 56, tip, 1),
                make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, 1, 20, tip, 1),
            ],
        )
        .unwrap();
        let b = BitcoinHistoryStateV1::from_segments(
            &p,
            [
                make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, 1, 56, tip + 40, 1),
                make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, 2, 56, tip + 40, 1),
            ],
        )
        .unwrap();
        let c = BitcoinHistoryStateV1::from_segments(
            &p,
            [
                make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, 1, 56, tip + 45, 2),
                make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, 3, 12, tip + 45, 2),
            ],
        )
        .unwrap();

        assert_eq!(bytes(&merged(&p, &a, &a)), bytes(&a), "idempotent");
        assert_eq!(
            bytes(&merged(&p, &a, &b)),
            bytes(&merged(&p, &b, &a)),
            "commutative"
        );
        assert_eq!(
            bytes(&merged(&p, &merged(&p, &a, &b), &c)),
            bytes(&merged(&p, &a, &merged(&p, &b, &c))),
            "associative"
        );
    }

    #[test]
    fn higher_as_of_replaces_reorged_segment_deterministically() {
        let p = params(10);
        let start = segment_start_height(10, 5).unwrap();
        let old = BitcoinHistoryStateV1::from_segments(
            &p,
            [make_segment(
                &key(1),
                BitcoinNetwork::Bitcoin,
                10,
                5,
                56,
                start + 60,
                1,
            )],
        )
        .unwrap();
        let reorged = BitcoinHistoryStateV1::from_segments(
            &p,
            [make_segment(
                &key(1),
                BitcoinNetwork::Bitcoin,
                10,
                5,
                56,
                start + 62,
                2,
            )],
        )
        .unwrap();

        let ab = merged(&p, &old, &reorged);
        let ba = merged(&p, &reorged, &old);
        assert_eq!(bytes(&ab), bytes(&ba));
        assert_eq!(
            ab.block_at(10, start + 55).unwrap().hash,
            hash_at(start + 55, 2)
        );
        assert_eq!(
            ab.anchor_is_canonical(
                10,
                &BlockAnchor {
                    height: start + 55,
                    hash: hash_at(start + 55, 1),
                }
            ),
            Some(false)
        );
        assert_eq!(
            ab.anchor_is_canonical(
                10,
                &BlockAnchor {
                    height: start + 55,
                    hash: hash_at(start + 55, 2),
                }
            ),
            Some(true)
        );
    }

    #[test]
    fn full_epoch_fits_well_under_budget_and_summary_stays_tiny() {
        let p = params(470);
        let end = epoch_start_height(470).unwrap() + EPOCH_BLOCKS;
        let segs = (0..SEGMENTS_PER_EPOCH)
            .map(|s| make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, s, 56, end, 1));
        let st = BitcoinHistoryStateV1::from_segments(&p, segs).unwrap();
        assert!(st.is_complete());
        assert_eq!(st.block_count(), EPOCH_BLOCKS as usize);

        let raw = bytes(&st);
        let sum = to_cbor(&st.summarize()).unwrap();
        assert!(
            raw.len() < 90 * 1024,
            "full 2016-block epoch state should stay compact (~77 KiB), got {} bytes",
            raw.len()
        );
        assert!(
            sum.len() < 1_500,
            "full epoch summary should stay compact, got {} bytes",
            sum.len()
        );
        assert!(
            sum.len() * 20 < raw.len(),
            "summary ({}) should be much smaller than state ({})",
            sum.len(),
            raw.len()
        );

        // Canonical decode roundtrips and rejects trailing junk.
        let decoded = BitcoinHistoryStateV1::decode_canonical(&raw).unwrap();
        assert_eq!(decoded, st);
        let mut bad = raw.clone();
        bad.push(0x00);
        assert!(BitcoinHistoryStateV1::decode_canonical(&bad).is_err());
    }

    #[test]
    fn delta_is_empty_when_converged_and_minimal_when_behind() {
        let p = params(470);
        let end = epoch_start_height(470).unwrap() + EPOCH_BLOCKS;
        let full = BitcoinHistoryStateV1::from_segments(
            &p,
            (0..SEGMENTS_PER_EPOCH)
                .map(|s| make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, s, 56, end, 1)),
        )
        .unwrap();
        assert!(full.delta(&full.summarize()).is_none());

        // Peer holds 35 of 36 segments, with segment 35 partial (10 blocks instead of 56).
        let mut behind = full.clone();
        let seg35_start = segment_start_height(470, 35).unwrap();
        behind.segments.insert(
            35,
            make_segment(
                &key(1),
                BitcoinNetwork::Bitcoin,
                470,
                35,
                10,
                seg35_start + 10,
                1,
            ),
        );

        // Ahead -> behind sends ONLY segment 35 (~2.1 KiB).
        let d = full.delta(&behind.summarize()).expect("delta expected");
        assert_eq!(d.segments.len(), 1);
        assert_eq!(d.segments[0].body().unwrap().segment, 35);
        assert!(to_cbor(&d).unwrap().len() < 3_000);

        // Behind -> ahead sends NOTHING (strictly behind on segment 35).
        assert!(behind.delta(&full.summarize()).is_none());

        // Applying delta converges byte-for-byte.
        behind.apply_delta(&p, &d).unwrap();
        assert_eq!(bytes(&behind), bytes(&full));
    }

    #[test]
    fn rejects_untrusted_bridge_wrong_network_wrong_epoch_and_bad_signature() {
        let p = params(470);
        let tip = epoch_start_height(470).unwrap() + 100;

        // Untrusted bridge key.
        let rogue = make_segment(&key(9), BitcoinNetwork::Bitcoin, 470, 0, 56, tip, 1);
        assert!(BitcoinHistoryStateV1::from_segments(&p, [rogue]).is_err());

        // Wrong network.
        let wrong_net = make_segment(&key(1), BitcoinNetwork::Signet, 470, 0, 56, tip, 1);
        assert!(BitcoinHistoryStateV1::from_segments(&p, [wrong_net]).is_err());

        // Wrong epoch.
        let wrong_ep = make_segment(&key(1), BitcoinNetwork::Bitcoin, 469, 0, 56, tip, 1);
        assert!(BitcoinHistoryStateV1::from_segments(&p, [wrong_ep]).is_err());

        // Tampered signature.
        let mut tampered = make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, 0, 56, tip, 1);
        tampered.signature.0[0] ^= 0xff;
        assert!(BitcoinHistoryStateV1::from_segments(&p, [tampered]).is_err());

        // Mismatched map key vs body.segment.
        let valid = make_segment(&key(1), BitcoinNetwork::Bitcoin, 470, 0, 56, tip, 1);
        let mut bad_state = BitcoinHistoryStateV1::default();
        bad_state.segments.insert(1, valid);
        assert!(bad_state.verify(&p).is_err());
    }
}
