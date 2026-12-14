//! Publishing epoch-sharded Bitcoin block-hash history into Freenet.
//!
//! Each epoch shard (`BitcoinHistoryContract(network, trusted_bridges, epoch)`)
//! holds one Bitcoin difficulty epoch of 2,016 blocks divided into 36 signed
//! 56-block segments (~77 KiB complete, ~2.1 KiB incremental delta per block).
//!
//! # Operational design
//!
//! * **Works on pruned nodes:** reads only `getblockhash` + `getblockheader`,
//!   which Bitcoin Core serves from its block index all the way back to block 0
//!   even with `prune=550` and no `txindex`.
//! * **Bounded work per round:** backfills at most one epoch per observation
//!   round, newest epoch first, so even a large `history_epochs` (e.g., 28
//!   epochs = 1 year) never stalls payment or tip observation on other
//!   networks.
//! * **Zero steady-state cost:** once the configured window is published for
//!   the current tip, subsequent rounds perform zero RPC calls and zero Freenet
//!   writes until a new block or reorg arrives.
//! * **Bounded memory:** segment records older than the configured epoch window
//!   are pruned on every update.

use std::collections::{BTreeMap, HashMap};

use anyhow::Result;
use freenet_bitcoin_common::{BitcoinNetwork, BlockAnchor};
use freenet_bitcoin_history::{
    epoch_for_height, epoch_start_height, segment_for_height, segment_start_height,
    BitcoinHistoryParameters, HistorySegmentBody, SignedHistorySegment, EPOCH_BLOCKS,
    SEGMENTS_PER_EPOCH, SEGMENT_BLOCKS,
};

use crate::freenet::{link_unusable, FreenetPublisher};
use crate::observer::Observer;
use crate::signer::Signer;

/// Maximum epoch shards published in a single observation round so a large
/// historical backfill (e.g. 60 days or 1 year) cannot starve other networks.
const MAX_EPOCHS_PER_ROUND: usize = 1;

/// Compute the epoch indices covering `[E - (history_epochs - 1) ..= E]`,
/// ordered **newest first** so the active tip epoch is always populated first.
///
/// Returns an empty vector when `history_epochs == 0`.
pub fn epochs_for_tip(tip_height: u32, history_epochs: u32) -> Vec<u32> {
    if history_epochs == 0 {
        return Vec::new();
    }
    let cur = epoch_for_height(tip_height);
    let oldest = cur.saturating_sub(history_epochs - 1);
    (oldest..=cur).rev().collect()
}

/// Expected block count (`1..=56`) in `(epoch, segment)` given `tip_height`, or
/// `None` if this segment starts strictly above `tip_height`.
pub fn expected_segment_count(epoch: u32, segment: u16, tip_height: u32) -> Option<u16> {
    let start = segment_start_height(epoch, segment)?;
    if start > tip_height {
        return None;
    }
    let available = tip_height - start + 1;
    Some(available.min(SEGMENT_BLOCKS) as u16)
}

/// Per-network in-memory record of which `(epoch, segment)` slots have been
/// published cleanly during this process run.
///
/// Purely an optimisation: losing it on restart causes a fast header-only
/// re-publish, which is idempotent under the contract's CRDT merge.
#[derive(Default, Debug)]
pub struct HistorySyncTracker {
    /// `network -> (epoch, segment) -> published block count (1..=56)`.
    published: HashMap<BitcoinNetwork, BTreeMap<(u32, u16), u16>>,
    /// Tip for which every configured epoch/segment was confirmed published.
    synced_tip: HashMap<BitcoinNetwork, BlockAnchor>,
}

impl HistorySyncTracker {
    /// True when the entire configured epoch window has already been published
    /// for `tip`.
    pub fn is_synced_at(&self, network: BitcoinNetwork, tip: BlockAnchor) -> bool {
        self.synced_tip.get(&network) == Some(&tip)
    }

    /// Invalidate cached segments at or above `from_height` after a reorg so
    /// every affected segment is re-signed at the new `as_of_height` and
    /// re-published.
    pub fn invalidate_from(&mut self, network: BitcoinNetwork, from_height: u32) {
        self.synced_tip.remove(&network);
        let Some(map) = self.published.get_mut(&network) else {
            return;
        };
        let min_epoch = epoch_for_height(from_height);
        let min_seg = segment_for_height(from_height);
        map.retain(|&(ep, seg), _| ep < min_epoch || (ep == min_epoch && seg < min_seg));
    }

    /// Drop cached segment entries outside `[oldest_epoch..=newest_epoch]` so
    /// memory stays strictly bounded over multi-year bridge uptime.
    pub fn prune_outside_window(
        &mut self,
        network: BitcoinNetwork,
        oldest_epoch: u32,
        newest_epoch: u32,
    ) {
        if let Some(map) = self.published.get_mut(&network) {
            map.retain(|&(ep, _), _| ep >= oldest_epoch && ep <= newest_epoch);
        }
    }

    /// Return the segment indices in `epoch` that still need publishing for
    /// `tip_height` (missing or holding fewer blocks than `tip_height` now
    /// provides).
    pub fn pending_segments(
        &self,
        network: BitcoinNetwork,
        epoch: u32,
        tip_height: u32,
    ) -> Vec<(u16, u16)> {
        let map = self.published.get(&network);
        let mut out = Vec::new();
        for seg in 0..SEGMENTS_PER_EPOCH {
            let Some(want) = expected_segment_count(epoch, seg, tip_height) else {
                break;
            };
            let have = map.and_then(|m| m.get(&(epoch, seg)).copied()).unwrap_or(0);
            if have < want {
                out.push((seg, want));
            }
        }
        out
    }

    /// Record segments as published ONLY after Freenet accepted the write.
    pub fn mark_published(&mut self, network: BitcoinNetwork, epoch: u32, items: &[(u16, u16)]) {
        let map = self.published.entry(network).or_default();
        for &(seg, count) in items {
            map.insert((epoch, seg), count);
        }
    }

    /// Mark `network` fully synchronized at `tip` once every configured epoch
    /// has zero pending segments.
    pub fn mark_synced(&mut self, network: BitcoinNetwork, tip: BlockAnchor) {
        self.synced_tip.insert(network, tip);
    }

    #[cfg(test)]
    fn tracked_len(&self, network: BitcoinNetwork) -> usize {
        self.published.get(&network).map_or(0, BTreeMap::len)
    }
}

/// Synchronize epoch-sharded block-hash history for `obs.network()`.
///
/// Returns `Ok(true)` if the Freenet node became unreachable during publishing
/// (matching `node_unreachable` in `observe_once`), `Ok(false)` otherwise.
pub async fn sync_history_for_network(
    obs: &Observer,
    signer: &Signer,
    publisher: &FreenetPublisher,
    tracker: &mut HistorySyncTracker,
    tip: BlockAnchor,
    reorg_from_height: Option<u32>,
) -> Result<bool> {
    let network = obs.network();
    let history_epochs = obs.cfg.history_epochs;
    if history_epochs == 0 {
        return Ok(false);
    }

    if let Some(fork_from) = reorg_from_height {
        tracker.invalidate_from(network, fork_from);
    }

    let epochs = epochs_for_tip(tip.height, history_epochs);
    let Some(&newest) = epochs.first() else {
        return Ok(false);
    };
    let oldest = *epochs.last().unwrap_or(&newest);
    tracker.prune_outside_window(network, oldest, newest);

    if tracker.is_synced_at(network, tip) {
        return Ok(false);
    }

    let mut published_this_round = 0usize;
    let mut all_done = true;

    for epoch in epochs {
        let pending = tracker.pending_segments(network, epoch, tip.height);
        if pending.is_empty() {
            continue;
        }
        if published_this_round >= MAX_EPOCHS_PER_ROUND {
            all_done = false;
            break;
        }

        let mut signed_segments = Vec::with_capacity(pending.len());
        let mut built_counts = Vec::with_capacity(pending.len());
        for (seg, count) in pending {
            let Some(start) = segment_start_height(epoch, seg) else {
                continue;
            };
            let mut entries = Vec::with_capacity(usize::from(count));
            for offset in 0..u32::from(count) {
                entries.push(obs.chain.block_entry_at(start + offset)?);
            }
            let body = HistorySegmentBody::from_entries(network, epoch, seg, tip.height, &entries)
                .map_err(|e| anyhow::anyhow!(e))?;
            let signed =
                SignedHistorySegment::sign(signer.key(), &body).map_err(|e| anyhow::anyhow!(e))?;
            signed_segments.push(signed);
            built_counts.push((seg, count));
        }

        if signed_segments.is_empty() {
            continue;
        }

        let params = BitcoinHistoryParameters {
            network,
            trusted_bridges: vec![signer.bridge_id()],
            epoch,
        };
        match publisher.publish_history(&params, &signed_segments).await {
            Ok(key) => {
                tracker.mark_published(network, epoch, &built_counts);
                published_this_round += 1;
                let blocks: usize = built_counts.iter().map(|(_, c)| usize::from(*c)).sum();
                tracing::info!(
                    network = ?network,
                    epoch,
                    epoch_start = epoch_start_height(epoch).unwrap_or(0),
                    epoch_end = epoch_start_height(epoch).unwrap_or(0) + EPOCH_BLOCKS - 1,
                    segments = built_counts.len(),
                    blocks,
                    contract = %key.id(),
                    "published Bitcoin history epoch shard"
                );
            }
            Err(e) if link_unusable(&e) => {
                tracing::error!(
                    network = ?network,
                    epoch,
                    "Freenet node unreachable while publishing history shard: {e:#}"
                );
                return Ok(true);
            }
            Err(e) => {
                all_done = false;
                tracing::error!(
                    network = ?network,
                    epoch,
                    "publishing history shard failed, will retry: {e:#}"
                );
                break;
            }
        }
    }

    if all_done {
        tracker.mark_synced(network, tip);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use freenet_bitcoin_common::BlockHash;

    fn anchor(height: u32, byte: u8) -> BlockAnchor {
        BlockAnchor {
            height,
            hash: BlockHash([byte; 32]),
        }
    }

    #[test]
    fn epochs_for_tip_orders_newest_first_and_handles_genesis_and_zero() {
        assert_eq!(epochs_for_tip(950_000, 0), Vec::<u32>::new());
        // 471 * 2016 = 949_536
        assert_eq!(epochs_for_tip(950_000, 4), vec![471, 470, 469, 468]);
        assert_eq!(
            epochs_for_tip(950_000, 6),
            vec![471, 470, 469, 468, 467, 466]
        );
        // Near genesis: saturates cleanly at epoch 0 without underflow.
        assert_eq!(epochs_for_tip(2_500, 4), vec![1, 0]);
        assert_eq!(epochs_for_tip(0, 4), vec![0]);
    }

    #[test]
    fn expected_segment_count_splits_partial_and_full_segments() {
        // Epoch 10 starts at 20_160. Segment 0 covers 20_160..=20_215.
        let base = epoch_start_height(10).unwrap();
        assert_eq!(expected_segment_count(10, 0, base), Some(1));
        assert_eq!(expected_segment_count(10, 1, base), None);
        assert_eq!(expected_segment_count(10, 0, base + 55), Some(56));
        assert_eq!(expected_segment_count(10, 1, base + 55), None);
        assert_eq!(expected_segment_count(10, 1, base + 56), Some(1));
        // Completed past epoch has 56 blocks in every segment 0..36.
        assert_eq!(
            expected_segment_count(10, 35, base + EPOCH_BLOCKS),
            Some(56)
        );
    }

    #[test]
    fn tracker_tracks_incremental_updates_reorg_invalidation_and_window_pruning() {
        let mut tracker = HistorySyncTracker::default();
        let net = BitcoinNetwork::Bitcoin;
        let ep = 100u32;
        let base = epoch_start_height(ep).unwrap();

        // Initially tip at base + 10 -> only segment 0 (11 blocks) pending.
        let pending = tracker.pending_segments(net, ep, base + 10);
        assert_eq!(pending, vec![(0, 11)]);

        tracker.mark_published(net, ep, &pending);
        tracker.mark_synced(net, anchor(base + 10, 1));
        assert!(tracker.is_synced_at(net, anchor(base + 10, 1)));
        assert!(tracker.pending_segments(net, ep, base + 10).is_empty());

        // Tip advances by 1 block -> only segment 0 (12 blocks) pending.
        assert!(!tracker.is_synced_at(net, anchor(base + 11, 2)));
        assert_eq!(tracker.pending_segments(net, ep, base + 11), vec![(0, 12)]);

        // Reorg at base + 5 invalidates segment 0 while preserving earlier epochs.
        let full_prev: Vec<(u16, u16)> = (0..SEGMENTS_PER_EPOCH).map(|s| (s, 56)).collect();
        tracker.mark_published(net, ep - 1, &full_prev);
        tracker.invalidate_from(net, base + 5);
        assert_eq!(tracker.pending_segments(net, ep, base + 11), vec![(0, 12)]);
        assert!(tracker.pending_segments(net, ep - 1, base + 11).is_empty());

        // Pruning drops epochs outside the active window so memory stays bounded.
        for old_ep in 0..20u32 {
            tracker.mark_published(net, old_ep, &[(0, 56)]);
        }
        tracker.prune_outside_window(net, ep - 3, ep);
        assert_eq!(tracker.tracked_len(net), usize::from(SEGMENTS_PER_EPOCH));
    }
}
