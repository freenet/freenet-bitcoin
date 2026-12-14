//! The loop that follows Bitcoin and publishes what it sees.
//!
//! # Shape
//!
//! ```text
//!   wait for a block  ->  is our recorded chain still the node's chain?
//!                              |                        |
//!                          yes | no (reorg)             |
//!                              v                        v
//!                        scan forward            find fork point,
//!                        emit ConfirmedOutput    emit Retracted for
//!                              |                 orphaned outputs,
//!                              |                 rescan from the fork
//!                              v
//!                    publish claims + tip entry
//! ```
//!
//! # Why a reorg emits a retraction rather than editing anything
//!
//! Contract state is a grow-only set of chain-height-stamped assertions, so
//! there is nothing to edit. A reorg produces a NEW assertion at a higher
//! `as_of`, and readers fold the set with highest-`as_of`-wins. This is what
//! lets Bitcoin's non-monotonic chain live inside Freenet's requirement that
//! state converge under an idempotent merge.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use freenet_bitcoin_common::{
    BitcoinAddressParameters, BitcoinNetwork, BitcoinTipParameters, BlockAnchor, BridgeId, Claim,
    ClaimBody, OutPoint, ScriptId, SignedClaim, SignedTipEntry, TipEntryBody,
};

use crate::chain::{ChainClient, ScannedBlock};
use crate::config::NetworkConfig;
use crate::signer::Signer;
use crate::store::Store;

/// Everything one network's observer needs.
pub struct Observer {
    pub chain: ChainClient,
    pub cfg: NetworkConfig,
}

/// Claims produced by processing a block, grouped by the script they concern.
pub type ClaimsByScript = HashMap<Vec<u8>, Vec<SignedClaim>>;

/// Blocks an ordinary round will scan, so a long catch-up on one network
/// cannot hold up the others, which the observation loop scans in turn.
pub const ROUND_SCAN_BLOCKS: u32 = 50;

/// The highest block this round should scan.
///
/// # Why a reorg round gets a bigger window
///
/// A round that signs a retraction without having scanned as far as the tip
/// it stamps that retraction with can be contradicted by its own next round.
/// The orphaned transaction is usually re-mined in the replacement chain, and
/// if it lands above this ceiling the retraction goes out at `tip` now and the
/// re-confirmation goes out at the SAME `tip` seconds later, because Bitcoin
/// blocks are ten minutes apart and rounds are two seconds apart. That pair is
/// the contradiction `fold_outpoint_status` has to resolve, and it resolves it
/// conservatively — so a real payment reads as retracted.
///
/// A reorg forks at most `max_reorg_depth` below the checkpoint, so a window of
/// `ROUND_SCAN_BLOCKS + max_reorg_depth` reaches the tip whenever the bridge
/// was within one ordinary round of it. That is the whole of the guarantee:
/// pinned by `a_reorg_round_reaches_the_tip_from_up_to_one_round_behind`, and
/// deliberately NOT claimed for a bridge further behind than that (see the
/// residual documented on [`Observer::retraction_claims`]).
///
/// `orphaned` rather than "a reorg happened": a reorg that orphaned no watched
/// output signs no retraction, so it has nothing to contradict and does not
/// need the wider window.
pub fn scan_ceiling(next: u32, tip_height: u32, orphaned: bool, max_reorg_depth: u32) -> u32 {
    let window = if orphaned {
        ROUND_SCAN_BLOCKS.saturating_add(max_reorg_depth)
    } else {
        ROUND_SCAN_BLOCKS
    };
    tip_height.min(next.saturating_add(window))
}

/// An outpoint a reorg took off the bridge's best chain, with the script it
/// paid — a retraction CANDIDATE, not yet a claim. See [`Observer::handle_reorg`].
pub type OrphanedOutpoint = (Vec<u8>, OutPoint);

/// Everything one observation round is going to publish, plus the record of
/// which outpoints its rescan re-confirmed.
///
/// # Why these are one object and not two
///
/// The reconfirmation set is a SIDE EFFECT of recording a confirmation, and it
/// is what stops [`Observer::retraction_claims`] retracting an outpoint the
/// same round has just confirmed at the same anchor. As a separate
/// caller-provided `HashSet` that the scan loop had to remember to insert
/// into, it was exactly the shape that decays: deleting the single
/// `confirmed.insert(..)` line left the entire suite green, and the mechanism
/// of a fix was unguarded inside the very commit that added it.
///
/// So there is no way to record a claim EXCEPT [`RoundClaims::record`], which
/// derives the outpoint from the claim itself. Recording a confirmation and
/// remembering its outpoint are one operation, and the fields are private so
/// no caller can add a claim by another route. The omission does not compile
/// rather than failing silently.
#[derive(Default)]
pub struct RoundClaims {
    by_script: ClaimsByScript,
    reconfirmed: HashSet<OutPoint>,
}

impl RoundClaims {
    /// Record one signed claim, remembering its outpoint if it is a
    /// confirmation.
    ///
    /// `claim` is the body that was signed; passing a different one would
    /// misfile the claim, which is why every caller builds the body, signs it,
    /// and hands both halves to this one method.
    pub fn record(&mut self, script: &[u8], claim: &Claim, signed: SignedClaim) {
        if let Claim::ConfirmedOutput { outpoint, .. } = claim {
            self.reconfirmed.insert(*outpoint);
        }
        self.by_script
            .entry(script.to_vec())
            .or_default()
            .push(signed);
    }

    /// Did this round's rescan put this outpoint back on the chain?
    pub fn was_reconfirmed(&self, outpoint: &OutPoint) -> bool {
        self.reconfirmed.contains(outpoint)
    }

    pub fn is_empty(&self) -> bool {
        self.by_script.is_empty()
    }

    /// The claims to publish, grouped by script.
    pub fn into_by_script(self) -> ClaimsByScript {
        self.by_script
    }
}

/// What reorg handling decided about this round.
///
/// The two fields travel together because the round's scan ceiling DEPENDS on
/// whether there is anything to retract: a round that will sign retractions
/// must scan as far as the tip it stamps them with, or its own next round can
/// contradict it at that same tip. Passing the resume height and the orphan
/// list around as two loose values let a caller pair one with a ceiling
/// computed from the other, and nothing failed when it did.
///
/// So the ceiling is a METHOD here, deriving the decision from
/// [`ReorgOutcome::orphaned`] itself rather than from a `bool` a caller has to
/// remember to pass. Same remedy as bundling paired `Option` fields: make the
/// mismatch unrepresentable instead of testing for it.
pub struct ReorgOutcome {
    /// First block height this round should scan.
    pub resume_from: u32,
    /// Outpoints the reorg orphaned — retraction candidates, not yet claims.
    pub orphaned: Vec<OrphanedOutpoint>,
}

impl ReorgOutcome {
    /// The highest block this round must scan, widened when this round will
    /// retract something. See [`scan_ceiling`].
    pub fn scan_ceiling(&self, tip_height: u32, max_reorg_depth: u32) -> u32 {
        scan_ceiling(
            self.resume_from,
            tip_height,
            !self.orphaned.is_empty(),
            max_reorg_depth,
        )
    }
}

/// The scripts one round scans blocks for: the watch list, and every script
/// with a payment in doubt, one a reorg moved out of its block and that no
/// scan has found since (`Store::scripts_with_unconfirmed_outputs`, which
/// includes this round's orphans).
///
/// A watch can end between a payment's confirmation and a reorg that moves
/// it: its requester withdrew it, or it ran out. Scanning only watched
/// scripts would then miss the payment where it was re-mined, in this round
/// or any later one, and the retraction signed when the reorg was found would
/// stand for a payment still on the chain. Scanning the scripts in doubt as
/// well finds it, and a later confirmation supersedes the retraction. It
/// finds the payment only under its original txid: one replaced by a fee bump
/// or other conflicting spend has a new txid, which a watch that has ended does
/// not see. A
/// script stays in doubt until then; one whose payment was double-spent stays
/// for good, which costs a comparison per output scanned. Only the payment in
/// doubt is ever recorded or published for a script nobody watches
/// ([`Observer::claims_from_block`]), so its other payments stay unreported.
///
/// For the scan only: a script scanned here because it is in doubt is not
/// watched, and must not be given a scan watermark, which would claim
/// coverage of blocks nobody scanned for it.
pub fn scan_set(watched: &[Vec<u8>], in_doubt: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut scan = watched.to_vec();
    for script in in_doubt {
        if !scan.contains(script) {
            scan.push(script.clone());
        }
    }
    scan
}

#[cfg(test)]
mod scan_set_tests {
    use super::*;

    #[test]
    fn a_round_scans_the_scripts_in_doubt_too_once_each() {
        let watched = vec![b"a".to_vec()];
        let scan = scan_set(
            &watched,
            &[b"a".to_vec(), b"gone".to_vec(), b"gone".to_vec()],
        );
        assert_eq!(scan, vec![b"a".to_vec(), b"gone".to_vec()]);
        assert_eq!(scan_set(&watched, &[]), watched, "nothing in doubt");
    }
}

/// What one round of observation produced, ready to publish.
pub struct Observations {
    pub tip: BlockAnchor,
    pub tip_entry: SignedTipEntry,
    pub claims: ClaimsByScript,
}

impl Observer {
    pub fn new(cfg: NetworkConfig) -> Result<Self> {
        Ok(Observer {
            chain: ChainClient::connect(&cfg)?,
            cfg,
        })
    }

    pub fn network(&self) -> BitcoinNetwork {
        self.cfg.network
    }

    pub fn address_params(&self, script: &[u8], bridge: BridgeId) -> BitcoinAddressParameters {
        BitcoinAddressParameters {
            network: self.cfg.network,
            script_pubkey: script.to_vec(),
            trusted_bridges: vec![bridge],
            pow_floor: self.cfg.network.default_pow_floor(),
        }
    }

    pub fn tip_params(&self, bridge: BridgeId) -> BitcoinTipParameters {
        BitcoinTipParameters {
            network: self.cfg.network,
            trusted_bridges: vec![bridge],
        }
    }

    /// Detect and handle a reorg, returning the height to resume scanning from
    /// and the outpoints the reorg orphaned.
    ///
    /// A reorg is detected by comparing the hash we recorded at a height with
    /// the hash the node reports there now. Everything above the fork point is
    /// orphaned.
    ///
    /// # Why this returns candidates instead of signing retractions
    ///
    /// A retraction says "as of `as_of`, this outpoint is not on my best
    /// chain", and at the moment a reorg is detected the bridge does not yet
    /// know that: the usual outcome of a reorg is that the orphaned
    /// transactions are re-mined in the replacement blocks, which this same
    /// round is about to rescan. Signing here would put a `Retracted` and a
    /// fresh `ConfirmedOutput` for one outpoint at one identical `as_of` into
    /// the same round's output — a contradiction the bridge would have signed
    /// itself, and one no fold can resolve back into the truth, only into a
    /// safe answer.
    ///
    /// So the caller rescans first and then calls [`Observer::retraction_claims`]
    /// with what the rescan actually found.
    pub fn handle_reorg(&self, store: &Store) -> Result<ReorgOutcome> {
        let Some(checkpoint) = store.checkpoint(self.cfg.network)? else {
            // Nothing recorded yet, so nothing can have been orphaned.
            return Ok(ReorgOutcome {
                resume_from: 0,
                orphaned: Vec::new(),
            });
        };

        // Cheap path: the block we last recorded is still the node's block at
        // that height, so no reorg has touched anything we know about.
        let still_current = store
            .block_at(self.cfg.network, checkpoint.height)?
            .map(|recorded| {
                self.chain
                    .block_hash_at(checkpoint.height)
                    .map(|current| current == recorded)
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        if still_current {
            return Ok(ReorgOutcome {
                resume_from: checkpoint.height + 1,
                orphaned: Vec::new(),
            });
        }

        let fork =
            self.chain
                .find_fork_point(checkpoint.height, self.cfg.max_reorg_depth, |h| {
                    store.block_at(self.cfg.network, h).ok().flatten()
                })?;
        tracing::warn!(
            network = ?self.cfg.network,
            from = checkpoint.height,
            fork_at = fork,
            "reorg detected; retracting orphaned observations"
        );

        let orphaned: Vec<OrphanedOutpoint> = store
            .outputs_above(self.cfg.network, fork)?
            .into_iter()
            .map(|(script, txid, vout)| {
                (
                    script,
                    OutPoint {
                        txid: freenet_bitcoin_common::Txid(txid),
                        vout,
                    },
                )
            })
            .collect();

        store.unconfirm_above(self.cfg.network, fork)?;
        store.forget_blocks_above(self.cfg.network, fork)?;
        // The checkpoint may name a block above the fork, which the line above
        // has just deleted. Left there, the next round finds no record at that
        // height, takes it for a fresh fork, and resumes ABOVE it -- skipping
        // the replacement blocks. That could not happen while the checkpoint
        // advanced inside the scan loop, because the first block scanned
        // overwrote it; it can now that a round holds the checkpoint back
        // until its claims are published.
        store.rewind_checkpoint_to(self.cfg.network, fork)?;
        Ok(ReorgOutcome {
            resume_from: fork + 1,
            orphaned,
        })
    }

    /// Sign a `Retracted` claim for every orphaned outpoint the round's rescan
    /// did NOT put back on the chain.
    ///
    /// Stamped with the CURRENT tip so it outranks the confirmation it
    /// supersedes; using the orphaned block's height instead would produce a
    /// retraction that loses the fold.
    ///
    /// # The suppression is the point
    ///
    /// `reconfirmed` holds the outpoints this round's rescan found in the
    /// replacement blocks, and those get a `ConfirmedOutput` stamped with the
    /// same tip. Retracting them as well would have the bridge assert, in one
    /// signature-set at one chain position, both that the outpoint is on its
    /// best chain and that it is not. Beyond being false, it hands a third
    /// party a pair of genuinely-signed contradictory claims to submit
    /// selectively. The fold resolves such a pair safely
    /// (`fold_outpoint_status` prefers the claim granting less) but "safely"
    /// there means the payment reads as retracted, so an honestly re-mined
    /// payment would stall until the next block.
    ///
    /// # The residual this does NOT close
    ///
    /// The suppression only sees what THIS round scanned, so it depends on the
    /// round having reached the tip it stamps retractions with. [`scan_ceiling`]
    /// guarantees that while the bridge is within one ordinary round of the
    /// tip, which covers a reorg of any depth up to `max_reorg_depth` on a
    /// healthy bridge. It does NOT cover a bridge that is further behind than
    /// that — down for hours, say — where a reorg at its checkpoint whose
    /// transaction was re-mined beyond the round's window still splits the pair
    /// across two rounds carrying one tip.
    ///
    /// That residual is not self-clearing, which is the part worth knowing. The
    /// re-confirmation and the retraction tie, the fold reads the payment as
    /// retracted, and if the output has by then reached `deep_confirmations`
    /// depth the ladder marks it complete and the bridge never speaks about that
    /// outpoint again — so it reads retracted permanently. It fails closed (a
    /// real payment reads unpaid; nobody is paid for money that is not on the
    /// chain) and no third party can induce it, since it needs the bridge's own
    /// downtime. Closing it entirely needs cross-round memory of which anchors
    /// have already been retracted at, which is a schema change and is not done
    /// here.
    ///
    /// Nothing here can bound what an ATTACKER assembles from claims signed in
    /// different rounds anyway; that is `fold_outpoint_status`'s job.
    pub fn retraction_claims(
        &self,
        signer: &Signer,
        tip: &BlockAnchor,
        orphaned: &[OrphanedOutpoint],
        round: &mut RoundClaims,
    ) -> Result<()> {
        for (script, outpoint) in orphaned {
            if round.was_reconfirmed(outpoint) {
                tracing::info!(
                    network = ?self.cfg.network,
                    txid = %outpoint.txid.to_display_string(),
                    vout = outpoint.vout,
                    "reorged output was re-mined in the replacement chain; not retracting"
                );
                continue;
            }
            let body = ClaimBody {
                script_id: ScriptId::compute(self.cfg.network, script),
                network: self.cfg.network,
                as_of: *tip,
                claim: Claim::Retracted {
                    outpoint: *outpoint,
                },
            };
            let signed = SignedClaim::sign(signer.key(), &body)
                .map_err(|e| anyhow::anyhow!("signing retraction: {e}"))?;
            round.record(script, &body.claim, signed);
        }
        Ok(())
    }

    /// Turn a scanned block into claims and record what we saw.
    ///
    /// Every outpoint confirmed here is added to `confirmed`, which
    /// [`Observer::retraction_claims`] uses to suppress the retraction of an
    /// output a reorg orphaned and this same rescan put back.
    ///
    /// A block is also scanned for scripts nobody watches, when a payment to
    /// them is in doubt (see [`scan_set`]). For such a script that payment is
    /// the bridge's only business: any other output to it is skipped, neither
    /// recorded nor published, so an address whose watch has ended is not
    /// reported on for good because one payment to it was double-spent.
    pub fn claims_from_block(
        &self,
        store: &Store,
        signer: &Signer,
        block: &ScannedBlock,
        tip: &BlockAnchor,
        watched: &[Vec<u8>],
        round: &mut RoundClaims,
    ) -> Result<()> {
        store.record_block(
            self.cfg.network,
            block.anchor.height,
            &block.anchor.hash,
            Some(i64::from(block.time) * 1000),
        )?;

        for found in &block.found {
            if !watched.contains(&found.script_pubkey)
                && !store.is_output_in_doubt(self.cfg.network, &found.txid.0, found.vout)?
            {
                continue;
            }
            store.record_output(
                self.cfg.network,
                &found.script_pubkey,
                &found.txid.0,
                found.vout,
                found.value_sats,
                Some((block.anchor.height, block.anchor.hash)),
            )?;

            // A first-sight claim carries a one-block header run. A deeper
            // claim carrying following headers is published later, once the
            // chain has actually buried it -- see `deep_claims`. Publishing
            // both makes the evidence exhibit the depth being asserted; it
            // does not make depth trustless, since nothing anchors the run to
            // Bitcoin and readers derive confirmations from our asserted
            // block height and tip anyway.
            let spv = freenet_bitcoin_common::spv::SpvProof {
                raw_tx: found.raw_tx.clone(),
                merkle_branch: found.merkle_branch.clone(),
                tx_index: found.tx_index,
                header: block.header,
                following_headers: vec![],
            };
            let outpoint = OutPoint {
                txid: found.txid,
                vout: found.vout,
            };
            let body = ClaimBody {
                script_id: ScriptId::compute(self.cfg.network, &found.script_pubkey),
                network: self.cfg.network,
                as_of: *tip,
                claim: Claim::ConfirmedOutput {
                    outpoint,
                    value_sats: found.value_sats,
                    anchor: block.anchor,
                    spv,
                },
            };
            let signed = SignedClaim::sign(signer.key(), &body)
                .map_err(|e| anyhow::anyhow!("signing observation: {e}"))?;
            round.record(&found.script_pubkey, &body.claim, signed);
        }
        Ok(())
    }

    /// The next depth at which a confirmed payment is worth re-asserting.
    ///
    /// A claim proves only the depth its own `as_of` asserts, so an
    /// application requiring `n` confirmations cannot settle until the bridge
    /// has signed the payment at depth `n` or more — see
    /// `OutpointStatus::confirmations_at`. One claim at `max` would strand
    /// every application wanting less than that until `max` arrives, and one
    /// per block would put `max` claims per output into a byte-budgeted
    /// contract.
    ///
    /// So the rungs double — 2, 4, 8, … — and then `max` itself. That is
    /// `log2(max)` claims per output, and an application waits at most twice
    /// the depth it asked for.
    fn ladder_rung(reached: u32, max: u32) -> u32 {
        let capped = reached.min(max);
        if capped >= max {
            return max;
        }
        if capped < 2 {
            // Depth 0 or 1 is already covered by the first-sight claim, and
            // `leading_zeros` on 0 would underflow the shift below.
            return capped;
        }
        // Largest power of two at or below `capped`.
        1u32 << (u32::BITS - 1 - capped.leading_zeros())
    }

    /// Re-publish payments the chain has buried further than the bridge has so
    /// far asserted, carrying the headers that exhibit that depth.
    ///
    /// Two things depend on this. A reader could otherwise only ever see depth
    /// 1 from the evidence and would have to take the bridge's word for how
    /// deeply a payment is buried. And a verifier bounds confirmations by the
    /// depth the bridge signed, precisely so a submitter cannot pair a stale
    /// claim with a fresh tip — which means an application's required depth is
    /// only reachable if the bridge has asserted it. `deep_confirmations` is
    /// therefore a ceiling on what any application using this bridge can
    /// prove, not merely a publishing detail.
    pub fn deep_claims(
        &self,
        store: &Store,
        signer: &Signer,
        tip: &BlockAnchor,
        round: &mut RoundClaims,
    ) -> Result<()> {
        let max_depth = self.cfg.deep_confirmations;
        for (script, txid, vout, value_sats, height, published) in
            store.outputs_needing_deep_claim(self.cfg.network, tip.height, max_depth)?
        {
            let reached = tip.height.saturating_sub(height).saturating_add(1);
            let rung = Self::ladder_rung(reached, max_depth);
            // `published` may be 1 from an older build, whose column was a
            // boolean; treating it as "rung 1 done" costs one extra round of
            // re-assertion after an upgrade and nothing else.
            if rung <= published.max(1) {
                continue;
            }
            let block_hash = match self.chain.block_hash_at(height) {
                Ok(h) => h,
                Err(e) => {
                    tracing::debug!("cannot re-read block {height}: {e}");
                    continue;
                }
            };
            // Re-scan the block for this one output so we have its raw
            // transaction and Merkle branch again. A pruned node may have
            // discarded it, in which case we simply skip: the shallow claim
            // stands and the payment is still provable, just not to this depth.
            let scanned = match self
                .chain
                .scan_block(&block_hash, std::slice::from_ref(&script))
            {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(
                        "block {height} no longer available ({e}); skipping deep claim"
                    );
                    continue;
                }
            };
            let Some(found) = scanned
                .found
                .iter()
                .find(|f| f.txid.0 == txid && f.vout == vout)
            else {
                continue;
            };
            // Headers are capped separately: `SpvProof` accepts at most
            // `MAX_FOLLOWING_HEADERS`, so a rung beyond that carries the
            // longest run it may and states the rest through `as_of`. Building
            // a longer run would produce a claim every verifier rejects.
            let header_depth =
                rung.min(freenet_bitcoin_common::spv::MAX_FOLLOWING_HEADERS as u32 + 1);
            let Some(spv) = self
                .chain
                .build_spv_proof(found, height, header_depth, tip.height)?
            else {
                continue;
            };

            let body = ClaimBody {
                script_id: ScriptId::compute(self.cfg.network, &script),
                network: self.cfg.network,
                as_of: *tip,
                claim: Claim::ConfirmedOutput {
                    outpoint: freenet_bitcoin_common::OutPoint {
                        txid: freenet_bitcoin_common::Txid(txid),
                        vout,
                    },
                    value_sats,
                    anchor: scanned.anchor,
                    spv,
                },
            };
            let signed = SignedClaim::sign(signer.key(), &body)
                .map_err(|e| anyhow::anyhow!("signing deep observation: {e}"))?;
            round.record(&script, &body.claim, signed);
            store.mark_deep_published(self.cfg.network, &txid, vout, rung)?;
        }
        Ok(())
    }

    /// A signed watermark saying how far this bridge has scanned a script.
    ///
    /// Without it a reader cannot tell "this address has received nothing"
    /// from "nobody has looked yet" — a distinction a payment UI badly needs,
    /// and one a grow-only set of payments cannot otherwise express.
    pub fn scan_watermark(
        &self,
        signer: &Signer,
        script: &[u8],
        tip: &BlockAnchor,
    ) -> Result<SignedClaim> {
        let body = ClaimBody {
            script_id: ScriptId::compute(self.cfg.network, script),
            network: self.cfg.network,
            as_of: *tip,
            claim: Claim::ScannedTo,
        };
        SignedClaim::sign(signer.key(), &body)
            .map_err(|e| anyhow::anyhow!("signing scan watermark: {e}"))
    }

    /// A signed summary of one block, for the public tip contract.
    pub fn tip_entry(&self, signer: &Signer, block: &ScannedBlock) -> Result<SignedTipEntry> {
        let body = TipEntryBody {
            network: self.cfg.network,
            anchor: block.anchor,
            prev_hash: block.prev_hash,
            // Bitcoin's own clock, from the header. The bridge never asserts
            // the host's wall time as a fact about the chain.
            block_time: block.time,
            tx_count: block.tx_count,
            median_time: block.median_time,
        };
        SignedTipEntry::sign(signer.key(), &body)
            .map_err(|e| anyhow::anyhow!("signing tip entry: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use freenet_bitcoin_common::{BlockHash, OutpointStatus, Txid};

    /// **A reorg leaves the checkpoint on the chain the bridge now believes.**
    ///
    /// `handle_reorg` needs a chain client, which the helper below
    /// deliberately never connects, so the call cannot be executed here.
    /// Deleting it left every test green, and what it prevents is silent: the
    /// checkpoint names a block `forget_blocks_above` has just deleted, the
    /// next round reads the missing record as a fresh fork, resumes ABOVE it,
    /// and the replacement blocks are never scanned. That became reachable
    /// only when a round began holding the checkpoint back, so nothing older
    /// pins it. The needle is split because `include_str!` pulls in this test
    /// too.
    #[test]
    fn a_reorg_rewinds_the_checkpoint_to_the_fork() {
        let src = include_str!("observer.rs");
        assert!(
            src.contains(concat!("rewind_checkpoint_to(", "self.cfg.network, fork)")),
            "a reorg no longer rewinds the checkpoint, so a held checkpoint can \
             name a block it just forgot"
        );
    }

    /// An observer whose chain client is never used.
    ///
    /// `bitcoincore_rpc::Client::new` builds a transport rather than opening a
    /// connection, so this contacts nothing; the tests below only exercise
    /// `retraction_claims`, which touches neither the chain nor the store.
    fn observer() -> Observer {
        Observer::new(NetworkConfig {
            network: BitcoinNetwork::Signet,
            rpc_url: "http://127.0.0.1:1".into(),
            rpc_cookie_path: None,
            rpc_user: Some("u".into()),
            rpc_password: Some("p".into()),
            deep_confirmations: 6,
            max_reorg_depth: 100,
            always_watch: Vec::new(),
            demo_backfill_blocks: 144,
            history_epochs: freenet_bitcoin_history::DEFAULT_HISTORY_EPOCHS,
        })
        .expect("the RPC client is lazy, so no node is contacted")
    }

    fn outpoint(seed: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: Txid([seed; 32]),
            vout,
        }
    }

    fn bodies(claims: &ClaimsByScript, script: &[u8]) -> Vec<ClaimBody> {
        claims
            .get(script)
            .map(|v| v.iter().map(|c| c.body().unwrap()).collect())
            .unwrap_or_default()
    }

    /// The wiring, not just the arithmetic.
    ///
    /// `scan_ceiling`'s own tests prove the formula. They do NOT prove that a
    /// round which is going to retract something actually asks for the wider
    /// window -- that lived in a single argument at the call site, and deleting
    /// it left every test green. This exercises the decision through the type
    /// that owns both halves, so flipping it fails here.
    #[test]
    fn a_round_holding_retractions_widens_its_own_ceiling() {
        let tip = 1_000;
        let resume_from = tip - 60;

        let will_retract = ReorgOutcome {
            resume_from,
            orphaned: vec![(b"spk".to_vec(), outpoint(1, 0))],
        };
        assert_eq!(
            will_retract.scan_ceiling(tip, 100),
            tip,
            "a round that will sign retractions must scan as far as the tip it \
             stamps them with"
        );

        let nothing_to_retract = ReorgOutcome {
            resume_from,
            orphaned: Vec::new(),
        };
        assert_eq!(
            nothing_to_retract.scan_ceiling(tip, 100),
            resume_from + ROUND_SCAN_BLOCKS,
            "with nothing to contradict, the ordinary cap still applies"
        );
    }

    /// A round that retracts must have scanned as far as the tip it stamps the
    /// retraction with, or the blocks it skipped can re-confirm the outpoint at
    /// that very same tip in the next round.
    #[test]
    fn a_reorg_round_scans_all_the_way_to_the_tip() {
        let max_reorg = 100;
        let tip = 1_000;
        // Caught up, so a reorg forks at most `max_reorg_depth` below the tip.
        for depth in 1..=max_reorg {
            let next = tip - depth + 1;
            assert_eq!(
                scan_ceiling(next, tip, true, max_reorg),
                tip,
                "a reorg {depth} deep left blocks unscanned below the tip"
            );
        }
    }

    /// The guarantee stated precisely: it holds while the bridge is no more
    /// than one ordinary round behind the tip, and is not claimed beyond that.
    #[test]
    fn a_reorg_round_reaches_the_tip_from_up_to_one_round_behind() {
        let max_reorg = 100;
        let tip = 10_000;
        for lag in 0..=ROUND_SCAN_BLOCKS {
            for depth in 1..=max_reorg {
                let next = tip - lag - depth + 1;
                assert_eq!(
                    scan_ceiling(next, tip, true, max_reorg),
                    tip,
                    "lag {lag}, reorg depth {depth}"
                );
            }
        }
        // Further behind than that, the round is bounded again and the residual
        // on `retraction_claims` applies.
        let next = tip - ROUND_SCAN_BLOCKS - max_reorg - 1;
        assert!(scan_ceiling(next, tip, true, max_reorg) < tip);
    }

    /// An ordinary round stays capped, so a long catch-up on one network
    /// cannot hold up the others.
    #[test]
    fn an_ordinary_round_is_still_bounded_by_one_window() {
        assert_eq!(
            scan_ceiling(100, 10_000, false, 100),
            100 + ROUND_SCAN_BLOCKS
        );
        // Never past the tip, however wide the window.
        assert_eq!(scan_ceiling(100, 120, false, 100), 120);
        assert_eq!(scan_ceiling(100, 120, true, 100), 120);
        // A tip below `next` (nothing to scan) must not wrap.
        assert_eq!(scan_ceiling(200, 100, true, 100), 100);
        assert_eq!(scan_ceiling(u32::MAX - 1, u32::MAX, true, 100), u32::MAX);
    }

    /// The MECHANISM of the retraction suppression, on its own.
    ///
    /// `retraction_claims` skips an outpoint the round re-confirmed, and that
    /// depends on the rescan having RECORDED the reconfirmation. Those are two
    /// separate steps, and only the skip was tested: neutralising the
    /// recording left the whole suite green, so the core of the fix was
    /// unguarded inside the commit that added it.
    ///
    /// This drives the real `claims_from_block` against a real block and
    /// asserts ONLY on the recording, never going near `retraction_claims`, so
    /// it cannot pass by re-covering the lookup.
    #[test]
    fn a_rescanned_confirmation_is_recorded_as_reconfirmed() {
        use crate::chain::FoundOutput;

        let obs = observer();
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::load_or_create(&dir.path().join("key")).unwrap();
        let store = Store::open_in_memory().unwrap();
        let tip = BlockAnchor {
            height: 105,
            hash: BlockHash([7; 32]),
        };

        let script = vec![0x51u8];
        let (proof, txid, block_hash) =
            freenet_bitcoin_common::spv::testing::payment_proof(&script, 50_000, 1, [0xbb; 32]);
        let block = ScannedBlock {
            anchor: BlockAnchor {
                height: 104,
                hash: block_hash,
            },
            prev_hash: BlockHash([0xbb; 32]),
            header: proof.header,
            time: 1_700_000_000,
            median_time: 1_700_000_000,
            tx_count: 1,
            found: vec![FoundOutput {
                script_pubkey: script.clone(),
                txid,
                vout: 0,
                value_sats: 50_000,
                raw_tx: proof.raw_tx.clone(),
                merkle_branch: proof.merkle_branch.clone(),
                tx_index: proof.tx_index,
            }],
        };
        let found_outpoint = OutPoint { txid, vout: 0 };

        let mut round = RoundClaims::default();
        obs.claims_from_block(
            &store,
            &signer,
            &block,
            &tip,
            std::slice::from_ref(&script),
            &mut round,
        )
        .unwrap();

        assert!(
            round.was_reconfirmed(&found_outpoint),
            "the rescan confirmed this outpoint, so a retraction for it at the \
             same anchor must be suppressible -- if this set is not populated, \
             the bridge signs a Retracted and a ConfirmedOutput for one outpoint \
             at one identical as_of"
        );
        // Not vacuous: an outpoint the block did NOT contain is absent, so the
        // assertion above is about the recording and not about the set simply
        // answering true.
        assert!(!round.was_reconfirmed(&OutPoint { txid, vout: 1 }));
        assert!(!round.was_reconfirmed(&outpoint(9, 0)));
        assert!(
            !round.is_empty(),
            "the confirmation itself is still recorded"
        );
    }

    /// Scanned only because one payment to it is in doubt, an unwatched script
    /// yields that payment and nothing else: another output to it in the same
    /// block is neither recorded nor published.
    #[test]
    fn an_unwatched_script_yields_only_its_payment_in_doubt() {
        use crate::chain::FoundOutput;

        let obs = observer();
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::load_or_create(&dir.path().join("key")).unwrap();
        let store = Store::open_in_memory().unwrap();
        let tip = BlockAnchor {
            height: 105,
            hash: BlockHash([7; 32]),
        };
        let script = vec![0x51u8];
        let (proof, txid, block_hash) =
            freenet_bitcoin_common::spv::testing::payment_proof(&script, 50_000, 1, [0xbb; 32]);
        // Output 0 was confirmed once, then moved out of its block.
        store
            .record_output(obs.network(), &script, &txid.0, 0, 50_000, None)
            .unwrap();
        let found = |vout| FoundOutput {
            script_pubkey: script.clone(),
            txid,
            vout,
            value_sats: 50_000,
            raw_tx: proof.raw_tx.clone(),
            merkle_branch: proof.merkle_branch.clone(),
            tx_index: proof.tx_index,
        };
        let block = ScannedBlock {
            anchor: BlockAnchor {
                height: 104,
                hash: block_hash,
            },
            prev_hash: BlockHash([0xbb; 32]),
            header: proof.header,
            time: 1_700_000_000,
            median_time: 1_700_000_000,
            tx_count: 1,
            found: vec![found(0), found(1)],
        };

        let mut round = RoundClaims::default();
        obs.claims_from_block(&store, &signer, &block, &tip, &[], &mut round)
            .unwrap();

        assert_eq!(
            store.block_time_ms(obs.network(), 104).unwrap(),
            Some(1_700_000_000_000),
            "each scanned block is recorded with its time, which watch expiry reads"
        );
        assert!(round.was_reconfirmed(&OutPoint { txid, vout: 0 }));
        assert!(
            !round.was_reconfirmed(&OutPoint { txid, vout: 1 }),
            "a payment to an unwatched script that was never in doubt is not published"
        );
        let recorded: Vec<u32> = store
            .outputs_above(obs.network(), 0)
            .unwrap()
            .into_iter()
            .map(|(_, _, vout)| vout)
            .collect();
        assert_eq!(recorded, vec![0], "nor recorded");
    }

    /// A claim that is not a confirmation must NOT enter the reconfirmation
    /// set, or a retraction would suppress itself.
    #[test]
    fn only_a_confirmation_counts_as_a_reconfirmation() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::load_or_create(&dir.path().join("key")).unwrap();
        let op = outpoint(5, 0);
        let body = ClaimBody {
            script_id: ScriptId::compute(BitcoinNetwork::Signet, b"spk"),
            network: BitcoinNetwork::Signet,
            as_of: BlockAnchor {
                height: 100,
                hash: BlockHash([1; 32]),
            },
            claim: Claim::Retracted { outpoint: op },
        };
        let mut round = RoundClaims::default();
        round.record(
            b"spk",
            &body.claim,
            SignedClaim::sign(signer.key(), &body).unwrap(),
        );
        assert!(!round.was_reconfirmed(&op));
    }

    /// The pair the bridge must never sign.
    ///
    /// A reorg orphans an output and the same round's rescan finds it re-mined
    /// in the replacement chain. Both the retraction and the re-confirmation
    /// are stamped with the round's tip, so they would land at an IDENTICAL
    /// `as_of` — a contradiction the bridge signed itself, and one a third
    /// party could then submit selectively.
    #[test]
    fn an_output_re_mined_in_the_same_round_is_not_also_retracted() {
        let obs = observer();
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::load_or_create(&dir.path().join("key")).unwrap();
        let tip = BlockAnchor {
            height: 105,
            hash: BlockHash([7; 32]),
        };
        let script = b"spk".to_vec();
        let re_mined = outpoint(1, 0);
        let really_gone = outpoint(2, 1);

        // What the rescan produced for the re-mined output, exactly as
        // `claims_from_block` builds it.
        let mut round = RoundClaims::default();
        let confirmation = ClaimBody {
            script_id: ScriptId::compute(BitcoinNetwork::Signet, &script),
            network: BitcoinNetwork::Signet,
            as_of: tip,
            claim: Claim::ConfirmedOutput {
                outpoint: re_mined,
                value_sats: 50_000,
                anchor: BlockAnchor {
                    height: 104,
                    hash: BlockHash([8; 32]),
                },
                spv: freenet_bitcoin_common::spv::testing::payment_proof(&[0x51], 1, 1, [0xaa; 32])
                    .0,
            },
        };
        // Recorded through the ONE primitive the real scan uses, so the
        // reconfirmation set is populated the same way production populates it
        // rather than by hand.
        round.record(
            &script,
            &confirmation.claim,
            SignedClaim::sign(signer.key(), &confirmation).unwrap(),
        );

        obs.retraction_claims(
            &signer,
            &tip,
            &[(script.clone(), re_mined), (script.clone(), really_gone)],
            &mut round,
        )
        .unwrap();

        let by_script = round.into_by_script();
        let signed = bodies(&by_script, &script);
        let retracted: Vec<OutPoint> = signed
            .iter()
            .filter_map(|b| match &b.claim {
                Claim::Retracted { outpoint } => Some(*outpoint),
                _ => None,
            })
            .collect();
        assert_eq!(
            retracted,
            vec![really_gone],
            "only the output the rescan did NOT find may be retracted"
        );

        // No outpoint carries two claims at one `as_of` -- the property the
        // fold should never have to rescue.
        for op in [re_mined, really_gone] {
            let at_tip = signed
                .iter()
                .filter(|b| b.claim.outpoint() == Some(op) && b.as_of == tip)
                .count();
            assert!(at_tip <= 1, "{op:?} has {at_tip} claims at one anchor");
        }

        // And the re-mined payment reads as paid, which is the whole point of
        // suppressing its retraction rather than leaving the fold to resolve a
        // contradiction (it would resolve it to Retracted).
        let for_re_mined: Vec<&ClaimBody> = signed
            .iter()
            .filter(|b| b.claim.outpoint() == Some(re_mined))
            .collect();
        assert!(matches!(
            freenet_bitcoin_common::fold_outpoint_status(for_re_mined),
            Some(OutpointStatus::Confirmed { .. })
        ));
    }

    /// The suppression must not swallow a retraction that is actually due.
    #[test]
    fn an_output_the_rescan_did_not_find_is_still_retracted() {
        let obs = observer();
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::load_or_create(&dir.path().join("key")).unwrap();
        let tip = BlockAnchor {
            height: 105,
            hash: BlockHash([7; 32]),
        };
        let script = b"spk".to_vec();
        let gone = outpoint(3, 0);
        let mut round = RoundClaims::default();
        obs.retraction_claims(&signer, &tip, &[(script.clone(), gone)], &mut round)
            .unwrap();
        let signed = bodies(&round.into_by_script(), &script);
        assert_eq!(signed.len(), 1);
        assert_eq!(signed[0].as_of, tip);
        assert!(matches!(signed[0].claim, Claim::Retracted { outpoint } if outpoint == gone));
    }

    #[test]
    fn the_ladder_doubles_and_then_lands_exactly_on_the_ceiling() {
        // Rungs for the default ceiling of 6: 2, 4, 6. An application asking
        // for 3 confirmations settles at 4, one asking for 5 settles at 6.
        let rungs: Vec<u32> = (1..=10).map(|d| Observer::ladder_rung(d, 6)).collect();
        assert_eq!(rungs, vec![1, 2, 2, 4, 4, 6, 6, 6, 6, 6]);
    }

    #[test]
    fn every_required_depth_up_to_the_ceiling_is_eventually_reachable() {
        // The property that matters: for any depth an application may ask
        // for, some rung asserts at least that much. Without it the depth
        // bound in `OutpointStatus::confirmations_at` would strand orders
        // that can never be proved.
        for max in [2u32, 6, 12, 25, 100] {
            for required in 1..=max {
                let reached_needed = (1..=max * 2)
                    .find(|d| Observer::ladder_rung(*d, max) >= required)
                    .expect("some depth must assert at least `required`");
                assert!(
                    reached_needed <= required * 2,
                    "ceiling {max}: {required} confirmations waited until depth {reached_needed}"
                );
            }
        }
    }

    #[test]
    fn the_ladder_is_monotonic_so_a_rung_is_never_revisited() {
        for max in [2u32, 6, 25] {
            let mut last = 0;
            for d in 1..=(max + 5) {
                let r = Observer::ladder_rung(d, max);
                assert!(r >= last, "ceiling {max} went backwards at depth {d}");
                last = r;
            }
        }
    }

    #[test]
    fn a_degenerate_ceiling_asks_for_nothing_rather_than_panicking() {
        assert_eq!(Observer::ladder_rung(0, 0), 0);
        assert_eq!(Observer::ladder_rung(5, 0), 0);
        assert_eq!(Observer::ladder_rung(5, 1), 1);
    }
}
