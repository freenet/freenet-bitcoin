//! Reading Bitcoin, and turning what we read into verifiable evidence.
//!
//! # Working against a pruned node with no `txindex`
//!
//! The node this talks to keeps ~10GB of recent blocks and no transaction
//! index, so "look up this old transaction" is simply not available. Nothing
//! here needs it. The bridge observes blocks as they arrive, extracts what it
//! cares about at that moment, and keeps its own small index — the "incremental
//! observation plus a small local index" the deployment is designed around.
//!
//! For history, `scantxoutset` scans the UTXO set and works on a pruned node.
//! It finds current *unspent* outputs only, which is exactly right for
//! "has this invoice been paid" and wrong for "show me this address's full
//! history". That limit is deliberate and documented rather than worked around
//! by turning on `txindex`, which would cost tens of gigabytes.

use anyhow::{Context, Result};
use bitcoin::consensus::Encodable;
use bitcoin::hashes::Hash;
use bitcoincore_rpc::json::GetBlockchainInfoResult;
use bitcoincore_rpc::{Auth, Client, RpcApi};
use freenet_bitcoin_common::spv::{BlockHeader, SpvProof};
use freenet_bitcoin_common::{BitcoinNetwork, BlockAnchor, BlockHash, Txid};

use crate::config::NetworkConfig;

/// The `bitcoin` crate's name for a network this bridge observes.
pub fn bitcoin_network(network: BitcoinNetwork) -> bitcoin::Network {
    match network {
        BitcoinNetwork::Bitcoin => bitcoin::Network::Bitcoin,
        BitcoinNetwork::Testnet4 => bitcoin::Network::Testnet4,
        BitcoinNetwork::Signet => bitcoin::Network::Signet,
        BitcoinNetwork::Regtest => bitcoin::Network::Regtest,
    }
}

// Why a node is checked at all.
//
// Every tip the bridge reads comes through `ChainClient::tip`, and a tip is
// trusted a long way. The observer scans and signs whatever that node calls
// the chain, under this network's name. The inbox floor is raised from the
// mainnet tip and is never lowered, so a single reading from a node on the
// wrong chain can lift it past every real request for good, which discards the
// requests waiting and then jams the inbox (freenet-bitcoin#20).
//
// Two checks, because each misses what the other catches. The chain name is
// cheap and read with every tip, but a fork of Bitcoin Core for another coin
// reports "main" too. The genesis block tells coins apart. It is read with every
// tip rather than cached: it is one cheap read from the node's block index, and a
// cache would trust a client's address to keep reaching the same daemon, which
// a different daemon restarted onto that address breaks. The observer's client
// is never rebuilt, so a cached check would never run again for it.
//
// What neither catches: a custom signet shares both the name and the genesis
// block of the default one, so it passes on a Signet slot, and the observer then
// scans that chain and signs what it finds there as Signet. It cannot move the
// inbox floor, which only mainnet feeds, but it is signed evidence about the
// wrong chain, and Signet is a network this bridge really runs. The same holds
// for regtest, whose instances also share one genesis. The two reads are also
// separate calls, so an address balanced across several daemons could answer
// them from different ones; nothing is deployed that way. And a node on the
// right chain serving a corrupt one can still report a wrong height, which is
// why #20 stays open.
//
// Refusing costs nothing that matters. The observer logs the round as failed
// and tries again, and the inbox worker treats the tip as unreadable, which
// leaves the floor where it was.

/// Refuse a node whose reported chain is not the network the config names for
/// it. Names are Bitcoin Core's own, which is how the operator sees them.
pub fn check_chain(configured: BitcoinNetwork, reported: bitcoin::Network) -> Result<()> {
    let expected = bitcoin_network(configured);
    anyhow::ensure!(
        reported == expected,
        "the node configured for {configured:?} reports chain \"{}\", but {configured:?} is \
         chain \"{}\", so its tip is refused",
        reported.to_core_arg(),
        expected.to_core_arg()
    );
    Ok(())
}

/// Refuse a node whose genesis block is not the configured network's. This is
/// what tells Bitcoin from a fork of it for another coin, whose node reports the
/// same chain name.
pub fn check_genesis(configured: BitcoinNetwork, reported: bitcoin::BlockHash) -> Result<()> {
    let expected = bitcoin::constants::genesis_block(bitcoin_network(configured)).block_hash();
    anyhow::ensure!(
        reported == expected,
        "the node configured for {configured:?} has genesis block {reported}, not \
         {configured:?}'s {expected}, so it is not on that chain and its tip is refused"
    );
    Ok(())
}

/// The tip a `getblockchaininfo` reply gives, refused unless the reply names
/// the configured chain. Kept apart from [`ChainClient::tip`] so the refusal is
/// tested against the real reply type rather than against source text.
fn anchor_from_info(
    configured: BitcoinNetwork,
    info: &GetBlockchainInfoResult,
) -> Result<BlockAnchor> {
    check_chain(configured, info.chain)?;
    Ok(BlockAnchor {
        height: info.blocks as u32,
        hash: BlockHash(info.best_block_hash.to_byte_array()),
    })
}

pub struct ChainClient {
    rpc: Client,
    pub network: BitcoinNetwork,
}

/// A payment to a watched script, found in a block.
#[derive(Clone, Debug)]
pub struct FoundOutput {
    pub script_pubkey: Vec<u8>,
    pub txid: Txid,
    pub vout: u32,
    pub value_sats: u64,
    /// Witness-stripped transaction bytes, whose SHA256d is `txid`.
    pub raw_tx: Vec<u8>,
    /// Merkle branch from this transaction to the block's root.
    pub merkle_branch: Vec<[u8; 32]>,
    pub tx_index: u32,
}

/// What a block scan produced.
#[derive(Clone, Debug)]
pub struct ScannedBlock {
    pub anchor: BlockAnchor,
    pub prev_hash: BlockHash,
    pub header: BlockHeader,
    pub time: u32,
    pub median_time: u32,
    pub tx_count: u32,
    pub found: Vec<FoundOutput>,
}

impl ChainClient {
    pub fn connect(cfg: &NetworkConfig) -> Result<Self> {
        let auth = match (&cfg.rpc_cookie_path, &cfg.rpc_user, &cfg.rpc_password) {
            (Some(p), _, _) => Auth::CookieFile(p.clone()),
            (None, Some(u), Some(pw)) => Auth::UserPass(u.clone(), pw.clone()),
            _ => anyhow::bail!(
                "network {:?} has neither a cookie path nor rpc_user/rpc_password",
                cfg.network
            ),
        };
        let rpc = Client::new(&cfg.rpc_url, auth)
            .with_context(|| format!("connecting to Bitcoin Core at {}", cfg.rpc_url))?;
        Ok(ChainClient {
            rpc,
            network: cfg.network,
        })
    }

    /// The node's tip, refused unless the node is on the configured network.
    /// See the note above `check_chain` for why, and for what it cannot catch.
    pub fn tip(&self) -> Result<BlockAnchor> {
        let genesis = self
            .rpc
            .get_block_hash(0)
            .context("reading the node's genesis block hash")?;
        check_genesis(self.network, genesis)?;
        let info = self.rpc.get_blockchain_info()?;
        anchor_from_info(self.network, &info)
    }

    pub fn in_initial_block_download(&self) -> Result<bool> {
        Ok(self.rpc.get_blockchain_info()?.initial_block_download)
    }

    pub fn block_hash_at(&self, height: u32) -> Result<BlockHash> {
        Ok(BlockHash(
            self.rpc.get_block_hash(height as u64)?.to_byte_array(),
        ))
    }

    /// Compact `(hash, block_time)` for one height, read from Bitcoin Core's
    /// block-header index. Works on pruned nodes all the way back to block 0.
    pub fn block_entry_at(
        &self,
        height: u32,
    ) -> Result<freenet_bitcoin_history::HistoryBlockEntry> {
        let hash = self.rpc.get_block_hash(height as u64)?;
        let header = self.rpc.get_block_header(&hash)?;
        Ok(freenet_bitcoin_history::HistoryBlockEntry {
            hash: BlockHash(hash.to_byte_array()),
            block_time: header.time,
        })
    }

    /// Long-poll for a new block.
    ///
    /// Cheaper and lower-latency than polling `getbestblockhash`, and it means
    /// the bridge does not need a ZMQ dependency to be responsive. Returns
    /// `None` on timeout, which is a normal quiet period, not an error.
    ///
    /// The anchor this returns is NOT checked against the configured network.
    /// Nothing calls this today. Before anything does, route what it returns
    /// through [`ChainClient::tip`] or the same checks, or a node on the wrong
    /// chain can reach the observer or the inbox floor around them
    /// (freenet-bitcoin#20).
    pub fn wait_for_new_block(&self, timeout_ms: u64) -> Result<Option<BlockAnchor>> {
        let v: serde_json::Value = self
            .rpc
            .call("waitfornewblock", &[serde_json::json!(timeout_ms)])?;
        let (Some(hash), Some(height)) = (v.get("hash"), v.get("height")) else {
            return Ok(None);
        };
        let hash: bitcoin::BlockHash = hash
            .as_str()
            .and_then(|s| s.parse().ok())
            .context("waitfornewblock returned an unparseable hash")?;
        Ok(Some(BlockAnchor {
            height: height.as_u64().unwrap_or(0) as u32,
            hash: BlockHash(hash.to_byte_array()),
        }))
    }

    /// Broadcast an already-signed transaction.
    ///
    /// The bridge never signs anything on a user's behalf; this is a relay and
    /// nothing more. Re-broadcasting a transaction the node already has is not
    /// an error, so repeated requests are harmless.
    pub fn broadcast(&self, raw_tx: &[u8]) -> Result<(Txid, bool)> {
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(raw_tx)
            .context("transaction bytes are not a valid Bitcoin transaction")?;
        let txid = Txid(tx.compute_txid().to_byte_array());
        match self.rpc.send_raw_transaction(&tx) {
            Ok(_) => Ok((txid, false)),
            Err(e) => {
                let msg = e.to_string();
                // Already in the mempool or already mined: the caller's intent
                // is satisfied, so report success rather than an error.
                if msg.contains("already in block chain")
                    || msg.contains("txn-already-known")
                    || msg.contains("txn-already-in-mempool")
                {
                    Ok((txid, true))
                } else {
                    Err(anyhow::anyhow!(msg))
                }
            }
        }
    }

    /// Transactions currently in the mempool.
    pub fn mempool_txids(&self) -> Result<Vec<bitcoin::Txid>> {
        Ok(self.rpc.get_raw_mempool()?)
    }

    /// Fetch a mempool transaction. Works without `txindex` because the node
    /// keeps its own mempool in memory.
    pub fn mempool_tx(&self, txid: &bitcoin::Txid) -> Result<Option<bitcoin::Transaction>> {
        match self.rpc.get_raw_transaction(txid, None) {
            Ok(tx) => Ok(Some(tx)),
            Err(_) => Ok(None),
        }
    }

    /// Scan one block for outputs paying any watched script.
    pub fn scan_block(&self, hash: &BlockHash, watched: &[Vec<u8>]) -> Result<ScannedBlock> {
        let bh = bitcoin::BlockHash::from_byte_array(hash.0);
        let block = self.rpc.get_block(&bh)?;
        let info = self.rpc.get_block_header_info(&bh)?;

        let mut header_bytes = Vec::with_capacity(80);
        block
            .header
            .consensus_encode(&mut header_bytes)
            .context("serializing block header")?;
        let header = BlockHeader(
            <[u8; 80]>::try_from(header_bytes.as_slice())
                .map_err(|_| anyhow::anyhow!("block header was not 80 bytes"))?,
        );

        let txids: Vec<[u8; 32]> = block
            .txdata
            .iter()
            .map(|t| t.compute_txid().to_byte_array())
            .collect();

        let mut found = Vec::new();
        for (idx, tx) in block.txdata.iter().enumerate() {
            for (vout, out) in tx.output.iter().enumerate() {
                let spk = out.script_pubkey.as_bytes().to_vec();
                if !watched.contains(&spk) {
                    continue;
                }
                found.push(FoundOutput {
                    script_pubkey: spk,
                    txid: Txid(tx.compute_txid().to_byte_array()),
                    vout: vout as u32,
                    value_sats: out.value.to_sat(),
                    raw_tx: witness_stripped(tx)?,
                    merkle_branch: merkle_branch(&txids, idx),
                    tx_index: idx as u32,
                });
            }
        }

        Ok(ScannedBlock {
            anchor: BlockAnchor {
                height: info.height as u32,
                hash: *hash,
            },
            prev_hash: BlockHash(block.header.prev_blockhash.to_byte_array()),
            header,
            time: block.header.time,
            median_time: info.median_time.unwrap_or(block.header.time as usize) as u32,
            tx_count: block.txdata.len() as u32,
            found,
        })
    }

    /// The 80-byte header at a height, for building depth evidence.
    pub fn header_at(&self, height: u32) -> Result<BlockHeader> {
        let hash = self.rpc.get_block_hash(height as u64)?;
        let header = self.rpc.get_block_header(&hash)?;
        let mut bytes = Vec::with_capacity(80);
        header.consensus_encode(&mut bytes)?;
        Ok(BlockHeader(
            <[u8; 80]>::try_from(bytes.as_slice())
                .map_err(|_| anyhow::anyhow!("header was not 80 bytes"))?,
        ))
    }

    /// Build a full SPV proof for an output, burying it under `depth-1`
    /// following headers.
    ///
    /// Returns `None` if the chain is not yet deep enough, which is the normal
    /// case for a payment that has only just been seen.
    pub fn build_spv_proof(
        &self,
        found: &FoundOutput,
        block_height: u32,
        depth: u32,
        tip_height: u32,
    ) -> Result<Option<SpvProof>> {
        if tip_height < block_height + depth.saturating_sub(1) {
            return Ok(None);
        }
        let header = self.header_at(block_height)?;
        let mut following = Vec::new();
        for h in (block_height + 1)..=(block_height + depth.saturating_sub(1)) {
            following.push(self.header_at(h)?);
        }
        Ok(Some(SpvProof {
            raw_tx: found.raw_tx.clone(),
            merkle_branch: found.merkle_branch.clone(),
            tx_index: found.tx_index,
            header,
            following_headers: following,
        }))
    }

    /// Find the height at which our recorded chain and the node's diverge.
    ///
    /// Walks back from `from_height` comparing recorded hashes with the node's
    /// current view. Returns the highest height at which they still agree —
    /// the fork point. Anything above it was orphaned.
    pub fn find_fork_point(
        &self,
        from_height: u32,
        max_depth: u32,
        recorded: impl Fn(u32) -> Option<BlockHash>,
    ) -> Result<u32> {
        let floor = from_height.saturating_sub(max_depth);
        let mut h = from_height;
        loop {
            match recorded(h) {
                // Nothing recorded here, so nothing above it can be orphaned
                // by us: treat it as agreement and stop.
                None => return Ok(h),
                Some(ours) => {
                    if self.block_hash_at(h)? == ours {
                        return Ok(h);
                    }
                }
            }
            if h <= floor {
                // A reorg deeper than we are willing to look. Reporting the
                // floor makes the caller rescan that whole window, which is
                // slow but correct; silently accepting the divergence would
                // leave permanently wrong state.
                return Ok(floor);
            }
            h -= 1;
        }
    }
}

/// Serialize a transaction without witness data.
///
/// A txid commits to the *stripped* serialization, so this is the only form
/// whose SHA256d equals the txid — and therefore the only form an SPV verifier
/// can check. Emitting the witness form would make every proof fail.
pub fn witness_stripped(tx: &bitcoin::Transaction) -> Result<Vec<u8>> {
    let mut stripped = tx.clone();
    for input in &mut stripped.input {
        input.witness.clear();
    }
    let mut bytes = Vec::new();
    stripped.consensus_encode(&mut bytes)?;
    Ok(bytes)
}

fn sha256d(data: &[u8]) -> [u8; 32] {
    use bitcoin::hashes::sha256d::Hash as Sha256d;
    Sha256d::hash(data).to_byte_array()
}

/// Compute the Merkle branch proving `index` is in a tree over `txids`.
///
/// Bitcoin duplicates the final element when a level has an odd count. Getting
/// that wrong produces a branch that folds to the wrong root only for
/// odd-sized levels, which is the kind of bug that passes a two-transaction
/// test and fails in production — hence the odd-level tests below.
pub fn merkle_branch(txids: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let mut branch = Vec::new();
    let mut level: Vec<[u8; 32]> = txids.to_vec();
    let mut idx = index;

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().expect("level is non-empty");
            level.push(last);
        }
        let sibling = if idx.is_multiple_of(2) {
            idx + 1
        } else {
            idx - 1
        };
        branch.push(level[sibling]);

        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(&pair[1]);
            next.push(sha256d(&buf));
        }
        level = next;
        idx /= 2;
    }
    branch
}

/// The Merkle root over a list of txids, for testing the branch against.
pub fn merkle_root(txids: &[[u8; 32]]) -> [u8; 32] {
    if txids.is_empty() {
        return [0u8; 32];
    }
    let mut level = txids.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().expect("non-empty");
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(&pair[1]);
            next.push(sha256d(&buf));
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    use freenet_bitcoin_common::spv::merkle_root_from_branch;

    fn txid(n: u8) -> [u8; 32] {
        let mut t = [0u8; 32];
        t[0] = n;
        t[31] = n.wrapping_mul(3);
        t
    }

    /// The branch must fold back to the root for EVERY position in trees of
    /// every size, odd sizes included. Odd levels are where the
    /// duplicate-the-last-element rule bites, and a test with only powers of
    /// two would miss it entirely.
    #[test]
    fn every_branch_folds_back_to_the_root_for_all_tree_sizes() {
        for n in 1..=17usize {
            let txids: Vec<[u8; 32]> = (0..n).map(|i| txid(i as u8)).collect();
            let root = merkle_root(&txids);
            for i in 0..n {
                let branch = merkle_branch(&txids, i);
                let folded = merkle_root_from_branch(&Txid(txids[i]), &branch, i as u32).unwrap();
                assert_eq!(
                    folded, root,
                    "tree of {n} txids, position {i}: branch did not fold to the root"
                );
            }
        }
    }

    #[test]
    fn a_single_transaction_block_needs_no_branch() {
        let txids = vec![txid(1)];
        assert!(merkle_branch(&txids, 0).is_empty());
        assert_eq!(merkle_root(&txids), txid(1));
    }

    #[test]
    fn a_branch_from_the_wrong_position_does_not_fold_to_the_root() {
        // Guards against a branch that would verify regardless of index,
        // which would let evidence be reused for the wrong transaction.
        let txids: Vec<[u8; 32]> = (0..8).map(|i| txid(i as u8)).collect();
        let root = merkle_root(&txids);
        let branch = merkle_branch(&txids, 3);
        let folded = merkle_root_from_branch(&Txid(txids[3]), &branch, 4).unwrap();
        assert_ne!(folded, root);
    }

    #[test]
    fn stripping_witness_data_preserves_the_txid() {
        // The whole SPV chain rests on this: sha256d(stripped) == txid.
        use bitcoin::{
            absolute::LockTime, transaction::Version, Amount, ScriptBuf, Transaction, TxIn, TxOut,
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                witness: bitcoin::Witness::from_slice(&[vec![0xab; 72], vec![0xcd; 33]]),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x00, 0x14, 0xaa, 0xbb]),
            }],
        };
        let stripped = witness_stripped(&tx).unwrap();
        assert_eq!(
            sha256d(&stripped),
            tx.compute_txid().to_byte_array(),
            "the stripped serialization must hash to the txid"
        );
        // And the stripped form must be parseable by the contract-side parser.
        let outs = freenet_bitcoin_common::spv::parse_tx_outputs(&stripped).unwrap();
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].value_sats, 50_000);
    }

    #[test]
    fn fork_point_is_the_highest_agreeing_height() {
        // Simulates: we recorded a chain, the node reorged below our tip.
        let recorded = |h: u32| Some(BlockHash([h as u8; 32]));
        // Node agrees at or below 97, differs above.
        struct Fake;
        impl Fake {
            fn hash_at(h: u32) -> BlockHash {
                if h <= 97 {
                    BlockHash([h as u8; 32])
                } else {
                    BlockHash([0xff; 32])
                }
            }
        }
        // Re-implement the walk locally: find_fork_point needs an RPC client,
        // so exercise the same logic to pin the expected answer.
        let mut h = 100u32;
        let fork = loop {
            match recorded(h) {
                None => break h,
                Some(ours) if Fake::hash_at(h) == ours => break h,
                _ => {}
            }
            if h == 0 {
                break 0;
            }
            h -= 1;
        };
        assert_eq!(fork, 97);
    }

    const ALL: [BitcoinNetwork; 4] = [
        BitcoinNetwork::Bitcoin,
        BitcoinNetwork::Testnet4,
        BitcoinNetwork::Signet,
        BitcoinNetwork::Regtest,
    ];

    /// Each network accepts a node on its own chain and refuses a node on any
    /// other. The pairs a real misconfiguration produces are the ones that
    /// matter: mainnet's slot pointed at a test chain, and testnet4's pointed
    /// at the older testnet, which is also "a testnet" and is not this one.
    #[test]
    fn a_node_on_another_chain_is_refused_and_one_on_its_own_is_accepted() {
        for configured in ALL {
            assert!(
                check_chain(configured, bitcoin_network(configured)).is_ok(),
                "{configured:?} accepts a node on its own chain"
            );
            for other in ALL.into_iter().filter(|o| *o != configured) {
                assert!(
                    check_chain(configured, bitcoin_network(other)).is_err(),
                    "{configured:?} refuses a node on {other:?}"
                );
            }
        }
        assert!(
            check_chain(BitcoinNetwork::Testnet4, bitcoin::Network::Testnet).is_err(),
            "the older testnet is not testnet4"
        );
        assert!(
            check_chain(BitcoinNetwork::Bitcoin, bitcoin::Network::Testnet).is_err(),
            "nor is it mainnet"
        );
    }

    /// `getblockchaininfo` reports Bitcoin Core's own name for the chain, so
    /// the mapping is pinned to those names. A mapping that drifted from them
    /// would refuse every node, and one that drifted to the wrong network
    /// would accept the very node this check exists to refuse.
    #[test]
    fn each_network_maps_to_the_chain_bitcoin_core_reports_for_it() {
        for (network, core_name) in [
            (BitcoinNetwork::Bitcoin, "main"),
            (BitcoinNetwork::Testnet4, "testnet4"),
            (BitcoinNetwork::Signet, "signet"),
            (BitcoinNetwork::Regtest, "regtest"),
        ] {
            assert_eq!(
                bitcoin_network(network),
                bitcoin::Network::from_core_arg(core_name).expect("a name Core uses"),
                "{network:?} is what Core calls {core_name}"
            );
        }
    }

    /// Each network accepts its own genesis block and refuses every other
    /// network's.
    #[test]
    fn a_node_whose_genesis_is_another_networks_is_refused() {
        let genesis = |n| bitcoin::constants::genesis_block(bitcoin_network(n)).block_hash();
        for configured in ALL {
            assert!(
                check_genesis(configured, genesis(configured)).is_ok(),
                "{configured:?} accepts its own genesis"
            );
            for other in ALL.into_iter().filter(|o| *o != configured) {
                assert!(
                    check_genesis(configured, genesis(other)).is_err(),
                    "{configured:?} refuses {other:?}'s genesis"
                );
            }
        }
    }

    /// The case a chain name alone lets through: a node for another coin that
    /// reports "main" too, on the mainnet slot. Litecoin's is the example. The
    /// mainnet genesis is pinned to its well-known value as well, so a change
    /// in the bitcoin crate cannot silently move what mainnet accepts.
    #[test]
    fn another_coins_node_on_the_mainnet_slot_is_refused() {
        let bitcoin: bitcoin::BlockHash =
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
                .parse()
                .unwrap();
        let litecoin: bitcoin::BlockHash =
            "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"
                .parse()
                .unwrap();
        assert!(
            check_genesis(BitcoinNetwork::Bitcoin, bitcoin).is_ok(),
            "mainnet's own genesis"
        );
        assert!(
            check_genesis(BitcoinNetwork::Bitcoin, litecoin).is_err(),
            "a Litecoin node reports chain \"main\" and is still refused"
        );
    }

    /// The genesis blocks nova's own nodes report, read with `getblockhash 0`
    /// on 2026-09-16, so the claim that this bridge's live nodes are accepted
    /// is a test rather than a remark. A check that refused these would stop
    /// observation on the networks the bridge actually runs.
    #[test]
    fn the_genesis_blocks_the_live_nodes_report_are_accepted() {
        let mainnet: bitcoin::BlockHash =
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
                .parse()
                .unwrap();
        let signet: bitcoin::BlockHash =
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
                .parse()
                .unwrap();
        assert!(
            check_genesis(BitcoinNetwork::Bitcoin, mainnet).is_ok(),
            "nova's mainnet node"
        );
        assert!(
            check_genesis(BitcoinNetwork::Signet, signet).is_ok(),
            "nova's signet node"
        );
    }

    /// A real `getblockchaininfo` reply, taken from the signet node this bridge
    /// runs against, so the refusal is tested through the real reply type and
    /// its real deserializer rather than a hand-built value.
    const SIGNET_INFO: &str = r#"{
      "chain": "signet",
      "blocks": 322399,
      "headers": 322399,
      "bestblockhash": "0000000a5cdb5edbec1472d7e6380244f4640f71e178abab69664fcb0c433dbe",
      "bits": "1d1419ac",
      "target": "0000001419ac0000000000000000000000000000000000000000000000000000",
      "difficulty": 0.0497497897201228,
      "time": 1789594564,
      "mediantime": 1789591264,
      "verificationprogress": 1,
      "initialblockdownload": false,
      "chainwork": "000000000000000000000000000000000000000000000000000010c7d68f0d60",
      "size_on_disk": 2074724100,
      "pruned": true,
      "pruneheight": 316295,
      "automatic_pruning": true,
      "prune_target_size": 2097152000,
      "signet_challenge": "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae",
      "warnings": []
    }"#;

    /// That reply, as it would read if the node named `chain` instead.
    fn reply_naming(chain: &str) -> GetBlockchainInfoResult {
        let mut v: serde_json::Value = serde_json::from_str(SIGNET_INFO).unwrap();
        v["chain"] = serde_json::json!(chain);
        serde_json::from_value(v).expect("the shape of a reply the node really sends")
    }

    #[test]
    fn a_real_reply_gives_its_tip_only_on_the_network_it_names() {
        let tip = anchor_from_info(BitcoinNetwork::Signet, &reply_naming("signet"))
            .expect("a signet reply on the signet slot");
        let best: bitcoin::BlockHash =
            "0000000a5cdb5edbec1472d7e6380244f4640f71e178abab69664fcb0c433dbe"
                .parse()
                .unwrap();
        assert_eq!(tip.height, 322399, "the reply's height");
        assert!(
            tip.hash == BlockHash(best.to_byte_array()),
            "and its best block"
        );
        assert!(
            anchor_from_info(BitcoinNetwork::Bitcoin, &reply_naming("signet")).is_err(),
            "a signet node on the mainnet slot, which is #20"
        );
        assert!(
            anchor_from_info(BitcoinNetwork::Bitcoin, &reply_naming("main")).is_ok(),
            "the same reply naming mainnet"
        );
        assert!(
            anchor_from_info(BitcoinNetwork::Testnet4, &reply_naming("test")).is_err(),
            "the older testnet on the testnet4 slot"
        );
    }

    /// The tests above exercise the checks, not whether `tip` goes through
    /// them, so the wiring is pinned: `tip` calls the genesis check and builds
    /// its anchor through `anchor_from_info`, and builds none of its own around
    /// them. Comments are stripped before searching, line and block alike,
    /// because commenting a check out is the likeliest way one gets disabled
    /// and a plain text search would still find it there. It is still a text
    /// match: an `if false` around a check would pass it, which is why the
    /// refusal itself is tested through `anchor_from_info` and `check_genesis`.
    #[test]
    fn tip_goes_through_both_checks() {
        let src = include_str!("chain.rs");
        let start = src
            .find(concat!("pub fn ", "tip(&self)"))
            .expect("ChainClient::tip is declared in chain.rs");
        let body = &src[start..];
        let body = &body[..body.find("\n    }\n").expect("its body ends")];
        // Strip block comments, then line comments.
        let mut unblocked = String::new();
        let mut rest = body;
        while let Some(open) = rest.find("/*") {
            unblocked.push_str(&rest[..open]);
            rest = rest[open..]
                .find("*/")
                .map_or("", |close| &rest[open + close + 2..]);
        }
        unblocked.push_str(rest);
        let code: Vec<&str> = unblocked
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        let code = code.join("\n");
        assert!(
            code.contains(concat!("check_", "genesis(self.network, genesis)?")),
            "tip checks the genesis block"
        );
        assert!(
            code.contains(concat!("anchor_", "from_info(self.network, &info)")),
            "tip builds its anchor through the chain check"
        );
        assert!(
            !code.contains(concat!("Block", "Anchor {")),
            "tip builds no anchor of its own around the checks"
        );
    }
}
