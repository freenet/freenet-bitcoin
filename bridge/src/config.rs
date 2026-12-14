//! Bridge configuration.

use std::path::PathBuf;

use freenet_bitcoin_common::BitcoinNetwork;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NetworkConfig {
    pub network: BitcoinNetwork,
    /// Bitcoin Core RPC endpoint. Loopback only in any sane deployment.
    pub rpc_url: String,
    /// Path to Bitcoin Core's `.cookie`. Preferred over a password: it rotates
    /// on restart and never sits in a config file.
    pub rpc_cookie_path: Option<PathBuf>,
    pub rpc_user: Option<String>,
    pub rpc_password: Option<String>,
    /// The deepest confirmation any application using this bridge can prove.
    ///
    /// A verifier bounds a payment's depth by what the signing bridge asserted
    /// inside the claim, precisely so a submitter cannot pair a stale claim
    /// with a fresh chain tip (see `OutpointStatus::confirmations_at`). So the
    /// bridge re-publishes a confirmed payment as the chain buries it, on a
    /// doubling ladder up to this value, and an application asking for more
    /// confirmations than this will wait forever.
    ///
    /// 6 is the conventional mainnet figure and the conventional application
    /// default. Raise it if applications pointed at this bridge ask for more;
    /// the cost is `log2` extra claims per output, which the address
    /// contract's byte budget absorbs comfortably.
    #[serde(default = "default_deep_confirmations")]
    pub deep_confirmations: u32,
    /// How far back to walk when looking for a reorg fork point.
    #[serde(default = "default_reorg_depth")]
    pub max_reorg_depth: u32,
    /// Scripts this bridge always synchronizes, regardless of who asks.
    ///
    /// This is how the public demo data gets published: a curated, explicitly
    /// public address whose activity anybody can see without authenticating.
    /// It is not a watch list — nobody's interest is recorded by it.
    #[serde(default)]
    pub always_watch: Vec<String>,
    /// How many blocks of history to backfill for `always_watch` scripts.
    ///
    /// Bounded because a pruned node has not kept the early chain, and because
    /// an unbounded backfill on a busy address would fill the contract's claim
    /// cap with ancient history rather than recent activity.
    #[serde(default = "default_demo_backfill")]
    pub demo_backfill_blocks: u32,
    /// Number of 2,016-block difficulty epochs published to
    /// `BitcoinHistoryContract` (`E`, `E-1`, ..., `E-(N-1)`).
    ///
    /// Default is `4` (`6,049..=8,064` blocks = 42–56 nominal days), which
    /// guarantees >= 5,184 blocks (30+ real calendar days even during sustained
    /// +20% fast-block periods before difficulty retargets). Raise this value
    /// to serve longer horizons (e.g. `6` for 60+ real days, `28` for 1 year)
    /// without touching any contract WASM, or set `0` to disable history
    /// publishing for this network.
    #[serde(default = "default_history_epochs")]
    pub history_epochs: u32,
}

fn default_demo_backfill() -> u32 {
    144
}

fn default_history_epochs() -> u32 {
    freenet_bitcoin_history::DEFAULT_HISTORY_EPOCHS
}

fn default_deep_confirmations() -> u32 {
    6
}

fn default_reorg_depth() -> u32 {
    100
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BridgeConfig {
    /// Where the bridge's Ed25519 signing key lives.
    ///
    /// This key authenticates Bitcoin observations. It is NOT a Bitcoin key
    /// and holds no funds; compromising it lets an attacker sign false
    /// assertions, which the SPV evidence in each claim then refutes — that is
    /// exactly why the evidence is there.
    pub signing_key_path: PathBuf,
    pub database_path: PathBuf,
    /// Freenet node WebSocket URL used to publish contract updates.
    #[serde(default = "default_freenet_ws")]
    pub freenet_ws: String,
    /// Directory holding the compiled contract WASM, so the bridge can compute
    /// contract keys and PUT the contracts themselves.
    pub contract_dir: PathBuf,
    pub networks: Vec<NetworkConfig>,
}

fn default_freenet_ws() -> String {
    // 7509 is the gateway's websocket port. Older docs say 50509; that is stale.
    "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native".to_string()
}

impl BridgeConfig {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        let cfg: BridgeConfig = toml::from_str(&text)?;
        if cfg.networks.is_empty() {
            anyhow::bail!("configuration lists no networks; the bridge would do nothing");
        }
        // The bridge keeps the blocks from `BLOCKS_KEPT` below where it has
        // scanned upwards. Neither of these refuses the configuration: a
        // bridge that will not start observes nothing, and every payment mined
        // while it is down is missed, which is worse than either fault here.
        // `Store::open` does refuse one thing, a host clock reading before
        // 1970, because a bridge that runs on it dates every watch it inherits
        // wrongly and quietly, and there is nothing else to date them by.
        //
        // The block that ends a watch is `deep_confirmations - 1` below the
        // scan position, so a depth past `BLOCKS_KEPT + 1` names a block the
        // bridge no longer holds and no watch ends. That costs updates, not
        // payments, so it is reported and left alone rather than lowered: the
        // depth is the operator's judgement about how buried a payment must be
        // before this bridge will report it.
        let kept = crate::store::Store::BLOCKS_KEPT;
        for n in &cfg.networks {
            if n.deep_confirmations > kept + 1 {
                tracing::error!(
                    network = ?n.network,
                    deep_confirmations = n.deep_confirmations,
                    "deep_confirmations reaches past the {kept} blocks kept below the scan \
                     position, so no watch will end; lower it or watches last for ever"
                );
            }
            // A backfill past them asks to rewind to a block the bridge no
            // longer holds. `Store::rewind_checkpoint_to` stops at the oldest
            // it does hold, so this says so and changes nothing: the value is
            // also recorded as a watch's `scan_from_height`, which nothing
            // else may narrow.
            if n.demo_backfill_blocks > kept {
                tracing::error!(
                    network = ?n.network,
                    demo_backfill_blocks = n.demo_backfill_blocks,
                    "demo_backfill_blocks reaches past the {kept} blocks kept below the scan \
                     position; the rewind will stop at the oldest block kept, and the height \
                     it asks for is recorded with the demo watch for good, since nothing may \
                     narrow one"
                );
            }
        }
        Ok(cfg)
    }

    pub fn network(&self, n: BitcoinNetwork) -> Option<&NetworkConfig> {
        self.networks.iter().find(|c| c.network == n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minimal_config_parses() {
        let cfg: BridgeConfig = toml::from_str(
            r#"
            signing_key_path = "/var/lib/btcbridge/key"
            database_path = "/var/lib/btcbridge/bridge.sqlite"
            contract_dir = "/var/lib/btcbridge/contracts"

            [[networks]]
            network = "Signet"
            rpc_url = "http://127.0.0.1:38332"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.networks[0].deep_confirmations, 6);
        assert_eq!(
            cfg.networks[0].history_epochs,
            freenet_bitcoin_history::DEFAULT_HISTORY_EPOCHS
        );
    }

    #[test]
    fn history_epochs_can_be_raised_for_longer_horizons_or_disabled() {
        let cfg: BridgeConfig = toml::from_str(
            r#"
            signing_key_path = "/k"
            database_path = "/d"
            contract_dir = "/c"

            [[networks]]
            network = "Bitcoin"
            rpc_url = "http://127.0.0.1:8332"
            history_epochs = 7

            [[networks]]
            network = "Signet"
            rpc_url = "http://127.0.0.1:38332"
            history_epochs = 0
            "#,
        )
        .unwrap();
        assert_eq!(cfg.networks[0].history_epochs, 7);
        assert_eq!(cfg.networks[1].history_epochs, 0);
    }

    /// A depth past the blocks the bridge keeps ends no watch, and a backfill
    /// past them asks to rewind to a block it no longer holds, which reads as
    /// a reorg. Neither refuses the configuration and neither is narrowed:
    /// both are reported and left as they are, since the rewind stops at the
    /// oldest block held on its own and the depth is the operator's call.
    #[test]
    fn a_depth_or_backfill_past_the_blocks_kept_is_reported_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bridge.toml");
        let cfg = |extra: &str| {
            format!(
                r#"
                signing_key_path = "/k"
                database_path = "/d"
                contract_dir = "/c"

                [[networks]]
                network = "Signet"
                rpc_url = "http://127.0.0.1:38332"
                {extra}
                "#
            )
        };
        let kept = crate::store::Store::BLOCKS_KEPT;
        // A depth past the blocks kept is reported, not refused: a bridge that
        // will not start misses every payment mined while it is down.
        std::fs::write(&path, cfg(&format!("deep_confirmations = {}", kept + 2))).unwrap();
        let loaded = BridgeConfig::load(&path).expect("a deep config still starts the bridge");
        assert_eq!(
            loaded.networks[0].deep_confirmations,
            kept + 2,
            "left alone"
        );
        // A backfill past them is reported and kept as it is: the rewind stops
        // at the oldest block held, and the value is also recorded as a
        // watch's `scan_from_height`, which nothing else may narrow.
        std::fs::write(&path, cfg(&format!("demo_backfill_blocks = {}", kept + 1))).unwrap();
        let loaded = BridgeConfig::load(&path).expect("a wide demo window still starts it");
        assert_eq!(
            loaded.networks[0].demo_backfill_blocks,
            kept + 1,
            "left alone"
        );
    }

    /// The bridge used to serve HTTP, configured by `listen` and `auth`. A
    /// config file still carrying them must keep loading after an upgrade:
    /// refusing it would stop the bridge on restart over two settings that no
    /// longer do anything.
    #[test]
    fn a_config_written_for_the_old_http_service_still_parses() {
        let cfg: BridgeConfig = toml::from_str(
            r#"
            signing_key_path = "/k"
            database_path = "/d"
            contract_dir = "/c"
            listen = "127.0.0.1:8431"
            auth = { mode = "ghost_key" }

            [[networks]]
            network = "Bitcoin"
            rpc_url = "http://127.0.0.1:8332"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.networks[0].network, BitcoinNetwork::Bitcoin);
    }

    #[test]
    fn a_config_with_no_networks_is_rejected_rather_than_silently_idle() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            "signing_key_path=\"/k\"\ndatabase_path=\"/d\"\ncontract_dir=\"/c\"\nnetworks=[]\n",
        )
        .unwrap();
        assert!(BridgeConfig::load(&p).is_err());
    }
}
