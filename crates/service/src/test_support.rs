use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy::primitives::{Address, Bytes, U256};
use broadcaster_core::crypto::railgun::ViewingKeyData;
use broadcaster_core::query_rpc_pool::QueryRpcPool;
use config::Chain;
use fees::Manager as FeesManager;
use local_db::{DbConfig, DbStore};
use tokio::sync::Semaphore;
use tx_submit::TxBroadcaster;
use waku_relay::client::Client;

use crate::{BroadcasterService, MAX_PENDING_REJECTION_REPLIES, WAD};

/// A Polygon service with no RPC endpoints, POI or EVM wallets, publishing through `client`.
pub(crate) fn offline_service(client: Client, db_root: &Path) -> BroadcasterService {
    let chain_cfg: Chain = serde_json::from_value(serde_json::json!({
        "key": { "ViewingPrivkey": "0x" },
        "chain_id": 137,
        "fee_bonus": 0,
        "fees_ttl": "60s",
        "fees_refresh_interval": "30s",
        "fees": {},
        "query_rpcs": [],
        "wrapped_native_token": Address::ZERO,
        "submit_rpcs": [],
        "relay_adapt_contract": Address::ZERO,
        "evm_wallets": [Bytes::from(vec![1; 32])]
    }))
    .expect("chain config");
    let query_rpc_pool = Arc::new(QueryRpcPool::new(Vec::new(), Duration::ZERO));
    let viewing_key =
        ViewingKeyData::from_spending_public_key([7; 32], [U256::from(3), U256::from(9)]);
    let addr = viewing_key.derive_address(None).expect("address");
    let (tx, rx) = kanal::bounded_async(20);
    BroadcasterService {
        chain_id: chain_cfg.chain_id,
        db: Arc::new(
            DbStore::open(DbConfig {
                root_dir: db_root.to_path_buf(),
            })
            .expect("database"),
        ),
        pending_fee_note_assurance_fallback: Arc::default(),
        fee_note_assurance_submission_tracker: Arc::default(),
        key: viewing_key.viewing_private_key,
        master_public_key: viewing_key.master_public_key,
        addr: addr.clone(),
        advertised_addr: addr,
        tx,
        rx,
        broadcaster: Arc::new(
            TxBroadcaster::try_from((chain_cfg, query_rpc_pool.clone()))
                .expect("transaction broadcaster"),
        ),
        fees_manager: Arc::new(FeesManager::new(
            &HashMap::new(),
            WAD,
            query_rpc_pool.clone(),
            Address::ZERO,
            Address::ZERO,
            Duration::from_mins(1),
        )),
        evm_wallets: Vec::new(),
        count_transact_requests: Arc::default(),
        count_txs_landed: Arc::default(),
        client: Arc::new(client),
        rejection_reply_permits: Arc::new(Semaphore::new(MAX_PENDING_REJECTION_REPLIES)),
        poi: None,
        required_poi_list: Vec::new(),
        query_rpc_pool,
        railgun_contract: None,
        finality_depth: None,
        receipt_poll_interval: Duration::from_secs(1),
        relay_adapt_contract: None,
        relay_adapt_7702_contract: None,
        identifier: None,
        fees_refresh_interval: Duration::from_secs(30),
        fees_ttl: Duration::from_mins(1),
    }
}
