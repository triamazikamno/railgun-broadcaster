use broadcaster_core::crypto::snark_proof::Prover;
mod admin;

use broadcaster_service::{BroadcasterManager, BroadcasterService, BroadcasterServiceDeps};
use config::Config;
use eyre::{Result, WrapErr, bail, eyre};
use local_db::{DbConfig, DbStore};
use poi::poi::DEFAULT_WALLET_POI_RPC_URL;
use railgun_wallet::artifacts::ArtifactSource;
use railgun_wallet::{ProverService, WasmModuleCacheKey};
use std::fs;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::Arc;
use structopt::StructOpt;
use sync_service::{
    GlobalPoiPolicy, IndexedArtifactManifestReuse, IndexedArtifactManifestSource,
    IndexedArtifactSourceConfig, PoiArtifactManifestSource, PoiArtifactSourceConfig,
    PoiProxyFallback, SyncManager,
};
use tracing::metadata::LevelFilter;
use tracing::{Instrument, error, info};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};
use waku_relay::client::{AdditionalPeer, Client, ClientConfig};

#[derive(StructOpt)]
#[structopt(name = "main")]
struct Options {
    #[structopt(short, long)]
    pub cfg: PathBuf,
    #[structopt(short, long)]
    pub debug_log: Option<PathBuf>,
    #[structopt(long)]
    pub debug_level: Option<String>,
}

const DEFAULT_DEBUG_LEVEL: &str = "info,railgun=debug,waku_relay=debug,broadcaster_service=debug";

fn waku_client_config(cfg: &config::Waku) -> ClientConfig {
    ClientConfig {
        nwaku_url: cfg.nwaku_url.clone(),
        shard_id: cfg.shard_id,
        direct_peers: cfg
            .direct_peers
            .iter()
            .map(|peer| AdditionalPeer {
                peer_id: peer.peer_id.clone(),
                addrs: peer.addrs.clone(),
            })
            .collect(),
        backup_peers: Vec::new(),
        dns_enr_trees: cfg.dns_enr_trees.clone(),
        doh_endpoint: cfg.doh_endpoint.clone(),
        doh_fallback_endpoints: cfg.doh_fallback_endpoints.clone(),
        cluster_id: cfg.cluster_id,
        max_peers: cfg.max_peers,
        peer_connection_timeout: cfg
            .peer_connection_timeout
            .map(|timeout| timeout.into_inner()),
    }
}

fn poi_artifact_source_config(cfg: &config::PoiArtifactSource) -> PoiArtifactSourceConfig {
    PoiArtifactSourceConfig {
        trusted_publisher_pubkey: cfg.trusted_publisher_pubkey,
        manifest_source: match &cfg.manifest_source {
            config::PoiArtifactManifestSource::Url(url) => {
                PoiArtifactManifestSource::Url(url.clone().into())
            }
            config::PoiArtifactManifestSource::Cid(cid) => {
                PoiArtifactManifestSource::Cid(cid.clone())
            }
            config::PoiArtifactManifestSource::IpnsName(name) => {
                PoiArtifactManifestSource::IpnsName(name.clone())
            }
        },
        gateway_urls: cfg.gateway_urls.iter().cloned().map(Into::into).collect(),
        gateway_pool: None,
        max_manifest_age: cfg.max_manifest_age.map(|age| age.into_inner()),
    }
}

// Same download limits as the wallet's indexed artifact defaults.
const INDEXED_ARTIFACT_CONCURRENCY: usize = 6;
const INDEXED_ARTIFACT_MAX_IN_FLIGHT_BYTES: u64 = 64 * 1024 * 1024;

fn indexed_artifact_source_config(cfg: &config::PoiArtifactSource) -> IndexedArtifactSourceConfig {
    IndexedArtifactSourceConfig {
        trusted_publisher_pubkey: cfg.trusted_publisher_pubkey,
        manifest_source: match &cfg.manifest_source {
            config::PoiArtifactManifestSource::Url(url) => {
                IndexedArtifactManifestSource::Url(url.clone())
            }
            config::PoiArtifactManifestSource::Cid(cid) => {
                IndexedArtifactManifestSource::Cid(cid.clone())
            }
            config::PoiArtifactManifestSource::IpnsName(name) => {
                IndexedArtifactManifestSource::IpnsName(name.clone())
            }
        },
        gateway_urls: cfg.gateway_urls.clone(),
        gateway_pool: None,
        manifest_reuse: IndexedArtifactManifestReuse::default(),
        max_manifest_age: cfg.max_manifest_age.map(|age| age.into_inner()),
        concurrency: INDEXED_ARTIFACT_CONCURRENCY,
        max_in_flight_bytes: INDEXED_ARTIFACT_MAX_IN_FLIGHT_BYTES,
        amount_statistics_ipns_name: None,
    }
}

/// The transaction prover and the POI recovery prover, sharing one circuit artifact source.
fn circuit_provers(
    cfg: &Config,
    db: &Arc<DbStore>,
) -> Result<(Arc<ProverService>, Arc<ProverService>)> {
    let mut artifact_source =
        ArtifactSource::default().with_cache_dir(db.blob_dir().join("artifacts"));
    if let Some(path) = cfg.artifacts_metadata_dir.clone() {
        artifact_source = artifact_source
            .with_metadata_dir(path)
            .wrap_err("set artifacts metadata dir")?;
    }
    if let Some(path) = cfg.artifacts_cache_dir.clone() {
        artifact_source = artifact_source.with_cache_dir(path);
    }
    // The key lives only in memory, so compiled circuit modules are reused within a run and
    // recompiled after a restart rather than trusted from a cache anyone could have written.
    let module_cache_key = Arc::new(WasmModuleCacheKey::new(rand::random()));
    let prover = || {
        Arc::new(ProverService::new_with_db(
            &artifact_source,
            db,
            Some(&module_cache_key),
        ))
    };
    Ok((prover(), prover()))
}

#[tokio::main]
async fn main() -> Result<()> {
    let opt: Options = Options::from_args();

    let (console_non_blocking, _console_guard) = tracing_appender::non_blocking(std::io::stdout());
    let debug_log = opt
        .debug_log
        .map(|path| {
            OpenOptions::new()
                .read(true)
                .append(true)
                .create(true)
                .open(path)
                .wrap_err("open debug log for writing")
        })
        .transpose()?
        .map(tracing_appender::non_blocking);
    tracing_subscriber::registry()
        .with(debug_log.as_ref().map(|(handle, _)| {
            let debug_level = opt.debug_level.as_deref().unwrap_or(DEFAULT_DEBUG_LEVEL);
            let filter = EnvFilter::builder()
                .parse(debug_level)
                .unwrap_or_else(|error| {
                    println!("failed to build debug log filter: {error:?}, using default: {DEFAULT_DEBUG_LEVEL}");
                    EnvFilter::builder()
                        .parse(DEFAULT_DEBUG_LEVEL)
                        .unwrap_or_else(|_| EnvFilter::builder().from_env_lossy())
                });
            tracing_logfmt::builder()
                .with_span_name(false)
                .with_span_path(true)
                .with_level(false)
                .with_target(false)
                .with_timestamp(true)
                .layer()
                .with_writer(handle.clone())
                .with_filter(filter)
        }))
        .with(
            tracing_subscriber::fmt::layer()
                // .without_time()
                .with_target(false)
                .with_ansi(true)
                .with_writer(console_non_blocking)
                .with_filter(
                    EnvFilter::builder()
                        .with_default_directive(LevelFilter::INFO.into())
                        .from_env_lossy(),
                ),
        )
        .init();

    let cfg: Config = {
        let data = fs::read_to_string(&opt.cfg).wrap_err("read a config file")?;
        if opt
            .cfg
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            serde_json::from_str(&data).wrap_err("parse config")?
        } else if opt
            .cfg
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml"))
        {
            serde_yaml::from_str(&data).wrap_err("parse config")?
        } else {
            bail!("unsupported config file format");
        }
    };
    cfg.validate().wrap_err("validate config")?;
    let db_dir = cfg.db_dir.clone().unwrap_or_else(|| PathBuf::from("db"));
    let db = DbStore::open(DbConfig { root_dir: db_dir }).wrap_err("open local db")?;
    db.migrate_legacy_composite_wallet_keys()
        .wrap_err("migrate legacy composite wallet cache keys")?;
    let db = Arc::new(db);
    let poi_rpc_url = cfg.poi_rpc.clone().unwrap_or_else(|| {
        DEFAULT_WALLET_POI_RPC_URL
            .parse()
            .expect("default wallet POI RPC URL is valid")
    });
    let poi_policy = if let Some(artifact_cfg) = cfg.poi_artifact_source.as_ref() {
        let artifact_source = poi_artifact_source_config(artifact_cfg);
        info!(
            gateway_count = artifact_source.gateway_urls.len(),
            max_manifest_age_secs = artifact_source.max_manifest_age.map(|age| age.as_secs()),
            "broadcaster POI artifact cache mode enabled"
        );
        GlobalPoiPolicy::IndexedArtifacts {
            artifact_source,
            rpc_url: poi_rpc_url.into(),
            wallet_read_fallback: PoiProxyFallback::OnCorpusUnavailable,
        }
    } else {
        GlobalPoiPolicy::PoiProxy {
            rpc_url: poi_rpc_url.into(),
        }
    };
    let sync_manager = Arc::new(
        SyncManager::new(db.clone(), poi_policy)
            .wrap_err("acquire sync manager database ownership")?,
    );
    if let Some(admin_cfg) = cfg.admin.clone() {
        let sync_manager = sync_manager.clone();
        tokio::spawn(async move {
            if let Err(err) = admin::run(admin_cfg, sync_manager).await {
                error!(?err, "admin server failed");
            }
        });
    }

    let (prover, poi_recovery_prover) = circuit_provers(&cfg, &db)?;

    let waku_client =
        Arc::new(Client::new(&waku_client_config(&cfg.waku)).wrap_err("create waku relay client")?);
    let snark_prover = Arc::new(Prover::new().wrap_err("create snark prover")?);

    let service_deps = BroadcasterServiceDeps {
        db,
        client: waku_client.clone(),
        poi_rpc_url: cfg.poi_rpc,
        snark_prover,
        required_poi_list: cfg.required_poi_list,
        sync_manager,
        prover,
        poi_recovery_prover,
        query_rpc_cooldown: cfg.query_rpc_cooldown.into_inner(),
        indexed_artifact_source: cfg
            .indexed_artifact_source
            .as_ref()
            .map(indexed_artifact_source_config),
    };
    let mut services = Vec::with_capacity(cfg.chains.len());
    for chain_cfg in cfg.chains.clone() {
        let chain_id = chain_cfg.chain_id;
        info!(chain_id, "starting broadcaster service");
        let service = BroadcasterService::new(chain_cfg, &service_deps)
            .instrument(tracing::info_span!("service", chain_id))
            .await
            .wrap_err(eyre!("init broadcaster service for chain={chain_id}"))?;
        info!(address=%service.addr(), chain_id, "derived address");

        service
            .update_prices()
            .await
            .wrap_err(eyre!("update prices failed for chain={chain_id}"))?;
        info!(address=%service.advertised_addr(), chain_id, "spawning workers");
        service.spawn_fees_publisher();
        service.spawn_tx_submitter();
        service.spawn_fee_note_assurance_worker();
        services.push(service);
    }

    let manager = BroadcasterManager::new(services, waku_client, cfg.trusted_signers);
    Ok(manager.run().await?)
}
