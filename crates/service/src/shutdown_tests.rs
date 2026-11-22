use std::time::{Duration, Instant};

use waku_relay::client::{Client, ClientConfig, RelayNetworkConfig, RelayNetworkMode};

use crate::test_support::offline_service;

#[test]
fn tx_submitter_stops_when_service_is_dropped() {
    // Use a separate runtime and a wall-clock deadline: the regression spins
    // inside one poll, so an async timeout on that worker cannot interrupt it.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let db_dir = tempfile::tempdir().expect("database directory");
    let rx = runtime.block_on(async {
        let client = Client::new_with_network(
            &ClientConfig::default(),
            RelayNetworkConfig {
                mode: RelayNetworkMode::Proxy,
                ..RelayNetworkConfig::default()
            },
        )
        .expect("offline Waku client");
        let service = offline_service(client, db_dir.path());
        let rx = service.rx.clone();
        service.spawn_tx_submitter();
        // This is what unwinding an error during a later chain's startup does.
        drop(service);
        rx
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    while rx.receiver_count() > 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let worker_stopped = rx.receiver_count() == 1;
    runtime.shutdown_timeout(Duration::from_millis(100));
    assert!(
        worker_stopped,
        "transaction worker did not stop after sender drop"
    );
}
