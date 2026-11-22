use super::{
    ESTIMATE_GAS_FAILED_RESPONSE_MESSAGE, INVALID_POI_PROOF_RESPONSE_MESSAGE,
    POI_UNAVAILABLE_RESPONSE_MESSAGE, build_transact_error_response,
    transact_estimate_gas_error_message, transact_rejection_message,
};
use crate::test_support::offline_service;
use crate::{BroadcasterService, HandleTransactError};
use alloy::primitives::{Address, Bytes, FixedBytes};
use alloy::serde::OtherFields;
use alloy::transports::{RpcError, TransportErrorKind};
use axum::{Router, extract::State, http::StatusCode, routing::post};
use broadcaster_core::crypto::railgun::derive_viewing_public_key;
use broadcaster_core::transact::{BroadcasterRawParamsTransact, EncryptedTransactRequest};
use broadcaster_core::transact_response::DecryptedTransactResponse;
use poi::error::{PoiError, PoiRpcError};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use waku_relay::client::{Client, ClientConfig};

fn list_validation_error(source: PoiError) -> HandleTransactError {
    HandleTransactError::Poi(PoiError::ValidateList {
        list_key: FixedBytes::ZERO,
        source: Box::new(source),
    })
}

#[test]
fn poi_rejection_separates_invalid_proof_from_poi_outage() {
    assert_eq!(
        transact_rejection_message(&list_validation_error(PoiError::InvalidSnarkProof)),
        INVALID_POI_PROOF_RESPONSE_MESSAGE
    );
    assert_eq!(
        transact_rejection_message(&list_validation_error(PoiError::RpcRequest {
            source: PoiRpcError::MissingResult,
        })),
        POI_UNAVAILABLE_RESPONSE_MESSAGE
    );
}

/// Counts a relay publish, then holds its response until the test releases it.
async fn withheld_nwaku_publish(
    State((posts, release)): State<(Arc<AtomicUsize>, Arc<Notify>)>,
) -> StatusCode {
    posts.fetch_add(1, Ordering::SeqCst);
    release.notified().await;
    StatusCode::OK
}

async fn wait_for(what: &str, condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(what);
}

/// Sends `service` a request it decrypts but cannot parse.
async fn reject_malformed_request(service: &BroadcasterService) {
    let params = BroadcasterRawParamsTransact {
        chain_type: 0,
        chain_id: service.chain_id,
        transact_type: None,
        min_gas_price: None,
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        authorization: None,
        fees_id: None,
        to: Address::ZERO,
        data: Bytes::from(vec![0; 4]),
        broadcaster_viewing_key: FixedBytes::ZERO,
        txid_version: None,
        pre_transaction_pois_per_txid_leaf_per_list: BTreeMap::new(),
        other: OtherFields::default(),
    };
    let request =
        EncryptedTransactRequest::encrypt(derive_viewing_public_key(&service.key), &params)
            .expect("encrypt transact request");
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        service.handle_transact_request(request.pubkey, &request.encrypted_data),
    )
    .await
    .expect("a rejection does not wait for its reply to publish");
    assert!(
        matches!(result, Err(HandleTransactError::Parse(_))),
        "unexpected result: {result:?}"
    );
}

#[tokio::test]
async fn rejection_reply_publishes_in_background_up_to_capacity() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind nwaku stand-in");
    let addr = listener.local_addr().expect("nwaku stand-in address");
    let posts = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let app = Router::new()
        .route(
            "/relay/v1/messages/{*pubsub_topic}",
            post(withheld_nwaku_publish),
        )
        .with_state((Arc::clone(&posts), Arc::clone(&release)));
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve nwaku stand-in");
    });
    // With no peers the fleet push fails at once and `publish` goes on to nwaku.
    let client = Client::new(&ClientConfig {
        nwaku_url: Some(format!("http://{addr}")),
        dns_enr_trees: Some(Vec::new()),
        max_peers: Some(0),
        ..ClientConfig::default()
    })
    .expect("Waku client");
    let db_dir = tempfile::tempdir().expect("database directory");
    let mut service = offline_service(client, db_dir.path());
    service.rejection_reply_permits = Arc::new(Semaphore::new(1));
    let replies = || posts.load(Ordering::SeqCst);
    let reply_permit_free = || service.rejection_reply_permits.available_permits() == 1;

    // nwaku withholds this reply, and the rejection still returns.
    reject_malformed_request(&service).await;
    wait_for("the first reply reaches nwaku", || replies() == 1).await;

    // The withheld reply holds the only permit, so this rejection gets no reply.
    reject_malformed_request(&service).await;
    assert_eq!(replies(), 1, "a rejection past capacity skips its reply");

    release.notify_one();
    wait_for("the first reply frees its permit", reply_permit_free).await;
    reject_malformed_request(&service).await;
    wait_for("the next reply reaches nwaku", || replies() >= 2).await;
    assert_eq!(replies(), 2, "the skipped reply is never published");

    // Let the last reply finish so no request is left in flight.
    release.notify_one();
    wait_for("the last reply frees its permit", reply_permit_free).await;
    server.abort();
}

#[test]
fn transact_error_response_roundtrips_error_message() {
    let shared_key = [7u8; 32];
    let message = "estimate gas failed: RailgunSmartWallet: Gas price too low";

    let encrypted =
        build_transact_error_response(&shared_key, message).expect("build error response");
    let decrypted = DecryptedTransactResponse::try_decrypt_message(&shared_key, &encrypted)
        .expect("decrypt error response")
        .expect("decrypted response payload");

    assert_eq!(
        decrypted,
        DecryptedTransactResponse::Error(message.to_string())
    );
}

#[test]
fn estimate_gas_response_uses_rpc_error_message() {
    let parse_error = serde_json::from_str::<serde_json::Value>("{")
        .expect_err("invalid JSON should fail to parse");
    let error = RpcError::<TransportErrorKind>::deser_err(
        parse_error,
        r#"{"code":3,"message":"execution reverted: RailgunSmartWallet: Gas price too low"}"#,
    );

    assert_eq!(
        transact_estimate_gas_error_message(&error),
        "Estimate gas failed: execution reverted: RailgunSmartWallet: Gas price too low"
    );
}

#[test]
fn estimate_gas_response_hides_transport_error_details() {
    let error = TransportErrorKind::custom_str("network error contacting http://secret-rpc");

    assert_eq!(
        transact_estimate_gas_error_message(&error),
        ESTIMATE_GAS_FAILED_RESPONSE_MESSAGE
    );
}
