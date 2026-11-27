use crate::evm_tx::{
    EVM_GAS_LIMIT_BUFFER, EvmGasPricePolicy, MAINTENANCE_GAS_PRICE_BUFFER_BPS,
    PrepareEvmTransactionError, PreparedEvmTransaction, prepare_evm_transaction, submit_tx,
};
use crate::{balanceOfCall, pretty_number, unspent_utxos, withdrawCall};
use alloy::network::{EthereumWallet, TransactionBuilder};
use alloy::primitives::{Address, Bytes, ChainId, U256};
use alloy::providers::Provider;
use alloy::rpc::types::TransactionRequest;
use alloy::signers::k256::ecdsa::SigningKey;
use alloy::signers::local::LocalSigner;
use alloy::sol_types::SolCall;
use broadcaster_core::query_rpc_pool::{ProviderHandle, QueryRpcPool};
use config::AutoRefillSettings;
use railgun_wallet::tx::{
    TransactionBuilder as RailgunTxBuilder, UnshieldRequest, max_unshield_spendable,
};
use railgun_wallet::{ProverService, Utxo, WalletKeys};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use sync_service::{ChainHandle, WalletHandle};
use tracing::{info, warn};
use tx_submit::{Queue, TxBroadcaster};

pub(crate) struct AutoRefillConfig {
    pub chain_id: ChainId,
    pub railgun_contract: Address,
    pub wrapped_native_token: Address,
    pub wallet: WalletKeys,
    pub wallet_handle: WalletHandle,
    pub chain_handle: ChainHandle,
    pub auto_refill: AutoRefillSettings,
}

pub(crate) struct AutoRefillService {
    tx_builder: RailgunTxBuilder,
    wallet: WalletKeys,
    wallet_handle: WalletHandle,
    chain_handle: ChainHandle,
    interval: Duration,
    min_amount: U256,
    target_amount: U256,
    max_gas_price: Option<U256>,
    evm_wallets: Vec<(EthereumWallet, LocalSigner<SigningKey>)>,
    wrapped_native_token: Address,
    query_rpc_pool: Arc<QueryRpcPool>,
    broadcaster: Arc<TxBroadcaster>,
    prover: Arc<ProverService>,
}

/// What one tick does for a hot wallet below its minimum balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefillStep {
    /// Unwrap wrapped native the hot wallet already holds.
    Withdraw(U256),
    /// Unshield wrapped native to the hot wallet for a later tick to unwrap.
    Unshield(U256),
}

/// The native amount that brings `balance` up to `target_amount`, once it is below `min_amount`.
fn refill_need(balance: U256, min_amount: U256, target_amount: U256) -> Option<U256> {
    if balance >= min_amount || balance >= target_amount {
        return None;
    }
    Some(target_amount - balance)
}

/// Half the need leaves room for the 25 bps unshield fee and keeps dust from displacing an
/// unshield; with no spendable notes, any held wrapped native is used.
fn refill_step(need: U256, weth_balance: U256, spendable: U256) -> RefillStep {
    if !weth_balance.is_zero() && weth_balance >= (need / U256::from(2)).min(spendable) {
        RefillStep::Withdraw(weth_balance.min(need))
    } else {
        RefillStep::Unshield(need)
    }
}

/// The estimated withdrawal fee, excluding the gas-limit buffer.
fn withdrawal_fee(gas: u64, gas_price: u128) -> U256 {
    U256::from(gas.saturating_sub(EVM_GAS_LIMIT_BUFFER)) * U256::from(gas_price)
}

fn withdrawal_covers_gas(amount: U256, gas: u64, gas_price: u128) -> bool {
    amount > withdrawal_fee(gas, gas_price)
}

impl AutoRefillService {
    pub(crate) fn new(
        cfg: AutoRefillConfig,
        evm_wallets: Vec<(EthereumWallet, LocalSigner<SigningKey>)>,
        query_rpc_pool: Arc<QueryRpcPool>,
        broadcaster: Arc<TxBroadcaster>,
        prover: Arc<ProverService>,
    ) -> Self {
        Self {
            tx_builder: RailgunTxBuilder {
                chain_type: 0,
                chain_id: cfg.chain_id,
                railgun_contract: cfg.railgun_contract,
            },
            wallet: cfg.wallet,
            wallet_handle: cfg.wallet_handle,
            chain_handle: cfg.chain_handle,
            interval: cfg.auto_refill.interval.into_inner(),
            min_amount: cfg.auto_refill.min_amount,
            target_amount: cfg.auto_refill.target_amount,
            max_gas_price: cfg.auto_refill.max_gas_price,
            evm_wallets,
            wrapped_native_token: cfg.wrapped_native_token,
            query_rpc_pool,
            broadcaster,
            prover,
        }
    }

    pub(crate) async fn run(&self) {
        // Pending-input locks are memory-only, so let a pre-restart unshield land first.
        let mut ticker =
            tokio::time::interval_at(tokio::time::Instant::now() + self.interval, self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            self.check_and_refill().await;
        }
    }

    async fn check_and_refill(&self) {
        if self.evm_wallets.is_empty() {
            return;
        }
        let Some(provider_handle) = self.query_rpc_pool.random_provider() else {
            warn!("no query rpc available for auto-refill");
            return;
        };

        for (_wallet, signer) in &self.evm_wallets {
            self.refill_wallet(&provider_handle, signer).await;
        }
    }

    async fn refill_wallet(
        &self,
        provider_handle: &ProviderHandle,
        signer: &LocalSigner<SigningKey>,
    ) {
        let wallet_address = signer.address();
        let balance = match provider_handle.provider.get_balance(wallet_address).await {
            Ok(balance) => balance,
            Err(error) => {
                warn!(
                    %error,
                    wallet = %wallet_address,
                    rpc = %provider_handle.url,
                    "fetch balance failed",
                );
                self.query_rpc_pool.mark_bad_provider(provider_handle);
                return;
            }
        };
        let Some(need) = refill_need(balance, self.min_amount, self.target_amount) else {
            return;
        };
        let Some(weth_balance) = self
            .fetch_wrapped_balance(provider_handle, wallet_address)
            .await
        else {
            return;
        };

        let utxos = unspent_utxos(&self.wallet_handle).await;
        let spendable = max_unshield_spendable(&utxos, self.wrapped_native_token);

        match refill_step(need, weth_balance, spendable) {
            RefillStep::Withdraw(amount) => {
                self.withdraw(provider_handle, signer, balance, amount)
                    .await;
            }
            RefillStep::Unshield(amount) => {
                self.unshield(provider_handle, signer, balance, amount, &utxos)
                    .await;
            }
        }
    }

    /// The hot wallet's wrapped native balance, or `None` after a failed read
    /// so the tick never unshields blindly.
    async fn fetch_wrapped_balance(
        &self,
        provider_handle: &ProviderHandle,
        wallet_address: Address,
    ) -> Option<U256> {
        let request = TransactionRequest::default()
            .with_to(self.wrapped_native_token)
            .with_input(
                balanceOfCall {
                    account: wallet_address,
                }
                .abi_encode(),
            );
        // Mined state only: a withdrawal against pending WETH would reuse the unshield's nonce.
        let output = match provider_handle.provider.call(request).latest().await {
            Ok(output) => output,
            Err(error) => {
                warn!(
                    %error,
                    wallet = %wallet_address,
                    token = %self.wrapped_native_token,
                    rpc = %provider_handle.url,
                    "fetch wrapped balance failed",
                );
                self.query_rpc_pool.mark_bad_provider(provider_handle);
                return None;
            }
        };
        match balanceOfCall::abi_decode_returns(&output) {
            Ok(balance) => Some(balance),
            Err(error) => {
                warn!(
                    %error,
                    wallet = %wallet_address,
                    token = %self.wrapped_native_token,
                    rpc = %provider_handle.url,
                    "decode wrapped balance failed",
                );
                None
            }
        }
    }

    async fn withdraw(
        &self,
        provider_handle: &ProviderHandle,
        signer: &LocalSigner<SigningKey>,
        balance: U256,
        amount: U256,
    ) {
        let wallet_address = signer.address();
        let Some(PreparedEvmTransaction {
            tx_req,
            gas,
            gas_price,
            cost,
        }) = self
            .prepare_tx(
                provider_handle,
                wallet_address,
                self.wrapped_native_token,
                withdrawCall { wad: amount }.abi_encode().into(),
            )
            .await
        else {
            return;
        };
        if !withdrawal_covers_gas(amount, gas, gas_price) {
            info!(
                wallet = %wallet_address,
                amount = %pretty_number(&amount, 18),
                fee = %pretty_number(&withdrawal_fee(gas, gas_price), 18),
                "auto-refill withdraw skipped: amount does not cover gas",
            );
            return;
        }

        info!(
            wallet = %wallet_address,
            balance = %pretty_number(&balance, 18),
            target = %pretty_number(&self.target_amount, 18),
            amount = %pretty_number(&amount, 18),
            gas,
            gas_price,
            cost = %pretty_number(&cost, 18),
            ?tx_req,
            "auto-refill withdraw",
        );

        match submit_tx(
            &self.broadcaster,
            signer.clone(),
            tx_req,
            None,
            Queue::Mempool,
        )
        .await
        {
            Ok(tx_hash) => {
                info!(wallet = %wallet_address, ?tx_hash, "auto-refill withdraw submitted");
            }
            Err(error) => {
                warn!(wallet = %wallet_address, %error, "auto-refill withdraw submit failed");
            }
        }
    }

    async fn unshield(
        &self,
        provider_handle: &ProviderHandle,
        signer: &LocalSigner<SigningKey>,
        balance: U256,
        refill_amount: U256,
        utxos: &[Utxo],
    ) {
        let wallet_address = signer.address();
        if utxos.is_empty() {
            warn!(wallet = %wallet_address, "no unspent utxos available for auto-refill");
            return;
        }
        if !self.log_utxo_summary(utxos, wallet_address, refill_amount, balance) {
            return;
        }

        let mut forest = self.chain_handle.forest.read().await.clone();
        forest.compute_roots();

        // Unshield what the wrapped notes can cover when short, instead of failing the build.
        let unshield_amount =
            refill_amount.min(max_unshield_spendable(utxos, self.wrapped_native_token));
        let request = UnshieldRequest {
            token_address: self.wrapped_native_token,
            amount: unshield_amount,
            recipient: wallet_address,
            verify_proof: true,
            spend_up_to: false,
            broadcaster_fee: None,
            min_gas_price: 0,
        };

        let plan = match self
            .tx_builder
            .build_unshield_plan(&self.wallet, &forest, utxos, request, &self.prover)
            .await
        {
            Ok(plan) => plan,
            Err(error) => {
                warn!(
                    %error,
                    wallet = %wallet_address,
                    amount = %pretty_number(&refill_amount, 18),
                    "build unshield plan failed",
                );
                return;
            }
        };

        if unshield_amount < refill_amount {
            info!(
                wallet = %wallet_address,
                requested = %pretty_number(&refill_amount, 18),
                actual = %pretty_number(&unshield_amount, 18),
                inputs = plan.inputs.len(),
                "auto-refill used spend-up-to",
            );
        }

        let Some(PreparedEvmTransaction {
            tx_req,
            gas,
            gas_price,
            cost,
        }) = self
            .prepare_tx(
                provider_handle,
                wallet_address,
                plan.call.to,
                plan.call.data.clone(),
            )
            .await
        else {
            return;
        };

        info!(
            wallet = %wallet_address,
            balance = %pretty_number(&balance, 18),
            target = %pretty_number(&self.target_amount, 18),
            amount = %pretty_number(&refill_amount, 18),
            gas,
            gas_price,
            cost = %pretty_number(&cost, 18),
            ?tx_req,
            "auto-refill unshield",
        );

        match submit_tx(
            &self.broadcaster,
            signer.clone(),
            tx_req,
            None,
            Queue::Mempool,
        )
        .await
        {
            Ok(tx_hash) => {
                let spent_utxos = plan
                    .inputs
                    .iter()
                    .map(|input| input.utxo.clone())
                    .collect::<Vec<_>>();
                if let Err(error) = self
                    .wallet_handle
                    .mark_pending_spent_utxos(&spent_utxos, Some(tx_hash))
                    .await
                {
                    warn!(wallet = %wallet_address, %error, ?tx_hash, "record auto-refill pending inputs failed");
                }
                info!(wallet = %wallet_address, ?tx_hash, "auto-refill submitted");
            }
            Err(error) => {
                warn!(wallet = %wallet_address, %error, "auto-refill submit failed");
            }
        }
    }

    /// Logs the wrapped notes an unshield can spend; warns and returns `false` when there are none.
    fn log_utxo_summary(
        &self,
        utxos: &[Utxo],
        wallet_address: Address,
        refill_amount: U256,
        balance: U256,
    ) -> bool {
        let token_hash = U256::from_be_slice(self.wrapped_native_token.as_slice());
        let mut totals_by_tree: HashMap<u32, U256> = HashMap::new();
        let mut matching = 0usize;
        for utxo in utxos {
            if utxo.note.token_hash != token_hash {
                continue;
            }
            matching += 1;
            totals_by_tree
                .entry(utxo.tree)
                .and_modify(|total| *total += utxo.note.value)
                .or_insert(utxo.note.value);
        }
        if matching == 0 {
            warn!(
                wallet = %wallet_address,
                token = %self.wrapped_native_token,
                "no matching utxos for wrapped token",
            );
            return false;
        }
        if let Some((tree, total)) = totals_by_tree
            .iter()
            .max_by_key(|(_, total)| *total)
            .map(|(tree, total)| (*tree, *total))
        {
            info!(
                wallet = %wallet_address,
                matching,
                tree,
                total = %pretty_number(&total, 18),
                requested = %pretty_number(&refill_amount, 18),
                balance = %pretty_number(&balance, 18),
                "auto-refill utxo summary",
            );
        }
        true
    }

    /// Prepares a hot-wallet transaction, or logs why it cannot be sent this tick.
    async fn prepare_tx(
        &self,
        provider_handle: &ProviderHandle,
        wallet_address: Address,
        to: Address,
        input: Bytes,
    ) -> Option<PreparedEvmTransaction> {
        match prepare_evm_transaction(
            &provider_handle.provider,
            self.tx_builder.chain_id,
            wallet_address,
            to,
            input,
            EvmGasPricePolicy {
                gas_price_buffer_bps: MAINTENANCE_GAS_PRICE_BUFFER_BPS,
                min_gas_price: None,
                max_gas_price: self.max_gas_price.map(|value| value.to()),
            },
        )
        .await
        {
            Ok(prepared_tx) => Some(prepared_tx),
            Err(PrepareEvmTransactionError::MaxGasPrice {
                gas_price,
                max_gas_price,
            }) => {
                info!(
                    wallet = %wallet_address,
                    gas_price,
                    max_gas_price,
                    "auto-refill skipped due to gas price",
                );
                None
            }
            Err(error @ PrepareEvmTransactionError::FetchGasPrice(_)) => {
                warn!(%error, wallet = %wallet_address, rpc = %provider_handle.url, "fetch gas price failed");
                self.query_rpc_pool.mark_bad_provider(provider_handle);
                None
            }
            Err(error @ PrepareEvmTransactionError::FetchNonce(_)) => {
                warn!(%error, wallet = %wallet_address, rpc = %provider_handle.url, "fetch nonce failed");
                self.query_rpc_pool.mark_bad_provider(provider_handle);
                None
            }
            Err(error @ PrepareEvmTransactionError::EstimateGas(_)) => {
                warn!(%error, wallet = %wallet_address, rpc = %provider_handle.url, "estimate gas failed");
                None
            }
            Err(
                error @ (PrepareEvmTransactionError::MissingTx7702Field { .. }
                | PrepareEvmTransactionError::Tx7702Simulation(_)
                | PrepareEvmTransactionError::Tx7702DelegationDecode(_)
                | PrepareEvmTransactionError::MissingRelayAdapt7702Contract
                | PrepareEvmTransactionError::Tx7702FieldExceedsU128 { .. }
                | PrepareEvmTransactionError::Tx7702Authorization(_)
                | PrepareEvmTransactionError::Tx7702AuthorizationChainIdMismatch { .. }
                | PrepareEvmTransactionError::Tx7702AuthorizationAddressMismatch { .. }
                | PrepareEvmTransactionError::Tx7702AuthorizationRecovery(_)
                | PrepareEvmTransactionError::Tx7702AuthorizationAuthorityMismatch {
                    ..
                }),
            ) => {
                warn!(%error, wallet = %wallet_address, "unexpected tx7702 prepare error");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RefillStep, refill_need, refill_step, withdrawal_covers_gas};
    use crate::evm_tx::EVM_GAS_LIMIT_BUFFER;
    use alloy::primitives::U256;

    #[test]
    fn refill_step_unshields_past_wrapped_dust() {
        let step = |balance: u64, weth: u64, spendable: u64| {
            refill_need(U256::from(balance), U256::from(100), U256::from(200))
                .map(|need| refill_step(need, U256::from(weth), U256::from(spendable)))
        };

        assert_eq!(step(100, 50, 1000), None);
        assert_eq!(
            step(40, 1, 1000),
            Some(RefillStep::Unshield(U256::from(160)))
        );
        assert_eq!(
            step(40, 50, 1000),
            Some(RefillStep::Unshield(U256::from(160)))
        );
        assert_eq!(
            step(40, 80, 1000),
            Some(RefillStep::Withdraw(U256::from(80)))
        );
        assert_eq!(
            step(40, 159, 1000),
            Some(RefillStep::Withdraw(U256::from(159)))
        );
        assert_eq!(step(40, 50, 30), Some(RefillStep::Withdraw(U256::from(50))));
        assert_eq!(step(40, 1, 0), Some(RefillStep::Withdraw(U256::from(1))));
        assert_eq!(
            step(40, 500, 1000),
            Some(RefillStep::Withdraw(U256::from(160)))
        );
        assert_eq!(
            step(40, 0, 1000),
            Some(RefillStep::Unshield(U256::from(160)))
        );
    }

    #[test]
    fn withdrawal_must_exceed_unbuffered_gas_fee() {
        let gas = EVM_GAS_LIMIT_BUFFER + 30_000;
        let covers = |amount: u64| withdrawal_covers_gas(U256::from(amount), gas, 2);

        assert!(!covers(1));
        assert!(!covers(60_000));
        assert!(covers(60_001));
    }
}
