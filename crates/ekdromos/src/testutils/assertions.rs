//! contains functions that compare structs to see if they match

use nonempty::NonEmpty;

use pepper_sync::wallet::WalletTransaction;
use zcash_client_backend::proposal::{Proposal, Step};
use zcash_primitives::transaction::TxId;
use zcash_protocol::value::Zatoshis;

use crate::{lightclient::LightClient, wallet::WalletDb};

#[allow(missing_docs)]
#[derive(Debug, thiserror::Error)]
pub enum ProposalToTransactionRecordComparisonError {
    #[error("{0:?}")]
    LookupError(#[from] LookupRecordsPairStepsError),
    #[error("Mismatch: Recorded fee: {0:?} ; Expected fee: {1:?}")]
    Mismatch(Result<Zatoshis, crate::wallet::error::FeeError>, Zatoshis),
}

/// compares a proposal with a fulfilled record and returns the agreed fee
pub fn compare_fee<NoteRef>(
    wallet: &WalletDb,
    transaction: &WalletTransaction,
    step: &Step<NoteRef>,
) -> Result<Zatoshis, ProposalToTransactionRecordComparisonError> {
    let recorded_fee_result = wallet.calculate_transaction_fee(transaction);
    let proposed_fee = step.balance().fee_required();
    if let Ok(recorded_fee) = recorded_fee_result
        && recorded_fee == proposed_fee
    {
        return Ok(recorded_fee);
    }
    Err(ProposalToTransactionRecordComparisonError::Mismatch(
        recorded_fee_result,
        proposed_fee,
    ))
}

/// Checks that each proposed step has a recorded wallet transaction whose fee matches the proposal, returning per-step results.
pub async fn lookup_fees_with_proposal_check<N>(
    client: &LightClient,
    proposal: &Proposal<zcash_primitives::transaction::fees::zip317::FeeRule, N>,
    txids: &NonEmpty<TxId>,
) -> Vec<Result<Zatoshis, ProposalToTransactionRecordComparisonError>> {
    for_each_proposed_transaction(client, proposal, txids, |records, record, step| {
        compare_fee(records, record, step)
    })
    .await
    .into_iter()
    .map(|stepwise_result| {
        stepwise_result
            .map_err(ProposalToTransactionRecordComparisonError::LookupError)
            .and_then(|fee_comparison_result| fee_comparison_result)
    })
    .collect()
}

#[allow(missing_docs)]
#[derive(Debug, thiserror::Error)]
pub enum LookupRecordsPairStepsError {
    #[error("TxId missing from broadcast.")]
    MissingFromBroadcast,
    #[error("Could not look up TransactionRecord with txid {0:?}.")]
    MissingRecord(TxId),
}

/// checks the client for record of each of the expected transactions, and does anything to them.
pub async fn for_each_proposed_transaction<N, Res>(
    client: &LightClient,
    proposal: &Proposal<zcash_primitives::transaction::fees::zip317::FeeRule, N>,
    txids: &NonEmpty<TxId>,
    f: fn(&WalletDb, &WalletTransaction, &Step<N>) -> Res,
) -> Vec<Result<Res, LookupRecordsPairStepsError>> {
    let wallet = client.db().read().await;

    let mut step_results = vec![];
    for (step_number, step) in proposal.steps().iter().enumerate() {
        step_results.push({
            if let Some(txid) = txids.get(step_number) {
                if let Some(transaction) = wallet.chain.wallet_transactions.get(txid) {
                    Ok(f(&wallet, transaction, step))
                } else {
                    Err(LookupRecordsPairStepsError::MissingRecord(*txid))
                }
            } else {
                Err(LookupRecordsPairStepsError::MissingFromBroadcast)
            }
        });
    }
    step_results
}
