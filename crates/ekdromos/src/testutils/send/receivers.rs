//! transforming data related to the destination of a send.

use zcash_address::ZcashAddress;
use zcash_client_backend::zip321::Payment;
use zcash_client_backend::zip321::PaymentError;
use zcash_client_backend::zip321::TransactionRequest;
use zcash_client_backend::zip321::Zip321Error;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;

/// A list of [`Receiver`] targets.
pub type Receivers = Vec<Receiver>;

/// A consumer-specified payment recipient.
#[derive(Clone, Debug, PartialEq)]
pub struct Receiver {
    /// Recipient address.
    pub recipient_address: ZcashAddress,
    /// Value to send.
    pub amount: Zatoshis,
    /// Memo attached to shielded outputs.
    pub memo: Option<MemoBytes>,
}
impl Receiver {
    pub(crate) fn new(
        recipient_address: ZcashAddress,
        amount: Zatoshis,
        memo: Option<MemoBytes>,
    ) -> Self {
        Self {
            recipient_address,
            amount,
            memo,
        }
    }
}
impl TryFrom<Receiver> for Payment {
    type Error = PaymentError;

    fn try_from(receiver: Receiver) -> Result<Self, Self::Error> {
        Payment::new(
            receiver.recipient_address,
            Some(receiver.amount),
            receiver.memo,
            None,
            None,
            vec![],
        )
    }
}

/// Creates a [`zcash_client_backend::zip321::TransactionRequest`] from receivers.
pub fn transaction_request_from_receivers(
    receivers: Receivers,
) -> Result<TransactionRequest, Zip321Error> {
    let payments = receivers
        .into_iter()
        .enumerate()
        .map(|(i, receiver)| {
            Payment::try_from(receiver).map_err(|e| match e {
                PaymentError::TransparentMemo => Zip321Error::TransparentMemo(i),
                PaymentError::ZeroValuedTransparentOutput => {
                    Zip321Error::ZeroValuedTransparentOutput(i)
                }
            })
        })
        .collect::<Result<Vec<_>, Zip321Error>>()?;

    TransactionRequest::new(payments)
}
