//! Exact, wallet-funded offer terms. Declarations have no authority until all
//! checked transaction legs and the refund condition agree with current sources.
use crate::builder::ZincWallet;
use crate::psbt_batch::PsbtBatchRequestV1;
use crate::sale::{PreparedSaleEntry, SaleEntryReviewV1};
use bitcoin::{OutPoint, ScriptBuf};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfferDeclarationV1 {
    pub funding_outpoint: String,
    pub funding_sats: u64,
    pub inscription_ids: Vec<String>,
    pub consideration_sats: u64,
    pub payment_script: String,
    pub payment_output_index: usize,
    pub approval_expires_at_height: u32,
    pub acceptance_entry_id: String,
    pub recovery_entry_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counter_to_entry_id: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfferFactsV1 {
    pub funding_outpoint: String,
    pub funding_sats: u64,
    pub requested_inscription_ids: Vec<String>,
    pub consideration_sats: u64,
    pub payment_address: Option<String>,
    pub approval_expires_at_height: u32,
    pub recovery_not_before_height: u32,
    pub acceptance_entry_id: String,
    pub recovery_entry_id: String,
    pub counter_to_entry_id: Option<String>,
    pub future_mutability: String,
    pub signature_expiry: String,
}
impl OfferDeclarationV1 {
    pub fn validate(&self) -> Result<(), String> {
        crate::purchase::PurchaseDeclarationV1 {
            inscription_ids: self.inscription_ids.clone(),
            review_id: None,
        }
        .validate()
        .map_err(|_| "offer.invalid_asset_set")?;
        let id = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        };
        if self.funding_outpoint.parse::<OutPoint>().is_err()
            || self.funding_sats == 0
            || self.funding_sats > 2_100_000_000_000_000
            || self.consideration_sats == 0
            || self.consideration_sats >= self.funding_sats
            || self.payment_script.len() > 160
            || ScriptBuf::from_hex(&self.payment_script).is_err()
            || !self
                .payment_script
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || self.payment_output_index >= 256
            || self.approval_expires_at_height == 0
            || self.approval_expires_at_height >= 500_000_000
            || !id(&self.acceptance_entry_id)
            || !id(&self.recovery_entry_id)
            || self.acceptance_entry_id == self.recovery_entry_id
            || self.counter_to_entry_id.as_ref().is_some_and(|s| {
                !id(s) || s == &self.acceptance_entry_id || s == &self.recovery_entry_id
            })
        {
            return Err("offer.invalid_terms".into());
        }
        Ok(())
    }
    fn same_funding(&self, other: &Self) -> bool {
        self.funding_outpoint == other.funding_outpoint
            && self.funding_sats == other.funding_sats
            && self.inscription_ids == other.inscription_ids
            && self.approval_expires_at_height == other.approval_expires_at_height
            && self.recovery_entry_id == other.recovery_entry_id
            && self.payment_script == other.payment_script
    }
}
pub(crate) fn validate(
    wallet: &ZincWallet,
    request: &PsbtBatchRequestV1,
    prepared: &[PreparedSaleEntry],
    reviews: &mut [SaleEntryReviewV1],
    controlled: &BTreeSet<OutPoint>,
    height: u32,
) -> Result<(), String> {
    let find = |id: &str| {
        request
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| "offer.missing_execution_leg".to_string())
    };
    for (i, entry) in request.entries.iter().enumerate() {
        let sale = entry.sale.as_ref().ok_or("sale.invalid_declaration")?;
        let Some(terms) = &sale.offer else {
            continue;
        };
        terms.validate()?;
        if sale.package.is_none() {
            return Err("offer.explicit_package_required".into());
        }
        let action = sale.action.as_str();
        if ![
            "fund-offer",
            "accept-offer",
            "authorize-counter",
            "recover-funds",
        ]
        .contains(&action)
        {
            return Err("offer.invalid_action".into());
        }
        if action != "authorize-counter" && terms.counter_to_entry_id.is_some() {
            return Err("offer.invalid_counter_reference".into());
        }
        if action != "recover-funds"
            && (height >= terms.approval_expires_at_height
                || terms.approval_expires_at_height > height.saturating_add(2016))
        {
            return Err("offer.approval_expired_or_unbounded".into());
        }
        if prepared[i]
            .scripts
            .iter()
            .flat_map(|s| &s.operations)
            .any(|(_, m)| {
                !matches!(
                    m,
                    bitcoin::TapSighashType::All | bitcoin::TapSighashType::Default
                )
            })
        {
            return Err("offer.exact_commitment_required".into());
        }
        let funding =
            OutPoint::from_str(&terms.funding_outpoint).map_err(|_| "offer.invalid_funding")?;
        let payment =
            ScriptBuf::from_hex(&terms.payment_script).map_err(|_| "offer.invalid_payment")?;
        let payment_address = bitcoin::Address::from_script(&payment, wallet.network())
            .map_err(|_| "offer.invalid_payment")?
            .to_string();
        let recovery_index = find(&terms.recovery_entry_id)?;
        let recovery = &prepared[recovery_index].psbt;
        let recovery_terms = request.entries[recovery_index]
            .sale
            .as_ref()
            .and_then(|s| s.offer.as_ref())
            .ok_or("offer.missing_recovery_terms")?;
        if request.entries[recovery_index]
            .sale
            .as_ref()
            .is_none_or(|s| s.action != "recover-funds")
            || !terms.same_funding(recovery_terms)
            || recovery.unsigned_tx.input.len() != 1
            || recovery.unsigned_tx.input[0].previous_output != funding
            || recovery
                .spend_utxo(0)
                .map_err(|_| "offer.invalid_funding")?
                .value
                .to_sat()
                != terms.funding_sats
            || recovery.unsigned_tx.output.len() != 1
            || !wallet.owns_output_script(&recovery.unsigned_tx.output[0].script_pubkey)
            || recovery.unsigned_tx.output[0]
                .value
                .to_sat()
                .checked_add(reviews[recovery_index].action.miner_fee_sats)
                != Some(terms.funding_sats)
            || !recovery.unsigned_tx.input[0].enables_lock_time()
            || !recovery.unsigned_tx.lock_time.is_block_height()
            || recovery.unsigned_tx.lock_time.to_consensus_u32() < terms.approval_expires_at_height
            || !prepared[recovery_index].scripts.iter().any(|s| {
                s.input_index == 0
                    && s.leaf.conditions().is_ok_and(|c| {
                        c.iter().any(|v| {
                            v.strip_prefix("absolute-lock:")
                                .and_then(|v| v.parse::<u32>().ok())
                                .is_some_and(|v| {
                                    v >= terms.approval_expires_at_height && v < 500_000_000
                                })
                        })
                    })
            })
        {
            return Err("offer.recovery_unverified".into());
        }
        // The refund must already be satisfiable by the explicitly approved
        // operations and supplied conditions, even when the caller elects to
        // retain a partial PSBT representation. Unknown preimages or missing
        // threshold approvals cannot be labelled verified recovery.
        if prepared[recovery_index].scripts.len() != 1 {
            return Err("offer.recovery_unverified".into());
        }
        let refund_script = &prepared[recovery_index].scripts[0];
        refund_script
            .leaf
            .preflight_finalization(
                recovery,
                0,
                &refund_script
                    .operations
                    .iter()
                    .map(|(key, mode)| (key.public_key, *mode))
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| "offer.recovery_unverified")?;
        let mut verified_payment = None;
        match action {
            "fund-offer" => {
                // The funding must be named by the txid it will confirm
                // under, which for a nested SegWit input is not the unsigned
                // one. For taproot and native SegWit inputs the two agree.
                if !sale.inscription_ids.is_empty()
                    || wallet.batch_final_txid(&prepared[i].psbt) != Some(funding.txid)
                    || prepared[i]
                        .psbt
                        .unsigned_tx
                        .output
                        .get(funding.vout as usize)
                        .is_none_or(|o| o.value.to_sat() != terms.funding_sats)
                    || !controlled.contains(&funding)
                    || (0..prepared[i].psbt.inputs.len()).any(|k| {
                        prepared[i]
                            .psbt
                            .spend_utxo(k)
                            .map_or(true, |o| !wallet.owns_output_script(&o.script_pubkey))
                    })
                {
                    return Err("offer.funding_unverified".into());
                }
                let acceptance = find(&terms.acceptance_entry_id)?;
                if request.entries[acceptance]
                    .sale
                    .as_ref()
                    .is_none_or(|s| s.action != "accept-offer" || s.offer.as_ref() != Some(terms))
                    || !reviews[acceptance]
                        .action
                        .mutually_exclusive_with
                        .contains(&terms.recovery_entry_id)
                {
                    return Err("offer.acceptance_unverified".into());
                }
                verified_payment = Some(payment_address.clone());
            }
            "accept-offer" | "authorize-counter" => {
                if entry.id != terms.acceptance_entry_id
                    || sale.inscription_ids != terms.inscription_ids
                    || !reviews[i]
                        .action
                        .mutually_exclusive_with
                        .contains(&terms.recovery_entry_id)
                    || !prepared[i]
                        .psbt
                        .unsigned_tx
                        .input
                        .iter()
                        .enumerate()
                        .any(|(k, input)| {
                            input.previous_output == funding
                                && prepared[i]
                                    .psbt
                                    .spend_utxo(k)
                                    .is_ok_and(|o| o.value.to_sat() == terms.funding_sats)
                                && prepared[i].scripts.iter().any(|s| s.input_index == k)
                        })
                    || prepared[i]
                        .psbt
                        .unsigned_tx
                        .output
                        .get(terms.payment_output_index)
                        .is_none_or(|o| {
                            o.value.to_sat() != terms.consideration_sats
                                || o.script_pubkey != payment
                        })
                    || wallet.owns_output_script(&payment)
                    || reviews[i]
                        .action
                        .inscriptions
                        .iter()
                        .any(|asset| asset.destination_vout as usize == terms.payment_output_index)
                    || reviews[i].action.cardinal_contribution_sats
                        != terms
                            .consideration_sats
                            .checked_add(reviews[i].action.miner_fee_sats)
                            .ok_or("offer.money_range")?
                {
                    return Err("offer.acceptance_unverified".into());
                }
                if action == "authorize-counter" {
                    let original = find(
                        terms
                            .counter_to_entry_id
                            .as_deref()
                            .ok_or("offer.counter_reference_required")?,
                    )?;
                    let prior = request.entries[original]
                        .sale
                        .as_ref()
                        .and_then(|s| s.offer.as_ref())
                        .ok_or("offer.counter_reference_required")?;
                    if request.entries[original]
                        .sale
                        .as_ref()
                        .is_none_or(|s| s.action != "accept-offer")
                        || !terms.same_funding(prior)
                        || terms.consideration_sats == prior.consideration_sats
                        || !reviews[i]
                            .action
                            .mutually_exclusive_with
                            .contains(&request.entries[original].id)
                    {
                        return Err("offer.counter_unverified".into());
                    }
                } else if terms.counter_to_entry_id.is_some() {
                    return Err("offer.invalid_counter_reference".into());
                }
                verified_payment = Some(payment_address.clone());
            }
            "recover-funds" => {
                if !sale.inscription_ids.is_empty() || entry.id != terms.recovery_entry_id {
                    return Err("offer.recovery_unverified".into());
                }
            }
            _ => unreachable!(),
        }
        reviews[i].action.offer = Some(OfferFactsV1 {
            funding_outpoint: terms.funding_outpoint.clone(),
            funding_sats: terms.funding_sats,
            requested_inscription_ids: terms.inscription_ids.clone(),
            consideration_sats: if action == "recover-funds" {
                0
            } else {
                terms.consideration_sats
            },
            payment_address: verified_payment,
            approval_expires_at_height: terms.approval_expires_at_height,
            recovery_not_before_height: recovery.unsigned_tx.lock_time.to_consensus_u32(),
            acceptance_entry_id: terms.acceptance_entry_id.clone(),
            recovery_entry_id: terms.recovery_entry_id.clone(),
            counter_to_entry_id: terms.counter_to_entry_id.clone(),
            future_mutability: "exact-supplied-transactions-only".into(),
            signature_expiry: "released-signatures-do-not-expire".into(),
        });
    }
    Ok(())
}
