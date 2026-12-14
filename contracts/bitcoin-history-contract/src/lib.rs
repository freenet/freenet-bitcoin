#![allow(unexpected_cfgs)]
//! Epoch-sharded Bitcoin block-hash history, as a Freenet contract.
//!
//! One instance per `(network, trusted_bridges, epoch)`, covering one Bitcoin
//! difficulty epoch of 2,016 blocks (`[epoch * 2016 .. (epoch + 1) * 2016)`).
//! All verification, CRDT merge, summary, and delta rules live in
//! `freenet_bitcoin_history`; this crate is the thin WASM contract surface.
//!
//! Built in its own cargo invocation in `scripts/build-contracts.sh`, never
//! alongside `bitcoin-address-contract` or `bitcoin-tip-contract`, so Cargo
//! feature unification can never alter those contracts' bytes or addresses.
use ciborium::{de::from_reader, ser::into_writer};
use freenet_stdlib::prelude::*;

use freenet_bitcoin_history::{
    BitcoinHistoryParameters, BitcoinHistoryStateV1, HistoryDelta, HistorySummary,
};

fn decode_params(p: &Parameters<'static>) -> Result<BitcoinHistoryParameters, ContractError> {
    from_reader::<BitcoinHistoryParameters, &[u8]>(p.as_ref())
        .map_err(|e| ContractError::Deser(e.to_string()))
}

fn decode_state(s: &[u8]) -> Result<BitcoinHistoryStateV1, ContractError> {
    // Zero bytes means "no state here yet", not a malformed encoding.
    if s.is_empty() {
        return Ok(BitcoinHistoryStateV1::default());
    }
    from_reader::<BitcoinHistoryStateV1, &[u8]>(s).map_err(|e| ContractError::Deser(e.to_string()))
}

fn encode<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, ContractError> {
    let mut out = vec![];
    into_writer(v, &mut out).map_err(|e| ContractError::Deser(e.to_string()))?;
    Ok(out)
}

fn invalid(reason: String) -> ContractError {
    ContractError::InvalidUpdateWithInfo { reason }
}

#[allow(dead_code)]
struct Contract;

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = decode_params(&parameters)?;
        params.verify().map_err(invalid)?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        let st = BitcoinHistoryStateV1::decode_canonical(state.as_ref()).map_err(invalid)?;
        st.verify(&params)
            .map(|_| ValidateResult::Valid)
            .map_err(|e| invalid(format!("history state verification failed: {e}")))
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let params = decode_params(&parameters)?;
        params.verify().map_err(invalid)?;
        let mut st = decode_state(state.as_ref())?;
        for update in data {
            match update {
                UpdateData::State(s) => {
                    let incoming = decode_state(s.as_ref())?;
                    st.merge(&params, &incoming).map_err(invalid)?;
                }
                UpdateData::Delta(d) => {
                    if d.as_ref().is_empty() {
                        continue;
                    }
                    let delta = from_reader::<HistoryDelta, &[u8]>(d.as_ref())
                        .map_err(|e| ContractError::Deser(e.to_string()))?;
                    st.apply_delta(&params, &delta).map_err(invalid)?;
                }
                UpdateData::StateAndDelta { state: s, delta: d } => {
                    let incoming = decode_state(s.as_ref())?;
                    st.merge(&params, &incoming).map_err(invalid)?;
                    if !d.as_ref().is_empty() {
                        let delta = from_reader::<HistoryDelta, &[u8]>(d.as_ref())
                            .map_err(|e| ContractError::Deser(e.to_string()))?;
                        st.apply_delta(&params, &delta).map_err(invalid)?;
                    }
                }
                _ => return Err(ContractError::InvalidUpdate),
            }
        }
        Ok(UpdateModification::valid(encode(&st)?.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(vec![]));
        }
        Ok(StateSummary::from(encode(
            &decode_state(state.as_ref())?.summarize(),
        )?))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let st = decode_state(state.as_ref())?;
        let old: HistorySummary = if summary.as_ref().is_empty() {
            HistorySummary::default()
        } else {
            from_reader::<HistorySummary, &[u8]>(summary.as_ref())
                .map_err(|e| ContractError::Deser(e.to_string()))?
        };
        match st.delta(&old) {
            Some(d) => Ok(StateDelta::from(encode(&d)?)),
            // Zero bytes: reconciling with a converged peer must cost nothing.
            None => Ok(StateDelta::from(vec![])),
        }
    }
}
