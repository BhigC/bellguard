use soroban_sdk::{auth::Context, Address, Env, Symbol, TryFromVal, Val, Vec};

use crate::types::{AgentPolicy, AgentRecord, Error};

/// Validates that an `AgentPolicy` has strictly positive caps, a valid window, and at least one allowed token.
pub fn validate_policy(policy: &AgentPolicy) -> Result<(), Error> {
    if policy.max_per_tx <= 0
        || policy.window_limit < policy.max_per_tx
        || policy.window_secs == 0
        || policy.allowed_tokens.is_empty()
    {
        return Err(Error::InvalidPolicy);
    }
    Ok(())
}

/// Computes the effective `(window_start, spent_in_window)` at `now`, resetting expired windows.
pub fn effective_window_state(record: &AgentRecord, now: u64) -> (u64, i128) {
    if now
        >= record
            .window_start
            .saturating_add(record.policy.window_secs)
    {
        (now, 0)
    } else {
        (record.window_start, record.spent_in_window)
    }
}

/// Enforces all 6 agent rules across every authorization context and updates rolling-window spend.
pub fn enforce_agent_contexts(
    env: &Env,
    record: &mut AgentRecord,
    auth_contexts: &Vec<Context>,
) -> Result<(), Error> {
    if auth_contexts.is_empty() {
        return Err(Error::UnsupportedContext);
    }

    let self_addr = env.current_contract_address();
    let transfer_sym = Symbol::new(env, "transfer");
    let mut total_amount: i128 = 0;

    for context in auth_contexts.iter() {
        let inv = match context {
            Context::Contract(contract_ctx) => contract_ctx,
            Context::CreateContractHostFn(_) | Context::CreateContractWithCtorHostFn(_) => {
                return Err(Error::UnsupportedContext);
            }
        };

        if inv.contract == self_addr || inv.fn_name != transfer_sym {
            return Err(Error::MethodNotAllowed);
        }

        if !record.policy.allowed_tokens.contains(&inv.contract) {
            return Err(Error::TokenNotAllowed);
        }

        let (to, amount) = extract_transfer_args(env, &self_addr, &inv.args)?;

        if !record.policy.allowed_recipients.is_empty()
            && !record.policy.allowed_recipients.contains(&to)
        {
            return Err(Error::RecipientNotAllowed);
        }

        total_amount = total_amount
            .checked_add(amount)
            .ok_or(Error::PerTxLimitExceeded)?;
    }

    if total_amount > record.policy.max_per_tx {
        return Err(Error::PerTxLimitExceeded);
    }

    let now = env.ledger().timestamp();
    let (window_start, spent) = effective_window_state(record, now);
    let new_spent = spent
        .checked_add(total_amount)
        .ok_or(Error::WindowLimitExceeded)?;
    if new_spent > record.policy.window_limit {
        return Err(Error::WindowLimitExceeded);
    }

    record.window_start = window_start;
    record.spent_in_window = new_spent;
    Ok(())
}

fn extract_transfer_args(
    env: &Env,
    self_addr: &Address,
    args: &Vec<Val>,
) -> Result<(Address, i128), Error> {
    if args.len() != 3 {
        return Err(Error::InvalidTransferArgs);
    }
    let from_val = args.get(0).ok_or(Error::InvalidTransferArgs)?;
    let to_val = args.get(1).ok_or(Error::InvalidTransferArgs)?;
    let amount_val = args.get(2).ok_or(Error::InvalidTransferArgs)?;

    let from = Address::try_from_val(env, &from_val).map_err(|_| Error::InvalidTransferArgs)?;
    if from != *self_addr {
        return Err(Error::InvalidTransferArgs);
    }
    let to = Address::try_from_val(env, &to_val).map_err(|_| Error::InvalidTransferArgs)?;
    let amount = i128::try_from_val(env, &amount_val).map_err(|_| Error::InvalidTransferArgs)?;

    if amount <= 0 {
        return Err(Error::InvalidTransferArgs);
    }

    Ok((to, amount))
}
