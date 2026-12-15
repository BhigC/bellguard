#![no_std]

#[cfg(test)]
mod test;

use soroban_sdk::{contract, contractevent, contractimpl, contracttype, Address, Env, String};

/// Maximum amount mintable per Testnet faucet call (1,000 bUSD with 7 decimals).
pub const MAX_MINT_PER_CALL: i128 = 10_000_000_000;

const LEDGER_DAY: u32 = 17_280;
const TTL_THRESHOLD: u32 = LEDGER_DAY * 7;
const TTL_EXTEND_TO: u32 = LEDGER_DAY * 30;

/// Allowance lookup key scoped by owner (`from`) and `spender`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowanceKey {
    pub from: Address,
    pub spender: Address,
}

/// Stored allowance amount and ledger expiration height.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowanceValue {
    pub amount: i128,
    pub expiration_ledger: u32,
}

/// Storage keys for `BellGuardUsd` metadata, balances, and allowances.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Name,
    Symbol,
    Decimals,
    Balance(Address),
    Allowance(AllowanceKey),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transfer {
    #[topic]
    pub from: Address,
    #[topic]
    pub to: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mint {
    #[topic]
    pub to: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Burn {
    #[topic]
    pub from: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Approve {
    #[topic]
    pub from: Address,
    #[topic]
    pub spender: Address,
    pub amount: i128,
    pub expiration_ledger: u32,
}

fn ttl_bounds(env: &Env) -> (u32, u32) {
    let extend_to = TTL_EXTEND_TO.min(env.storage().max_ttl());
    let threshold = TTL_THRESHOLD.min(extend_to);
    (threshold, extend_to)
}

fn bump_instance(env: &Env) {
    let (threshold, extend_to) = ttl_bounds(env);
    if extend_to > 0 {
        env.storage().instance().extend_ttl(threshold, extend_to);
    }
}

fn bump_persistent(env: &Env, key: &DataKey) {
    let (threshold, extend_to) = ttl_bounds(env);
    if extend_to > 0 {
        env.storage()
            .persistent()
            .extend_ttl(key, threshold, extend_to);
    }
}

fn require_positive_amount(amount: i128) {
    if amount <= 0 {
        panic!("amount must be strictly positive");
    }
}

fn read_balance(env: &Env, addr: &Address) -> i128 {
    let key = DataKey::Balance(addr.clone());
    if let Some(balance) = env.storage().persistent().get::<DataKey, i128>(&key) {
        bump_persistent(env, &key);
        balance
    } else {
        0
    }
}

fn write_balance(env: &Env, addr: &Address, amount: i128) {
    let key = DataKey::Balance(addr.clone());
    env.storage().persistent().set(&key, &amount);
    bump_persistent(env, &key);
}

fn spend_balance(env: &Env, from: &Address, amount: i128) {
    let balance = read_balance(env, from);
    let updated = balance
        .checked_sub(amount)
        .filter(|v| *v >= 0)
        .expect("insufficient balance");
    write_balance(env, from, updated);
}

fn receive_balance(env: &Env, to: &Address, amount: i128) {
    let balance = read_balance(env, to);
    let updated = balance.checked_add(amount).expect("balance overflow");
    write_balance(env, to, updated);
}

fn read_allowance(env: &Env, from: &Address, spender: &Address) -> AllowanceValue {
    let key = DataKey::Allowance(AllowanceKey {
        from: from.clone(),
        spender: spender.clone(),
    });
    if let Some(allowance) = env
        .storage()
        .temporary()
        .get::<DataKey, AllowanceValue>(&key)
    {
        if allowance.expiration_ledger < env.ledger().sequence() {
            AllowanceValue {
                amount: 0,
                expiration_ledger: allowance.expiration_ledger,
            }
        } else {
            allowance
        }
    } else {
        AllowanceValue {
            amount: 0,
            expiration_ledger: 0,
        }
    }
}

fn write_allowance(
    env: &Env,
    from: &Address,
    spender: &Address,
    amount: i128,
    expiration_ledger: u32,
) {
    let key = DataKey::Allowance(AllowanceKey {
        from: from.clone(),
        spender: spender.clone(),
    });
    let value = AllowanceValue {
        amount,
        expiration_ledger,
    };
    env.storage().temporary().set(&key, &value);
    if amount > 0 {
        let live_for = expiration_ledger
            .checked_sub(env.ledger().sequence())
            .expect("expiration ledger in the past")
            .min(env.storage().max_ttl());
        if live_for > 0 {
            env.storage()
                .temporary()
                .extend_ttl(&key, live_for, live_for);
        }
    }
}

fn spend_allowance(env: &Env, from: &Address, spender: &Address, amount: i128) {
    let allowance = read_allowance(env, from, spender);
    let remaining = allowance
        .amount
        .checked_sub(amount)
        .filter(|v| *v >= 0)
        .expect("insufficient allowance");
    write_allowance(env, from, spender, remaining, allowance.expiration_ledger);
}

/// SEP-41 Testnet USD token (`bUSD`) with an open rate-capped faucet (`mint`).
#[contract]
pub struct BellGuardUsd;

#[contractimpl]
impl BellGuardUsd {
    /// Initializes token metadata (`name`, `symbol`, `decimals`).
    pub fn __constructor(env: Env, name: String, symbol: String, decimals: u32) {
        if env.storage().instance().has(&DataKey::Decimals) {
            panic!("already initialized");
        }
        env.storage().instance().set(&DataKey::Name, &name);
        env.storage().instance().set(&DataKey::Symbol, &symbol);
        env.storage().instance().set(&DataKey::Decimals, &decimals);
        bump_instance(&env);
    }

    /// Mints up to `1_000_0000000` (1,000 bUSD) per call to `to` for Testnet demos.
    pub fn mint(env: Env, to: Address, amount: i128) {
        require_positive_amount(amount);
        if amount > MAX_MINT_PER_CALL {
            panic!("mint amount exceeds 1,000 bUSD faucet cap");
        }
        receive_balance(&env, &to, amount);
        Mint { to, amount }.publish(&env);
    }

    /// Returns the remaining allowance granted by `from` to `spender`.
    pub fn allowance(env: Env, from: Address, spender: Address) -> i128 {
        bump_instance(&env);
        read_allowance(&env, &from, &spender).amount
    }

    /// Grants `spender` permission to spend up to `amount` from `from` until `expiration_ledger`.
    pub fn approve(
        env: Env,
        from: Address,
        spender: Address,
        amount: i128,
        expiration_ledger: u32,
    ) {
        if amount < 0 {
            panic!("allowance cannot be negative");
        }
        if amount > 0 && expiration_ledger < env.ledger().sequence() {
            panic!("expiration_ledger is less than current ledger sequence");
        }
        from.require_auth();
        bump_instance(&env);
        write_allowance(&env, &from, &spender, amount, expiration_ledger);
        Approve {
            from,
            spender,
            amount,
            expiration_ledger,
        }
        .publish(&env);
    }

    /// Returns the token balance of `id`.
    pub fn balance(env: Env, id: Address) -> i128 {
        bump_instance(&env);
        read_balance(&env, &id)
    }

    /// Transfers `amount` tokens from `from` to `to`, requiring authorization from `from`.
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        require_positive_amount(amount);
        from.require_auth();
        bump_instance(&env);
        spend_balance(&env, &from, amount);
        receive_balance(&env, &to, amount);
        Transfer { from, to, amount }.publish(&env);
    }

    /// Transfers `amount` tokens from `from` to `to` using `spender`'s allowance.
    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        require_positive_amount(amount);
        spender.require_auth();
        bump_instance(&env);
        spend_allowance(&env, &from, &spender, amount);
        spend_balance(&env, &from, amount);
        receive_balance(&env, &to, amount);
        Transfer { from, to, amount }.publish(&env);
    }

    /// Burns `amount` tokens from `from`, requiring authorization from `from`.
    pub fn burn(env: Env, from: Address, amount: i128) {
        require_positive_amount(amount);
        from.require_auth();
        bump_instance(&env);
        spend_balance(&env, &from, amount);
        Burn { from, amount }.publish(&env);
    }

    /// Burns `amount` tokens from `from` using `spender`'s allowance.
    pub fn burn_from(env: Env, spender: Address, from: Address, amount: i128) {
        require_positive_amount(amount);
        spender.require_auth();
        bump_instance(&env);
        spend_allowance(&env, &from, &spender, amount);
        spend_balance(&env, &from, amount);
        Burn { from, amount }.publish(&env);
    }

    /// Returns token decimals.
    pub fn decimals(env: Env) -> u32 {
        bump_instance(&env);
        env.storage()
            .instance()
            .get(&DataKey::Decimals)
            .expect("decimals not initialized")
    }

    /// Returns token name.
    pub fn name(env: Env) -> String {
        bump_instance(&env);
        env.storage()
            .instance()
            .get(&DataKey::Name)
            .expect("name not initialized")
    }

    /// Returns token symbol.
    pub fn symbol(env: Env) -> String {
        bump_instance(&env);
        env.storage()
            .instance()
            .get(&DataKey::Symbol)
            .expect("symbol not initialized")
    }
}
