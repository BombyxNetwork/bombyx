use crate::config::Alias;
use bombyx_crypto::{Address, NetClass};
use bombyx_primitives::Hash32;
use bombyx_tx::{AccountMeta, CallBody};
use bombyx_wallet::{Result, address_of, idl::Idl, parse_id, parse_user_address};
use bombyxd::contract;
use std::{collections::BTreeMap, path::PathBuf};

pub type Programs = BTreeMap<String, Hash32>;

#[derive(clap::Args)]
#[group(id = "ContractArguments")]
pub struct Call {
    pub program: String,
    pub instruction: String,
    #[arg(value_name = "NAME=VALUE")]
    pub args: Vec<String>,
    #[arg(long = "account", value_name = "NAME=ID_OR_ALIAS")]
    pub accounts: Vec<String>,
    #[arg(long)]
    pub idl: Option<PathBuf>,
    #[arg(long)]
    pub deposit: Option<String>,
    #[arg(long, alias = "fuel")]
    pub gas: Option<u64>,
    #[arg(long, alias = "fuel-price", default_value_t = 1)]
    pub gas_price: u64,
    #[arg(long)]
    pub fee: Option<u64>,
    #[arg(long)]
    pub cosigner: Vec<String>,
}

pub struct Names<'a> {
    pub programs: &'a Programs,
    pub aliases: &'a BTreeMap<String, Alias>,
    pub signer: Address,
    pub net: NetClass,
    pub local: (&'a str, &'a str),
}

pub fn system_program(name: &str) -> Option<Hash32> {
    bombyx_vm::system::PROGRAMS
        .iter()
        .any(|(n, _)| *n == name)
        .then(|| bombyx_vm::system_program_id(name))
}

pub fn wallet_address(value: &str, net: NetClass, local: (&str, &str)) -> Result<Address> {
    if value.starts_with("dev:") {
        return Ok(address_of(&crate::node::dev_key(value, local.0, local.1)?));
    }
    parse_user_address(value, net).map_err(|e| format!("{value:?} is not a wallet address ({e}). Use an address or dev:0 to dev:9."))
}

fn pair(s: &str) -> Result<(&str, &str)> {
    s.split_once('=')
        .ok_or_else(|| format!("Expected name=value, got {s:?}"))
}

impl Names<'_> {
    pub fn program(&self, name: &str) -> Result<Hash32> {
        let name = name.strip_prefix('$').unwrap_or(name);
        self.programs
            .get(name)
            .copied()
            .or_else(|| parse_id(name).ok())
            .or_else(|| system_program(name))
            .ok_or_else(|| {
                format!("Unknown program {name:?}. Deploy it, add it to [programs] in reel.toml, use a system program name or a 64-digit program ID.")
            })
    }

    pub fn alias_needs_signer(aliases: &BTreeMap<String, Alias>, name: &str) -> bool {
        fn check(
            aliases: &BTreeMap<String, Alias>,
            value: &str,
            stack: &mut Vec<String>,
        ) -> bool {
            if value == "$signer" {
                return true;
            }
            let name = value.strip_prefix('$').unwrap_or(value);
            let Some(alias) = aliases.get(name) else {
                return false;
            };
            if stack.iter().any(|v| v == name) {
                return false;
            }
            stack.push(name.into());
            let needs = alias.seeds.iter().any(|seed| {
                seed.strip_prefix("id:")
                    .is_some_and(|s| s == "$signer" || (s.starts_with('$') && check(aliases, s, stack)))
            });
            stack.pop();
            needs
        }
        check(aliases, name, &mut Vec::new())
    }

    pub fn pda(&self, program: &str, raw_seeds: &[String]) -> Result<Hash32> {
        let prog = self.program(program)?;
        let mut seeds = Vec::with_capacity(raw_seeds.len());
        let mut stack = Vec::new();
        for seed in raw_seeds {
            if let Some(id) = seed
                .strip_prefix("id:")
                .filter(|s| s.starts_with('$') || s.starts_with("dev:"))
            {
                seeds.push(format!("id:{}", self.resolve(id, &mut stack)?));
            } else {
                seeds.push(seed.clone());
            }
        }
        contract::pda_of(&prog, &seeds, self.net)
    }

    pub fn account(&self, value: &str) -> Result<Hash32> {
        self.resolve(value, &mut vec![])
    }

    fn resolve(&self, value: &str, stack: &mut Vec<String>) -> Result<Hash32> {
        if value == "$signer" {
            return Ok(self.signer.0);
        }
        if value.starts_with("dev:") {
            let (chain, rpc) = self.local;
            return Ok(address_of(&crate::node::dev_key(value, chain, rpc)?).0);
        }
        let name = value.strip_prefix('$').unwrap_or(value);
        if let Some(alias) = self.aliases.get(name) {
            if stack.iter().any(|v| v == name) {
                return Err(format!("reel.toml: cyclic account alias {name}"));
            }
            stack.push(name.into());
            let program = self.program(&alias.program)?;
            let mut seeds = Vec::new();
            for seed in &alias.seeds {
                if let Some(id) = seed.strip_prefix("id:").filter(|s| s.starts_with('$') || s.starts_with("dev:")) {
                    seeds.push(format!("id:{}", self.resolve(id, stack)?));
                } else {
                    seeds.push(seed.clone())
                }
            }
            stack.pop();
            return contract::pda_of(&program, &seeds, self.net)
                .map_err(|e| format!("reel.toml accounts.{name}.seeds: {e}"));
        }
        self.programs
            .get(name)
            .copied()
            .or_else(|| system_program(name))
            .or_else(|| parse_user_address(name, self.net).ok().map(|a| a.0))
            .ok_or_else(|| {
                format!("Unknown account {value:?}. Supply an ID or define [accounts.{name}] in reel.toml.")
            })
    }

    pub fn body(&self, call: &Call, idl: &Idl, max: u64) -> Result<CallBody> {
        let ix = idl.instruction(&call.instruction)?;
        let mut supplied = BTreeMap::new();
        for kv in &call.accounts {
            let (key, val) = pair(kv)?;
            if !ix.accounts.iter().any(|a| a.name == key) {
                return Err(format!("Unknown account {key:?} for {}", ix.name));
            }
            if supplied.insert(key, val).is_some() {
                return Err(format!("Duplicate account {key:?}"));
            }
        }
        let mut missing = Vec::new();
        let mut accounts = Vec::new();
        for a in &ix.accounts {
            let name = a.name.as_str();
            if !supplied.contains_key(name) && !self.aliases.contains_key(name) {
                missing.push(name);
                continue;
            }
            let id = self.account(supplied.get(name).copied().unwrap_or(name))?;
            accounts.push(AccountMeta {
                id,
                writable: a.writable,
            });
        }
        if !missing.is_empty() {
            return Err(format!(
                "Missing accounts: {}. Supply --account name=alias_or_id.",
                missing.join(", ")
            ));
        }
        let args = call
            .args
            .iter()
            .map(|v| {
                let (k, v) = pair(v)?;
                Ok((k.to_owned(), v.to_owned()))
            })
            .collect::<Result<Vec<_>>>()?;
        let data = idl.encode(&ix.name, &args, &|v| Ok(self.account(v)?.0))?;
        let deposit = call
            .deposit
            .as_deref()
            .map(|s| {
                let (name, amount) = s
                    .split_once(':')
                    .ok_or("Use --deposit name:atoms, name:<amount>bomx or name:min:bytes")?;
                let i = ix
                    .accounts
                    .iter()
                    .position(|a| a.name == name)
                    .ok_or_else(|| format!("Unknown deposit account {name:?}"))?;
                contract::parse_deposit(&format!("{i}:{amount}"))
            })
            .transpose()?;
        let body = CallBody {
            program: self.program(&call.program)?,
            accounts,
            data,
            deposit,
            gas_limit: call.gas.unwrap_or(max),
            gas_price: call.gas_price,
        };
        body.check()?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_fuel_flags_still_parse() {
        #[derive(clap::Parser)]
        struct P {
            #[command(flatten)]
            call: Call,
        }
        let p = <P as clap::Parser>::try_parse_from(["reel", "t", "i", "--fuel", "7", "--fuel-price", "3"]).expect("fuel aliases parse");
        assert_eq!((p.call.gas, p.call.gas_price), (Some(7), 3));
    }
    #[test]
    fn arguments_and_accounts() -> Result<()> {
        let idl = Idl::parse(include_str!(
            "../../../contracts/standards/brc1/brc1.idl.json"
        ))?;
        let names = Names {
            programs: &BTreeMap::from([("token".into(), Hash32([1; 32]))]),
            aliases: &BTreeMap::new(),
            signer: Address(Hash32([2; 32])),
            net: NetClass::Dev,
            local: ("devnet", "http://127.0.0.1:18545"),
        };
        let dev1 = address_of(&crate::node::dev_key("dev:1", "devnet", "http://127.0.0.1:18545")?).0;
        assert_eq!(names.account("dev:1")?, dev1);
        let remote = Names { local: ("devnet-pouw", "https://rpc.devnet.bombyx.network"), ..names };
        assert!(remote.account("dev:1").is_err());
        assert_eq!(wallet_address("dev:1", NetClass::Dev, names.local)?, Address(dev1));
        assert!(wallet_address("dev:1", NetClass::Dev, remote.local).is_err());
        let a = Address(Hash32([5; 32]));
        assert_eq!(wallet_address(&a.to_text(NetClass::Dev), NetClass::Dev, names.local)?, a);
        assert!(wallet_address("token", NetClass::Dev, names.local).is_err());
        let mut call = Call {
            program: "token".into(),
            instruction: "transfer".into(),
            args: vec![],
            accounts: vec![],
            idl: None,
            deposit: None,
            gas: None,
            gas_price: 1,
            fee: None,
            cosigner: vec![],
        };
        let body = |c: &Call| names.body(c, &idl, 1_000_000);
        let err = body(&call).expect_err("missing accounts");
        assert!(err.contains("from") && err.contains("to"), "{err}");
        call.accounts = vec![format!("to={}", "03".repeat(32)), "from=$signer".into()];
        for args in [
            vec![],
            vec!["amount=0", "amount=0"],
            vec!["amount=2", "extra=0"],
            vec!["amount=18446744073709551616"],
        ] {
            call.args = args.into_iter().map(String::from).collect();
            assert!(body(&call).is_err());
        }
        for n in [0, u64::MAX] {
            call.args = vec![format!("amount={n}")];
            let b = body(&call)?;
            assert_eq!(&b.data[1..], n.to_le_bytes());
            assert_eq!(b.accounts[0].id, names.signer.0);
            assert!(b.accounts[0].writable);
        }
        for key in ["to", "other"] {
            call.accounts.push(format!("{key}=$signer"));
            assert!(body(&call).is_err());
            call.accounts.pop();
        }
        let max = bombyx_primitives::MAX_AMOUNT;
        call.deposit = Some(format!("from:{max}"));
        assert_eq!(body(&call)?.deposit.expect("deposit").amount.atoms(), max);
        call.deposit = Some(format!("from:{}", max + 1));
        assert!(body(&call).is_err());
        for d in ["from:0", "to:18446744073709551616", "wrong:min:56"] {
            call.deposit = Some(d.into());
            assert!(body(&call).is_err());
        }
        Ok(())
    }
}
