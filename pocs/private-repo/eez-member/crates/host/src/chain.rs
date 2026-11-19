//! Anvil with controlled time, the contract bindings and the deployment (SPEC 6.1).
//! `contracts/script/Deploy.s.sol` deploys while anvil automines, one second per block from
//! genesis. After that, every block is mined at a timestamp the demo picks, so neither
//! proving time nor wall-clock time leaks into batch times or deadlines.
use crate::{
    error::{
        Error,
        Result,
    },
    zone::{
        Program,
        Zone,
    },
};
use alloy::{
    network::{
        EthereumWallet,
        TransactionBuilder,
    },
    node_bindings::{
        Anvil,
        AnvilInstance,
    },
    primitives::{
        Address,
        B256,
        U256,
    },
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
        ext::AnvilApi,
    },
    rpc::types::{
        TransactionReceipt,
        TransactionRequest,
    },
    signers::local::PrivateKeySigner,
    sol,
};
use std::{
    process::Command,
    sync::Arc,
};
use tokio::runtime::Runtime;
use zone_state::Ledger;

// The generated binding of `postAndVerifyBatch` takes nine arguments.
#[allow(clippy::too_many_arguments)]
mod bindings {
    alloy::sol!(
        #[sol(rpc)]
        EEZ,
        "../../contracts/out/EEZ.sol/EEZ.json"
    );
}
pub use bindings::EEZ;
sol!(
    #[sol(rpc)]
    PolicyContract,
    "../../contracts/out/PolicyContract.sol/PolicyContract.json"
);
sol!(
    #[sol(rpc)]
    ProofAdapter,
    "../../contracts/out/ProofAdapter.sol/ProofAdapter.json"
);
sol!(
    #[sol(rpc)]
    DemoToken,
    "../../contracts/out/DemoToken.sol/DemoToken.json"
);

/// Anvil and a provider that signs for every anvil account.
#[derive(Clone)]
pub struct Chain {
    runtime: Arc<Runtime>,
    pub provider: DynProvider,
    accounts: Vec<Address>,
    endpoint: String,
    /// Each anvil account's key, for `forge script`.
    keys: Vec<String>,
    _anvil: Arc<AnvilInstance>,
}

impl Chain {
    /// Starts anvil with genesis at `t0`. It automines, one second per block, until
    /// `deploy` returns.
    pub fn start(t0: u64) -> Result<Self> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(Error::Runtime)?,
        );
        let anvil = Anvil::new()
            .chain_id(deploy::CHAIN_ID)
            .args([
                "--timestamp",
                &t0.to_string(),
                "--gas-limit",
                "300000000",
                "--accounts",
                "15",
            ])
            .try_spawn()?;
        let endpoint = anvil.endpoint();
        let keys = anvil
            .keys()
            .iter()
            .map(|key| format!("0x{}", alloy::hex::encode(key.to_bytes())))
            .collect();
        let mut wallet = EthereumWallet::default();
        let mut accounts = Vec::new();
        for key in anvil.keys() {
            let signer = PrivateKeySigner::from(key.clone());
            accounts.push(signer.address());
            wallet.register_signer(signer);
        }
        let provider = ProviderBuilder::new()
            .wallet(wallet)
            .connect_http(anvil.endpoint_url())
            .erased();
        // Deployment blocks then take `t0 + 1, t0 + 2, …` whatever the wall clock reads.
        runtime.block_on(provider.anvil_set_block_timestamp_interval(1))?;
        Ok(Self {
            runtime,
            provider,
            accounts,
            endpoint,
            keys,
            _anvil: Arc::new(anvil),
        })
    }

    /// Runs a provider call to completion on this chain's runtime.
    pub fn block_on<F: std::future::IntoFuture>(&self, future: F) -> F::Output {
        self.runtime.block_on(future.into_future())
    }

    /// The input of transaction `tx`.
    pub fn input(&self, tx: B256) -> Result<Vec<u8>> {
        let tx = self
            .block_on(self.provider.get_transaction_by_hash(tx))?
            .ok_or(Error::NotFound("a creation transaction"))?;
        Ok(alloy::consensus::Transaction::input(&tx).to_vec())
    }

    /// Whether `tx` is a successful top-level creation, with input `input`, of the contract at
    /// `at`. Such an address had no code or storage before (README, "Trust").
    pub fn created(&self, tx: B256, at: Address, input: &[u8]) -> Result<bool> {
        let Some(t) = self.block_on(self.provider.get_transaction_by_hash(tx))? else {
            return Ok(false);
        };
        let Some(receipt) = self.block_on(self.provider.get_transaction_receipt(tx))?
        else {
            return Ok(false);
        };
        use alloy::consensus::Transaction as _;
        Ok(t.to().is_none()
            && t.input().as_ref() == input
            && receipt.status()
            && receipt.contract_address == Some(at))
    }

    /// The latest block's timestamp.
    pub fn now(&self) -> Result<u64> {
        let block = self
            .block_on(self.provider.get_block_by_number(Default::default()))?
            .ok_or(Error::NotFound("latest block"))?;
        Ok(block.header.timestamp)
    }

    /// Sends each transaction, then mines them in one block at time `t`. Returns the
    /// receipts in order; a reverted transaction is an error.
    pub fn mine(
        &self,
        t: u64,
        txs: Vec<TransactionRequest>,
    ) -> Result<Vec<TransactionReceipt>> {
        self.block_on(async {
            let mut hashes = Vec::new();
            for tx in txs {
                let tx = tx.with_gas_limit(60_000_000);
                hashes.push(*self.provider.send_transaction(tx).await?.tx_hash());
            }
            self.provider.anvil_set_next_block_timestamp(t).await?;
            self.provider.evm_mine(None).await?;
            let mut receipts = Vec::new();
            for hash in hashes {
                let receipt = self
                    .provider
                    .get_transaction_receipt(hash)
                    .await?
                    .ok_or(Error::NotFound("receipt"))?;
                if !receipt.status() {
                    return Err(Error::Reverted(hash));
                }
                receipts.push(receipt);
            }
            Ok(receipts)
        })
    }

    pub fn account(&self, i: usize) -> Address {
        self.accounts[i]
    }
}

/// What a zone's deployment leaves on chain.
#[derive(Clone, Copy, Debug)]
pub struct Deployment {
    /// The account that deployed the zone's contracts; it mints the token.
    pub deployer: Address,
    pub eez: Address,
    pub verifier: Address,
    pub adapter: Address,
    pub policy: Address,
    pub token: Address,
    pub rollup_id: u64,
    /// The committee's approval addresses, as the adapter holds them.
    pub approvals: [Address; 3],
    /// ETH paid with each inbox append.
    pub fee: U256,
    /// The transactions that created the verifier, the proof adapter and the policy contract.
    pub created: [B256; 3],
}

/// The inbox fee `deployments.toml` sets, 0.01 ETH.
pub const FEE: U256 = U256::from_limbs([10_000_000_000_000_000, 0, 0, 0]);

/// The verifier the adapter routes seals to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verifier {
    /// RISC Zero's mock verifier: accepts `selector ‖ claim digest`.
    Mock,
    /// RISC Zero's Groth16 verifier.
    Groth16,
}

impl Verifier {
    /// The `USE_MOCK_VERIFIER` value `Deploy.s.sol` reads.
    fn use_mock_env(self) -> &'static str {
        match self {
            Self::Mock => "true",
            Self::Groth16 => "false",
        }
    }
}

/// SPEC 6.1 steps 1 to 3 and the registration of `program`'s zone, through `forge script`,
/// as shielded-pool-compliance deploys. The zone registers with `eez`, or with a new EEZ it
/// deploys first. The addresses come from the script's `console.log` labels, and the policy
/// contract must be at the address the guests fix. Automine is off afterwards.
pub fn deploy(
    chain: &Chain,
    program: &'static Program,
    eez: Option<Address>,
    verifier: Verifier,
) -> Result<Zone> {
    let cfg = program.cfg();
    let genesis = B256::from(Ledger::new(cfg.leg.zh).zone_root());
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    chain.block_on(chain.provider.anvil_set_auto_mine(true))?;
    let out = Command::new("forge")
        .args([
            "script",
            "contracts/script/Deploy.s.sol:Deploy",
            "--rpc-url",
            &chain.endpoint,
        ])
        .args([
            "--private-key",
            &chain.keys[program.deployer],
            "--broadcast",
        ])
        .env("FOUNDRY_PROFILE", "deploy")
        .env("ZONE", program.name)
        .env("EEZ", eez.unwrap_or_default().to_string())
        .env("USE_MOCK_VERIFIER", verifier.use_mock_env())
        .env("BATCH_KEY", B256::from(program.batch_key()).to_string())
        .env("LEG_KEY", B256::from(program.leg_key()).to_string())
        .env("GENESIS_ROOT", genesis.to_string())
        .current_dir(root)
        .output()
        .map_err(Error::ForgeNotRun)?;
    let output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        return Err(Error::ForgeFailed { output });
    }
    let labels = ForgeLabels(&output);
    let policy = labels.parse("PolicyContract:")?;
    if policy != Address::from(program.fixed.policy) {
        return Err(Error::AddressMismatch {
            label: "PolicyContract:",
            deployed: policy,
            fixed: Address::from(program.fixed.policy),
        });
    }
    let adapter = labels.parse("ProofAdapter:")?;
    let rollup_id = labels.parse("RollupId:")?;
    let contract = PolicyContract::new(policy, &chain.provider);
    if chain.block_on(contract.rollupId().call())? != rollup_id {
        return Err(Error::NotRegistered(rollup_id));
    }
    let verifier = labels.parse("Verifier:")?;
    let deployment = Deployment {
        deployer: chain.account(program.deployer),
        eez: labels.parse("EEZ:")?,
        verifier,
        adapter,
        policy,
        token: labels.parse("DemoToken:")?,
        rollup_id,
        approvals: chain.block_on(
            ProofAdapter::new(adapter, &chain.provider)
                .approvalAddresses()
                .call(),
        )?,
        fee: chain.block_on(contract.fee().call())?,
        // The next deployment overwrites this file, so it is read now.
        created: [
            created_by(root, verifier)?,
            created_by(root, adapter)?,
            created_by(root, policy)?,
        ],
    };
    let p = cfg.leg.params;
    let reads = (
        contract.cadence(),
        contract.skew(),
        contract.forceDelay(),
        contract.slots(),
        contract.adapterTimelock(),
    );
    let (cadence, skew, force_delay, slots, timelock) = chain.block_on(async {
        tokio::try_join!(
            reads.0.call(),
            reads.1.call(),
            reads.2.call(),
            reads.3.call(),
            reads.4.call(),
        )
    })?;
    let on_chain = [cadence, skew, force_delay, slots, timelock];
    let fixed = [
        p.cadence,
        p.skew,
        p.force_delay,
        u64::from(p.slots),
        p.adapter_timelock,
    ];
    let approvals = program.approvers.map(|k| chain.account(k));
    if on_chain != fixed || deployment.fee != FEE || deployment.approvals != approvals {
        return Err(Error::DeployedParamsMismatch);
    }
    chain.block_on(chain.provider.anvil_set_auto_mine(false))?;
    Ok(Zone {
        program,
        cfg,
        deployment,
    })
}

/// The hash of the transaction that created `at` in `forge script`'s latest broadcast.
fn created_by(root: &str, at: Address) -> Result<B256> {
    let path = format!("{root}/contracts/broadcast/Deploy.s.sol/31337/run-latest.json");
    let bad = || Error::NotFound("a creation in forge's broadcast");
    let text = std::fs::read_to_string(path).map_err(|_| bad())?;
    let json: serde_json::Value = serde_json::from_str(&text).map_err(|_| bad())?;
    json["transactions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|t| {
            t["transactionType"] == "CREATE"
                && t["contractAddress"]
                    .as_str()
                    .and_then(|a| a.parse::<Address>().ok())
                    == Some(at)
        })
        .and_then(|t| t["hash"].as_str()?.parse().ok())
        .ok_or_else(bad)
}

/// The `label value` lines `Deploy.s.sol` logs.
struct ForgeLabels<'a>(&'a str);

impl ForgeLabels<'_> {
    fn value(&self, label: &'static str) -> Result<&str> {
        self.0
            .lines()
            .find_map(|line| line.trim().strip_prefix(label).map(str::trim))
            .ok_or(Error::MissingLabel(label))
    }

    fn parse<T: std::str::FromStr>(&self, label: &'static str) -> Result<T> {
        let value = self.value(label)?;
        value.parse().map_err(|_| Error::UnreadableLabel {
            label,
            value: value.to_string(),
        })
    }
}
